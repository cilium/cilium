// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bandwidth

import (
	"context"
	"fmt"
	"iter"
	"log/slog"

	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

type ops struct {
	log       *slog.Logger
	isEnabled func() bool
	devices   statedb.Table[*tables.Device]
}

func newOps(log *slog.Logger, mgr Manager, devices statedb.Table[*tables.Device]) reconciler.Operations[*tables.BandwidthQDisc] {
	return &ops{log, mgr.Enabled, devices}
}

// Delete implements reconciler.Operations.
func (*ops) Delete(context.Context, statedb.ReadTxn, statedb.Revision, *tables.BandwidthQDisc) error {
	// We don't restore the original qdisc on delete.
	return nil
}

// Prune implements reconciler.Operations.
func (*ops) Prune(context.Context, statedb.ReadTxn, iter.Seq2[*tables.BandwidthQDisc, statedb.Revision]) error {
	// We don't touch qdiscs of other devices.
	return nil
}

// Update implements reconciler.Operations.
func (ops *ops) Update(ctx context.Context, txn statedb.ReadTxn, _ statedb.Revision, q *tables.BandwidthQDisc) error {
	if !ops.isEnabled() {
		// Probe results show that the system doesn't support BandwidthManager, so
		// bail out.
		return nil
	}

	link, err := netlink.LinkByIndex(q.LinkIndex)
	if err != nil {
		return fmt.Errorf("LinkByIndex: %w", err)
	}

	if link.Type() == "bond" {
		return ops.updateBondDevice(link, txn, q)
	}

	return ops.setupFQOnLink(link, q)
}

func (ops *ops) updateBondDevice(bond netlink.Link, txn statedb.ReadTxn, q *tables.BandwidthQDisc) error {
	slaves := ops.bondSlaves(bond, txn)

	if len(slaves) == 0 {
		return nil
	}

	if err := ops.ensureNoqueue(bond); err != nil {
		return err
	}

	for _, slave := range slaves {
		slaveLink, err := netlink.LinkByIndex(slave.Index)
		if err != nil {
			return fmt.Errorf("bond slave %s: LinkByIndex: %w", slave.Name, err)
		}
		if err := ops.setupFQOnLink(slaveLink, q); err != nil {
			return fmt.Errorf("bond slave %s: %w", slave.Name, err)
		}
	}
	return nil
}

func (ops *ops) bondSlaves(bond netlink.Link, txn statedb.ReadTxn) []*tables.Device {
	var slaves []*tables.Device
	for dev := range ops.devices.All(txn) {
		if dev.MasterIndex == bond.Attrs().Index {
			slaves = append(slaves, dev)
		}
	}
	return slaves
}

func (ops *ops) ensureNoqueue(link netlink.Link) error {
	qdiscs, err := safenetlink.QdiscList(link)
	if err != nil {
		return fmt.Errorf("QdiscList for %s: %w", link.Attrs().Name, err)
	}
	for _, qdisc := range qdiscs {
		if qdisc.Attrs().Parent == netlink.HANDLE_ROOT && qdisc.Type() == "noqueue" {
			return nil
		}
	}
	noqueue := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    netlink.HANDLE_ROOT,
		},
		QdiscType: "noqueue",
	}
	if err := netlink.QdiscReplace(noqueue); err != nil {
		return fmt.Errorf("cannot set noqueue on bond master %s: %w", link.Attrs().Name, err)
	}
	ops.log.Info("Setting noqueue on bond master device",
		logfields.Device, link.Attrs().Name)
	return nil
}

func (ops *ops) setupFQOnLink(link netlink.Link, q *tables.BandwidthQDisc) error {
	device := link.Attrs().Name

	// Check if the qdiscs are already set up as expected.
	qdiscs, err := safenetlink.QdiscList(link)
	if err != nil {
		return fmt.Errorf("QdiscList: %w", err)
	}
	if isFQUpToDate(qdiscs, q) {
		return nil
	}

	// We strictly want to avoid a down/up cycle on the device at
	// runtime, so given we've changed the default qdisc to FQ, we
	// need to reset the root qdisc, and then set up MQ which will
	// automatically get FQ leaf qdiscs (given it's been default).
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    netlink.HANDLE_ROOT,
		},
		QdiscType: "noqueue",
	}
	if err := netlink.QdiscReplace(qdisc); err != nil {
		return fmt.Errorf("cannot replace root Qdisc to %s on device %s: %w", qdisc.QdiscType, device, err)
	}
	qdisc = &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    netlink.HANDLE_ROOT,
		},
		QdiscType: "mq",
	}
	which := "mq with fq leaves"
	if err := netlink.QdiscReplace(qdisc); err != nil {
		// No MQ support, so just replace to FQ directly.
		fq := &netlink.Fq{
			QdiscAttrs: netlink.QdiscAttrs{
				LinkIndex: link.Attrs().Index,
				Parent:    netlink.HANDLE_ROOT,
			},
			Pacing: 1,
		}
		// At this point there is nothing we can do about
		// it if we fail here, so hard bail out.
		if err = netlink.QdiscReplace(fq); err != nil {
			return fmt.Errorf("cannot replace root Qdisc to %s on device %s: %w", fq.Type(), device, err)
		}
		which = "fq"
	}
	ops.log.Info("Setting qdisc",
		logfields.Qdisc, which,
		logfields.Device, device)

	// Set the fq parameters
	qdiscs, err = safenetlink.QdiscList(link)
	if err != nil {
		return fmt.Errorf("QdiscList: %w", err)
	}
	for _, qdisc := range qdiscs {
		if qdisc.Type() == "fq" {
			fq, _ := qdisc.(*netlink.Fq)
			fq.Horizon = uint32(FqDefaultHorizon.Microseconds())
			fq.Buckets = uint32(FqDefaultBuckets)
			if err := netlink.QdiscReplace(qdisc); err != nil {
				return fmt.Errorf("cannot set qdisc attributes: %w", err)
			}
		}
	}

	return nil
}

func isFQUpToDate(qdiscs []netlink.Qdisc, q *tables.BandwidthQDisc) bool {
	updatedQdiscs := 0
	// Update numEgressQdiscs to only include egress qdiscs while iterating
	numEgressQdiscs := len(qdiscs)
	for _, qdisc := range qdiscs {
		switch qdisc.Attrs().Parent {
		// Update egress qdisc count by excluding clsact and ingress qdiscs.
		// clsact and ingress have the same handle.
		case netlink.HANDLE_CLSACT:
			numEgressQdiscs--
		case netlink.HANDLE_ROOT:
			switch qdisc.Type() {
			case "mq":
				updatedQdiscs++
			case "fq":
				if fqMatches(qdisc, q) {
					updatedQdiscs++
				}
			}
		default:
			if qdisc.Type() == "fq" && fqMatches(qdisc, q) {
				updatedQdiscs++
			}
		}
	}
	return updatedQdiscs == numEgressQdiscs
}

func fqMatches(qdisc netlink.Qdisc, q *tables.BandwidthQDisc) bool {
	fq, ok := qdisc.(*netlink.Fq)
	if !ok {
		return false
	}
	return fq.Horizon == uint32(q.FqHorizon.Microseconds()) &&
		fq.Buckets == q.FqBuckets
}

var _ reconciler.Operations[*tables.BandwidthQDisc] = &ops{}

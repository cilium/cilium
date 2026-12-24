// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tc

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

// IsCiliumFilter reports whether the filter is managed by Cilium.
func IsCiliumFilter(filter *netlink.BpfFilter) bool {
	return strings.HasPrefix(filter.Name, "cil_")
}

// ListCiliumTCFilters lists Cilium-managed BPF filters for the given direction.
func ListCiliumTCFilters(device netlink.Link, parent uint32) ([]*netlink.BpfFilter, error) {
	var result []*netlink.BpfFilter
	filters, err := safenetlink.FilterList(device, parent)
	if err != nil {
		return nil, fmt.Errorf("listing tc filters for device %s, direction %d: %w", device.Attrs().Name, parent, err)
	}
	for _, f := range filters {
		if filter, ok := f.(*netlink.BpfFilter); ok && IsCiliumFilter(filter) {
			result = append(result, filter)
		}
	}
	return result, nil
}

const qdiscClsact = "clsact"

// UpsertProgram attaches prog to device using a legacy tc bpf filter.
// Existing programs with the same name but different priority are detached
// after attaching the new program.
func UpsertProgram(logger *slog.Logger, device netlink.Link, prog *ebpf.Program, progName string, parent uint32, prio uint16) error {
	if err := replaceQdisc(device); err != nil {
		return fmt.Errorf("replacing clsact qdisc for interface %s: %w", device.Attrs().Name, err)
	}

	// Leaving prio at 0 will cause the kernel to assign a priority in the higher
	// 16-bits region. If this happens, we're unable to read back the value we
	// specified in the request, i.e. when cleaning up leftover filters with a
	// different priority. Default to 1 to avoid surprises.
	if prio == 0 {
		prio = 1
	}

	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: device.Attrs().Index,
			Parent:    parent,
			Handle:    1,
			Protocol:  unix.ETH_P_ALL,
			Priority:  prio,
		},
		Fd:           prog.FD(),
		Name:         fmt.Sprintf("%s-%s", progName, device.Attrs().Name),
		DirectAction: true,
	}

	if err := netlink.FilterReplace(filter); err != nil {
		return fmt.Errorf("replacing tc filter for interface %s: %w", device.Attrs().Name, err)
	}

	logger.Info(
		"Program attached to device using legacy tc",
		logfields.ProgName, progName,
		logfields.Priority, filter.Attrs().Priority,
		logfields.Device, device.Attrs().Name,
	)

	if err := removeStaleFilters(logger, device, parent, prio); err != nil {
		return fmt.Errorf("removing stale tc filter %s for interface %s: %w", filter.Name, device.Attrs().Name, err)
	}

	return nil
}

// removeStaleFilters removes all Cilium tc bpf filters from the given
// device with a different priority than the given new priority.
func removeStaleFilters(logger *slog.Logger, device netlink.Link, parent uint32, newPrio uint16) error {
	filters, err := safenetlink.FilterList(device, parent)
	if err != nil {
		return err
	}

	for _, f := range filters {
		old, ok := f.(*netlink.BpfFilter)
		if !ok {
			continue
		}

		// Don't touch filters belonging to other programs.
		if !IsCiliumFilter(old) {
			continue
		}

		// Don't remove filters with the new priority.
		if old.Priority == newPrio {
			continue
		}

		if err := netlink.FilterDel(f); err != nil {
			return err
		}

		logger.Info(
			"Deleted stale tc bpf filter",
			logfields.ProgName, old.Name,
			logfields.Priority, old.Priority,
			logfields.Device, device.Attrs().Name,
		)
	}

	return nil
}

// RemoveFilters removes all Cilium-managed tc filters from the given interface.
// Direction is passed as netlink.HANDLE_MIN_{INGRESS,EGRESS} via parent.
func RemoveFilters(device netlink.Link, parent uint32) error {
	filters, err := ListCiliumTCFilters(device, parent)
	if err != nil {
		return err
	}

	for _, f := range filters {
		if err := netlink.FilterDel(f); err != nil {
			return err
		}
	}

	return nil
}

// HasCiliumFilters returns true if device has Cilium-managed bpf filters
// for the given direction (parent).
func HasCiliumFilters(device netlink.Link, parent uint32) (bool, error) {
	filters, err := ListCiliumTCFilters(device, parent)

	return len(filters) > 0, err
}

func replaceQdisc(link netlink.Link) error {
	attrs := netlink.QdiscAttrs{
		LinkIndex: link.Attrs().Index,
		Handle:    netlink.MakeHandle(0xffff, 0),
		Parent:    netlink.HANDLE_CLSACT,
	}

	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: attrs,
		QdiscType:  qdiscClsact,
	}

	return netlink.QdiscReplace(qdisc)
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eswitch

import (
	"context"
	"errors"
	"fmt"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/pkg/resiliency"
	"github.com/cilium/cilium/pkg/time"
)

const (
	// pciBus is the devlink bus name for PCI eswitch devices.
	pciBus = "pci"
	// switchdevMode is the devlink eswitch mode for SR-IOV switchdev.
	switchdevMode = "switchdev"

	// uplinkVlanMin/Max is the tagged VLAN range trunked on the bridge uplink,
	// so any VLAN a VF representor is assigned egresses the physical port.
	uplinkVlanMin uint16 = 1
	uplinkVlanMax uint16 = 4094
)

// representorSettleAttempts/Interval bound how long attachRepresentor waits
// for a VF representor netdev to appear after the VFs are (re)created: the
// representor is created asynchronously a moment after sriov_numvfs is written.
var (
	representorSettleAttempts = 20
	representorSettleInterval = 250 * time.Millisecond
)

// ensureBridge returns the bridge named name, creating it if absent. A created
// bridge always has vlan_filtering=1 and vlan_default_pvid=0: every port starts
// isolated and only the VLANs the driver programs are forwarded. An existing
// link of the wrong type is an error.
func ensureBridge(ops netlinkOps, name string) (netlink.Link, error) {
	link, err := ops.LinkByName(name)
	if err == nil {
		if link.Type() != "bridge" {
			return nil, fmt.Errorf(
				"link %s exists and is not a bridge (type %s)",
				name, link.Type(),
			)
		}

		if err := ops.LinkSetUp(link); err != nil {
			return nil, fmt.Errorf("failed to set bridge %s up: %w", name, err)
		}

		return link, nil
	}

	if _, ok := errors.AsType[netlink.LinkNotFoundError](err); !ok {
		return nil, fmt.Errorf("failed to look up bridge %s: %w", name, err)
	}

	br := &netlink.Bridge{
		LinkAttrs:       netlink.LinkAttrs{Name: name},
		VlanFiltering:   ptr.To(true),
		VlanDefaultPVID: ptr.To(uint16(0)),
	}

	if err := ops.LinkAdd(br); err != nil {
		return nil, fmt.Errorf("failed to create bridge %s: %w", name, err)
	}

	if err := ops.LinkSetUp(br); err != nil {
		return nil, fmt.Errorf("failed to set bridge %s up: %w", name, err)
	}

	return ops.LinkByName(name)
}

// attach attaches link to bridge and brings it up. It is idempotent: a port
// already attached to the same bridge is re-set without error.
func attach(ops netlinkOps, link, bridge netlink.Link) error {
	if err := ops.LinkSetMaster(link, bridge); err != nil {
		return fmt.Errorf(
			"failed to attach %s to %s: %w",
			link.Attrs().Name, bridge.Attrs().Name, err,
		)
	}

	if err := ops.LinkSetUp(link); err != nil {
		return fmt.Errorf("failed to set %s up: %w", link.Attrs().Name, err)
	}

	return nil
}

// trunkUplink attaches the PF uplink to the bridge and trunks the full tagged
// VLAN range so representor traffic can leave the physical port. The default
// PVID is 0, so the uplink carries no untagged VLAN.
func trunkUplink(ops netlinkOps, uplink, bridge netlink.Link) error {
	if err := attach(ops, uplink, bridge); err != nil {
		return err
	}

	if err := ops.BridgeVlanAddRange(uplink, uplinkVlanMin, uplinkVlanMax,
		false /*pvid*/, false /*untagged*/, false /*self*/, true /*master*/); err != nil {
		return fmt.Errorf(
			"failed to trunk vlans on uplink %s: %w",
			uplink.Attrs().Name, err,
		)
	}

	return nil
}

// setPortPVID programs vid as the port's untagged PVID on the bridge, so the VF
// behind the representor sends and receives untagged frames tagged with vid.
//
// A switchdev NIC's sibling-eswitch notifier can return a spurious EINVAL even
// when the VLAN was programmed, so a non-nil error is reconciled against the
// kernel's actual bridge VLAN state before being surfaced.
func setPortPVID(ops netlinkOps, port netlink.Link, vid uint16) error {
	err := ops.BridgeVlanAdd(port, vid, true /*pvid*/, true /*untagged*/, false /*self*/, true /*master*/)
	if err != nil {
		if present, verr := portHasVlan(ops, port, vid); verr == nil && present {
			return nil
		}

		return fmt.Errorf(
			"failed to add vlan %d to %s: %w",
			vid, port.Attrs().Name, err,
		)
	}

	return nil
}

// clearPortPVID removes vid from the port. Like setPortPVID it tolerates the
// spurious EINVAL by treating an already-absent VLAN as success.
func clearPortPVID(ops netlinkOps, port netlink.Link, vid uint16) error {
	err := ops.BridgeVlanDel(port, vid, true /*pvid*/, true /*untagged*/, false /*self*/, true /*master*/)
	if err != nil {
		if present, verr := portHasVlan(ops, port, vid); verr == nil && !present {
			return nil
		}
		return fmt.Errorf(
			"failed to delete vlan %d from %s: %w",
			vid, port.Attrs().Name, err,
		)
	}

	return nil
}

// clearPortVlans removes every VLAN currently programmed on port, read from the
// kernel's bridge VLAN table. It is used to return a representor to the isolated
// state (no VLAN membership) while leaving it attached to the bridge. Reading
// actual state rather than an allocation lets it also reclaim leftover VLANs.
func clearPortVlans(ops netlinkOps, port netlink.Link) error {
	byIndex, err := ops.BridgeVlanList()
	if err != nil {
		return err
	}

	var errs error

	for _, info := range byIndex[int32(port.Attrs().Index)] {
		if err := clearPortPVID(ops, port, info.Vid); err != nil {
			errs = errors.Join(errs, err)
		}
	}

	return errs
}

// attachRepresentors attaches every VF representor under pfAddr to bridge,
// leaving each isolated: no VLAN membership until an allocation programs its
// PVID. Representor bridge membership is infrastructure tied to the VF's
// existence, not to any pod, so it is established once per PF here rather than
// per allocation. Representors are independent: a representor that cannot be attached is
// recorded and the rest proceed.
func attachRepresentors(ops netlinkOps, bridge netlink.Link, pfAddr string, vfCount int) error {
	var errs error

	for vfID := range vfCount {
		rep, err := waitRepresentor(ops, pfAddr, vfID)
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}

		if err := attach(ops, rep, bridge); err != nil {
			errs = errors.Join(errs, err)
		}

	}

	return errs
}

// waitRepresentor resolves the representor netdev for vfID under pfAddr
func waitRepresentor(ops netlinkOps, pfAddr string, vfID int) (netlink.Link, error) {
	var rep netlink.Link

	ctx := context.TODO()
	if err := resiliency.Retry(ctx, representorSettleInterval, representorSettleAttempts, func(ctx context.Context, retries int) (bool, error) {
		name, err := resolveRepresentor(ops, pfAddr, vfID)
		if err != nil {
			return false, nil
		}

		rep, err = ops.LinkByName(name)
		if err != nil {
			return false, nil
		}

		return true, nil
	}); err != nil {
		return nil, fmt.Errorf(
			"representor for vf %d on %s did not appear: %w",
			vfID, pfAddr, err,
		)
	}

	return rep, nil
}

// portHasVlan reports whether vid is currently programmed on port, read from
// the kernel's bridge VLAN table.
func portHasVlan(ops netlinkOps, port netlink.Link, vid uint16) (bool, error) {
	byIndex, err := ops.BridgeVlanList()
	if err != nil {
		return false, err
	}

	for _, info := range byIndex[int32(port.Attrs().Index)] {
		if info.Vid == vid {
			return true, nil
		}
	}

	return false, nil
}

// resolveRepresentor returns the host representor netdev name for the VF at
// vfID under the PF whose PCI address is pfAddr, read from devlink ports.
func resolveRepresentor(ops netlinkOps, pfAddr string, vfID int) (string, error) {
	ports, err := ops.DevLinkGetAllPortList()
	if err != nil {
		return "", fmt.Errorf("failed to list devlink ports: %w", err)
	}

	for _, p := range ports {
		if p.PortFlavour != nl.DEVLINK_PORT_FLAVOUR_PCI_VF {
			continue
		}
		if p.BusName != pciBus || p.DeviceName != pfAddr {
			continue
		}
		if p.VfNumber == nil || int(*p.VfNumber) != vfID {
			continue
		}
		if p.NetdeviceName == "" {
			return "", fmt.Errorf("representor for vf %d on %s has no netdev", vfID, pfAddr)
		}
		return p.NetdeviceName, nil
	}

	return "", fmt.Errorf("no representor found for vf %d on %s", vfID, pfAddr)
}

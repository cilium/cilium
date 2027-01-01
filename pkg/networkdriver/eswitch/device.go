// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eswitch

import (
	"encoding/json"
	"fmt"

	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/networkdriver/sriov"
	sriovcommon "github.com/cilium/cilium/pkg/networkdriver/sriov/common"
	"github.com/cilium/cilium/pkg/networkdriver/types"
)

// EswitchDevice is a switchdev-mode SR-IOV VF. It reuses sriov.PciDevice for
// identity, attributes and filter matching, but drives per-VF VLAN isolation
// through Linux bridge VLAN filtering on the VF's host representor instead of
// ndo_set_vf_vlan (which switchdev-mode NICs reject).
//
// The VF netdev still moves into the pod on prepare, exactly as in legacy mode;
// only the VLAN programming differs and happens on the representor that stays
// in the host.
type EswitchDevice struct {
	sriov.PciDevice

	// BridgeName is the bridge the VF representor is attached to for VLAN
	// isolation. Empty means the PF has no bridge: a VLAN request then fails
	// and a no-VLAN claim is a no-op with no connectivity.
	// Representors are attached to the bridge once on startup.
	BridgeName string
	// PFAddr is the PF's PCI address, used to resolve the VF's representor
	// through devlink.
	PFAddr string

	// nl is re-injected by the manager at listDevices / RestoreDevice time.
	nl netlinkOps
}

// Setup prepares the VF: it cleans the VF netdev, then programs the requested
// VLAN as the representor's port PVID. Setup only touches the PVID;
// a zero VLAN leaves the representor in its isolated default state.
func (d *EswitchDevice) Setup(allocation types.DeviceAllocation) (types.Device, error) {
	// The VF netdev may carry a drifted name from a previous pod; clean it.
	if err := sriovcommon.EnsureName(d.nl, d.Addr, d.KernelIfName()); err != nil {
		return nil, err
	}

	vlan := allocation.Config.Vlan
	if vlan == 0 {
		return d, nil
	}

	if d.BridgeName == "" {
		return nil, fmt.Errorf(
			"vlan %d requested but PF %s has no bridge",
			vlan, d.PFName,
		)
	}

	rep, err := d.representor()
	if err != nil {
		return nil, err
	}

	if err := setPortPVID(d.nl, rep, uint16(vlan)); err != nil {
		return nil, err
	}

	return d, nil
}

// Recover re-applies the allocation to a restored VF.
func (d *EswitchDevice) Recover(allocation types.DeviceAllocation) (types.Device, error) {
	return d.Setup(allocation)
}

// Free returns the VF to a clean state: it clears the representor's VLAN
// entries (returning it to the isolated default while leaving it attached to
// the bridge) and renames the VF netdev back to its default name. It reads
// actual state rather than the allocation, so the driver also calls it to
// reclaim drifted or leftover VFs. Idempotent.
func (d *EswitchDevice) Free(_ types.DeviceAllocation) error {
	if d.BridgeName != "" {
		// Best-effort: if the representor cannot be resolved (switchdev torn
		// down) there is no VLAN to clear, so fall through to the VF rename.
		if rep, err := d.representor(); err == nil {
			if err := clearPortVlans(d.nl, rep); err != nil {
				return fmt.Errorf(
					"failed to clear vlans on representor %s: %w",
					rep.Attrs().Name, err,
				)
			}
		}
	}

	return sriovcommon.EnsureName(d.nl, d.Addr, d.KernelIfName())
}

// FindLink returns the VF's netdev, found by the VF's PCI address.
//
// The switchdev VF netdev parents to the VF address exactly as in legacy mode,
// so a parent-address match returns it and never the representor (which parents
// to the PF). NRI calls this to move the VF into the pod netns.
func (d *EswitchDevice) FindLink() (netlink.Link, error) {
	return sriovcommon.FindLinkByPCIAddr(d.nl, d.Addr)
}

// representor resolves and returns the VF's host representor link.
func (d *EswitchDevice) representor() (netlink.Link, error) {
	name, err := resolveRepresentor(d.nl, d.PFAddr, d.VFID)
	if err != nil {
		return nil, err
	}

	rep, err := d.nl.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("failed to look up representor %s: %w", name, err)
	}

	return rep, nil
}

func (d EswitchDevice) MarshalBinary() ([]byte, error) { return json.Marshal(d) }

func (d *EswitchDevice) UnmarshalBinary(data []byte) error { return json.Unmarshal(data, d) }

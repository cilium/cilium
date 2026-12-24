// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eswitch

import (
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	sriovcommon "github.com/cilium/cilium/pkg/networkdriver/sriov/common"
)

// netlinkOps is the set of netlink/devlink operations the eswitch manager
// needs. It extends the shared SR-IOV LinkOps with the bridge VLAN-filtering
// and devlink eswitch-mode calls that switchdev requires. Tests inject a fake.
type netlinkOps interface {
	sriovcommon.LinkOps

	LinkAdd(link netlink.Link) error
	LinkSetUp(link netlink.Link) error
	LinkSetMaster(link, master netlink.Link) error

	// Bridge VLAN filtering: master=true programs the VLAN on the bridge port
	// (the attached representor/uplink), which is how per-VF isolation is done
	// in switchdev mode.
	BridgeVlanAdd(link netlink.Link, vid uint16, pvid, untagged, self, master bool) error
	BridgeVlanAddRange(link netlink.Link, vid, vidEnd uint16, pvid, untagged, self, master bool) error
	BridgeVlanDel(link netlink.Link, vid uint16, pvid, untagged, self, master bool) error
	BridgeVlanList() (map[int32][]*nl.BridgeVlanInfo, error)

	// Devlink eswitch-mode control.
	DevlinkGetDeviceByName(bus, device string) (*netlink.DevlinkDevice, error)
	DevlinkSetEswitchMode(dev *netlink.DevlinkDevice, mode string) error
	DevLinkGetAllPortList() ([]*netlink.DevlinkPort, error)
}

// netlinkImpl delegates to the production netlink stack. The link-listing calls
// go through safenetlink to tolerate concurrent dumps.
type netlinkImpl struct{ sriovcommon.NetlinkBase }

func (netlinkImpl) LinkAdd(link netlink.Link) error   { return netlink.LinkAdd(link) }
func (netlinkImpl) LinkSetUp(link netlink.Link) error { return netlink.LinkSetUp(link) }
func (netlinkImpl) LinkSetMaster(link, master netlink.Link) error {
	return netlink.LinkSetMaster(link, master)
}

func (netlinkImpl) BridgeVlanAdd(link netlink.Link, vid uint16, pvid, untagged, self, master bool) error {
	return netlink.BridgeVlanAdd(link, vid, pvid, untagged, self, master)
}
func (netlinkImpl) BridgeVlanAddRange(link netlink.Link, vid, vidEnd uint16, pvid, untagged, self, master bool) error {
	return netlink.BridgeVlanAddRange(link, vid, vidEnd, pvid, untagged, self, master)
}
func (netlinkImpl) BridgeVlanDel(link netlink.Link, vid uint16, pvid, untagged, self, master bool) error {
	return netlink.BridgeVlanDel(link, vid, pvid, untagged, self, master)
}
func (netlinkImpl) BridgeVlanList() (map[int32][]*nl.BridgeVlanInfo, error) {
	return safenetlink.BridgeVlanList()
}

func (netlinkImpl) DevlinkGetDeviceByName(bus, device string) (*netlink.DevlinkDevice, error) {
	return netlink.DevLinkGetDeviceByName(bus, device)
}
func (netlinkImpl) DevlinkSetEswitchMode(dev *netlink.DevlinkDevice, mode string) error {
	return netlink.DevLinkSetEswitchMode(dev, mode)
}
func (netlinkImpl) DevLinkGetAllPortList() ([]*netlink.DevlinkPort, error) {
	return safenetlink.DevLinkGetAllPortList()
}

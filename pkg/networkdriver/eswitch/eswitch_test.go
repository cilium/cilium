// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eswitch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"

	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/networkdriver/sriov"
	sriovcommon "github.com/cilium/cilium/pkg/networkdriver/sriov/common"
	"github.com/cilium/cilium/pkg/networkdriver/types"
	"github.com/cilium/cilium/pkg/time"
)

// ----------------------------------------------------------------------------
// fakeLink — minimal netlink.Link backed by LinkAttrs, with a configurable type
// so bridge detection (link.Type() == "bridge") can be exercised.
// ----------------------------------------------------------------------------

type fakeLink struct {
	attrs netlink.LinkAttrs
	typ   string
}

func (f *fakeLink) Attrs() *netlink.LinkAttrs { return &f.attrs }
func (f *fakeLink) Type() string              { return f.typ }

func newFakeLink(name, parentDev string, index int) *fakeLink {
	return &fakeLink{
		typ:   "fake",
		attrs: netlink.LinkAttrs{Name: name, ParentDev: parentDev, Index: index},
	}
}

func newFakeBridge(name string, index int) *fakeLink {
	return &fakeLink{
		typ:   "bridge",
		attrs: netlink.LinkAttrs{Name: name, Index: index},
	}
}

// ----------------------------------------------------------------------------
// fakeNetlink — full netlinkOps implementation backed by in-memory state.
// ----------------------------------------------------------------------------

type fakeNetlink struct {
	links   []netlink.Link
	nextIdx int

	// vlans is the bridge VLAN table, keyed by port ifindex.
	vlans map[int]map[uint16]bool

	// devices maps a PCI address to its devlink device (carrying eswitch mode).
	devices map[string]*netlink.DevlinkDevice
	// ports is the devlink port list returned by DevLinkGetAllPortList.
	ports []*netlink.DevlinkPort

	// Error / behaviour injection.
	linkListErr       error
	bridgeVlanAddErr  error // returned by BridgeVlanAdd
	bridgeVlanAddSkip bool  // if true, BridgeVlanAdd does not mutate the table
	bridgeVlanDelErr  error // returned by BridgeVlanDel
	bridgeVlanDelSkip bool  // if true, BridgeVlanDel does not mutate the table

	// Call records.
	setEswitchModeCalls []string
}

func newFakeNetlink() *fakeNetlink {
	return &fakeNetlink{
		nextIdx: 100,
		vlans:   map[int]map[uint16]bool{},
		devices: map[string]*netlink.DevlinkDevice{},
	}
}

// addLink registers l, assigning it an ifindex if it has none.
func (f *fakeNetlink) addLink(l netlink.Link) netlink.Link {
	if l.Attrs().Index == 0 {
		l.Attrs().Index = f.nextIdx
		f.nextIdx++
	}
	f.links = append(f.links, l)
	return l
}

func (f *fakeNetlink) LinkList() ([]netlink.Link, error) {
	if f.linkListErr != nil {
		return nil, f.linkListErr
	}
	return f.links, nil
}

func (f *fakeNetlink) LinkByName(name string) (netlink.Link, error) {
	for _, l := range f.links {
		if l.Attrs().Name == name {
			return l, nil
		}
	}
	return nil, netlink.LinkNotFoundError{}
}

func (f *fakeNetlink) LinkSetDown(netlink.Link) error { return nil }

func (f *fakeNetlink) LinkSetName(link netlink.Link, name string) error {
	for _, l := range f.links {
		if l != link && l.Attrs().Name == name {
			return fmt.Errorf("rename to %q: file exists", name)
		}
	}
	link.Attrs().Name = name
	return nil
}

func (f *fakeNetlink) LinkAdd(link netlink.Link) error {
	f.addLink(link)
	return nil
}

func (f *fakeNetlink) LinkSetUp(netlink.Link) error { return nil }

func (f *fakeNetlink) LinkSetMaster(link, master netlink.Link) error {
	link.Attrs().MasterIndex = master.Attrs().Index
	return nil
}

func (f *fakeNetlink) addVlan(port netlink.Link, vid uint16) {
	idx := port.Attrs().Index
	if f.vlans[idx] == nil {
		f.vlans[idx] = map[uint16]bool{}
	}
	f.vlans[idx][vid] = true
}

func (f *fakeNetlink) BridgeVlanAdd(link netlink.Link, vid uint16, pvid, untagged, self, master bool) error {
	if !f.bridgeVlanAddSkip {
		f.addVlan(link, vid)
	}
	return f.bridgeVlanAddErr
}

func (f *fakeNetlink) BridgeVlanAddRange(link netlink.Link, vid, vidEnd uint16, pvid, untagged, self, master bool) error {
	for v := vid; v <= vidEnd; v++ {
		f.addVlan(link, v)
		if v == vidEnd { // guard against uint16 wrap at 65535 (not hit here)
			break
		}
	}
	return nil
}

func (f *fakeNetlink) BridgeVlanDel(link netlink.Link, vid uint16, pvid, untagged, self, master bool) error {
	if !f.bridgeVlanDelSkip {
		delete(f.vlans[link.Attrs().Index], vid)
	}
	return f.bridgeVlanDelErr
}

func (f *fakeNetlink) BridgeVlanList() (map[int32][]*nl.BridgeVlanInfo, error) {
	out := map[int32][]*nl.BridgeVlanInfo{}
	for idx, vids := range f.vlans {
		for vid := range vids {
			out[int32(idx)] = append(out[int32(idx)], &nl.BridgeVlanInfo{Vid: vid})
		}
	}
	return out, nil
}

func (f *fakeNetlink) DevlinkGetDeviceByName(bus, device string) (*netlink.DevlinkDevice, error) {
	d, ok := f.devices[device]
	if !ok {
		return nil, fmt.Errorf("devlink device %s not found", device)
	}
	return d, nil
}

func (f *fakeNetlink) DevlinkSetEswitchMode(dev *netlink.DevlinkDevice, mode string) error {
	f.setEswitchModeCalls = append(f.setEswitchModeCalls, dev.DeviceName+"="+mode)
	dev.Attrs.Eswitch.Mode = mode
	return nil
}

func (f *fakeNetlink) DevLinkGetAllPortList() ([]*netlink.DevlinkPort, error) {
	return f.ports, nil
}

func u16(v uint16) *uint16 { return &v }

// vfRepPort builds a devlink PCI VF representor port entry.
func vfRepPort(pfAddr string, vfID int, netdev string) *netlink.DevlinkPort {
	return &netlink.DevlinkPort{
		BusName:       pciBus,
		DeviceName:    pfAddr,
		PortFlavour:   nl.DEVLINK_PORT_FLAVOUR_PCI_VF,
		VfNumber:      u16(uint16(vfID)),
		NetdeviceName: netdev,
	}
}

// ----------------------------------------------------------------------------
// host.go: resolveRepresentor
// ----------------------------------------------------------------------------

func TestResolveRepresentor(t *testing.T) {
	nlops := newFakeNetlink()
	nlops.ports = []*netlink.DevlinkPort{
		// A physical port (wrong flavour) and a VF of a different PF, as noise.
		{BusName: pciBus, DeviceName: "0000:03:00.0", PortFlavour: nl.DEVLINK_PORT_FLAVOUR_PHYSICAL},
		vfRepPort("0000:04:00.0", 0, "otherpf_rep0"),
		vfRepPort("0000:03:00.0", 0, "eth0_rep0"),
		vfRepPort("0000:03:00.0", 1, "eth0_rep1"),
	}

	t.Run("matches pf and vf", func(t *testing.T) {
		name, err := resolveRepresentor(nlops, "0000:03:00.0", 1)
		require.NoError(t, err)
		require.Equal(t, "eth0_rep1", name)
	})

	t.Run("no match", func(t *testing.T) {
		_, err := resolveRepresentor(nlops, "0000:03:00.0", 9)
		require.Error(t, err)
	})

	t.Run("match but empty netdev", func(t *testing.T) {
		nlops2 := newFakeNetlink()
		nlops2.ports = []*netlink.DevlinkPort{vfRepPort("0000:03:00.0", 0, "")}
		_, err := resolveRepresentor(nlops2, "0000:03:00.0", 0)
		require.Error(t, err)
	})
}

// ----------------------------------------------------------------------------
// host.go: ensureBridge
// ----------------------------------------------------------------------------

func TestEnsureBridge(t *testing.T) {
	t.Run("creates bridge when absent", func(t *testing.T) {
		nlops := newFakeNetlink()
		br, err := ensureBridge(nlops, "cilium-sw")
		require.NoError(t, err)
		require.Equal(t, "cilium-sw", br.Attrs().Name)
		require.Equal(t, "bridge", br.Type())
	})

	t.Run("reuses existing bridge", func(t *testing.T) {
		nlops := newFakeNetlink()
		existing := nlops.addLink(newFakeBridge("cilium-sw", 0))
		br, err := ensureBridge(nlops, "cilium-sw")
		require.NoError(t, err)
		require.Equal(t, existing.Attrs().Index, br.Attrs().Index)
	})

	t.Run("errors on non-bridge link", func(t *testing.T) {
		nlops := newFakeNetlink()
		nlops.addLink(newFakeLink("cilium-sw", "", 0))
		_, err := ensureBridge(nlops, "cilium-sw")
		require.Error(t, err)
	})
}

// ----------------------------------------------------------------------------
// host.go: setPortPVID / clearPortPVID / portHasVlan, incl. spurious EINVAL
// ----------------------------------------------------------------------------

func TestSetPortPVID(t *testing.T) {
	t.Run("programs vlan", func(t *testing.T) {
		nlops := newFakeNetlink()
		port := nlops.addLink(newFakeLink("rep0", "", 0))
		require.NoError(t, setPortPVID(nlops, port, 100))
		present, err := portHasVlan(nlops, port, 100)
		require.NoError(t, err)
		require.True(t, present)
	})

	t.Run("tolerates spurious EINVAL when vlan is present", func(t *testing.T) {
		nlops := newFakeNetlink()
		port := nlops.addLink(newFakeLink("rep0", "", 0))
		// Kernel applies the VLAN but the notifier returns EINVAL.
		nlops.bridgeVlanAddErr = errors.New("invalid argument")
		require.NoError(t, setPortPVID(nlops, port, 100))
	})

	t.Run("surfaces error when vlan is absent", func(t *testing.T) {
		nlops := newFakeNetlink()
		port := nlops.addLink(newFakeLink("rep0", "", 0))
		nlops.bridgeVlanAddErr = errors.New("invalid argument")
		nlops.bridgeVlanAddSkip = true // genuine failure: nothing programmed
		require.Error(t, setPortPVID(nlops, port, 100))
	})
}

func TestClearPortPVID(t *testing.T) {
	t.Run("removes vlan", func(t *testing.T) {
		nlops := newFakeNetlink()
		port := nlops.addLink(newFakeLink("rep0", "", 0))
		nlops.addVlan(port, 100)
		require.NoError(t, clearPortPVID(nlops, port, 100))
		present, err := portHasVlan(nlops, port, 100)
		require.NoError(t, err)
		require.False(t, present)
	})

	t.Run("tolerates spurious EINVAL when vlan is already gone", func(t *testing.T) {
		nlops := newFakeNetlink()
		port := nlops.addLink(newFakeLink("rep0", "", 0))
		// Not present; del returns EINVAL but the end state is correct.
		nlops.bridgeVlanDelErr = errors.New("invalid argument")
		require.NoError(t, clearPortPVID(nlops, port, 100))
	})

	t.Run("surfaces error when vlan still present", func(t *testing.T) {
		nlops := newFakeNetlink()
		port := nlops.addLink(newFakeLink("rep0", "", 0))
		nlops.addVlan(port, 100)
		nlops.bridgeVlanDelErr = errors.New("invalid argument")
		nlops.bridgeVlanDelSkip = true // del did not take effect
		require.Error(t, clearPortPVID(nlops, port, 100))
	})
}

// ----------------------------------------------------------------------------
// host.go: trunkUplink
// ----------------------------------------------------------------------------

func TestTrunkUplink(t *testing.T) {
	nlops := newFakeNetlink()
	bridge := nlops.addLink(newFakeBridge("cilium-sw", 0))
	uplink := nlops.addLink(newFakeLink("eth0", "0000:03:00.0", 0))

	require.NoError(t, trunkUplink(nlops, uplink, bridge))
	require.Equal(t, bridge.Attrs().Index, uplink.Attrs().MasterIndex, "uplink attached to bridge")

	for _, vid := range []uint16{uplinkVlanMin, 100, uplinkVlanMax} {
		present, err := portHasVlan(nlops, uplink, vid)
		require.NoError(t, err)
		require.True(t, present, "vlan %d trunked on uplink", vid)
	}
}

// ----------------------------------------------------------------------------
// device.go: Setup / Free
// ----------------------------------------------------------------------------

// newEswitchDevice builds a device plus a fake netlink already populated with
// the VF netdev, the bridge and the VF's representor + devlink port. The
// representor is already attached to the bridge, as the manager does once per
// PF; Setup/Free only program/clear its PVID.
func newEswitchDevice(t *testing.T) (*EswitchDevice, *fakeNetlink, netlink.Link) {
	t.Helper()
	nlops := newFakeNetlink()

	const (
		pfAddr = "0000:03:00.0"
		vfAddr = "0000:03:00.2"
		vfID   = 2
	)
	dev := &EswitchDevice{
		PciDevice:  deviceWith(vfAddr, "eth0", vfID),
		BridgeName: "cilium-sw",
		PFAddr:     pfAddr,
		nl:         nlops,
	}

	bridge := nlops.addLink(newFakeBridge("cilium-sw", 0))
	// VF netdev starts under a drifted (pod-assigned) name.
	nlops.addLink(newFakeLink("drifted", vfAddr, 0))
	rep := nlops.addLink(newFakeLink("eth0_rep2", "", 0))
	nlops.ports = []*netlink.DevlinkPort{vfRepPort(pfAddr, vfID, "eth0_rep2")}
	// Representor is permanently attached by the manager, isolated (no PVID).
	require.NoError(t, attach(nlops, rep, bridge))

	return dev, nlops, rep
}

func TestEswitchDeviceSetup(t *testing.T) {
	t.Run("programs vlan on the attached representor", func(t *testing.T) {
		dev, nlops, rep := newEswitchDevice(t)
		bridge, _ := nlops.LinkByName("cilium-sw")

		_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
		require.NoError(t, err)

		require.Equal(t, bridge.Attrs().Index, rep.Attrs().MasterIndex, "representor still attached")
		present, err := portHasVlan(nlops, rep, 100)
		require.NoError(t, err)
		require.True(t, present, "vlan programmed on representor")

		// VF netdev renamed back to its canonical name.
		vf, err := sriovcommon.FindLinkByPCIAddr(nlops, "0000:03:00.2")
		require.NoError(t, err)
		require.Equal(t, dev.KernelIfName(), vf.Attrs().Name)
	})

	t.Run("no vlan leaves the representor isolated but attached", func(t *testing.T) {
		dev, nlops, rep := newEswitchDevice(t)
		bridge, _ := nlops.LinkByName("cilium-sw")
		_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 0}})
		require.NoError(t, err)
		require.Equal(t, bridge.Attrs().Index, rep.Attrs().MasterIndex, "still attached")
		require.Empty(t, nlops.vlans[rep.Attrs().Index], "no PVID programmed")
	})

	t.Run("vlan without bridge is an error", func(t *testing.T) {
		dev, _, _ := newEswitchDevice(t)
		dev.BridgeName = ""
		_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
		require.Error(t, err)
	})

	t.Run("no bridge and no vlan is a no-op", func(t *testing.T) {
		dev, nlops, rep := newEswitchDevice(t)
		dev.BridgeName = ""
		_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 0}})
		require.NoError(t, err)
		require.Empty(t, nlops.vlans[rep.Attrs().Index], "representor VLANs untouched")
	})
}

func TestEswitchDeviceFree(t *testing.T) {
	dev, nlops, rep := newEswitchDevice(t)
	bridge, _ := nlops.LinkByName("cilium-sw")

	_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
	require.NoError(t, err)

	require.NoError(t, dev.Free(types.DeviceAllocation{}))

	require.Empty(t, nlops.vlans[rep.Attrs().Index], "representor VLAN cleared")
	require.Equal(t, bridge.Attrs().Index, rep.Attrs().MasterIndex, "representor stays attached after Free")

	// VF netdev renamed back to canonical.
	vf, err := sriovcommon.FindLinkByPCIAddr(nlops, "0000:03:00.2")
	require.NoError(t, err)
	require.Equal(t, dev.KernelIfName(), vf.Attrs().Name)
}

// ----------------------------------------------------------------------------
// host.go: attachRepresentors (manager-side permanent attach)
// ----------------------------------------------------------------------------

func TestAttachRepresentors(t *testing.T) {
	const pfAddr = "0000:03:00.0"

	t.Run("attaches every representor, isolated", func(t *testing.T) {
		nlops := newFakeNetlink()
		bridge := nlops.addLink(newFakeBridge("cilium-sw", 0))
		rep0 := nlops.addLink(newFakeLink("eth0_rep0", "", 0))
		rep1 := nlops.addLink(newFakeLink("eth0_rep1", "", 0))
		nlops.ports = []*netlink.DevlinkPort{
			vfRepPort(pfAddr, 0, "eth0_rep0"),
			vfRepPort(pfAddr, 1, "eth0_rep1"),
		}

		require.NoError(t, attachRepresentors(nlops, bridge, pfAddr, 2))
		for _, rep := range []netlink.Link{rep0, rep1} {
			require.Equal(t, bridge.Attrs().Index, rep.Attrs().MasterIndex, "%s attached", rep.Attrs().Name)
			require.Empty(t, nlops.vlans[rep.Attrs().Index], "%s isolated (no PVID)", rep.Attrs().Name)
		}
	})

	t.Run("a missing representor is reported, the rest proceed", func(t *testing.T) {
		// Shrink the settle budget so the missing representor does not actually wait.
		defer withSettle(1)()

		nlops := newFakeNetlink()
		bridge := nlops.addLink(newFakeBridge("cilium-sw", 0))
		rep0 := nlops.addLink(newFakeLink("eth0_rep0", "", 0))
		// Only vf 0 has a representor; vf 1 is missing.
		nlops.ports = []*netlink.DevlinkPort{vfRepPort(pfAddr, 0, "eth0_rep0")}

		err := attachRepresentors(nlops, bridge, pfAddr, 2)
		require.Error(t, err)
		require.Equal(t, bridge.Attrs().Index, rep0.Attrs().MasterIndex, "present representor still attached")
	})
}

// withSettle temporarily caps the representor settle budget to attempts with no
// wait between them; the returned func restores the defaults.
func withSettle(attempts int) func() {
	oa, oi := representorSettleAttempts, representorSettleInterval
	representorSettleAttempts = attempts
	representorSettleInterval = 0
	return func() { representorSettleAttempts, representorSettleInterval = oa, oi }
}

// ----------------------------------------------------------------------------
// eswitch.go: ensureSwitchdev / listDevices / parseDevice (with a fake sysfs)
// ----------------------------------------------------------------------------

func TestEnsureSwitchdev(t *testing.T) {
	t.Run("already switchdev is a no-op", func(t *testing.T) {
		fs := newFakeSysfs(t)
		nlops := newFakeNetlink()
		fs.addPF("0000:03:00.0")
		nlops.devices["0000:03:00.0"] = switchdevDevice("0000:03:00.0", switchdevMode)

		mgr := fs.newManager(t, nlops, v2alpha1.EswitchSRIOVDeviceConfig{IfName: "eth0"})
		require.NoError(t, mgr.ensureSwitchdev("0000:03:00.0", hivetest.Logger(t)))
		require.Empty(t, nlops.setEswitchModeCalls)
	})

	t.Run("switch mode to switchdev", func(t *testing.T) {
		fs := newFakeSysfs(t)
		nlops := newFakeNetlink()
		fs.addPF("0000:03:00.0")
		fs.setNumVFs("0000:03:00.0", 0)
		nlops.devices["0000:03:00.0"] = switchdevDevice("0000:03:00.0", "legacy")

		mgr := fs.newManager(t, nlops, v2alpha1.EswitchSRIOVDeviceConfig{IfName: "eth0"})
		require.NoError(t, mgr.ensureSwitchdev("0000:03:00.0", hivetest.Logger(t)))

		require.Equal(t, []string{"0000:03:00.0=switchdev"}, nlops.setEswitchModeCalls)
		require.Equal(t, "0", fs.numVFs("0000:03:00.0"), "VFs dropped before mode switch")
	})
}

func TestListDevices(t *testing.T) {
	fs := newFakeSysfs(t)
	nlops := newFakeNetlink()

	pf := fs.addPF("0000:03:00.0")
	fs.addVF(pf, "0000:03:00.2", 0)
	fs.addVF(pf, "0000:03:00.3", 1)
	// A second, unconfigured PF whose VFs must not be discovered.
	other := fs.addPF("0000:04:00.0")
	fs.addVF(other, "0000:04:00.2", 0)

	nlops.addLink(newFakeLink("eth0", "0000:03:00.0", 0))
	nlops.addLink(newFakeLink("eth1", "0000:04:00.0", 0))

	mgr := fs.newManager(t, nlops, v2alpha1.EswitchSRIOVDeviceConfig{
		IfName: "eth0", VFCount: 2, BridgeName: "cilium-sw",
	})

	devs, err := mgr.listDevices()
	require.NoError(t, err)

	byAddr := map[string]*EswitchDevice{}
	for _, d := range devs {
		ed := d.(*EswitchDevice)
		byAddr[ed.Addr] = ed
	}
	require.Len(t, byAddr, 2)
	require.Contains(t, byAddr, "0000:03:00.2")
	require.Contains(t, byAddr, "0000:03:00.3")

	d := byAddr["0000:03:00.2"]
	require.Equal(t, "eth0", d.PFName)
	require.Equal(t, "0000:03:00.0", d.PFAddr)
	require.Equal(t, "cilium-sw", d.BridgeName)
	require.Equal(t, 0, d.VFID)
	require.Equal(t, types.DeviceManagerTypeEswitchSRIOV, d.Manager)
	require.NotNil(t, d.nl)
	require.Equal(t, "eth0", *d.GetAttrs()[types.PFNameLabel].StringValue)
}

// ----------------------------------------------------------------------------
// eswitch.go: setupIface / setup / NewManager (full PF bring-up)
// ----------------------------------------------------------------------------

// newSetupFixture wires a fake sysfs + netlink for one PF "eth0" at pfAddr: the
// PF netdev, a legacy devlink device, and a representor + devlink port per VF.
// The fake WriteVFs only bumps sriov_numvfs (it cannot spawn VF/representor
// netdevs), so the representors are pre-registered here, as they would already
// exist once the kernel created the VFs.
func newSetupFixture(t *testing.T, pfAddr string, vfCount int) (*fakeSysfs, *fakeNetlink) {
	t.Helper()
	fs := newFakeSysfs(t)
	nlops := newFakeNetlink()

	fs.addPF(pfAddr)
	nlops.addLink(newFakeLink("eth0", pfAddr, 0))
	nlops.devices[pfAddr] = switchdevDevice(pfAddr, "legacy")

	var ports []*netlink.DevlinkPort
	for i := range vfCount {
		name := fmt.Sprintf("eth0_rep%d", i)
		nlops.addLink(newFakeLink(name, "", 0))
		ports = append(ports, vfRepPort(pfAddr, i, name))
	}
	nlops.ports = ports

	return fs, nlops
}

func TestSetupIface(t *testing.T) {
	const pfAddr = "0000:03:00.0"

	t.Run("switches mode, creates vfs, bridges, trunks and attaches reps", func(t *testing.T) {
		fs, nlops := newSetupFixture(t, pfAddr, 2)
		mgr := fs.newManager(t, nlops, v2alpha1.EswitchSRIOVDeviceConfig{
			IfName: "eth0", VFCount: 2, BridgeName: "cilium-sw",
		})

		require.NoError(t, mgr.setupIface(mgr.config.Ifaces[0]))

		require.Equal(t, []string{pfAddr + "=switchdev"}, nlops.setEswitchModeCalls)
		require.Equal(t, "2", fs.numVFs(pfAddr), "VFs created after the mode switch")

		bridge, err := nlops.LinkByName("cilium-sw")
		require.NoError(t, err)

		uplink, err := nlops.LinkByName("eth0")
		require.NoError(t, err)
		require.Equal(t, bridge.Attrs().Index, uplink.Attrs().MasterIndex, "uplink trunked onto the bridge")

		for i := range 2 {
			rep, err := nlops.LinkByName(fmt.Sprintf("eth0_rep%d", i))
			require.NoError(t, err)
			require.Equal(t, bridge.Attrs().Index, rep.Attrs().MasterIndex, "rep %d attached", i)
			require.Empty(t, nlops.vlans[rep.Attrs().Index], "rep %d isolated (no PVID)", i)
		}
	})

	t.Run("refuses to switch when VFs are already present", func(t *testing.T) {
		fs, nlops := newSetupFixture(t, pfAddr, 2)
		fs.setNumVFs(pfAddr, 2) // VFs exist while still in legacy mode
		mgr := fs.newManager(t, nlops, v2alpha1.EswitchSRIOVDeviceConfig{
			IfName: "eth0", VFCount: 2, BridgeName: "cilium-sw",
		})

		require.NoError(t, mgr.setupIface(mgr.config.Ifaces[0]), "refusal is a skip, not an error")

		require.Empty(t, nlops.setEswitchModeCalls, "mode left untouched")
		require.Equal(t, "legacy", nlops.devices[pfAddr].Attrs.Eswitch.Mode)
		require.Equal(t, "2", fs.numVFs(pfAddr), "existing VFs left intact")
		_, err := nlops.LinkByName("cilium-sw")
		require.Error(t, err, "no bridge built for a PF that was not switched")
	})

	t.Run("pf not found", func(t *testing.T) {
		fs, nlops := newSetupFixture(t, pfAddr, 2)
		mgr := fs.newManager(t, nlops, v2alpha1.EswitchSRIOVDeviceConfig{IfName: "missing"})
		err := mgr.setupIface(mgr.config.Ifaces[0])
		require.ErrorIs(t, err, sriovcommon.ErrInterfaceNotFound)
	})

	t.Run("no bridge name stops after VFs", func(t *testing.T) {
		fs, nlops := newSetupFixture(t, pfAddr, 2)
		mgr := fs.newManager(t, nlops, v2alpha1.EswitchSRIOVDeviceConfig{
			IfName: "eth0", VFCount: 2, // BridgeName empty
		})

		require.NoError(t, mgr.setupIface(mgr.config.Ifaces[0]))
		require.Equal(t, []string{pfAddr + "=switchdev"}, nlops.setEswitchModeCalls, "still switched")
		require.Equal(t, "2", fs.numVFs(pfAddr), "still created VFs")

		uplink, _ := nlops.LinkByName("eth0")
		require.Zero(t, uplink.Attrs().MasterIndex, "no bridge, so uplink not trunked")
	})
}

// setup aggregates failures: a broken PF must not stop the healthy ones from
// being configured.
func TestSetup(t *testing.T) {
	const pfAddr = "0000:03:00.0"
	fs, nlops := newSetupFixture(t, pfAddr, 2)
	mgr := fs.newManager(t, nlops,
		v2alpha1.EswitchSRIOVDeviceConfig{IfName: "eth0", VFCount: 2, BridgeName: "cilium-sw"},
		v2alpha1.EswitchSRIOVDeviceConfig{IfName: "missing", VFCount: 2},
	)

	err := mgr.setup()
	require.ErrorIs(t, err, sriovcommon.ErrInterfaceNotFound, "the broken PF surfaces its error")

	require.Equal(t, []string{pfAddr + "=switchdev"}, nlops.setEswitchModeCalls, "healthy PF still switched")
	_, err = nlops.LinkByName("cilium-sw")
	require.NoError(t, err, "healthy PF still bridged")
}

// NewManager runs setup through the real constructor and must not surface setup
// errors (a failing PF is logged and skipped). It also applies the options.
func TestNewManager(t *testing.T) {
	const pfAddr = "0000:03:00.0"
	fs, nlops := newSetupFixture(t, pfAddr, 2)

	cfg := &v2alpha1.EswitchSRIOVDeviceManagerConfig{
		SysPCIDevicesPath: fs.root,
		Ifaces: []v2alpha1.EswitchSRIOVDeviceConfig{
			{IfName: "eth0", VFCount: 2, BridgeName: "cilium-sw"},
		},
	}

	mgr, err := NewManager(hivetest.Logger(t), cfg,
		WithNetlink(nlops), WithScanInterval(5*time.Second))
	require.NoError(t, err)

	require.Equal(t, types.DeviceManagerTypeEswitchSRIOV, mgr.Type())
	require.Equal(t, 5*time.Second, mgr.scanInterval, "WithScanInterval applied")
	require.Equal(t, []string{pfAddr + "=switchdev"}, nlops.setEswitchModeCalls, "WithNetlink used and setup ran")
}

// A setup failure inside NewManager is swallowed: the manager is still returned.
func TestNewManagerToleratesSetupFailure(t *testing.T) {
	fs := newFakeSysfs(t)
	nlops := newFakeNetlink() // no PF link registered -> setupIface fails
	cfg := &v2alpha1.EswitchSRIOVDeviceManagerConfig{
		SysPCIDevicesPath: fs.root,
		Ifaces:            []v2alpha1.EswitchSRIOVDeviceConfig{{IfName: "eth0", VFCount: 2}},
	}

	mgr, err := NewManager(hivetest.Logger(t), cfg, WithNetlink(nlops))
	require.NoError(t, err, "constructor does not propagate setup failures")
	require.NotNil(t, mgr)
}

// Run scans once on start and publishes the discovered VFs, then blocks until
// the context is cancelled.
func TestRun(t *testing.T) {
	fs := newFakeSysfs(t)
	nlops := newFakeNetlink()
	pf := fs.addPF("0000:03:00.0")
	fs.addVF(pf, "0000:03:00.2", 0)
	nlops.addLink(newFakeLink("eth0", "0000:03:00.0", 0))

	mgr := fs.newManager(t, nlops, v2alpha1.EswitchSRIOVDeviceConfig{IfName: "eth0", VFCount: 1})
	mgr.scanInterval = time.Hour // publish once, then park on the long interval

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	published := make(chan []types.Device, 1)
	done := make(chan error, 1)
	go func() {
		done <- mgr.Run(ctx, func(d []types.Device) {
			select {
			case published <- d:
			default:
			}
		}, func() {})
	}()

	select {
	case d := <-published:
		require.Len(t, d, 1, "Run published the discovered VF")
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not publish within the timeout")
	}

	cancel()
	require.NoError(t, <-done)
}

// ----------------------------------------------------------------------------
// fakeSysfs — minimal /sys/bus/pci/devices tree under t.TempDir().
// ----------------------------------------------------------------------------

type fakeSysfs struct {
	t    testing.TB
	root string
}

func newFakeSysfs(t testing.TB) *fakeSysfs {
	t.Helper()
	return &fakeSysfs{t: t, root: t.TempDir()}
}

func (fs *fakeSysfs) deviceDir(pciAddr string) string {
	return filepath.Join(fs.root, sriovcommon.PCIDevicesPath, pciAddr)
}

func (fs *fakeSysfs) writeFile(path, content string) {
	fs.t.Helper()
	require.NoError(fs.t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(fs.t, os.WriteFile(path, []byte(content), 0o644))
}

func (fs *fakeSysfs) symlink(oldname, newname string) {
	fs.t.Helper()
	require.NoError(fs.t, os.MkdirAll(filepath.Dir(newname), 0o755))
	require.NoError(fs.t, os.Symlink(oldname, newname))
}

type pfInfo struct {
	pciAddr string
}

func (fs *fakeSysfs) addPF(pciAddr string) *pfInfo {
	fs.t.Helper()
	dir := fs.deviceDir(pciAddr)
	fs.writeFile(filepath.Join(dir, "class"), "0x020000\n")
	fs.writeFile(filepath.Join(dir, "sriov_totalvfs"), "4\n")
	fs.writeFile(filepath.Join(dir, "sriov_numvfs"), "0\n")
	fs.symlink("../../../../bus/pci/drivers/mlx5_core", filepath.Join(dir, "driver"))
	return &pfInfo{pciAddr: pciAddr}
}

func (fs *fakeSysfs) setNumVFs(pciAddr string, n int) {
	fs.writeFile(filepath.Join(fs.deviceDir(pciAddr), "sriov_numvfs"), fmt.Sprintf("%d\n", n))
}

func (fs *fakeSysfs) numVFs(pciAddr string) string {
	b, err := os.ReadFile(filepath.Join(fs.deviceDir(pciAddr), "sriov_numvfs"))
	require.NoError(fs.t, err)
	return strings.TrimSpace(string(b))
}

func (fs *fakeSysfs) addVF(pf *pfInfo, vfPCIAddr string, vfID int) {
	fs.t.Helper()
	vfDir := fs.deviceDir(vfPCIAddr)
	fs.writeFile(filepath.Join(vfDir, "class"), "0x020000\n")
	fs.symlink("../../../../bus/pci/drivers/mlx5_core", filepath.Join(vfDir, "driver"))
	fs.writeFile(filepath.Join(vfDir, "vendor"), "0x15b3\n")
	fs.writeFile(filepath.Join(vfDir, "device"), "0x1016\n")
	fs.symlink(fmt.Sprintf("../%s", pf.pciAddr), filepath.Join(vfDir, "physfn"))

	pfDir := fs.deviceDir(pf.pciAddr)
	fs.symlink(fmt.Sprintf("../%s", vfPCIAddr), filepath.Join(pfDir, fmt.Sprintf("virtfn%d", vfID)))
}

func (fs *fakeSysfs) newManager(t testing.TB, nlops netlinkOps, ifaces ...v2alpha1.EswitchSRIOVDeviceConfig) *EswitchManager {
	t.Helper()
	return &EswitchManager{
		logger:  hivetest.Logger(t),
		sysPath: fs.root,
		config:  &v2alpha1.EswitchSRIOVDeviceManagerConfig{Ifaces: ifaces},
		nl:      nlops,
	}
}

// switchdevDevice builds a devlink device reporting the given eswitch mode.
func switchdevDevice(addr, mode string) *netlink.DevlinkDevice {
	return &netlink.DevlinkDevice{
		BusName:    pciBus,
		DeviceName: addr,
		Attrs:      netlink.DevlinkDevAttrs{Eswitch: netlink.DevlinkDevEswitchAttr{Mode: mode}},
	}
}

// deviceWith builds a PciDevice stub for the device-level tests.
func deviceWith(addr, pfName string, vfID int) (p sriov.PciDevice) {
	p.Addr = addr
	p.PFName = pfName
	p.VFID = vfID
	p.Manager = types.DeviceManagerTypeEswitchSRIOV
	return p
}

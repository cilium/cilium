// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sriov

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/networkdriver/types"
	"github.com/cilium/cilium/pkg/time"
)

// withNetlinkOps replaces all netlink operations with the provided implementation.
// Intended for testing.
func withNetlinkOps(ops netlinkOps) func(*SRIOVManager) {
	return func(s *SRIOVManager) {
		s.nl = ops
	}
}

// withSysPath overrides the sysfs root used for PCI device discovery.
// Intended for testing (point at a t.TempDir() fake sysfs tree).
func withSysPath(p string) func(*SRIOVManager) {
	return func(s *SRIOVManager) {
		s.sysPath = p
	}
}

// ----------------------------------------------------------------------------
// fakeLink — minimal netlink.Link backed by LinkAttrs for use in tests.
// ----------------------------------------------------------------------------

type fakeLink struct {
	attrs netlink.LinkAttrs
}

func (f *fakeLink) Attrs() *netlink.LinkAttrs { return &f.attrs }
func (f *fakeLink) Type() string              { return "fake" }

// newFakeLink constructs a fakeLink with the given name and optional ParentDev
// (PCI address). ParentDev is how the manager finds a PF's PCI address.
func newFakeLink(name, parentDev string, vfs []netlink.VfInfo) *fakeLink {
	return &fakeLink{
		attrs: netlink.LinkAttrs{
			Name:      name,
			ParentDev: parentDev,
			Vfs:       vfs,
		},
	}
}

// ----------------------------------------------------------------------------
// fakeNetlinkOps — full netlinkOps implementation backed by in-memory state.
//
// Tests construct it via newFakeNetlink() and register links with addLink()
// ----------------------------------------------------------------------------

type fakeNetlinkOps struct {
	// links is the set of links returned by LinkList / LinkByName.
	links []netlink.Link

	// vlanCalls records every LinkSetVfVlan invocation, in order, so tests
	// can assert exactly which VF/VLAN combination Setup/Free requested.
	vlanCalls []vlanCall

	// linkSetVfVlanErr, if set, is returned by every LinkSetVfVlan call.
	linkSetVfVlanErr error
	// linkByNameErr, if set, is returned by every LinkByName call.
	linkByNameErr error
	// linkListErr, if set, is returned by every LinkList call.
	linkListErr error
	// linkSetDownErr, if set, is returned by every LinkSetDown call.
	linkSetDownErr error
}

// vlanCall records a single LinkSetVfVlan invocation.
type vlanCall struct {
	linkName string
	vf       int
	vlan     int
}

func newFakeNetlink() *fakeNetlinkOps {
	return &fakeNetlinkOps{}
}

// addLink registers a link so it is returned by LinkList and, by name, by LinkByName.
func (f *fakeNetlinkOps) addLink(l netlink.Link) {
	f.links = append(f.links, l)
}

func (f *fakeNetlinkOps) LinkList() ([]netlink.Link, error) {
	if f.linkListErr != nil {
		return nil, f.linkListErr
	}
	return f.links, nil
}

func (f *fakeNetlinkOps) LinkByName(name string) (netlink.Link, error) {
	if f.linkByNameErr != nil {
		return nil, f.linkByNameErr
	}

	for _, l := range f.links {
		if l.Attrs().Name == name {
			return l, nil
		}
	}

	return nil, fmt.Errorf("link %q not found", name)
}

func (f *fakeNetlinkOps) LinkSetVfVlan(link netlink.Link, vf, vlan int) error {
	f.vlanCalls = append(f.vlanCalls, vlanCall{linkName: link.Attrs().Name, vf: vf, vlan: vlan})
	if f.linkSetVfVlanErr != nil {
		return f.linkSetVfVlanErr
	}
	return nil
}

func (f *fakeNetlinkOps) LinkSetDown(link netlink.Link) error {
	return f.linkSetDownErr
}

// LinkSetName models the kernel's EEXIST: a rename to a name already held by
// another link fails.
func (f *fakeNetlinkOps) LinkSetName(link netlink.Link, name string) error {
	for _, l := range f.links {
		if l != link && l.Attrs().Name == name {
			return fmt.Errorf("rename to %q: file exists", name)
		}
	}
	link.Attrs().Name = name
	return nil
}

// ----------------------------------------------------------------------------
// fakeSysfs — helpers to build a minimal /sys/bus/pci/devices tree under
// t.TempDir() that SRIOVManager can scan without touching the real system.
//
// Usage:
//
//	fs := newFakeSysfs(t)
//	pf := fs.addPF("0000:01:00.0", "enp1s0f0", pfLink)
//	fs.addVF(pf, "0000:01:00.2", "enp1s0f0v0", vfLink, 0 /*vfID*/)
//	mgr := fs.newManager(t, cfg, nl)
// ----------------------------------------------------------------------------

type fakeSysfs struct {
	t    testing.TB
	root string // t.TempDir()
}

func newFakeSysfs(t testing.TB) *fakeSysfs {
	t.Helper()
	return &fakeSysfs{t: t, root: t.TempDir()}
}

// deviceDir returns the sysfs path for a single PCI device.
func (fs *fakeSysfs) deviceDir(pciAddr string) string {
	return filepath.Join(fs.root, pciDevicesPath, pciAddr)
}

// writeFile writes content to path, creating directories as needed.
func (fs *fakeSysfs) writeFile(path, content string) {
	fs.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fs.t.Fatalf("fakeSysfs: mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		fs.t.Fatalf("fakeSysfs: write %s: %v", path, err)
	}
}

// symlink creates a symlink, creating parent directories as needed.
func (fs *fakeSysfs) symlink(oldname, newname string) {
	fs.t.Helper()
	if err := os.MkdirAll(filepath.Dir(newname), 0o755); err != nil {
		fs.t.Fatalf("fakeSysfs: mkdir for symlink %s: %v", newname, err)
	}
	if err := os.Symlink(oldname, newname); err != nil {
		fs.t.Fatalf("fakeSysfs: symlink %s -> %s: %v", newname, oldname, err)
	}
}

// pfInfo groups the PCI address and kernel ifname of a registered PF.
type pfInfo struct {
	pciAddr string
	ifname  string
	vfCount int // number of VFs added so far
}

// addPF registers a PF device in the fake sysfs. The caller must also add
// the corresponding link to the fakeNetlinkOps (with ParentDev = pciAddr).
// Returns a *pfInfo that addVF uses to attach VFs.
func (fs *fakeSysfs) addPF(pciAddr, ifname string) *pfInfo {
	fs.t.Helper()
	dir := fs.deviceDir(pciAddr)

	// PF is a network device (ethernet class)
	fs.writeFile(filepath.Join(dir, "class"), "0x020000\n")
	// sriov totalvfs / numvfs (defaults; tests can overwrite)
	fs.writeFile(filepath.Join(dir, "sriov_totalvfs"), "4\n")
	fs.writeFile(filepath.Join(dir, "sriov_numvfs"), "0\n")
	// driver symlink — points to a relative driver path under the fake sysfs root
	fs.symlink("../../../../bus/pci/drivers/mlx5_core", filepath.Join(dir, "driver"))

	return &pfInfo{pciAddr: pciAddr, ifname: ifname}
}

// addVF registers a VF device that belongs to the given PF. vfID is the
// index used for the virtfnN symlink on the PF. The caller must also add
// the corresponding link to fakeNetlinkOps (with ParentDev = vfPCIAddr).
func (fs *fakeSysfs) addVF(pf *pfInfo, vfPCIAddr, ifname string, vfID int) {
	fs.t.Helper()
	vfDir := fs.deviceDir(vfPCIAddr)

	fs.writeFile(filepath.Join(vfDir, "class"), "0x020000\n")
	fs.symlink("../../../../bus/pci/drivers/mlx5_core", filepath.Join(vfDir, "driver"))
	fs.writeFile(filepath.Join(vfDir, "vendor"), "0x15b3\n")
	fs.writeFile(filepath.Join(vfDir, "device"), "0x1016\n")

	// physfn symlink: VF -> PF
	fs.symlink(fmt.Sprintf("../%s", pf.pciAddr), filepath.Join(vfDir, "physfn"))

	// virtfnN symlink on PF: PF -> VF
	pfDir := fs.deviceDir(pf.pciAddr)
	fs.symlink(fmt.Sprintf("../%s", vfPCIAddr), filepath.Join(pfDir, fmt.Sprintf("virtfn%d", vfID)))

	pf.vfCount++
	_ = ifname // ifname comes from the fakeNetlinkOps link, not sysfs
}

// newManager constructs a real SRIOVManager pointed at this fake sysfs and
// using the provided netlinkOps. init() (setupVfs) is called with the ifaces
// in cfg — pass newSRIOVCfg().build() with no ifaces to skip VF provisioning.
func (fs *fakeSysfs) newManager(t testing.TB, cfg *v2alpha1.SRIOVDeviceManagerConfig, nl netlinkOps) *SRIOVManager {
	t.Helper()
	mgr := &SRIOVManager{
		logger:  hivetest.Logger(t),
		sysPath: fs.root,
		config:  cfg,
		nl:      nl,
	}
	return mgr
}

func TestSriov(t *testing.T) {
	// Build a fake sysfs with one PF (0000:02:00.0) and one VF (0000:02:00.1, vfID=1).
	// The netlink layer reports the PF as "mypf" and the VF as "myvf".
	// VF sysfs attributes are: driver=mydriver, vendor=myvendor, device=mydeviceid.
	setupFakes := func(t *testing.T) (*fakeSysfs, *fakeNetlinkOps) {
		t.Helper()
		fs := newFakeSysfs(t)
		nl := newFakeNetlink()

		pf := fs.addPF("0000:02:00.0", "mypf")
		fs.addVF(pf, "0000:02:00.1", "myvf", 1)

		// Override the default vendor/device/driver written by addVF with test-specific values.
		fs.writeFile(filepath.Join(fs.deviceDir("0000:02:00.1"), "vendor"), "myvendor\n")
		fs.writeFile(filepath.Join(fs.deviceDir("0000:02:00.1"), "device"), "mydeviceid\n")
		driverLink := filepath.Join(fs.deviceDir("0000:02:00.1"), "driver")
		os.Remove(driverLink)
		fs.symlink("../../../../bus/pci/drivers/mydriver", driverLink)

		nl.addLink(newFakeLink("mypf", "0000:02:00.0", []netlink.VfInfo{{ID: 1}}))
		nl.addLink(newFakeLink("myvf", "0000:02:00.1", nil))

		return fs, nl
	}

	t.Run("setup on startup", func(t *testing.T) {
		fs, nl := setupFakes(t)
		cfg := v2alpha1.SRIOVDeviceManagerConfig{
			Ifaces: []v2alpha1.SRIOVDeviceConfig{
				{IfName: "mypf", VFCount: 1},
			},
		}

		// NewManager calls init() → setupVfs(), which writes sriov_numvfs=1.
		mgr, err := NewManager(hivetest.Logger(t), &cfg, withNetlinkOps(nl), withSysPath(fs.root))
		require.NoError(t, err)

		// Verify sriov_numvfs was written.
		numVfs, err := os.ReadFile(filepath.Join(mgr.pciDevicesPath(), "0000:02:00.0", "sriov_numvfs"))
		require.NoError(t, err)
		require.Equal(t, "1", strings.TrimSpace(string(numVfs)))
	})

	t.Run("device parsing", func(t *testing.T) {
		fs, nl := setupFakes(t)
		cfg := v2alpha1.SRIOVDeviceManagerConfig{}
		mgr := fs.newManager(t, &cfg, nl)

		device, err := mgr.parseDevice("0000:02:00.1", "mypf", 1)
		require.NoError(t, err)
		require.NotNil(t, device)

		expectedDevice := PciDevice{
			Addr:     "0000:02:00.1",
			PFName:   "mypf",
			Driver:   "mydriver",
			VFID:     1,
			DeviceID: "mydeviceid",
			Vendor:   "myvendor",
		}

		require.Equal(t, expectedDevice, *device)
		require.ElementsMatch(t, slices.Collect(maps.Keys(expectedDevice.GetAttrs())), slices.Collect(maps.Keys(device.GetAttrs())))
		for k, v := range expectedDevice.GetAttrs() {
			require.Equal(t, v, device.GetAttrs()[k])
		}
	})
}

// TestListDevices checks that discovery only returns VFs of configured PFs.
func TestListDevices(t *testing.T) {
	// Two PFs with two VFs each. Only ens1f0 is configured.
	setup := func(t *testing.T, ifaces ...v2alpha1.SRIOVDeviceConfig) *SRIOVManager {
		t.Helper()
		fs := newFakeSysfs(t)
		nl := newFakeNetlink()

		pf0 := fs.addPF("0000:02:00.0", "ens1f0")
		fs.addVF(pf0, "0000:02:00.2", "", 0)
		fs.addVF(pf0, "0000:02:00.3", "", 1)
		pf1 := fs.addPF("0000:03:00.0", "ens1f1")
		fs.addVF(pf1, "0000:03:00.2", "", 0)
		fs.addVF(pf1, "0000:03:00.3", "", 1)

		nl.addLink(newFakeLink("ens1f0", "0000:02:00.0", nil))
		nl.addLink(newFakeLink("ens1f1", "0000:03:00.0", nil))
		// 0000:02:00.3 has no netdev, like a VF bound to vfio-pci.
		nl.addLink(newFakeLink("ens1f0v0", "0000:02:00.2", nil))
		nl.addLink(newFakeLink("ens1f1v0", "0000:03:00.2", nil))
		nl.addLink(newFakeLink("ens1f1v1", "0000:03:00.3", nil))

		return fs.newManager(t, &v2alpha1.SRIOVDeviceManagerConfig{Ifaces: ifaces}, nl)
	}

	addrs := func(devs []types.Device) []string {
		var out []string
		for _, d := range devs {
			out = append(out, d.(*PciDevice).Addr)
		}
		return out
	}

	t.Run("only VFs of configured PFs", func(t *testing.T) {
		mgr := setup(t, v2alpha1.SRIOVDeviceConfig{IfName: "ens1f0", VFCount: 2})
		devs, err := mgr.listDevices()
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"0000:02:00.2", "0000:02:00.3"}, addrs(devs))
		kernelNames := map[string]string{}
		for _, d := range devs {
			pd := d.(*PciDevice)
			require.Equal(t, "ens1f0", pd.PFName)
			require.NotNil(t, pd.nl)
			kernelNames[pd.Addr] = pd.KernelIfName()
		}
		require.Equal(t, map[string]string{"0000:02:00.2": "vf000002002", "0000:02:00.3": "vf000002003"}, kernelNames,
			"kernel ifname is the canonical name, derived from PF name and VF id")
	})

	t.Run("VF IDs come from virtfnN", func(t *testing.T) {
		mgr := setup(t, v2alpha1.SRIOVDeviceConfig{IfName: "ens1f1", VFCount: 2})
		devs, err := mgr.listDevices()
		require.NoError(t, err)
		ids := map[string]int{}
		for _, d := range devs {
			ids[d.(*PciDevice).Addr] = d.(*PciDevice).VFID
		}
		require.Equal(t, map[string]int{"0000:03:00.2": 0, "0000:03:00.3": 1}, ids)
	})

	t.Run("no configured PFs, no devices", func(t *testing.T) {
		devs, err := setup(t).listDevices()
		require.NoError(t, err)
		require.Empty(t, devs)
	})

	t.Run("missing PF is skipped, others are listed", func(t *testing.T) {
		mgr := setup(t,
			v2alpha1.SRIOVDeviceConfig{IfName: "ens9f9", VFCount: 1},
			v2alpha1.SRIOVDeviceConfig{IfName: "ens1f1", VFCount: 2},
		)
		devs, err := mgr.listDevices()
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"0000:03:00.2", "0000:03:00.3"}, addrs(devs))
	})
}

// TestNewManagerSkipsBadPFs checks that a PF that is missing, or cannot get
// its VFs, does not fail the manager: the other PFs are still set up.
func TestNewManagerSkipsBadPFs(t *testing.T) {
	fs := newFakeSysfs(t)
	nl := newFakeNetlink()
	fs.addPF("0000:02:00.0", "ens1f0") // sriov_totalvfs 4
	fs.addPF("0000:03:00.0", "ens1f1")
	nl.addLink(newFakeLink("ens1f0", "0000:02:00.0", nil))
	nl.addLink(newFakeLink("ens1f1", "0000:03:00.0", nil))

	cfg := v2alpha1.SRIOVDeviceManagerConfig{Ifaces: []v2alpha1.SRIOVDeviceConfig{
		{IfName: "ens9f9", VFCount: 1},   // missing
		{IfName: "ens1f0", VFCount: 100}, // too many VFs
		{IfName: "ens1f1", VFCount: 2},
	}}
	mgr, err := NewManager(hivetest.Logger(t), &cfg, withNetlinkOps(nl), withSysPath(fs.root))
	require.NoError(t, err)
	require.NotNil(t, mgr)

	numVfs, err := os.ReadFile(filepath.Join(mgr.pciDevicesPath(), "0000:03:00.0", "sriov_numvfs"))
	require.NoError(t, err)
	require.Equal(t, "2", strings.TrimSpace(string(numVfs)), "the valid PF is still set up")
}

// TestPciDevice_Match covers the Match() method across all filter fields.
// IfNames matches the VF's canonical name (derived from PF name and VF id).
func TestPciDevice_Match(t *testing.T) {
	// baseline is a typical SR-IOV VF; its canonical name is "vf000003001".
	baseline := PciDevice{
		Addr:     "0000:03:00.1",
		Driver:   "mlx5_core",
		Vendor:   "0x15b3",
		DeviceID: "0x1018",
		PFName:   "ens1f0",
		VFID:     0,
	}

	tests := []struct {
		name   string
		dev    PciDevice
		filter v2alpha1.CiliumNetworkDriverDeviceFilter
		want   bool
	}{
		// ── deviceManagers ────────────────────────────────────────────────
		{
			name:   "empty filter matches",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{},
			want:   true,
		},
		{
			name:   "matching device manager",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{DeviceManagers: []string{"sr-iov"}},
			want:   true,
		},
		{
			name:   "non-matching device manager",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{DeviceManagers: []string{"dummy"}},
			want:   false,
		},

		// ── ifNames: matches the kernel interface name, not the synthetic PCI-derived name ──
		{
			name:   "ifNames matches kernel interface name",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{IfNames: []string{"vf000003001"}},
			want:   true,
		},
		{
			name:   "ifNames with synthetic PCI name does not match",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{IfNames: []string{"0000-03-00-1"}},
			want:   false,
		},
		{
			name:   "ifNames non-matching",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{IfNames: []string{"eth0"}},
			want:   false,
		},
		{
			name:   "ifNames multiple candidates, canonical name present",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{IfNames: []string{"eth0", "vf000003001"}},
			want:   true,
		},

		// ── PCI-specific fields ───────────────────────────────────────────
		{
			name:   "pciAddrs exact match",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{PCIAddrs: []string{"0000:03:00.1"}},
			want:   true,
		},
		{
			name:   "pciAddrs non-matching",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{PCIAddrs: []string{"0000:03:00.0"}},
			want:   false,
		},
		{
			name:   "vendorIDs match",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{VendorIDs: []string{"0x15b3"}},
			want:   true,
		},
		{
			name:   "vendorIDs non-matching",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{VendorIDs: []string{"0x8086"}},
			want:   false,
		},
		{
			name:   "deviceIDs match",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{DeviceIDs: []string{"0x1018"}},
			want:   true,
		},
		{
			name:   "deviceIDs non-matching",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{DeviceIDs: []string{"0xdead"}},
			want:   false,
		},
		{
			name:   "drivers match",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{Drivers: []string{"mlx5_core"}},
			want:   true,
		},
		{
			name:   "drivers non-matching",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{Drivers: []string{"vfio-pci"}},
			want:   false,
		},

		// ── pfNames: SR-IOV Physical Function filter ──────────────────────
		{
			name:   "pfNames matches PF name",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{PFNames: []string{"ens1f0"}},
			want:   true,
		},
		{
			name:   "pfNames non-matching",
			dev:    baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{PFNames: []string{"ens2f0"}},
			want:   false,
		},

		// ── combinations ──────────────────────────────────────────────────
		{
			name: "deviceManager + pciAddr + vendor all match",
			dev:  baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{
				DeviceManagers: []string{"sr-iov"},
				PCIAddrs:       []string{"0000:03:00.1"},
				VendorIDs:      []string{"0x15b3"},
			},
			want: true,
		},
		{
			name: "deviceManager + pfNames + driver all match",
			dev:  baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{
				DeviceManagers: []string{"sr-iov"},
				PFNames:        []string{"ens1f0"},
				Drivers:        []string{"mlx5_core"},
			},
			want: true,
		},
		{
			name: "ifNames (kernel) + pciAddr both match",
			dev:  baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{
				IfNames:  []string{"vf000003001"},
				PCIAddrs: []string{"0000:03:00.1"},
			},
			want: true,
		},
		{
			name: "ifNames matches kernel but vendor does not",
			dev:  baseline,
			filter: v2alpha1.CiliumNetworkDriverDeviceFilter{
				IfNames:   []string{"ens1f0v0"},
				VendorIDs: []string{"0x8086"},
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.dev.Match(tt.filter), "test: %s; filter: %+v ; device: %+v", tt.name, tt.filter, tt.dev)
		})
	}
}

// ----------------------------------------------------------------------------
// TestPciDevice_SetupFree — covers VLAN configuration on Setup/Free, and the
// not-a-VF guard when PFName is empty. This is the unit-testable equivalent
// of sriov-test.sh's TC-4 (VLAN set on Setup, reset to 0 on Free), without
// requiring real hardware: fakeNetlinkOps.LinkSetVfVlan records every call so
// we can assert exactly which VF/VLAN combination was requested.
// ----------------------------------------------------------------------------

func TestPciDevice_SetupFree(t *testing.T) {
	newDev := func() (PciDevice, *fakeNetlinkOps) {
		nl := newFakeNetlink()
		nl.addLink(newFakeLink("ens1f0", "0000:03:00.0", nil))
		dev := PciDevice{
			Addr:   "0000:03:00.1",
			PFName: "ens1f0",
			VFID:   2,
			nl:     nl,
		}
		return dev, nl
	}

	t.Run("Setup with vlan set calls LinkSetVfVlan with the configured vlan", func(t *testing.T) {
		dev, nl := newDev()

		_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
		require.NoError(t, err)

		require.Equal(t, []vlanCall{{linkName: "ens1f0", vf: 2, vlan: 100}}, nl.vlanCalls)
	})

	t.Run("Setup with vlan zero does not call LinkSetVfVlan", func(t *testing.T) {
		dev, nl := newDev()

		_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 0}})
		require.NoError(t, err)

		require.Empty(t, nl.vlanCalls)
	})

	t.Run("Free clears a set VLAN and renames a drifted VF to canonical", func(t *testing.T) {
		nl := newFakeNetlink()
		nl.addLink(newFakeLink("ens1f0", "0000:03:00.0", []netlink.VfInfo{{ID: 2, Vlan: 100}}))
		nl.addLink(newFakeLink("drifted2", "0000:03:00.1", nil)) // VF back in root, drifted name
		dev := PciDevice{Addr: "0000:03:00.1", PFName: "ens1f0", VFID: 2, nl: nl}

		require.NoError(t, dev.Free(types.DeviceAllocation{}))
		require.Equal(t, []vlanCall{{linkName: "ens1f0", vf: 2, vlan: 0}}, nl.vlanCalls)
		require.Equal(t, "vf000003001", linkNameByPCI(nl, "0000:03:00.1"))
	})

	t.Run("Free is a no-op when the VF is already canonical with no VLAN", func(t *testing.T) {
		nl := newFakeNetlink()
		nl.addLink(newFakeLink("ens1f0", "0000:03:00.0", []netlink.VfInfo{{ID: 2, Vlan: 0}}))
		nl.addLink(newFakeLink("vf000003001", "0000:03:00.1", nil)) // already canonical
		dev := PciDevice{Addr: "0000:03:00.1", PFName: "ens1f0", VFID: 2, nl: nl}

		require.NoError(t, dev.Free(types.DeviceAllocation{}))
		require.Empty(t, nl.vlanCalls)
		require.Equal(t, "vf000003001", linkNameByPCI(nl, "0000:03:00.1"))
	})

	t.Run("Free clears a stale VLAN but skips rename when the VF is in a pod", func(t *testing.T) {
		nl := newFakeNetlink()
		nl.addLink(newFakeLink("ens1f0", "0000:03:00.0", []netlink.VfInfo{{ID: 2, Vlan: 100}}))
		// No link for 0000:03:00.1: the VF is in a pod netns.
		dev := PciDevice{Addr: "0000:03:00.1", PFName: "ens1f0", VFID: 2, nl: nl}

		require.NoError(t, dev.Free(types.DeviceAllocation{}))
		require.Equal(t, []vlanCall{{linkName: "ens1f0", vf: 2, vlan: 0}}, nl.vlanCalls)
	})

	t.Run("Setup fails fast when PFName is empty (not a VF)", func(t *testing.T) {
		dev, nl := newDev()
		dev.PFName = ""

		_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
		require.ErrorIs(t, err, errNotAVF)
		require.Empty(t, nl.vlanCalls)
	})

	t.Run("Free fails fast when PFName is empty (not a VF)", func(t *testing.T) {
		dev, nl := newDev()
		dev.PFName = ""

		err := dev.Free(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
		require.ErrorIs(t, err, errNotAVF)
		require.Empty(t, nl.vlanCalls)
	})

	t.Run("Setup propagates LinkByName error", func(t *testing.T) {
		dev, nl := newDev()
		nl.linkByNameErr = fmt.Errorf("boom")

		_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
		require.Error(t, err)
	})

	t.Run("Setup propagates LinkSetVfVlan error", func(t *testing.T) {
		dev, nl := newDev()
		nl.linkSetVfVlanErr = fmt.Errorf("boom")

		_, err := dev.Setup(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
		require.Error(t, err)
	})

	t.Run("Free propagates LinkByName error", func(t *testing.T) {
		dev, nl := newDev()
		nl.linkByNameErr = fmt.Errorf("boom")

		err := dev.Free(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
		require.Error(t, err)
	})

	t.Run("Free propagates LinkSetVfVlan error", func(t *testing.T) {
		nl := newFakeNetlink()
		nl.addLink(newFakeLink("ens1f0", "0000:03:00.0", []netlink.VfInfo{{ID: 2, Vlan: 100}}))
		nl.linkSetVfVlanErr = fmt.Errorf("boom")
		dev := PciDevice{Addr: "0000:03:00.1", PFName: "ens1f0", VFID: 2, nl: nl}

		require.Error(t, dev.Free(types.DeviceAllocation{}))
	})
}

func TestPciDevice_FindLink(t *testing.T) {
	nl := newFakeNetlink()
	nl.addLink(newFakeLink("mypf", "0000:02:00.0", nil))
	// The VF is found by PCI address whatever its name.
	nl.addLink(newFakeLink("net1", "0000:02:00.1", nil))
	nl.addLink(newFakeLink("lo", "", nil))

	l, err := (&PciDevice{Addr: "0000:02:00.1", nl: nl}).FindLink()
	require.NoError(t, err)
	require.Equal(t, "net1", l.Attrs().Name)

	_, err = (&PciDevice{Addr: "0000:02:00.2", nl: nl}).FindLink()
	require.ErrorIs(t, err, types.ErrLinkNotFound)
	require.ErrorContains(t, err, "0000:02:00.2")

	nl.linkListErr = fmt.Errorf("boom")
	_, err = (&PciDevice{Addr: "0000:02:00.1", nl: nl}).FindLink()
	require.ErrorContains(t, err, "boom")
}

// ----------------------------------------------------------------------------
// TestPciDevice_MarshalUnmarshalRoundTrip — guards against the class of bug
// where a custom (Un)MarshalBinary/TextMarshaler double-encodes or otherwise
// loses data. PciDevice's Marshal/UnmarshalBinary are the wire format used to
// persist allocations across an agent restart (see RestoreDevice), so a
// silent round-trip failure here would manifest as sriov-test.sh's TC-7/TC-8
// restore-from-claim checks failing on real hardware.
// ----------------------------------------------------------------------------

func TestPciDevice_MarshalUnmarshalRoundTrip(t *testing.T) {
	orig := PciDevice{
		Addr:     "0000:03:00.1",
		Driver:   "mlx5_core",
		Vendor:   "0x15b3",
		DeviceID: "0x1018",
		PFName:   "ens1f0",
		VFID:     2,
	}

	data, err := orig.MarshalBinary()
	require.NoError(t, err)

	var got PciDevice
	require.NoError(t, got.UnmarshalBinary(data))

	require.Equal(t, orig, got)
}

// ----------------------------------------------------------------------------
// TestSetupVFs — covers setupVFs' branches beyond the happy path already
// exercised by TestSriov's "setup on startup" subtest: too-many-VFs,
// interface-not-found, and the already-configured skip path (both matching
// and differing VF counts). All pure logic against fakeSysfs — no hardware.
// ----------------------------------------------------------------------------

func TestSetupVFs(t *testing.T) {
	t.Run("no ifaces is a no-op", func(t *testing.T) {
		fs := newFakeSysfs(t)
		nl := newFakeNetlink()
		mgr := fs.newManager(t, &v2alpha1.SRIOVDeviceManagerConfig{}, nl)

		require.NoError(t, mgr.setupVFs(nil))
	})

	t.Run("interface not found in netlink returns errInterfaceNotFound", func(t *testing.T) {
		fs := newFakeSysfs(t)
		nl := newFakeNetlink() // no links registered

		mgr := fs.newManager(t, &v2alpha1.SRIOVDeviceManagerConfig{}, nl)
		err := mgr.setupVFs([]v2alpha1.SRIOVDeviceConfig{{IfName: "ens1f0", VFCount: 1}})
		require.ErrorIs(t, err, errInterfaceNotFound)
	})

	t.Run("requested VFCount exceeds sriov_totalvfs returns errTooManyVFs", func(t *testing.T) {
		fs := newFakeSysfs(t)
		nl := newFakeNetlink()
		fs.addPF("0000:02:00.0", "ens1f0") // sriov_totalvfs defaults to 4
		nl.addLink(newFakeLink("ens1f0", "0000:02:00.0", nil))

		mgr := fs.newManager(t, &v2alpha1.SRIOVDeviceManagerConfig{}, nl)
		err := mgr.setupVFs([]v2alpha1.SRIOVDeviceConfig{{IfName: "ens1f0", VFCount: 5}})
		require.ErrorIs(t, err, errTooManyVFs)

		// sriov_numvfs must remain untouched (still 0).
		numVfs, rerr := os.ReadFile(filepath.Join(mgr.pciDevicesPath(), "0000:02:00.0", "sriov_numvfs"))
		require.NoError(t, rerr)
		require.Equal(t, "0", strings.TrimSpace(string(numVfs)))
	})

	t.Run("already configured with matching VFCount is left untouched", func(t *testing.T) {
		fs := newFakeSysfs(t)
		nl := newFakeNetlink()
		fs.addPF("0000:02:00.0", "ens1f0")
		fs.writeFile(filepath.Join(fs.deviceDir("0000:02:00.0"), "sriov_numvfs"), "2\n")
		nl.addLink(newFakeLink("ens1f0", "0000:02:00.0", nil))

		mgr := fs.newManager(t, &v2alpha1.SRIOVDeviceManagerConfig{}, nl)
		require.NoError(t, mgr.setupVFs([]v2alpha1.SRIOVDeviceConfig{{IfName: "ens1f0", VFCount: 2}}))

		numVfs, err := os.ReadFile(filepath.Join(mgr.pciDevicesPath(), "0000:02:00.0", "sriov_numvfs"))
		require.NoError(t, err)
		require.Equal(t, "2", strings.TrimSpace(string(numVfs)))
	})

	t.Run("already configured with differing VFCount logs a warning but is left untouched", func(t *testing.T) {
		fs := newFakeSysfs(t)
		nl := newFakeNetlink()
		fs.addPF("0000:02:00.0", "ens1f0")
		fs.writeFile(filepath.Join(fs.deviceDir("0000:02:00.0"), "sriov_numvfs"), "2\n")
		nl.addLink(newFakeLink("ens1f0", "0000:02:00.0", nil))

		mgr := fs.newManager(t, &v2alpha1.SRIOVDeviceManagerConfig{}, nl)
		// VFCount=3 differs from the already-configured 2; setupVFs must not
		// error and must not touch sriov_numvfs (existing VFs are never disrupted).
		require.NoError(t, mgr.setupVFs([]v2alpha1.SRIOVDeviceConfig{{IfName: "ens1f0", VFCount: 3}}))

		numVfs, err := os.ReadFile(filepath.Join(mgr.pciDevicesPath(), "0000:02:00.0", "sriov_numvfs"))
		require.NoError(t, err)
		require.Equal(t, "2", strings.TrimSpace(string(numVfs)))
	})

	t.Run("fresh PF gets sriov_numvfs written", func(t *testing.T) {
		fs := newFakeSysfs(t)
		nl := newFakeNetlink()
		fs.addPF("0000:02:00.0", "ens1f0") // sriov_numvfs defaults to 0
		nl.addLink(newFakeLink("ens1f0", "0000:02:00.0", nil))

		mgr := fs.newManager(t, &v2alpha1.SRIOVDeviceManagerConfig{}, nl)
		require.NoError(t, mgr.setupVFs([]v2alpha1.SRIOVDeviceConfig{{IfName: "ens1f0", VFCount: 3}}))

		numVfs, err := os.ReadFile(filepath.Join(mgr.pciDevicesPath(), "0000:02:00.0", "sriov_numvfs"))
		require.NoError(t, err)
		require.Equal(t, "3", strings.TrimSpace(string(numVfs)))
	})

	t.Run("multiple ifaces: one fails with errTooManyVFs, other still gets configured", func(t *testing.T) {
		fs := newFakeSysfs(t)
		nl := newFakeNetlink()
		fs.addPF("0000:02:00.0", "ens1f0")
		fs.addPF("0000:03:00.0", "ens1f1")
		nl.addLink(newFakeLink("ens1f0", "0000:02:00.0", nil))
		nl.addLink(newFakeLink("ens1f1", "0000:03:00.0", nil))

		mgr := fs.newManager(t, &v2alpha1.SRIOVDeviceManagerConfig{}, nl)
		err := mgr.setupVFs([]v2alpha1.SRIOVDeviceConfig{
			{IfName: "ens1f0", VFCount: 100}, // exceeds totalvfs=4
			{IfName: "ens1f1", VFCount: 2},
		})
		require.ErrorIs(t, err, errTooManyVFs)

		numVfs0, rerr := os.ReadFile(filepath.Join(mgr.pciDevicesPath(), "0000:02:00.0", "sriov_numvfs"))
		require.NoError(t, rerr)
		require.Equal(t, "0", strings.TrimSpace(string(numVfs0)))

		numVfs1, rerr := os.ReadFile(filepath.Join(mgr.pciDevicesPath(), "0000:03:00.0", "sriov_numvfs"))
		require.NoError(t, rerr)
		require.Equal(t, "2", strings.TrimSpace(string(numVfs1)))
	})
}

func TestPciDevice_KernelIfName(t *testing.T) {
	tests := []struct {
		name   string
		pfName string
		vfID   int
		addr   string
		want   string
	}{
		{
			name:   "canonical name is vf<pci> with ':' and '.' removed",
			pfName: "ens1f3np3",
			vfID:   0,
			addr:   "0000:17:00.4",
			want:   "vf000017004",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := PciDevice{PFName: tt.pfName, VFID: tt.vfID, Addr: tt.addr}
			got := d.KernelIfName()
			require.Equal(t, tt.want, got)
		})
	}
}

// linkNameByPCI returns the name of the link whose ParentDev is pci, or "".
func linkNameByPCI(nl *fakeNetlinkOps, pci string) string {
	for _, l := range nl.links {
		if l.Attrs().ParentDev == pci {
			return l.Attrs().Name
		}
	}
	return ""
}

// TestRenameVFsToCanonical: managed VFs in the root netns are renamed to their
// canonical name; VFs in a pod (no root netdev) and VFs whose name is taken are
// left as they are.
func TestDeviceSetChanged(t *testing.T) {
	set := func(addrs ...string) []types.Device {
		var out []types.Device
		for _, a := range addrs {
			out = append(out, &PciDevice{Addr: a})
		}
		return out
	}
	require.False(t, deviceSetChanged(nil, nil), "both empty")
	require.False(t, deviceSetChanged(
		set("0000:02:00.2", "0000:02:00.3"),
		set("0000:02:00.3", "0000:02:00.2"),
	), "same members, different order")
	require.True(t, deviceSetChanged(
		set("0000:02:00.2"),
		set("0000:02:00.2", "0000:02:00.3"),
	), "a VF was added")
	require.True(t, deviceSetChanged(
		set("0000:02:00.2", "0000:02:00.3"),
		set("0000:02:00.2"),
	), "a VF was removed")
}

func TestSRIOVManager_Run(t *testing.T) {
	fs := newFakeSysfs(t)
	nl := newFakeNetlink()
	pf := fs.addPF("0000:02:00.0", "mypf")
	nl.addLink(newFakeLink("mypf", "0000:02:00.0", nil))
	fs.addVF(pf, "0000:02:00.2", "", 0)
	nl.addLink(newFakeLink("mypfv0", "0000:02:00.2", nil))

	cfg := &v2alpha1.SRIOVDeviceManagerConfig{
		Ifaces: []v2alpha1.SRIOVDeviceConfig{{IfName: "mypf", VFCount: 4}},
	}
	mgr := fs.newManager(t, cfg, nl)
	mgr.scanInterval = 10 * time.Millisecond

	var mu lock.Mutex
	var publishes [][]string
	publish := func(devs []types.Device) {
		var names []string
		for _, d := range devs {
			names = append(names, d.IfName())
		}
		slices.Sort(names)
		mu.Lock()
		publishes = append(publishes, names)
		mu.Unlock()
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(publishes) }
	last := func() []string { mu.Lock(); defer mu.Unlock(); return publishes[len(publishes)-1] }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = mgr.Run(ctx, publish); close(done) }()
	defer func() { cancel(); <-done }()

	// Initial publish with the one VF.
	require.Eventually(t, func() bool { return count() == 1 && len(last()) == 1 },
		time.Second, 5*time.Millisecond)

	// A newly created VF is picked up and republished.
	fs.addVF(pf, "0000:02:00.3", "", 1)
	nl.addLink(newFakeLink("mypfv1", "0000:02:00.3", nil))
	require.Eventually(t, func() bool { return len(last()) == 2 },
		time.Second, 5*time.Millisecond)

	// An idle node causes no further publishes.
	n := count()
	time.Sleep(60 * time.Millisecond)
	require.Equal(t, n, count(), "idle scans must not republish")
}

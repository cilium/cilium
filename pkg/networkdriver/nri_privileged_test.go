// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package networkdriver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/containerd/nri/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"k8s.io/dynamic-resource-allocation/kubeletplugin"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/netns"
	"github.com/cilium/cilium/pkg/networkdriver/types"
	"github.com/cilium/cilium/pkg/testutils"
)

// hostLinkDevice stands in for an sr-iov VF: a dummy link whose name may
// change, located by its alias (like a VF by its PCI address) instead.
type hostLinkDevice struct {
	*trackedDevice
	// alias identifies the link independently of its name, like a VF's PCI
	// address.
	alias string
}

func (d *hostLinkDevice) FindLink() (netlink.Link, error) {
	links, err := safenetlink.LinkList()
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		if l.Attrs().Alias == d.alias {
			return l, nil
		}
	}
	return nil, fmt.Errorf("alias %s: %w", d.alias, types.ErrLinkNotFound)
}

// privNRIEnv is a driver with one prepared allocation for a device backed by
// a real link, plus a pod netns pinned under a temp podNetNSPath.
type privNRIEnv struct {
	driver  *Driver
	dev     *hostLinkDevice
	sandbox *api.PodSandbox
	podNs   *netns.NetNS
	claim   kubeletplugin.NamespacedObject
}

func setupPrivNRIEnv(t *testing.T) *privNRIEnv {
	return setupPrivNRIEnvIfName(t, "mydevice")
}

// setupPrivNRIEnvIfName is setupPrivNRIEnv with the claim's podIfName set to
// podIfName, or unset if empty.
func setupPrivNRIEnvIfName(t *testing.T, podIfName string) *privNRIEnv {
	t.Helper()
	testutils.PrivilegedTest(t)

	// Isolate the test from the host: the "root" netns is a fresh netns and
	// pod netns paths resolve under a temp dir.
	hostNs, err := netns.New()
	require.NoError(t, err)
	t.Cleanup(func() { hostNs.Close() })

	podNs, err := netns.New()
	require.NoError(t, err)
	t.Cleanup(func() { podNs.Close() })

	dir := t.TempDir()
	hostPin := filepath.Join(dir, "host")
	podPin := filepath.Join(dir, "pod")
	pinNetNS(t, hostNs, hostPin)
	pinNetNS(t, podNs, podPin)

	oldPod, oldRoot := podNetNSPath, rootNetNSPath
	podNetNSPath, rootNetNSPath = dir, hostPin
	t.Cleanup(func() { podNetNSPath, rootNetNSPath = oldPod, oldRoot })

	const kernelName = "vf0"
	require.NoError(t, hostNs.Do(func() error {
		l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: kernelName}}
		if err := netlink.LinkAdd(l); err != nil {
			return err
		}
		// LinkAdd does not set the alias.
		return netlink.LinkSetAlias(l, "pci-0000:17:00.2")
	}))

	cs, _ := k8sClient.NewFakeClientset(hivetest.Logger(t))
	td := &trackedDevice{name: prepTestDev0, kernelIfName: kernelName}
	claim := buildPrepClaim(prepTestDev0)
	params := map[string]string{}
	if podIfName != "" {
		params["podIfName"] = podIfName
	}
	raw, err := json.Marshal(params)
	require.NoError(t, err)
	claim.Status.Allocation.Devices.Config[0].Opaque.Parameters.Raw = raw
	createPrepClaim(t, cs, claim)

	dev := &hostLinkDevice{trackedDevice: td, alias: "pci-0000:17:00.2"}
	td.prepared = dev
	td.recoverFunc = func(types.DeviceAllocation) (types.Device, error) {
		t.Error("Recover must not be called: the link exists on the host")
		return dev, nil
	}
	driver := buildPrepDriver(t, cs, td)
	clear(driver.podNetns)
	require.NoError(t, prepOne(t, driver, claim).Err)

	sandbox := &api.PodSandbox{
		Uid: string(prepTestPodUID),
		Linux: &api.LinuxPodSandbox{
			Namespaces: []*api.LinuxNamespace{{Type: "network", Path: podPin}},
		},
	}

	return &privNRIEnv{
		driver:  driver,
		dev:     dev,
		sandbox: sandbox,
		podNs:   podNs,
		claim:   namedObject(prepTestClaimNS, prepTestClaimName, prepTestClaimUID),
	}
}

// pinNetNS bind-mounts ns at path, like the container runtime pins pod netns.
func pinNetNS(t *testing.T, ns *netns.NetNS, path string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, nil, 0o444))
	src := fmt.Sprintf("/proc/self/fd/%d", ns.FD())
	require.NoError(t, unix.Mount(src, path, "", unix.MS_BIND, ""))
	t.Cleanup(func() { unix.Unmount(path, unix.MNT_DETACH) })
}

func linkNames(t *testing.T, ns *netns.NetNS) []string {
	t.Helper()
	var names []string
	require.NoError(t, ns.Do(func() error {
		links, err := safenetlink.LinkList()
		for _, l := range links {
			if l.Attrs().Name != "lo" {
				names = append(names, l.Attrs().Name)
			}
		}
		return err
	}))
	return names
}

func TestPrivilegedStopPodSandboxRenamesBack(t *testing.T) {
	env := setupPrivNRIEnv(t)
	hostNs, err := netns.OpenPinned(rootNetNSPath)
	require.NoError(t, err)
	defer hostNs.Close()

	require.NoError(t, hostNs.Do(func() error {
		return env.driver.RunPodSandbox(t.Context(), env.sandbox)
	}))
	require.NoError(t, hostNs.Do(func() error {
		return env.driver.StopPodSandbox(t.Context(), env.sandbox)
	}))
	require.Empty(t, linkNames(t, env.podNs))
	require.Equal(t, []string{"vf0"}, linkNames(t, hostNs), "renamed back")
}

func TestPrivilegedStopPodSandboxRenameBackFails(t *testing.T) {
	env := setupPrivNRIEnv(t)
	hostNs, err := netns.OpenPinned(rootNetNSPath)
	require.NoError(t, err)
	defer hostNs.Close()

	require.NoError(t, hostNs.Do(func() error {
		return env.driver.RunPodSandbox(t.Context(), env.sandbox)
	}))
	// The kernel name is taken in the pod, so the rename back fails.
	require.NoError(t, env.podNs.Do(func() error {
		return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "vf0"}})
	}))

	// The device is moved back anyway, under its pod-side name.
	require.NoError(t, hostNs.Do(func() error {
		return env.driver.StopPodSandbox(t.Context(), env.sandbox)
	}))
	require.Equal(t, []string{"vf0"}, linkNames(t, env.podNs))
	require.Equal(t, []string{"mydevice"}, linkNames(t, hostNs))
}

func TestPrivilegedStopPodSandboxNoPodIfName(t *testing.T) {
	env := setupPrivNRIEnvIfName(t, "")
	hostNs, err := netns.OpenPinned(rootNetNSPath)
	require.NoError(t, err)
	defer hostNs.Close()

	require.NoError(t, hostNs.Do(func() error {
		return env.driver.RunPodSandbox(t.Context(), env.sandbox)
	}))
	// Something in the pod renames the device.
	require.NoError(t, env.podNs.Do(func() error {
		l, err := safenetlink.LinkByName("vf0")
		if err != nil {
			return err
		}

		require.NoError(t, netlink.LinkSetDown(l))
		require.NoError(t, netlink.LinkSetName(l, "eth9"))
		return netlink.LinkSetUp(l)
	}))

	// StopPodSandbox finds it without a name and moves it back.
	require.NoError(t, hostNs.Do(func() error {
		return env.driver.StopPodSandbox(t.Context(), env.sandbox)
	}))
	require.Empty(t, linkNames(t, env.podNs))
	require.Equal(t, []string{"vf0"}, linkNames(t, hostNs))
}

func TestPrivilegedStopPodSandboxNameTakenOnHost(t *testing.T) {
	env := setupPrivNRIEnv(t)
	hostNs, err := netns.OpenPinned(rootNetNSPath)
	require.NoError(t, err)
	defer hostNs.Close()

	require.NoError(t, hostNs.Do(func() error {
		return env.driver.RunPodSandbox(t.Context(), env.sandbox)
	}))
	// Another link takes the pod-side name on the host meanwhile.
	require.NoError(t, hostNs.Do(func() error {
		return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "mydevice"}})
	}))

	// The device is renamed back to its kernel name first, so it moves back.
	require.NoError(t, hostNs.Do(func() error {
		return env.driver.StopPodSandbox(t.Context(), env.sandbox)
	}))
	require.Empty(t, linkNames(t, env.podNs))
	require.ElementsMatch(t, []string{"mydevice", "vf0"}, linkNames(t, hostNs))
}

func TestPrivilegedRunPodSandboxFindsRenamedHostLink(t *testing.T) {
	env := setupPrivNRIEnv(t)
	hostNs, err := netns.OpenPinned(rootNetNSPath)
	require.NoError(t, err)
	defer hostNs.Close()

	// The device came back to the host under a previous pod's name, e.g.
	// because that pod's netns was deleted before the driver moved it back.
	require.NoError(t, hostNs.Do(func() error {
		l, err := safenetlink.LinkByName("vf0")
		if err != nil {
			return err
		}
		return netlink.LinkSetName(l, "eswitch0")
	}))

	require.NoError(t, hostNs.Do(func() error {
		return env.driver.RunPodSandbox(t.Context(), env.sandbox)
	}))
	require.Equal(t, []string{"mydevice"}, linkNames(t, env.podNs))
	require.Empty(t, linkNames(t, hostNs))
}

func TestPrivilegedRunStopPodSandbox(t *testing.T) {
	testutils.PrivilegedTest(t)

	t.Run("configures and removes addresses and static routes", func(t *testing.T) {
		env := setupPrivNRIRoutesEnv(t)

		env.run(t)
		env.requireConfigured(t)

		env.stop(t)
		env.requireBackInHostNetns(t)
		assert.NotContains(t, env.logs.String(), "Failed to")
	})

	t.Run("warns when the device is not in the pod netns", func(t *testing.T) {
		env := setupPrivNRIRoutesEnv(t)

		env.run(t)
		env.stop(t)

		env.logs.Reset()
		env.stop(t)
		assert.Contains(t, env.logs.String(), "Failed to find device in the pod namespace")
	})

	t.Run("goes on with the cleanup when a static route is already gone", func(t *testing.T) {
		env := setupPrivNRIRoutesEnv(t)

		env.run(t)
		env.requireConfigured(t)
		env.deleteRoute(t, "10.40.0.0/16")

		env.logs.Reset()
		env.stop(t)
		env.requireBackInHostNetns(t)
		assert.Contains(t, env.logs.String(), "Failed to delete static routes")
		for _, msg := range []string{
			"Failed to deallocate addresses",
			"Failed to set device down",
			"Failed to move device",
		} {
			assert.NotContains(t, env.logs.String(), msg)
		}
	})
}

// privNRIRoutesEnv is a privNRIEnv whose allocation also has addresses and static routes, like the
// ones a network config provides. The cleanup failures are only logged by StopPodSandbox, so the
// logs are captured.
type privNRIRoutesEnv struct {
	*privNRIEnv
	hostNs *netns.NetNS
	logs   *bytes.Buffer

	// wantAddrs and wantRoutes (destination and gateway, by address family) are what RunPodSandbox
	// configures in the pod netns.
	wantAddrs  []string
	wantRoutes map[int][][2]string
}

func setupPrivNRIRoutesEnv(t *testing.T) *privNRIRoutesEnv {
	t.Helper()
	env := setupPrivNRIEnv(t)

	hostNs, err := netns.OpenPinned(rootNetNSPath)
	require.NoError(t, err)
	t.Cleanup(func() { hostNs.Close() })

	ipv6 := false
	require.NoError(t, env.podNs.Do(func() error {
		b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
		ipv6 = err == nil && strings.TrimSpace(string(b)) == "0"
		return nil
	}))

	rows := allocatedRowsForClaim(t, env.driver, prepTestClaimUID)
	require.Len(t, rows, 1)
	row := rows[0].Clone()

	row.Config.IPv4Addr = netip.MustParsePrefix("10.20.0.5/20")
	row.StaticRoutes = []types.StaticRoute{newRoute("10.40.0.0/16", "10.20.0.1"), newRoute("10.60.0.0/16", "")}
	wantAddrs := []string{"10.20.0.5/20"}
	wantRoutes := map[int][][2]string{
		netlink.FAMILY_V4: {{"10.40.0.0/16", "10.20.0.1"}, {"10.60.0.0/16", ""}},
	}
	if ipv6 {
		row.Config.IPv6Addr = netip.MustParsePrefix("fd00:20::5/56")
		row.StaticRoutes = append(row.StaticRoutes, newRoute("fd00:30::/48", "fd00:20::1"))
		wantAddrs = append(wantAddrs, "fd00:20::5/56")
		wantRoutes[netlink.FAMILY_V6] = [][2]string{{"fd00:30::/48", "fd00:20::1"}}
	}

	wtxn := env.driver.db.WriteTxn(env.driver.allocationTable)
	_, _, err = env.driver.allocationTable.Insert(wtxn, row)
	require.NoError(t, err)
	wtxn.Commit()

	var logs bytes.Buffer
	env.driver.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))

	return &privNRIRoutesEnv{
		privNRIEnv: env,
		hostNs:     hostNs,
		logs:       &logs,
		wantAddrs:  wantAddrs,
		wantRoutes: wantRoutes,
	}
}

func (e *privNRIRoutesEnv) run(t *testing.T) {
	t.Helper()
	require.NoError(t, e.hostNs.Do(func() error {
		return e.driver.RunPodSandbox(t.Context(), e.sandbox)
	}))
}

func (e *privNRIRoutesEnv) stop(t *testing.T) {
	t.Helper()
	require.NoError(t, e.hostNs.Do(func() error {
		return e.driver.StopPodSandbox(t.Context(), e.sandbox)
	}))
}

// requireConfigured checks that the device is up in the pod netns, with the addresses and the
// static routes.
func (e *privNRIRoutesEnv) requireConfigured(t *testing.T) {
	t.Helper()
	assert.NoError(t, e.podNs.Do(func() error {
		l, err := safenetlink.LinkByName("mydevice")
		if err != nil {
			return err
		}
		assert.NotZero(t, l.Attrs().Flags&net.FlagUp, "device should be up")

		addrs, err := safenetlink.AddrList(l, netlink.FAMILY_ALL)
		if err != nil {
			return err
		}
		var gotAddrs []string
		for _, addr := range addrs {
			if !addr.IP.IsLinkLocalUnicast() {
				gotAddrs = append(gotAddrs, addr.IPNet.String())
			}
		}
		assert.ElementsMatch(t, e.wantAddrs, gotAddrs)

		for family, wantRoutes := range e.wantRoutes {
			routes, err := safenetlink.RouteList(l, family)
			if err != nil {
				return err
			}
			for _, want := range wantRoutes {
				assert.True(t, hasStaticRoute(routes, want[0], want[1]), "missing route %v", want)
			}
		}
		return nil
	}))
}

// requireBackInHostNetns checks that the device was renamed back and moved to the host netns
// without addresses.
func (e *privNRIRoutesEnv) requireBackInHostNetns(t *testing.T) {
	t.Helper()
	require.Empty(t, linkNames(t, e.podNs))
	require.Equal(t, []string{"vf0"}, linkNames(t, e.hostNs), "renamed back")
	assert.NoError(t, e.hostNs.Do(func() error {
		l, err := safenetlink.LinkByName("vf0")
		if err != nil {
			return err
		}
		addrs, err := safenetlink.AddrList(l, netlink.FAMILY_ALL)
		assert.Empty(t, addrs)
		return err
	}))
}

func (e *privNRIRoutesEnv) deleteRoute(t *testing.T, destination string) {
	t.Helper()
	require.NoError(t, e.podNs.Do(func() error {
		l, err := safenetlink.LinkByName("mydevice")
		if err != nil {
			return err
		}
		_, dst, err := net.ParseCIDR(destination)
		if err != nil {
			return err
		}
		return netlink.RouteDel(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: dst, Protocol: unix.RTPROT_STATIC})
	}))
}

func hasStaticRoute(routes []netlink.Route, dst, gw string) bool {
	for _, r := range routes {
		if r.Dst == nil || r.Dst.String() != dst || int(r.Protocol) != unix.RTPROT_STATIC {
			continue
		}
		if gw == "" && len(r.Gw) == 0 || gw != "" && r.Gw.Equal(net.ParseIP(gw)) {
			return true
		}
	}
	return false
}

var (
	_ types.Device = (*hostLinkDevice)(nil)
	_ linkFinder   = (*hostLinkDevice)(nil)
)

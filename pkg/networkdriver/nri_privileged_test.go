// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package networkdriver

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/containerd/nri/pkg/api"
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
	driver *Driver
	dev    *hostLinkDevice
	// devs holds all prepared devices, dev being the first.
	devs    []*hostLinkDevice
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
	params := map[string]string{}
	if podIfName != "" {
		params["podIfName"] = podIfName
	}
	return setupPrivNRIEnvDevices(t, params, 1)
}

// setupPrivNRIEnvDevices is setupPrivNRIEnvIfName with n devices claimed by the
// pod, named vf0, vf1, ... on the host, and arbitrary claim parameters.
func setupPrivNRIEnvDevices(t *testing.T, params map[string]string, n int) *privNRIEnv {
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

	var (
		tds         []*trackedDevice
		devs        []*hostLinkDevice
		deviceNames []string
	)
	for i := range n {
		kernelName := fmt.Sprintf("vf%d", i)
		alias := fmt.Sprintf("pci-0000:17:00.%d", i+2)
		require.NoError(t, hostNs.Do(func() error {
			l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: kernelName}}
			if err := netlink.LinkAdd(l); err != nil {
				return err
			}
			// LinkAdd does not set the alias.
			return netlink.LinkSetAlias(l, alias)
		}))

		td := &trackedDevice{name: fmt.Sprintf("dev-%d", i), kernelIfName: kernelName}
		dev := &hostLinkDevice{trackedDevice: td, alias: alias}
		td.prepared = dev
		td.recoverFunc = func(types.DeviceAllocation) (types.Device, error) {
			t.Error("Recover must not be called: the link exists on the host")
			return dev, nil
		}
		tds = append(tds, td)
		devs = append(devs, dev)
		deviceNames = append(deviceNames, td.name)
	}

	cs, _ := k8sClient.NewFakeClientset(hivetest.Logger(t))
	claim := buildPrepClaim(deviceNames...)
	raw, err := json.Marshal(params)
	require.NoError(t, err)
	claim.Status.Allocation.Devices.Config[0].Opaque.Parameters.Raw = raw
	createPrepClaim(t, cs, claim)

	driver := buildPrepDriver(t, cs, tds...)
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
		dev:     devs[0],
		devs:    devs,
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

// A device that cannot be cleaned up must not leave the pod's other devices in
// the pod netns.
func TestPrivilegedStopPodSandboxContinuesAfterDeviceFailure(t *testing.T) {
	tests := []struct {
		name string
		// breakLink makes StopPodSandbox fail for l, in the pod netns.
		breakLink func(t *testing.T, l netlink.Link)
	}{
		{
			name: "link missing",
			breakLink: func(t *testing.T, l netlink.Link) {
				require.NoError(t, netlink.LinkDel(l))
			},
		},
		{
			name: "address missing",
			breakLink: func(t *testing.T, l netlink.Link) {
				addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
				require.NoError(t, err)
				require.NotEmpty(t, addrs)
				require.NoError(t, netlink.AddrDel(l, &addrs[0]))
			},
		},
	}

	for _, tt := range tests {
		// The failing device may be handled first or last: try both.
		for broken := range 2 {
			t.Run(fmt.Sprintf("%s/vf%d", tt.name, broken), func(t *testing.T) {
				env := setupPrivNRIEnvDevices(t, map[string]string{"ipv4Addr": "10.0.0.1/24"}, 2)
				hostNs, err := netns.OpenPinned(rootNetNSPath)
				require.NoError(t, err)
				defer hostNs.Close()

				require.NoError(t, hostNs.Do(func() error {
					return env.driver.RunPodSandbox(t.Context(), env.sandbox)
				}))

				require.NoError(t, env.podNs.Do(func() error {
					l, err := env.devs[broken].FindLink()
					require.NoError(t, err)
					tt.breakLink(t, l)
					return nil
				}))

				// The failure is reported, but the other device is still moved back.
				require.Error(t, hostNs.Do(func() error {
					return env.driver.StopPodSandbox(t.Context(), env.sandbox)
				}))
				other := fmt.Sprintf("vf%d", 1-broken)
				require.Contains(t, linkNames(t, hostNs), other)
				require.NotContains(t, linkNames(t, env.podNs), other)
			})
		}
	}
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

var (
	_ types.Device = (*hostLinkDevice)(nil)
	_ linkFinder   = (*hostLinkDevice)(nil)
)

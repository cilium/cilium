// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package networkdriver

// Tests for pure logic in driver.go and nri.go that requires no real kernel or
// cluster:
//
//   driver.go
//   - onDevices            — write device set from a manager into the statedb table
//   - resolvePool          — single-device pool resolution
//   - buildPoolsFromTable  — pool map construction from statedb table snapshot
//   - podResourceClaimNames — resolve direct and template-generated claim names
//   - restoreDevicesFromClaim — rebuild in-memory allocations from claim status
//
//   nri.go
//   - getNetworkNamespace  — prefer NRI namespace over cached fallback
//   - rememberNetworkNamespace — cache population
//   - Synchronize          — lock + bulk cache population

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/blang/semver/v4"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/containerd/nri/pkg/api"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	resourceapi "k8s.io/api/resource/v1"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kubetypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/dynamic-resource-allocation/resourceslice"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/pkg/datapath/connector"
	"github.com/cilium/cilium/pkg/datapath/xdp"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/networkdriver/dummy"
	"github.com/cilium/cilium/pkg/networkdriver/types"
	nodetypes "github.com/cilium/cilium/pkg/node/types"
)

// ---------------------------------------------------------------------------
// Minimal mock device manager (for restoreDevicesFromClaim)
// ---------------------------------------------------------------------------

// mockDeviceManager implements types.DeviceManager using trackedDevice.
// Run publishes devices once and then blocks until ctx is cancelled.
type mockDeviceManager struct {
	devices []types.Device
}

func (m *mockDeviceManager) Run(ctx context.Context, publish func([]types.Device)) error {
	publish(m.devices)
	<-ctx.Done()
	return nil
}

func (m *mockDeviceManager) Type() types.DeviceManagerType { return types.DeviceManagerTypeMock }

func (m *mockDeviceManager) RestoreDevice(data []byte) (types.Device, error) {
	d := &ifNameMatchingDevice{}
	if err := d.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	return d, nil
}

// buildDriverForPool builds a minimal *Driver ready for pool-related tests.
// It has a statedb device table but no device managers; devices are written
// directly via onDevices in individual tests.
func buildDriverForPool(t *testing.T, pools []v2alpha1.CiliumNetworkDriverDevicePoolConfig) *Driver {
	t.Helper()
	db := statedb.New()
	deviceTable, err := newDeviceTable(db)
	require.NoError(t, err)
	allocationTable, err := newAllocationTable(db)
	require.NoError(t, err)
	d := &Driver{
		logger:          hivetest.Logger(t),
		db:              db,
		deviceTable:     deviceTable,
		allocationTable: allocationTable,
		podNetns:        make(map[string]string),
	}
	d.setConfig(&v2alpha1.CiliumNetworkDriverNodeConfigSpec{Pools: pools})
	return d
}

// nodePoolDevices returns all devices published under this node's single
// ResourceSlice pool, flattened across every slice (a pool may be split into
// more than one ResourceSlice once device count exceeds
// maxDevicesPerResourceSlice — see deviceSlices).
func nodePoolDevices(pools map[string]resourceslice.Pool) []resourceapi.Device {
	var devices []resourceapi.Device
	for _, s := range pools[nodetypes.GetName()].Slices {
		devices = append(devices, s.Devices...)
	}
	return devices
}

// deviceLogicalPoolAttr returns the "pool" device attribute value (the
// user-configured logical pool, as opposed to the ResourceSlice pool name)
// for the device with the given name amongst the given devices.
func deviceLogicalPoolAttr(t *testing.T, devices []resourceapi.Device, name string) string {
	t.Helper()
	for _, d := range devices {
		if d.Name != name {
			continue
		}
		attr, ok := d.Attributes[resourceapi.QualifiedName(types.PoolNameLabel)]
		require.True(t, ok, "device %s missing pool attribute", name)
		require.NotNil(t, attr.StringValue)
		return *attr.StringValue
	}
	t.Fatalf("device %s not found", name)
	return ""
}

func TestValidateRXQueueDatapath(t *testing.T) {
	disabled := &v2alpha1.CiliumNetworkDriverDeviceManagerConfig{
		RXQueue: &v2alpha1.RXQueueDeviceManagerConfig{},
	}
	enabled := &v2alpha1.CiliumNetworkDriverDeviceManagerConfig{
		RXQueue: &v2alpha1.RXQueueDeviceManagerConfig{Enabled: true},
	}

	require.NoError(t, validateRXQueueDatapath(nil, connector.ModeVeth, xdp.AccelerationModeNative, "delegated-plugin"))
	require.NoError(t, validateRXQueueDatapath(disabled, connector.ModeVeth, xdp.AccelerationModeNative, "delegated-plugin"))
	for _, mode := range []connector.Mode{connector.ModeNetkit, connector.ModeNetkitL2} {
		require.NoError(t, validateRXQueueDatapath(enabled, mode, xdp.AccelerationModeDisabled, "cluster-pool"))
	}
	require.NoError(t, validateRXQueueDatapath(enabled, connector.ModeNetkit, xdp.AccelerationModeDisabled, "kubernetes"))
	require.ErrorContains(t, validateRXQueueDatapath(enabled, connector.ModeVeth, xdp.AccelerationModeDisabled, "cluster-pool"),
		"requires the netkit or netkit-l2 datapath")
	require.ErrorContains(t, validateRXQueueDatapath(enabled, connector.ModeNetkit, xdp.AccelerationModeBestEffort, "cluster-pool"),
		"incompatible with XDP acceleration")
	require.ErrorContains(t, validateRXQueueDatapath(enabled, connector.ModeNetkit, xdp.AccelerationModeDisabled, "delegated-plugin"),
		"requires kubernetes or cluster-pool IPAM")
}

// matchingDevice is a trackedDevice whose Match() returns the supplied bool.
// GetAttrs returns a non-nil map; buildPoolsFromTable handles it without issue.
type matchingDevice struct {
	trackedDevice
	matches bool
}

func (m *matchingDevice) Match(_ v2alpha1.CiliumNetworkDriverDeviceFilter) bool { return m.matches }

func (m *matchingDevice) GetAttrs() map[resourceapi.QualifiedName]resourceapi.DeviceAttribute {
	return make(map[resourceapi.QualifiedName]resourceapi.DeviceAttribute)
}

type ifNameMatchingDevice struct {
	trackedDevice
}

func (d *ifNameMatchingDevice) Match(filter v2alpha1.CiliumNetworkDriverDeviceFilter) bool {
	return len(filter.IfNames) == 0 || slices.Contains(filter.IfNames, d.name)
}

// mergeTrackingDevice is a trackedDevice whose KernelIfName is mutable and
// whose Merge implements the real copy-forward semantics required by
// types.Device: if the fresh scan did not determine a KernelIfName, adopt the
// old device's value instead of losing it. This exercises the behavior that
// onDevices' Modify closure relies on (unlike trackedDevice/matchingDevice/
// DummyDevice, whose Merge is a no-op because their KernelIfName is always
// derivable).
type mergeTrackingDevice struct {
	trackedDevice
	kernelIfName string
	mergeCalls   int
}

func (m *mergeTrackingDevice) KernelIfName() string { return m.kernelIfName }

func (m *mergeTrackingDevice) Merge(old types.Device) {
	m.mergeCalls++
	if m.kernelIfName == "" {
		m.kernelIfName = old.KernelIfName()
	}
}

// podSandbox builds a minimal NRI PodSandbox with an optional network namespace.
func podSandbox(uid, netnsPath string) *api.PodSandbox {
	sb := &api.PodSandbox{
		Id:    uid + "-sandbox",
		Uid:   uid,
		Linux: &api.LinuxPodSandbox{},
	}
	if netnsPath != "" {
		sb.Linux.Namespaces = []*api.LinuxNamespace{
			{Type: "network", Path: netnsPath},
		}
	}
	return sb
}

// buildNRIDriver builds a *Driver suitable for NRI-related tests.
func buildNRIDriver(t *testing.T) *Driver {
	t.Helper()
	tlog := hivetest.Logger(t)
	cs, _ := k8sClient.NewFakeClientset(tlog)
	d := buildPrepDriver(t, cs)
	d.podNetns = make(map[string]string)
	d.ipamMode = "cluster-pool"
	return d
}

func TestPublishLoopRepublishesOnTableChanges(t *testing.T) {
	driver := buildDriverForPool(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	published := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		done <- driver.runPublishLoop(ctx, func(context.Context) error {
			published <- struct{}{}
			return nil
		})
	}()

	waitForPublish := func() {
		t.Helper()
		select {
		case <-published:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for resources to be published")
		}
	}

	waitForPublish()

	wtxn := driver.db.WriteTxn(driver.deviceTable)
	driver.deviceTable.Insert(wtxn, &DRADevice{Name: "eth0"})
	wtxn.Commit()
	waitForPublish()

	wtxn = driver.db.WriteTxn(driver.allocationTable)
	driver.allocationTable.Insert(wtxn, &DRAAllocation{
		LogicalPool: "pool-a",
		DeviceName:  "eth0",
	})
	wtxn.Commit()
	waitForPublish()

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for publish loop to stop")
	}
}

func TestOnDevices(t *testing.T) {
	t.Run("device is inserted into table regardless of pool match", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		txn := driver.db.ReadTxn()
		row, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
		require.Equal(t, "eth0", row.Name)
	})

	t.Run("device matching no pool is still discovered, but not advertised", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{
				IfNames: []string{"eth1"}, // only eth1 matches
			}},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: false}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		txn := driver.db.ReadTxn()
		_, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found, "device must be discovered even though it matches no pool")

		pools := driver.buildPoolsFromTable()
		require.Empty(t, nodePoolDevices(pools), "device must not be advertised when it matches no logical pool")
	})

	t.Run("device no longer reported is deleted from table", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})

		// First publish: two devices.
		dev0 := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		dev1 := &matchingDevice{trackedDevice: trackedDevice{name: "eth1"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev0, dev1}, func(statedb.WriteTxn) {})

		// Second publish: only eth0.
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev0}, func(statedb.WriteTxn) {})

		txn := driver.db.ReadTxn()
		_, _, found0 := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found0, "eth0 must remain")
		_, _, found1 := driver.deviceTable.Get(txn, deviceByName.Query("eth1"))
		require.False(t, found1, "eth1 must be removed")
	})

	t.Run("device that stops matching remains discovered but is no longer advertised", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		dev.matches = false
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		txn := driver.db.ReadTxn()
		_, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
		require.Empty(t, nodePoolDevices(driver.buildPoolsFromTable()))
	})

	t.Run("deletion is scoped to the calling manager", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})

		// Insert a dummy-manager device directly.
		wtxn := driver.db.WriteTxn(driver.deviceTable)
		driver.deviceTable.Insert(wtxn, &DRADevice{
			Name:    "dummy0",
			Manager: types.DeviceManagerTypeDummy,
		})
		wtxn.Commit()

		// Mock manager reports empty set — should not touch dummy0.
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{}, func(statedb.WriteTxn) {})

		txn := driver.db.ReadTxn()
		_, _, found := driver.deviceTable.Get(txn, deviceByName.Query("dummy0"))
		require.True(t, found, "dummy manager's device must not be deleted by mock manager")
	})

	t.Run("pool with nil filter never advertises devices", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "no-filter", Filter: nil},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		txn := driver.db.ReadTxn()
		var count int
		for range driver.deviceTable.All(txn) {
			count++
		}
		require.Equal(t, 1, count, "device is still discovered and present in the table")

		pools := driver.buildPoolsFromTable()
		require.Empty(t, nodePoolDevices(pools), "a pool with a nil filter is never matched, so the device is not advertised")
	})

	t.Run("device matches multiple pools — assigned to first alphabetically", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "beta", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
			{PoolName: "alpha", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		pools := driver.buildPoolsFromTable()
		devices := nodePoolDevices(pools)
		require.Len(t, devices, 1)
		require.Equal(t, "alpha", deviceLogicalPoolAttr(t, devices, "eth0"), "eth0 must be tagged with alpha (first alphabetically)")
	})

	t.Run("Merge carries KernelIfName forward when a rescan cannot determine one", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})

		// First scan: device manager reports a live kernel interface name.
		dev1 := &matchingDevice{trackedDevice: trackedDevice{name: "eth0", kernelIfName: "keth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev1}, func(statedb.WriteTxn) {})

		txn := driver.db.ReadTxn()
		row, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
		require.Equal(t, "keth0", row.Dev.KernelIfName())

		// Second scan: the device has moved into a pod's netns, so the fresh
		// scan can no longer determine a kernel interface name.
		dev2 := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev2}, func(statedb.WriteTxn) {})

		txn = driver.db.ReadTxn()
		row, _, found = driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
		require.Equal(t, "keth0", row.Dev.KernelIfName(),
			"Merge must carry the previous KernelIfName forward when the fresh scan has none")
	})
}

// ---------------------------------------------------------------------------
// onDevices — Merge and attribute freshness
// ---------------------------------------------------------------------------

// TestOnDevicesMerge verifies that onDevices' Modify closure calls
// Dev.Merge(old.Dev) so a device implementation can copy forward fields a
// fresh scan could not determine (e.g. KernelIfName once a device has moved
// into a pod's network namespace).
func TestOnDevicesMerge(t *testing.T) {
	pools := []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
		{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
	}

	t.Run("Merge is not called on first discovery (no prior row)", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		dev := &mergeTrackingDevice{trackedDevice: trackedDevice{name: "eth0"}, kernelIfName: "keth0"}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		require.Zero(t, dev.mergeCalls, "Merge must not be called when there is no existing row")

		txn := driver.db.ReadTxn()
		row, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
		require.Equal(t, "keth0", row.Dev.KernelIfName())
	})

	t.Run("Merge is called on subsequent onDevices calls and copies forward KernelIfName", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)

		dev1 := &mergeTrackingDevice{trackedDevice: trackedDevice{name: "eth0"}, kernelIfName: "keth0"}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev1}, func(statedb.WriteTxn) {})

		// Second scan: the device manager reports the same device but this time
		// could not determine a kernel ifname (e.g. moved into a pod netns).
		dev2 := &mergeTrackingDevice{trackedDevice: trackedDevice{name: "eth0"}, kernelIfName: ""}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev2}, func(statedb.WriteTxn) {})

		require.Equal(t, 1, dev2.mergeCalls, "Merge must be called exactly once against the old Dev")

		txn := driver.db.ReadTxn()
		row, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
		require.Equal(t, "keth0", row.Dev.KernelIfName(),
			"KernelIfName must be copied forward from the old device by Merge")
	})

	t.Run("merges dedicated allocation into currently shareable device", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		restored := &mergeTrackingDevice{
			trackedDevice: trackedDevice{name: "eth0"},
			kernelIfName:  "keth0",
		}
		driver.storeAllocations(
			[]allocation{{
				Device:      restored,
				DeviceName:  "eth0",
				LogicalPool: "pool-a",
				Manager:     types.DeviceManagerTypeMock,
			}},
			prepTestPodUID,
			prepTestClaimUID,
		)

		fresh := &mergeTrackingDevice{
			trackedDevice: trackedDevice{name: "eth0", allowMultiple: true},
		}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{fresh}, func(statedb.WriteTxn) {})

		require.Equal(t, 1, fresh.mergeCalls)
		require.Equal(t, "keth0", fresh.KernelIfName())

		txn := driver.db.ReadTxn()
		row, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
		require.Same(t, fresh, row.Dev)
		require.Len(t, allocatedRowsForClaim(t, driver, prepTestClaimUID), 1)
	})
	t.Run("does not merge shared allocations into currently dedicated device", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		parent := &mergeTrackingDevice{
			trackedDevice: trackedDevice{name: "eth0"},
		}
		driver.storeAllocations(
			[]allocation{
				{
					Device:      &mergeTrackingDevice{trackedDevice: trackedDevice{name: "prepared-0"}},
					DeviceName:  "eth0",
					LogicalPool: "pool-a",
					Manager:     types.DeviceManagerTypeMock,
					ShareID:     prepTestShareID0,
				},
				{
					Device:      &mergeTrackingDevice{trackedDevice: trackedDevice{name: "prepared-1"}},
					DeviceName:  "eth0",
					LogicalPool: "pool-a",
					Manager:     types.DeviceManagerTypeMock,
					ShareID:     prepTestShareID1,
				},
			},
			prepTestPodUID,
			prepTestClaimUID,
		)

		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{parent}, func(statedb.WriteTxn) {})

		require.Zero(t, parent.mergeCalls)
		require.Len(t, allocatedRowsForClaim(t, driver, prepTestClaimUID), 2)
	})
}

func TestValidateConsumableCapacityVersion(t *testing.T) {
	tests := []struct {
		name          string
		k8sVersion    semver.Version
		allowMultiple bool
		wantErr       bool
	}{
		{
			name:       "dedicated device on Kubernetes 1.33",
			k8sVersion: semver.Version{Major: 1, Minor: 33},
		},
		{
			name:          "consumable device on Kubernetes 1.33",
			k8sVersion:    semver.Version{Major: 1, Minor: 33},
			allowMultiple: true,
			wantErr:       true,
		},
		{
			name:          "consumable device on Kubernetes 1.34",
			k8sVersion:    semver.Version{Major: 1, Minor: 34},
			allowMultiple: true,
		},
		{
			name:          "consumable device on Kubernetes 1.35",
			k8sVersion:    semver.Version{Major: 1, Minor: 35},
			allowMultiple: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			driver := buildDriverForPool(t, nil)
			driver.onDevices(types.DeviceManagerTypeMock, []types.Device{&trackedDevice{
				name:          "eth0",
				allowMultiple: tt.allowMultiple,
			}}, func(statedb.WriteTxn) {})

			err := driver.validateConsumableCapacityVersion(tt.k8sVersion)
			if tt.wantErr {
				require.ErrorContains(t, err, "needs Kubernetes v1.34.0 or later")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestOnDevicesAttrsNotPersisted verifies that device attributes are never
// stored in the statedb row (DRADevice has no Attrs field): buildPoolsFromTable
// must reflect live changes to Dev.GetAttrs() immediately, on every publish,
// without any stale copy lingering in the table.
func TestOnDevicesAttrsNotPersisted(t *testing.T) {
	pools := []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
		{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
	}
	driver := buildDriverForPool(t, pools)

	dev := &attrDevice{trackedDevice: trackedDevice{name: "eth0"}, attrValue: "v1"}
	driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

	first := nodePoolDevices(driver.buildPoolsFromTable())
	require.Len(t, first, 1)
	attr, ok := first[0].Attributes["custom"]
	require.True(t, ok)
	require.Equal(t, "v1", *attr.StringValue)

	// Mutate the live device's attribute in place — no onDevices call, no
	// statedb write. buildPoolsFromTable must pick up the new value because it
	// reads Dev.GetAttrs() live rather than a cached copy.
	dev.attrValue = "v2"

	second := nodePoolDevices(driver.buildPoolsFromTable())
	require.Len(t, second, 1)
	attr, ok = second[0].Attributes["custom"]
	require.True(t, ok)
	require.Equal(t, "v2", *attr.StringValue,
		"buildPoolsFromTable must reflect the live device's current attributes, not a stale statedb copy")
}

// attrDevice is a trackedDevice whose GetAttrs() reflects a mutable field, so
// tests can assert that publish-time attribute resolution is live rather than
// cached from an earlier onDevices call.
type attrDevice struct {
	trackedDevice
	attrValue string
}

func (a *attrDevice) GetAttrs() map[resourceapi.QualifiedName]resourceapi.DeviceAttribute {
	return map[resourceapi.QualifiedName]resourceapi.DeviceAttribute{
		"custom": {StringValue: &a.attrValue},
	}
}

func TestResolvePool(t *testing.T) {
	t.Run("single matching pool returns that pool", func(t *testing.T) {
		driver := buildDriverForPool(t, nil)
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		pools := []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		}
		got := driver.resolvePool(dev, pools)
		require.Equal(t, "pool-a", got)
	})

	t.Run("no matching pool returns empty string", func(t *testing.T) {
		driver := buildDriverForPool(t, nil)
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: false}
		pools := []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		}
		got := driver.resolvePool(dev, pools)
		require.Empty(t, got)
	})

	t.Run("pool with nil filter is skipped", func(t *testing.T) {
		driver := buildDriverForPool(t, nil)
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		pools := []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "no-filter", Filter: nil},
		}
		got := driver.resolvePool(dev, pools)
		require.Empty(t, got)
	})

	t.Run("multiple matches returns first alphabetically", func(t *testing.T) {
		driver := buildDriverForPool(t, nil)
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		// Pools already sorted alphabetically (as onDevices does before calling resolvePool).
		pools := []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "alpha", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
			{PoolName: "beta", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		}
		got := driver.resolvePool(dev, pools)
		require.Equal(t, "alpha", got)
	})
}

func TestBuildPoolsFromTable(t *testing.T) {
	t.Run("empty table still publishes the node's ResourceSlice pool, empty", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})

		pools := driver.buildPoolsFromTable()
		require.Contains(t, pools, nodetypes.GetName())
		require.Empty(t, nodePoolDevices(pools))
	})

	t.Run("devices in table appear, tagged with their logical pool", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		pools := driver.buildPoolsFromTable()
		devices := nodePoolDevices(pools)
		require.Contains(t, pools, nodetypes.GetName())
		require.Len(t, devices, 1)
		published := devices[0]
		require.Equal(t, "eth0", published.Name)
		require.Equal(t, "pool-a", deviceLogicalPoolAttr(t, devices, "eth0"))
		require.Nil(t, published.Capacity)
		require.Nil(t, published.AllowMultipleAllocations)
	})

	t.Run("consumable capacity is published", func(t *testing.T) {
		one := apiresource.MustParse("1")
		capacity := map[resourceapi.QualifiedName]resourceapi.DeviceCapacity{
			"rxQueues": {
				Value: apiresource.MustParse("4"),
				RequestPolicy: &resourceapi.CapacityRequestPolicy{
					Default:     ptr.To(one),
					ValidValues: []apiresource.Quantity{one},
				},
			},
		}
		dev := &matchingDevice{
			trackedDevice: trackedDevice{
				name:          "eth0",
				capacity:      capacity,
				allowMultiple: true,
			},
			matches: true,
		}
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		pools := driver.buildPoolsFromTable()
		devices := nodePoolDevices(pools)
		require.Len(t, devices, 1)
		published := devices[0]

		require.Equal(t, capacity, published.Capacity)
		require.Equal(t, ptr.To(true), published.AllowMultipleAllocations)
	})

	t.Run("allocations do not appear as additional published devices", func(t *testing.T) {
		const logicalPool = "pool-a"
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: logicalPool, Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{
			trackedDevice: trackedDevice{name: "eth0", allowMultiple: true},
			matches:       true,
		}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		prepared := &trackedDevice{name: "prepared-0"}
		driver.storeAllocations([]allocation{{
			Device:      prepared,
			DeviceName:  "eth0",
			LogicalPool: logicalPool,
			Manager:     types.DeviceManagerTypeMock,
			ShareID:     prepTestShareID0,
			ConsumedCapacity: map[resourceapi.QualifiedName]apiresource.Quantity{
				prepTestCapacity: apiresource.MustParse("1"),
			},
		}}, prepTestPodUID, prepTestClaimUID)

		txn := driver.db.ReadTxn()
		_, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
		stored, _, found := driver.allocationTable.Get(txn, allocationByKey.Query(
			AllocationKey(logicalPool, "eth0", prepTestShareID0),
		))
		require.True(t, found)
		require.Same(t, prepared, stored.PreparedDevice)

		published := nodePoolDevices(driver.buildPoolsFromTable())
		require.Len(t, published, 1)
		require.Equal(t, "eth0", published[0].Name)
		require.Equal(t, logicalPool, deviceLogicalPoolAttr(t, published, "eth0"))
	})

	t.Run("nil-filter pool never matches, device is not advertised", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "no-filter", Filter: nil},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		pools := driver.buildPoolsFromTable()
		require.Contains(t, pools, nodetypes.GetName(), "the node's ResourceSlice pool is always published")
		require.Empty(t, nodePoolDevices(pools))
	})

	t.Run("dummy devices assigned to pool via onDevices", func(t *testing.T) {
		driver := buildDriverWithDummyManager(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			dummyPoolConfig("dummy-pool"),
		})

		ctx, cancel := context.WithCancel(t.Context())
		published := make(chan struct{})
		go func() {
			driver.deviceManagers[types.DeviceManagerTypeDummy].Run(ctx, func(devs []types.Device) {
				driver.onDevices(types.DeviceManagerTypeDummy, devs, func(statedb.WriteTxn) {})
				close(published)
			})
		}()
		<-published
		cancel()

		pools := driver.buildPoolsFromTable()
		require.Contains(t, pools, nodetypes.GetName())
		require.Len(t, nodePoolDevices(pools), 2,
			"both dummy devices must appear in the node's ResourceSlice pool")
	})

	t.Run("allocated device keeps its original logical pool when live matching changes", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
			{PoolName: "pool-b", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})
		allocs := []allocation{{
			Device:      dev,
			DeviceName:  "eth0",
			Manager:     types.DeviceManagerTypeMock,
			LogicalPool: "pool-b",
		}}
		driver.storeAllocations(allocs, prepTestPodUID, prepTestClaimUID)

		pools := driver.buildPoolsFromTable()
		devices := nodePoolDevices(pools)
		require.Len(t, devices, 1)
		require.Equal(t, "eth0", devices[0].Name)
		require.Equal(t, "pool-b", deviceLogicalPoolAttr(t, devices, "eth0"))

		driver.deleteAllocations(allocs)
		pools = driver.buildPoolsFromTable()
		devices = nodePoolDevices(pools)
		require.Len(t, devices, 1,
			"after the final allocation is released the device must follow live pool matching")
		require.Equal(t, "pool-a", deviceLogicalPoolAttr(t, devices, "eth0"),
			"falls back to the alphabetically-first matching pool once unallocated")
	})

	t.Run("allocation with an empty pool is not advertised", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		driver.allocationTable.Insert(wtxn, &DRAAllocation{
			DeviceName:     "eth0",
			Manager:        types.DeviceManagerTypeMock,
			PreparedDevice: dev,
			PodUID:         prepTestPodUID,
			ClaimUID:       prepTestClaimUID,
		})
		wtxn.Commit()

		pools := driver.buildPoolsFromTable()
		require.Empty(t, nodePoolDevices(pools))
	})

	t.Run("allocations from different pools make device unavailable", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
			{PoolName: "pool-b", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{
			trackedDevice: trackedDevice{name: "eth0", allowMultiple: true},
			matches:       true,
		}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})
		driver.storeAllocations(
			[]allocation{
				{Device: dev, DeviceName: "eth0", Manager: types.DeviceManagerTypeMock, LogicalPool: "pool-a", ShareID: prepTestShareID0},
				{Device: dev, DeviceName: "eth0", Manager: types.DeviceManagerTypeMock, LogicalPool: "pool-b", ShareID: prepTestShareID1},
			},
			prepTestPodUID,
			prepTestClaimUID,
		)

		pools := driver.buildPoolsFromTable()
		require.Empty(t, nodePoolDevices(pools))
	})

	t.Run("allocated and free devices are all published under the node's pool", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
			{PoolName: "pool-b", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		devAllocated := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		devFree := &matchingDevice{trackedDevice: trackedDevice{name: "eth1"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{devAllocated, devFree}, func(statedb.WriteTxn) {})
		driver.storeAllocations(
			[]allocation{{
				Device:      devAllocated,
				DeviceName:  "eth0",
				Manager:     types.DeviceManagerTypeMock,
				LogicalPool: "pool-b",
			}},
			prepTestPodUID,
			prepTestClaimUID,
		)

		pools := driver.buildPoolsFromTable()
		devices := nodePoolDevices(pools)
		require.Len(t, devices, 2)
		require.Equal(t, "pool-b", deviceLogicalPoolAttr(t, devices, "eth0"))
		require.Equal(t, "pool-a", deviceLogicalPoolAttr(t, devices, "eth1"))
	})
}

// claimDeviceStatusParams defines the values buildClaimWithDeviceStatus uses while building the
// claim and the status of its allocated device.
type claimDeviceStatusParams struct {
	podUID       kubetypes.UID
	claimUID     kubetypes.UID
	deviceName   string
	logicalPool  string
	staticRoutes []types.StaticRoute
}

func buildClaimWithDeviceStatus(
	t *testing.T,
	p claimDeviceStatusParams,
) *resourceapi.ResourceClaim {
	t.Helper()

	dev := &trackedDevice{name: p.deviceName}
	devData, err := dev.MarshalBinary()
	require.NoError(t, err)

	serialized, err := json.Marshal(types.SerializedDevice{
		Manager:      types.DeviceManagerTypeMock,
		Dev:          devData,
		Config:       types.DeviceConfig{PodIfName: "eth-pod"},
		LogicalPool:  p.logicalPool,
		StaticRoutes: p.staticRoutes,
	})
	require.NoError(t, err)

	return &resourceapi.ResourceClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-claim", Namespace: "default", UID: p.claimUID,
		},
		Status: resourceapi.ResourceClaimStatus{
			ReservedFor: []resourceapi.ResourceClaimConsumerReference{
				{Resource: "pods", UID: p.podUID},
			},
			Devices: []resourceapi.AllocatedDeviceStatus{
				{
					Driver: networkDriverName,
					Pool:   "test-pool",
					Device: p.deviceName,
					Data:   &runtime.RawExtension{Raw: serialized},
				},
			},
		},
	}
}

func TestPodResourceClaimNames(t *testing.T) {
	t.Run("direct claim", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "test-pod", Namespace: "default"},
			Spec: corev1.PodSpec{
				ResourceClaims: []corev1.PodResourceClaim{{
					Name:              "queue",
					ResourceClaimName: ptr.To("direct-claim"),
				}},
			},
		}

		names, err := podResourceClaimNames(pod)
		require.NoError(t, err)
		require.Equal(t, []string{"direct-claim"}, names)
	})

	t.Run("claim generated from template", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "test-pod", Namespace: "default"},
			Spec: corev1.PodSpec{
				ResourceClaims: []corev1.PodResourceClaim{{
					Name:                      "queue",
					ResourceClaimTemplateName: ptr.To("queue-template"),
				}},
			},
			Status: corev1.PodStatus{
				ResourceClaimStatuses: []corev1.PodResourceClaimStatus{{
					Name:              "queue",
					ResourceClaimName: ptr.To("generated-claim"),
				}},
			},
		}

		names, err := podResourceClaimNames(pod)
		require.NoError(t, err)
		require.Equal(t, []string{"generated-claim"}, names)
	})

	t.Run("claim from template not created yet", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "test-pod", Namespace: "default"},
			Spec: corev1.PodSpec{
				ResourceClaims: []corev1.PodResourceClaim{{
					Name:                      "queue",
					ResourceClaimTemplateName: ptr.To("queue-template"),
				}},
			},
		}

		names, err := podResourceClaimNames(pod)
		require.NoError(t, err)
		require.Empty(t, names)
	})

	t.Run("invalid claim source", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "test-pod", Namespace: "default"},
			Spec: corev1.PodSpec{
				ResourceClaims: []corev1.PodResourceClaim{{Name: "queue"}},
			},
		}

		names, err := podResourceClaimNames(pod)
		require.Error(t, err)
		require.Empty(t, names)
	})
}

func TestRestoreDevicesFromClaim(t *testing.T) {
	tlog := hivetest.Logger(t)

	buildDriver := func(t *testing.T) *Driver {
		t.Helper()
		cs, _ := k8sClient.NewFakeClientset(tlog)
		driver := buildPrepDriver(t, cs)
		driver.deviceManagers = map[types.DeviceManagerType]types.DeviceManager{
			types.DeviceManagerTypeMock: &mockDeviceManager{},
		}
		return driver
	}

	t.Run("success restores allocation", func(t *testing.T) {
		driver := buildDriver(t)
		claim := buildClaimWithDeviceStatus(t, claimDeviceStatusParams{
			podUID:     prepTestPodUID,
			claimUID:   prepTestClaimUID,
			deviceName: prepTestDev0,
		})

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		err := driver.restoreDevicesFromClaim(claim, wtxn)
		wtxn.Commit()
		require.NoError(t, err)

		txn := driver.db.ReadTxn()
		var rows []*DRAAllocation
		for row := range AllocationsByClaimUID(driver.allocationTable, txn, prepTestClaimUID) {
			rows = append(rows, row)
		}
		require.Len(t, rows, 1)
		require.Equal(t, prepTestDev0, rows[0].DeviceName)
		require.Equal(t, "eth-pod", rows[0].Config.PodIfName)
		require.Equal(t, prepTestPodUID, rows[0].PodUID)
		require.Empty(t, rows[0].LogicalPool,
			"no pools are configured in this test, so the logical pool must not be devStatus.Pool (a DRA pool name, unrelated to the logical pool)")
	})

	t.Run("restored allocation resolves its logical pool from the device, not devStatus.Pool", func(t *testing.T) {
		driver := buildDriver(t)
		claim := buildClaimWithDeviceStatus(t, claimDeviceStatusParams{
			podUID:     prepTestPodUID,
			claimUID:   prepTestClaimUID,
			deviceName: prepTestDev0,
		})
		// devStatus.Pool is a DRA ResourceSlice pool name (unrelated to the
		// logical pool); it deliberately does not name either configured
		// logical pool, to prove restore never copies it in as LogicalPool.
		// the logical pool for this claim is empty so the restore should
		// return an empty logical pool.
		claim.Status.Devices[0].Pool = "kind-worker"

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		err := driver.restoreDevicesFromClaim(claim, wtxn)
		wtxn.Commit()
		require.NoError(t, err)

		txn := driver.db.ReadTxn()
		var rows []*DRAAllocation
		for row := range AllocationsByClaimUID(driver.allocationTable, txn, prepTestClaimUID) {
			rows = append(rows, row)
		}
		require.Len(t, rows, 1)
		require.Empty(t, rows[0].LogicalPool)
	})

	t.Run("restore logical pool in the claim", func(t *testing.T) {
		driver := buildDriver(t)
		const logicalPoolName = "pool-example"
		claim := buildClaimWithDeviceStatus(t, claimDeviceStatusParams{
			podUID:      prepTestPodUID,
			claimUID:    prepTestClaimUID,
			deviceName:  prepTestDev0,
			logicalPool: logicalPoolName,
		})

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		require.NoError(t, driver.restoreDevicesFromClaim(claim, wtxn))
		wtxn.Commit()

		txn := driver.db.ReadTxn()
		var rows []*DRAAllocation
		for row := range AllocationsByClaimUID(driver.allocationTable, txn, prepTestClaimUID) {
			rows = append(rows, row)
		}
		require.Len(t, rows, 1)
		require.Equal(t, logicalPoolName, rows[0].LogicalPool)
	})

	t.Run("restore static routes in the claim", func(t *testing.T) {
		driver := buildDriver(t)
		gateway := netip.MustParseAddr("10.20.0.1")
		routes := []types.StaticRoute{
			{Destination: netip.MustParsePrefix("10.40.0.0/16"), Gateway: &gateway},
			{Destination: netip.MustParsePrefix("fd00:30::/48")},
		}
		claim := buildClaimWithDeviceStatus(t, claimDeviceStatusParams{
			podUID:       prepTestPodUID,
			claimUID:     prepTestClaimUID,
			deviceName:   prepTestDev0,
			staticRoutes: routes,
		})

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		require.NoError(t, driver.restoreDevicesFromClaim(claim, wtxn))
		wtxn.Commit()

		rows := allocatedRowsForClaim(t, driver, prepTestClaimUID)
		require.Len(t, rows, 1)
		require.Equal(t, routes, rows[0].StaticRoutes)
	})

	t.Run("shared allocation restores its identity and capacity", func(t *testing.T) {
		driver := buildDriver(t)
		claim := buildClaimWithDeviceStatus(t, claimDeviceStatusParams{
			podUID:     prepTestPodUID,
			claimUID:   prepTestClaimUID,
			deviceName: prepTestDev0,
		})
		claim.Status.Devices[0].ShareID = ptr.To(string(prepTestShareID0))

		var serialized types.SerializedDevice
		require.NoError(t, json.Unmarshal(claim.Status.Devices[0].Data.Raw, &serialized))
		serialized.ConsumedCapacity = map[resourceapi.QualifiedName]apiresource.Quantity{
			prepTestCapacity: apiresource.MustParse("1"),
		}
		raw, err := json.Marshal(serialized)
		require.NoError(t, err)
		claim.Status.Devices[0].Data.Raw = raw

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		err = driver.restoreDevicesFromClaim(claim, wtxn)
		wtxn.Commit()
		require.NoError(t, err)

		rows := allocatedRowsForClaim(t, driver, prepTestClaimUID)
		require.Len(t, rows, 1)
		require.Equal(t, prepTestDev0, rows[0].DeviceName)
		require.Empty(t, rows[0].LogicalPool,
			"the DRA ResourceSlice pool in status must not be restored as the Cilium logical pool")
		require.Equal(t, prepTestShareID0, rows[0].ShareID)
		require.Equal(t, apiresource.MustParse("1"), rows[0].ConsumedCapacity[prepTestCapacity])
		require.NotNil(t, rows[0].PreparedDevice)
	})

	t.Run("wrong driver is skipped without error", func(t *testing.T) {
		driver := buildDriver(t)
		claim := buildClaimWithDeviceStatus(t, claimDeviceStatusParams{
			podUID:     prepTestPodUID,
			claimUID:   prepTestClaimUID,
			deviceName: prepTestDev0,
		})
		claim.Status.Devices[0].Driver = "other.driver.io"

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		err := driver.restoreDevicesFromClaim(claim, wtxn)
		wtxn.Commit()
		require.NoError(t, err)

		txn := driver.db.ReadTxn()
		var count int
		for range driver.allocationTable.All(txn) {
			count++
		}
		require.Zero(t, count)
	})

	t.Run("unknown device manager returns error", func(t *testing.T) {
		cs, _ := k8sClient.NewFakeClientset(tlog)
		driver := buildPrepDriver(t, cs)
		driver.deviceManagers = map[types.DeviceManagerType]types.DeviceManager{} // empty

		claim := buildClaimWithDeviceStatus(t, claimDeviceStatusParams{
			podUID:     prepTestPodUID,
			claimUID:   prepTestClaimUID,
			deviceName: prepTestDev0,
		})

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		err := driver.restoreDevicesFromClaim(claim, wtxn)
		wtxn.Commit()
		require.Error(t, err, "unknown device manager must return an error")

		txn := driver.db.ReadTxn()
		var count int
		for range driver.allocationTable.All(txn) {
			count++
		}
		require.Zero(t, count)
	})

	t.Run("allocated and reserved but no devices logs warning without error", func(t *testing.T) {
		driver := buildDriver(t)

		claim := &resourceapi.ResourceClaim{
			ObjectMeta: metav1.ObjectMeta{Name: "test-claim", Namespace: "default"},
			Status: resourceapi.ResourceClaimStatus{
				Allocation:  &resourceapi.AllocationResult{},
				ReservedFor: []resourceapi.ResourceClaimConsumerReference{{Resource: "pods", UID: "pod-uid"}},
				Devices:     nil,
			},
		}

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		err := driver.restoreDevicesFromClaim(claim, wtxn)
		wtxn.Commit()
		require.NoError(t, err)

		txn := driver.db.ReadTxn()
		var count int
		for range driver.allocationTable.All(txn) {
			count++
		}
		require.Zero(t, count)
	})

	t.Run("dummy device restored via real DummyManager", func(t *testing.T) {
		driver := buildDriverWithDummyManager(t, nil)

		dev := &dummy.DummyDevice{Name: "dummy0"}
		devData, err := dev.MarshalBinary()
		require.NoError(t, err)

		serialized, err := json.Marshal(types.SerializedDevice{
			Manager: types.DeviceManagerTypeDummy,
			Dev:     devData,
			Config:  types.DeviceConfig{PodIfName: "eth0"},
		})
		require.NoError(t, err)

		claim := &resourceapi.ResourceClaim{
			ObjectMeta: metav1.ObjectMeta{Name: "test-claim", Namespace: "default", UID: prepTestClaimUID},
			Status: resourceapi.ResourceClaimStatus{
				ReservedFor: []resourceapi.ResourceClaimConsumerReference{
					{Resource: "pods", UID: prepTestPodUID},
				},
				Devices: []resourceapi.AllocatedDeviceStatus{
					{
						Driver: networkDriverName,
						Pool:   "dummy-pool",
						Device: "dummy0",
						Data:   &runtime.RawExtension{Raw: serialized},
					},
				},
			},
		}

		wtxn := driver.db.WriteTxn(driver.allocationTable)
		require.NoError(t, driver.restoreDevicesFromClaim(claim, wtxn))
		wtxn.Commit()

		txn := driver.db.ReadTxn()
		var rows []*DRAAllocation
		for row := range AllocationsByClaimUID(driver.allocationTable, txn, prepTestClaimUID) {
			rows = append(rows, row)
		}
		require.Len(t, rows, 1)
		require.Equal(t, "dummy0", rows[0].DeviceName)
		require.Equal(t, "eth0", rows[0].Config.PodIfName)
		require.Equal(t, types.DeviceManagerTypeDummy, rows[0].Manager)
		require.Equal(t, prepTestPodUID, rows[0].PodUID)
	})
}

func TestGetNetworkNamespace(t *testing.T) {
	t.Run("reads namespace from NRI sandbox", func(t *testing.T) {
		d := buildNRIDriver(t)
		sb := podSandbox("pod-uid-1", "/run/netns/abc")

		ns := d.getNetworkNamespace(sb)
		require.Equal(t, "/run/netns/abc", ns)
	})

	t.Run("falls back to cache when sandbox has no namespaces", func(t *testing.T) {
		d := buildNRIDriver(t)
		d.podNetns["pod-uid-2-sandbox"] = "/run/netns/cached"
		sb := podSandbox("pod-uid-2", "")

		ns := d.getNetworkNamespace(sb)
		require.Equal(t, "/run/netns/cached", ns)
	})

	t.Run("empty when neither sandbox nor cache has namespace", func(t *testing.T) {
		d := buildNRIDriver(t)
		sb := podSandbox("pod-uid-3", "")

		ns := d.getNetworkNamespace(sb)
		require.Empty(t, ns)
	})
}

func TestRememberNetworkNamespace(t *testing.T) {
	t.Run("stores and returns namespace path", func(t *testing.T) {
		d := buildNRIDriver(t)
		sb := podSandbox("pod-uid-4", "/run/netns/xyz")

		returned := d.rememberNetworkNamespace(sb)
		require.Equal(t, "/run/netns/xyz", returned)
		require.Equal(t, "/run/netns/xyz", d.podNetns[sb.Id])
	})

	t.Run("host-network pod returns empty and is not cached", func(t *testing.T) {
		d := buildNRIDriver(t)
		sb := podSandbox("pod-uid-5", "")

		returned := d.rememberNetworkNamespace(sb)
		require.Empty(t, returned)
		require.NotContains(t, d.podNetns, sb.Id)
	})
}

func TestSynchronize(t *testing.T) {
	t.Run("caches all namespaces except host-network", func(t *testing.T) {
		d := buildNRIDriver(t)

		pods := []*api.PodSandbox{
			podSandbox("uid-a", "/run/netns/a"),
			podSandbox("uid-b", "/run/netns/b"),
			podSandbox("uid-c", ""), // host-network — must not be cached
		}

		updates, err := d.Synchronize(t.Context(), pods, nil)
		require.NoError(t, err)
		require.Nil(t, updates)

		require.Equal(t, "/run/netns/a", d.podNetns[pods[0].Id])
		require.Equal(t, "/run/netns/b", d.podNetns[pods[1].Id])
		require.NotContains(t, d.podNetns, pods[2].Id)
	})

	t.Run("empty input is a no-op", func(t *testing.T) {
		d := buildNRIDriver(t)
		updates, err := d.Synchronize(t.Context(), nil, nil)
		require.NoError(t, err)
		require.Nil(t, updates)
		require.Empty(t, d.podNetns)
	})
}

// ---------------------------------------------------------------------------
// DummyDevice-based extensions — real DummyManager wired into driver logic
// ---------------------------------------------------------------------------

// buildDriverWithDummyManager returns a *Driver whose deviceManagers map
// contains a real DummyManager with count=2. It has a statedb device table
// but no devices pre-seeded — call onDevices or Run to populate it.
// No netlink calls are made here — that only happens in Setup/Free.
func buildDriverWithDummyManager(t *testing.T, pools []v2alpha1.CiliumNetworkDriverDevicePoolConfig) *Driver {
	t.Helper()
	tlog := hivetest.Logger(t)
	cs, _ := k8sClient.NewFakeClientset(tlog)

	mgr, err := dummy.NewManager(tlog, &v2alpha1.DummyDeviceManagerConfig{Count: 2})
	require.NoError(t, err)

	d := buildPrepDriver(t, cs)
	d.setConfig(&v2alpha1.CiliumNetworkDriverNodeConfigSpec{Pools: pools})
	d.deviceManagers = map[types.DeviceManagerType]types.DeviceManager{
		types.DeviceManagerTypeDummy: mgr,
	}
	d.podNetns = make(map[string]string)
	return d
}

// dummyPoolConfig returns a single pool config whose filter accepts all dummy
// devices (empty DeviceManagers list means "any").
func dummyPoolConfig(name string) v2alpha1.CiliumNetworkDriverDevicePoolConfig {
	return v2alpha1.CiliumNetworkDriverDevicePoolConfig{
		PoolName: name,
		Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{
			DeviceManagers: []string{types.DeviceManagerTypeDummy.String()},
		},
	}
}

// ---------------------------------------------------------------------------
// Allocation table
// ---------------------------------------------------------------------------

func TestAllocationTable(t *testing.T) {
	pool := "pool-a"
	pools := []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
		{PoolName: pool, Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
	}

	t.Run("store records ownership and prepared device", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		advertised := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		prepared := &trackedDevice{name: "prepared0"}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{advertised}, func(statedb.WriteTxn) {})

		allocs := []allocation{{
			Device: prepared, DeviceName: "eth0", LogicalPool: pool,
			Config:  types.DeviceConfig{PodIfName: "dmy0"},
			Manager: types.DeviceManagerTypeMock,
		}}
		driver.storeAllocations(allocs, prepTestPodUID, prepTestClaimUID)

		rows := allocatedRowsForClaim(t, driver, prepTestClaimUID)
		require.Len(t, rows, 1)
		require.Equal(t, "eth0", rows[0].DeviceName)
		require.Same(t, prepared, rows[0].PreparedDevice)
		require.Equal(t, prepTestPodUID, rows[0].PodUID)
		require.Equal(t, "dmy0", rows[0].Config.PodIfName)
	})

	t.Run("delete removes allocation but retains inventory", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		allocs := []allocation{{Device: dev, DeviceName: "eth0", LogicalPool: pool}}
		driver.storeAllocations(allocs, prepTestPodUID, prepTestClaimUID)
		driver.deleteAllocations(allocs)

		requireNoAllocations(t, driver)
		txn := driver.db.ReadTxn()
		_, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
	})

	t.Run("store does not depend on current inventory", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		prepared := &matchingDevice{trackedDevice: trackedDevice{name: "prepared0"}}
		driver.storeAllocations([]allocation{{
			Device:      prepared,
			DeviceName:  "eth0",
			LogicalPool: pool,
			Manager:     types.DeviceManagerTypeMock,
		}}, prepTestPodUID, prepTestClaimUID)

		rows := allocatedRowsForClaim(t, driver, prepTestClaimUID)
		require.Len(t, rows, 1)
		require.Same(t, prepared, rows[0].PreparedDevice)
	})

	t.Run("store skips an incomplete allocation", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		require.NotPanics(t, func() {
			driver.storeAllocations([]allocation{{}}, prepTestPodUID, prepTestClaimUID)
		})
		requireNoAllocations(t, driver)
	})

	t.Run("store only records the named device", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		dev0 := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		dev1 := &matchingDevice{trackedDevice: trackedDevice{name: "eth1"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev0, dev1}, func(statedb.WriteTxn) {})

		driver.storeAllocations(
			[]allocation{{Device: dev0, DeviceName: "eth0", LogicalPool: pool}},
			prepTestPodUID,
			prepTestClaimUID,
		)
		rows := allocatedRowsForPod(t, driver, prepTestPodUID)
		require.Len(t, rows, 1)
		require.Equal(t, "eth0", rows[0].DeviceName)
	})
}

// ---------------------------------------------------------------------------
// Inventory updates are independent from allocations
// ---------------------------------------------------------------------------

func TestOnDevicesDoesNotModifyAllocations(t *testing.T) {
	const pool = "pool-a"
	pools := []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
		{PoolName: pool, Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
	}

	t.Run("initial discovery preserves restored allocation", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		prepared := &trackedDevice{name: "prepared0"}
		wtxn := driver.db.WriteTxn(driver.allocationTable)
		driver.allocationTable.Insert(wtxn, &DRAAllocation{
			DeviceName:     "eth0",
			LogicalPool:    pool,
			Manager:        types.DeviceManagerTypeMock,
			PreparedDevice: prepared,
			PodUID:         prepTestPodUID,
			ClaimUID:       prepTestClaimUID,
			Config:         types.DeviceConfig{PodIfName: "dmy0"},
		})
		wtxn.Commit()

		advertised := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{advertised}, func(statedb.WriteTxn) {})

		rows := allocatedRowsForClaim(t, driver, prepTestClaimUID)
		require.Len(t, rows, 1)
		require.Same(t, prepared, rows[0].PreparedDevice)
		require.Equal(t, "dmy0", rows[0].Config.PodIfName)

		txn := driver.db.ReadTxn()
		device, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.True(t, found)
		require.Same(t, advertised, device.Dev)
	})

	t.Run("inventory resync preserves allocation", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		advertised := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		prepared := &trackedDevice{name: "prepared0"}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{advertised}, func(statedb.WriteTxn) {})
		driver.storeAllocations(
			[]allocation{{Device: prepared, DeviceName: "eth0", LogicalPool: pool}},
			prepTestPodUID,
			prepTestClaimUID,
		)

		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{advertised}, func(statedb.WriteTxn) {})

		rows := allocatedRowsForClaim(t, driver, prepTestClaimUID)
		require.Len(t, rows, 1)
		require.Same(t, prepared, rows[0].PreparedDevice)
	})

	t.Run("inventory removal retains allocation for cleanup", func(t *testing.T) {
		driver := buildDriverForPool(t, pools)
		advertised := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{advertised}, func(statedb.WriteTxn) {})
		driver.storeAllocations(
			[]allocation{{Device: advertised, DeviceName: "eth0", LogicalPool: pool}},
			prepTestPodUID,
			prepTestClaimUID,
		)

		driver.onDevices(types.DeviceManagerTypeMock, nil, func(statedb.WriteTxn) {})

		txn := driver.db.ReadTxn()
		_, _, found := driver.deviceTable.Get(txn, deviceByName.Query("eth0"))
		require.False(t, found)
		require.Len(t, allocatedRowsForClaim(t, driver, prepTestClaimUID), 1)
	})
}

// ---------------------------------------------------------------------------
// buildPoolsFromTable — pool attribute injection
// ---------------------------------------------------------------------------

func TestBuildPoolsFromTablePoolAttr(t *testing.T) {
	t.Run("pool attribute is injected into published device attributes", func(t *testing.T) {
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		pools := driver.buildPoolsFromTable()
		devices := pools[nodetypes.GetName()].Slices[0].Devices
		require.Len(t, devices, 1)

		attr, ok := devices[0].Attributes[types.PoolNameLabel]
		require.True(t, ok, "pool attribute must be present in published device")
		require.NotNil(t, attr.StringValue)
		require.Equal(t, "pool-a", *attr.StringValue)

		mgrAttr, ok := devices[0].Attributes[types.DeviceManagerLabel]
		require.True(t, ok, "deviceManager attribute must be present in published device")
		require.NotNil(t, mgrAttr.StringValue)
		require.Equal(t, types.DeviceManagerTypeMock.String(), *mgrAttr.StringValue)
	})

	t.Run("pool attribute is not persisted — repeated publishes stay consistent", func(t *testing.T) {
		// DRADevice has no Attrs field: attributes are computed fresh from
		// Dev.GetAttrs() on every publish. Calling buildPoolsFromTable twice
		// must not leak the injected pool label back into the device's own
		// attribute set (which would happen if GetAttrs() returned a shared,
		// mutable map instead of a fresh one).
		driver := buildDriverForPool(t, []v2alpha1.CiliumNetworkDriverDevicePoolConfig{
			{PoolName: "pool-a", Filter: &v2alpha1.CiliumNetworkDriverDeviceFilter{}},
		})
		dev := &matchingDevice{trackedDevice: trackedDevice{name: "eth0"}, matches: true}
		driver.onDevices(types.DeviceManagerTypeMock, []types.Device{dev}, func(statedb.WriteTxn) {})

		first := nodePoolDevices(driver.buildPoolsFromTable())
		second := nodePoolDevices(driver.buildPoolsFromTable())

		require.Len(t, first, 1)
		require.Len(t, second, 1)
		require.Equal(t, first, second,
			"published attributes must be identical across independent publishes")
	})
}

// TestDeviceSlices verifies that a node's devices are published as a single
// slice while under the per-slice device cap, and get split into multiple
// slices (all still under the one node-named pool) once the cap is exceeded.
func TestDeviceSlices(t *testing.T) {
	makeDevices := func(n int) []resourceapi.Device {
		devices := make([]resourceapi.Device, n)
		for i := range devices {
			devices[i] = resourceapi.Device{Name: fmt.Sprintf("dummy%03d", i)}
		}
		return devices
	}

	testCases := []struct {
		name       string
		numDevices int
		numSlices  int
	}{
		{
			name:       "under the cap",
			numDevices: maxDevicesPerResourceSlice,
			numSlices:  1,
		},
		{
			name:       "one over the cap",
			numDevices: maxDevicesPerResourceSlice + 1,
			numSlices:  2,
		},
		{
			name:       "exactly N caps' worth",
			numDevices: maxDevicesPerResourceSlice * 3,
			numSlices:  3,
		},
		{
			name:       "zero devices",
			numDevices: 0,
			numSlices:  1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			slices := deviceSlices(makeDevices(tc.numDevices))
			require.Len(t, slices, tc.numSlices)
		})
	}
}

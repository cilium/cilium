// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eswitch

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/networkdriver/types"
)

// ----------------------------------------------------------------------------
// device.go: Recover
// ----------------------------------------------------------------------------

// Recover re-applies the allocation, so it must program the representor PVID
// exactly like Setup does.
func TestEswitchDeviceRecover(t *testing.T) {
	dev, nlops, rep := newEswitchDevice(t)

	_, err := dev.Recover(types.DeviceAllocation{Config: types.DeviceConfig{Vlan: 100}})
	require.NoError(t, err)

	present, err := portHasVlan(nlops, rep, 100)
	require.NoError(t, err)
	require.True(t, present, "Recover programmed the representor VLAN")
}

// ----------------------------------------------------------------------------
// device.go: FindLink
// ----------------------------------------------------------------------------

// FindLink resolves the VF netdev by the VF's PCI address. It must return the VF
// (which parents to the VF address) and never the representor (which parents to
// the PF address).
func TestEswitchDeviceFindLink(t *testing.T) {
	dev, _, rep := newEswitchDevice(t)

	link, err := dev.FindLink()
	require.NoError(t, err)
	require.Equal(t, dev.Addr, link.Attrs().ParentDev, "VF resolved by its own PCI address")
	require.NotEqual(t, rep.Attrs().Index, link.Attrs().Index, "representor not returned")
}

// ----------------------------------------------------------------------------
// device.go: MarshalBinary / UnmarshalBinary round-trip
// ----------------------------------------------------------------------------

// The binary round-trip is the serialization contract RestoreDevice depends on:
// every exported field must survive, and the unexported netlink handle must not
// be carried across (the manager re-injects it).
func TestEswitchDeviceMarshalRoundTrip(t *testing.T) {
	dev, _, _ := newEswitchDevice(t)

	data, err := dev.MarshalBinary()
	require.NoError(t, err)

	var got EswitchDevice
	require.NoError(t, got.UnmarshalBinary(data))

	require.Equal(t, dev.Addr, got.Addr)
	require.Equal(t, dev.PFName, got.PFName)
	require.Equal(t, dev.VFID, got.VFID)
	require.Equal(t, dev.Manager, got.Manager)
	require.Equal(t, dev.BridgeName, got.BridgeName)
	require.Equal(t, dev.PFAddr, got.PFAddr)
	require.Nil(t, got.nl, "netlink handle is not serialized")
}

// ----------------------------------------------------------------------------
// eswitch.go: RestoreDevice (device reconstruction + netlink re-injection)
// ----------------------------------------------------------------------------

func TestRestoreDevice(t *testing.T) {
	dev, nlops, _ := newEswitchDevice(t)

	data, err := dev.MarshalBinary()
	require.NoError(t, err)

	mgr := &EswitchManager{nl: nlops}
	restored, err := mgr.RestoreDevice(data)
	require.NoError(t, err)

	ed, ok := restored.(*EswitchDevice)
	require.True(t, ok)
	require.Equal(t, dev.Addr, ed.Addr)
	require.Equal(t, dev.BridgeName, ed.BridgeName)
	require.Equal(t, dev.PFAddr, ed.PFAddr)
	require.NotNil(t, ed.nl, "manager re-injected the netlink handle")
}

func TestRestoreDeviceRejectsGarbage(t *testing.T) {
	mgr := &EswitchManager{nl: newFakeNetlink()}
	_, err := mgr.RestoreDevice([]byte("not json"))
	require.Error(t, err)
}

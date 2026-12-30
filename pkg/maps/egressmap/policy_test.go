// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package egressmap

import (
	"context"
	"net/netip"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/hive"
	mapregistry "github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/testutils"
)

func newTestRegistry(tb testing.TB, cfg PolicyConfig) *mapregistry.MapRegistry {
	var reg *mapregistry.MapRegistry
	h := hive.New(
		mapregistry.Cell,
		cell.Invoke(func(r *mapregistry.MapRegistry) error {
			reg = r
			return configurePolicyMaps(r, cfg)
		}),
	)

	logger := hivetest.Logger(tb)
	require.NoError(tb, h.Start(logger, context.TODO()))
	tb.Cleanup(func() { require.NoError(tb, h.Stop(logger, context.TODO())) })

	return reg
}

func TestEgressPolicyVal(t *testing.T) {
	t.Run("layout", func(t *testing.T) {
		assert.Equal(t, uintptr(28), unsafe.Sizeof(EgressPolicyVal4V2{}))
		assert.Equal(t, uintptr(0), unsafe.Offsetof(EgressPolicyVal4V2{}.EgressIP))
		assert.Equal(t, uintptr(4), unsafe.Offsetof(EgressPolicyVal4V2{}.GatewayIP))
		assert.Equal(t, uintptr(20), unsafe.Offsetof(EgressPolicyVal4V2{}.EgressIfindex))
		assert.Equal(t, uintptr(24), unsafe.Offsetof(EgressPolicyVal4V2{}.Flags))

		assert.Equal(t, uintptr(40), unsafe.Sizeof(EgressPolicyVal6{}))
		assert.Equal(t, uintptr(0), unsafe.Offsetof(EgressPolicyVal6{}.EgressIP))
		assert.Equal(t, uintptr(16), unsafe.Offsetof(EgressPolicyVal6{}.GatewayIP))
		assert.Equal(t, uintptr(32), unsafe.Offsetof(EgressPolicyVal6{}.EgressIfindex))
		assert.Equal(t, uintptr(36), unsafe.Offsetof(EgressPolicyVal6{}.Flags))
	})

	egressIP4 := netip.MustParseAddr("192.168.1.1")
	egressIP6 := netip.MustParseAddr("2001:db8::1")

	tests := []struct {
		name      string
		gatewayIP netip.Addr
		wantIP    netip.Addr
		wantFlags EgressPolicyFlags
	}{
		{
			name:      "IPv4 gateway",
			gatewayIP: netip.MustParseAddr("10.0.0.1"),
			wantIP:    netip.MustParseAddr("10.0.0.1"),
			wantFlags: 0,
		},
		{
			name:      "IPv4-mapped IPv6 gateway",
			gatewayIP: netip.MustParseAddr("::ffff:10.0.0.1"),
			wantIP:    netip.MustParseAddr("10.0.0.1"),
			wantFlags: 0,
		},
		{
			name:      "IPv6 gateway",
			gatewayIP: netip.MustParseAddr("fd00::1"),
			wantIP:    netip.MustParseAddr("fd00::1"),
			wantFlags: FlagIPv6Gateway,
		},
		{
			name:      "IPv4 sentinel zero",
			gatewayIP: netip.IPv4Unspecified(),
			wantIP:    netip.IPv4Unspecified(),
			wantFlags: 0,
		},
		{
			name:      "IPv6 with zero leading bytes",
			gatewayIP: netip.MustParseAddr("::1"),
			wantIP:    netip.MustParseAddr("::1"),
			wantFlags: FlagIPv6Gateway,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v4 := NewEgressPolicyVal4V2(egressIP4, tt.gatewayIP, 7)
			assert.Equal(t, tt.wantFlags, v4.Flags)
			assert.Equal(t, tt.wantIP, v4.GetGatewayAddr())
			assert.True(t, v4.Match(egressIP4, tt.wantIP, 7))
			if tt.wantFlags == 0 {
				assert.Equal(t, [12]byte{}, [12]byte(v4.GatewayIP[4:]))
			}

			v6 := NewEgressPolicyVal6(egressIP6, tt.gatewayIP, 7)
			assert.Equal(t, tt.wantFlags, v6.Flags)
			assert.Equal(t, tt.wantIP, v6.GetGatewayAddr())
			assert.True(t, v6.Match(egressIP6, tt.wantIP, 7))
			if tt.wantFlags == 0 {
				assert.Equal(t, [12]byte{}, [12]byte(v6.GatewayIP[4:]))
			}
		})
	}
}

func TestPrivilegedPolicyMap(t *testing.T) {
	testutils.PrivilegedTest(t)

	logger := hivetest.Logger(t)
	bpf.CheckOrMountFS(logger, "")
	assert.NoError(t, rlimit.RemoveMemlock())

	t.Run("IPv4 policies", func(t *testing.T) {
		egressPolicyMap := createPolicyMap4V2(hivetest.Lifecycle(t),
			newTestRegistry(t, DefaultPolicyConfig), nil, ebpf.PinNone)

		sourceIP1 := netip.MustParseAddr("1.1.1.1")
		sourceIP2 := netip.MustParseAddr("1.1.1.2")

		destCIDR1 := netip.MustParsePrefix("2.2.1.0/24")
		destCIDR2 := netip.MustParsePrefix("2.2.2.0/24")

		egressIP1 := netip.MustParseAddr("3.3.3.1")
		egressIP2 := netip.MustParseAddr("3.3.3.2")

		gatewayIP1 := netip.MustParseAddr("3.3.3.1")
		gatewayIP2 := netip.MustParseAddr("fd00::1")

		ifIndex1 := uint32(1)
		ifIndex2 := uint32(2)

		err := egressPolicyMap.Update(sourceIP1, destCIDR1, egressIP1, gatewayIP1, ifIndex1)
		assert.NoError(t, err)

		err = egressPolicyMap.Update(sourceIP2, destCIDR2, egressIP2, gatewayIP2, ifIndex2)
		assert.NoError(t, err)

		val, err := egressPolicyMap.Lookup(sourceIP1, destCIDR1)
		assert.NoError(t, err)

		assert.Equal(t, val.EgressIP.Addr(), egressIP1)
		assert.Equal(t, val.GetGatewayAddr(), gatewayIP1)
		assert.Equal(t, val.EgressIfindex, ifIndex1)

		val, err = egressPolicyMap.Lookup(sourceIP2, destCIDR2)
		assert.NoError(t, err)

		assert.Equal(t, val.EgressIP.Addr(), egressIP2)
		assert.Equal(t, val.GetGatewayAddr(), gatewayIP2)
		assert.Equal(t, val.EgressIfindex, ifIndex2)

		err = egressPolicyMap.Delete(sourceIP2, destCIDR2)
		assert.NoError(t, err)

		val, err = egressPolicyMap.Lookup(sourceIP1, destCIDR1)
		assert.NoError(t, err)

		assert.Equal(t, val.EgressIP.Addr(), egressIP1)
		assert.Equal(t, val.GetGatewayAddr(), gatewayIP1)
		assert.Equal(t, val.EgressIfindex, ifIndex1)

		_, err = egressPolicyMap.Lookup(sourceIP2, destCIDR2)
		assert.ErrorIs(t, err, ebpf.ErrKeyNotExist)
	})

	t.Run("IPv6 policies", func(t *testing.T) {
		egressPolicyMap := createPolicyMap6(hivetest.Lifecycle(t),
			newTestRegistry(t, DefaultPolicyConfig), nil, ebpf.PinNone)

		sourceIP1 := netip.MustParseAddr("2001:db8:1::1")
		sourceIP2 := netip.MustParseAddr("2001:db8:1::2")

		destCIDR1 := netip.MustParsePrefix("2001:db8:2::/64")
		destCIDR2 := netip.MustParsePrefix("2001:db8:3::/64")

		egressIP1 := netip.MustParseAddr("2001:db8:4::1")
		egressIP2 := netip.MustParseAddr("2001:db8:4::2")

		gatewayIP1 := netip.MustParseAddr("3.3.3.1")
		gatewayIP2 := netip.MustParseAddr("fd00::2")

		ifIndex1 := uint32(1)
		ifIndex2 := uint32(2)

		err := egressPolicyMap.Update(sourceIP1, destCIDR1, egressIP1, gatewayIP1, ifIndex1)
		assert.NoError(t, err)

		err = egressPolicyMap.Update(sourceIP2, destCIDR2, egressIP2, gatewayIP2, ifIndex2)
		assert.NoError(t, err)

		val, err := egressPolicyMap.Lookup(sourceIP1, destCIDR1)
		assert.NoError(t, err)

		assert.Equal(t, val.EgressIP.Addr(), egressIP1)
		assert.Equal(t, val.GetGatewayAddr(), gatewayIP1)
		assert.Equal(t, val.EgressIfindex, ifIndex1)

		val, err = egressPolicyMap.Lookup(sourceIP2, destCIDR2)
		assert.NoError(t, err)

		assert.Equal(t, val.EgressIP.Addr(), egressIP2)
		assert.Equal(t, val.GetGatewayAddr(), gatewayIP2)
		assert.Equal(t, val.EgressIfindex, ifIndex2)

		err = egressPolicyMap.Delete(sourceIP2, destCIDR2)
		assert.NoError(t, err)

		val, err = egressPolicyMap.Lookup(sourceIP1, destCIDR1)
		assert.NoError(t, err)

		assert.Equal(t, val.EgressIP.Addr(), egressIP1)
		assert.Equal(t, val.GetGatewayAddr(), gatewayIP1)
		assert.Equal(t, val.EgressIfindex, ifIndex1)

		_, err = egressPolicyMap.Lookup(sourceIP2, destCIDR2)
		assert.ErrorIs(t, err, ebpf.ErrKeyNotExist)
	})
}

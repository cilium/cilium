// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/datapath/types"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
)

func TestVLANFilterConfig(t *testing.T) {
	tests := []struct {
		name     string
		filter   VLANFilter
		ifindex  int
		expected types.VLANFilterConfig
	}{
		{
			name: "entries for current interface",
			filter: VLANFilter{Entries: []VLANFilterEntry{
				{IfIndex: 10, VLAN: 100},
				{IfIndex: 20, VLAN: 200},
				{IfIndex: 10, VLAN: 300},
			}},
			ifindex: 10,
			expected: types.VLANFilterConfig{
				VLANIds: [5]uint16{100, 300},
			},
		},
		{
			name:     "allow all",
			filter:   VLANFilter{AllowAll: true},
			expected: types.VLANFilterConfig{AllowAll: true},
		},
		{
			name:     "empty filter",
			expected: types.VLANFilterConfig{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, vlanFilterConfig(tt.filter, tt.ifindex))
		})
	}
}

func TestNetdevStrictEgressEncryptionConfig(t *testing.T) {
	oldEnabled := option.Config.EnableEncryptionStrictModeEgress
	oldCIDR := option.Config.EncryptionStrictEgressCIDR
	oldAllowRemoteNodeIdentities := option.Config.EncryptionStrictEgressAllowRemoteNodeIdentities
	t.Cleanup(func() {
		option.Config.EnableEncryptionStrictModeEgress = oldEnabled
		option.Config.EncryptionStrictEgressCIDR = oldCIDR
		option.Config.EncryptionStrictEgressAllowRemoteNodeIdentities = oldAllowRemoteNodeIdentities
	})

	option.Config.EncryptionStrictEgressCIDR = netip.MustParsePrefix("192.0.2.0/24")

	ep := testutils.NewTestEndpoint(t)
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 1}}

	for _, tt := range []struct {
		name                      string
		enabled                   bool
		allowRemoteNodeIdentities bool
		nodeIPv4                  string
		wantAllowRemoteNodes      bool
	}{
		{
			name:                      "disabled",
			allowRemoteNodeIdentities: true,
			nodeIPv4:                  "192.0.2.1",
		},
		{
			name:                      "local node inside strict CIDR",
			enabled:                   true,
			allowRemoteNodeIdentities: true,
			nodeIPv4:                  "192.0.2.1",
			wantAllowRemoteNodes:      true,
		},
		{
			name:                      "local node outside strict CIDR",
			enabled:                   true,
			allowRemoteNodeIdentities: true,
			nodeIPv4:                  "198.51.100.1",
			wantAllowRemoteNodes:      true,
		},
		{
			name:     "remote node identities disabled",
			enabled:  true,
			nodeIPv4: "198.51.100.1",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			option.Config.EnableEncryptionStrictModeEgress = tt.enabled
			option.Config.EncryptionStrictEgressAllowRemoteNodeIdentities = tt.allowRemoteNodeIdentities
			lnc := &Config{NodeIPv4: netip.MustParseAddr(tt.nodeIPv4)}

			cfg, ok := Netdev(&ep, lnc, link, netip.Addr{}, netip.Addr{}).(*BPFHost)
			require.True(t, ok)
			assert.Equal(t, tt.enabled, cfg.StrictEgressEncryption.Enabled)
			assert.Equal(t, tt.wantAllowRemoteNodes, cfg.StrictEgressEncryption.AllowRemoteNodes)

			if !tt.enabled {
				assert.Equal(t, uint8(0), cfg.StrictEgressEncryption.IPv4NetSize)
				return
			}

			assert.Equal(t, [4]byte{192, 0, 2, 0}, cfg.StrictEgressEncryption.IPv4Net.Addr)
			assert.Equal(t, netip.MustParseAddr(tt.nodeIPv4).As4(), cfg.StrictEgressEncryption.IPv4EncryptIface.Addr)
			assert.Equal(t, uint8(24), cfg.StrictEgressEncryption.IPv4NetSize)
		})
	}
}

func TestNetdevStrictEgressEncryptionCIDRHostBits(t *testing.T) {
	oldEnabled := option.Config.EnableEncryptionStrictModeEgress
	oldCIDR := option.Config.EncryptionStrictEgressCIDR
	t.Cleanup(func() {
		option.Config.EnableEncryptionStrictModeEgress = oldEnabled
		option.Config.EncryptionStrictEgressCIDR = oldCIDR
	})

	option.Config.EnableEncryptionStrictModeEgress = true
	option.Config.EncryptionStrictEgressCIDR = netip.MustParsePrefix("192.0.2.77/24")

	ep := testutils.NewTestEndpoint(t)
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 1}}
	lnc := &Config{NodeIPv4: netip.MustParseAddr("198.51.100.1")}

	cfg, ok := Netdev(&ep, lnc, link, netip.Addr{}, netip.Addr{}).(*BPFHost)
	require.True(t, ok)
	assert.Equal(t, [4]byte{192, 0, 2, 0}, cfg.StrictEgressEncryption.IPv4Net.Addr)
}

func TestIPBypassConfig(t *testing.T) {
	ep := testutils.NewTestEndpoint(t)
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        1,
		HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
	}}
	lnc := &Config{EnableIPBypass: true}

	netdev, ok := Netdev(&ep, lnc, link, netip.Addr{}, netip.Addr{}).(*BPFHost)
	require.True(t, ok)
	assert.True(t, netdev.EnableIPBypass)

	host, ok := CiliumHost(&ep, lnc).(*BPFHost)
	require.True(t, ok)
	assert.False(t, host.EnableIPBypass)

	cnet, ok := CiliumNet(&ep, lnc, link).(*BPFHost)
	require.True(t, ok)
	assert.False(t, cnet.EnableIPBypass)
}

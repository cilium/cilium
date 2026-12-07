// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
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
	oldAllowRemoteNodeIdentities := option.Config.EncryptionStrictEgressAllowRemoteNodeIdentities
	t.Cleanup(func() {
		option.Config.EnableEncryptionStrictModeEgress = oldEnabled
		option.Config.EncryptionStrictEgressAllowRemoteNodeIdentities = oldAllowRemoteNodeIdentities
	})

	ep := testutils.NewTestEndpoint(t)
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 1}}
	nodeIPv4 := "10.0.0.1"
	nodeIPv6 := "fd00::1"

	for _, tt := range []struct {
		name                      string
		enabled                   bool
		allowRemoteNodeIdentities bool
		wantAllowRemoteNodes      bool
	}{
		{
			name:                      "disabled",
			allowRemoteNodeIdentities: true,
		},
		{
			name:                      "remote node identities enabled",
			enabled:                   true,
			allowRemoteNodeIdentities: true,
			wantAllowRemoteNodes:      true,
		},
		{
			name:    "remote node identities disabled",
			enabled: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			option.Config.EnableEncryptionStrictModeEgress = tt.enabled
			option.Config.EncryptionStrictEgressAllowRemoteNodeIdentities = tt.allowRemoteNodeIdentities
			lnc := &Config{NodeIPv4: netip.MustParseAddr(nodeIPv4), NodeIPv6: netip.MustParseAddr(nodeIPv6)}

			cfg, ok := Netdev(&ep, lnc, link, netip.Addr{}, netip.Addr{}).(*BPFHost)
			require.True(t, ok)
			assert.Equal(t, tt.enabled, cfg.StrictEgressEncryption.Enabled)
			assert.Equal(t, tt.wantAllowRemoteNodes, cfg.StrictEgressEncryption.AllowRemoteNodes)

			if tt.enabled {
				assert.Equal(t, netip.MustParseAddr(nodeIPv4).As4(), cfg.StrictEgressEncryption.IPv4EncryptIface.Addr)
				assert.Equal(t, netip.MustParseAddr(nodeIPv6).As16(), cfg.StrictEgressEncryption.IPv6EncryptIface.Addr)
			}
		})
	}
}

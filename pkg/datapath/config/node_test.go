// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/option"
)

// TestNodeConfigIPMasqAgentIPv4 verifies that the enable_ip_masq_agent_ipv4
// node config variable is only set when BPF masquerading, IPv4 masquerading
// and the ip-masq-agent are all enabled, matching the semantics of the
// previous ENABLE_IP_MASQ_AGENT_IPV4 compile-time define.
func TestNodeConfigIPMasqAgentIPv4(t *testing.T) {
	oldBPFMasq := option.Config.EnableBPFMasquerade
	oldIPv4Masq := option.Config.EnableIPv4Masquerade
	oldIPMasqAgent := option.Config.EnableIPMasqAgent
	t.Cleanup(func() {
		option.Config.EnableBPFMasquerade = oldBPFMasq
		option.Config.EnableIPv4Masquerade = oldIPv4Masq
		option.Config.EnableIPMasqAgent = oldIPMasqAgent
	})

	tests := []struct {
		name        string
		bpfMasq     bool
		ipv4Masq    bool
		ipMasqAgent bool
		expected    bool
	}{
		{"all enabled", true, true, true, true},
		{"BPF masquerade disabled", false, true, true, false},
		{"IPv4 masquerade disabled", true, false, true, false},
		{"ip-masq-agent disabled", true, true, false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			option.Config.EnableBPFMasquerade = tt.bpfMasq
			option.Config.EnableIPv4Masquerade = tt.ipv4Masq
			option.Config.EnableIPMasqAgent = tt.ipMasqAgent

			node := NodeConfig(&Config{})
			assert.Equal(t, tt.expected, node.EnableIPMasqAgentIPv4)
		})
	}
}

func TestNodeConfigNAT46X64Prefix(t *testing.T) {
	oldEnabled := option.Config.EnableNat46X64Gateway
	t.Cleanup(func() {
		option.Config.EnableNat46X64Gateway = oldEnabled
	})

	option.Config.EnableNat46X64Gateway = false
	assert.Equal(t, [4]byte{}, NodeConfig(&Config{}).NAT46X64Prefix.Addr)

	option.Config.EnableNat46X64Gateway = true
	assert.Equal(t, [4]byte{0x00, 0x64, 0xff, 0x9b}, NodeConfig(&Config{}).NAT46X64Prefix.Addr)
}

// TestNodeConfigDirectRoutingNodeIP verifies that the Kubernetes node IP is
// used as the direct routing address when it is on the direct routing device,
// even if another address on the device (e.g. a floating VIP) sorts first.
func TestNodeConfigDirectRoutingNodeIP(t *testing.T) {
	oldIPv4, oldIPv6 := option.Config.EnableIPv4, option.Config.EnableIPv6
	t.Cleanup(func() {
		option.Config.EnableIPv4 = oldIPv4
		option.Config.EnableIPv6 = oldIPv6
	})
	option.Config.EnableIPv4 = true
	option.Config.EnableIPv6 = true

	addr := func(s string, scope tables.RouteScope) tables.DeviceAddress {
		return tables.DeviceAddress{Addr: netip.MustParseAddr(s), Scope: scope}
	}

	tests := []struct {
		name   string
		addrs  []tables.DeviceAddress
		nodeV4 string
		nodeV6 string
		wantV4 string
		wantV6 string
	}{
		{
			name: "ipv4 VIP sorts before node IP",
			addrs: []tables.DeviceAddress{
				addr("10.10.0.10", tables.RT_SCOPE_UNIVERSE),
				addr("10.10.0.11", tables.RT_SCOPE_UNIVERSE),
			},
			nodeV4: "10.10.0.11",
			wantV4: "10.10.0.11",
		},
		{
			name: "ipv4 node IP not on the device",
			addrs: []tables.DeviceAddress{
				addr("10.10.0.10", tables.RT_SCOPE_UNIVERSE),
				addr("10.10.0.12", tables.RT_SCOPE_UNIVERSE),
			},
			nodeV4: "10.10.0.11",
			wantV4: "10.10.0.10",
		},
		{
			name: "no node IP",
			addrs: []tables.DeviceAddress{
				addr("10.10.0.10", tables.RT_SCOPE_UNIVERSE),
				addr("10.10.0.11", tables.RT_SCOPE_UNIVERSE),
			},
			wantV4: "10.10.0.10",
		},
		{
			name: "node IP on lo wins over 127.0.0.1",
			addrs: []tables.DeviceAddress{
				addr("127.0.0.1", tables.RT_SCOPE_HOST),
				addr("10.0.0.5", tables.RT_SCOPE_UNIVERSE),
			},
			nodeV4: "10.0.0.5",
			wantV4: "10.0.0.5",
		},
		{
			name: "ipv6 VIP listed before node IP",
			addrs: []tables.DeviceAddress{
				addr("fd00::10", tables.RT_SCOPE_UNIVERSE),
				addr("fd00::11", tables.RT_SCOPE_UNIVERSE),
			},
			nodeV6: "fd00::11",
			wantV6: "fd00::11",
		},
		{
			name: "ipv6 node IP not on the device",
			addrs: []tables.DeviceAddress{
				addr("fd00::10", tables.RT_SCOPE_UNIVERSE),
				addr("fd00::12", tables.RT_SCOPE_UNIVERSE),
			},
			nodeV6: "fd00::11",
			wantV6: "fd00::10",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lnc := &Config{
				DirectRoutingDevice: &tables.Device{Index: 2, Addrs: tt.addrs},
			}
			if tt.nodeV4 != "" {
				lnc.NodeIPv4 = netip.MustParseAddr(tt.nodeV4)
			}
			if tt.nodeV6 != "" {
				lnc.NodeIPv6 = netip.MustParseAddr(tt.nodeV6)
			}

			node := NodeConfig(lnc)
			if tt.wantV4 != "" {
				assert.Equal(t, netip.MustParseAddr(tt.wantV4).As4(), node.IPv4DirectRouting.Addr)
			}
			if tt.wantV6 != "" {
				assert.Equal(t, netip.MustParseAddr(tt.wantV6).As16(), node.IPv6DirectRouting.Addr)
			}
		})
	}
}

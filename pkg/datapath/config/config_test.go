// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
	wgtypes "github.com/cilium/cilium/pkg/wireguard/types"
)

// savedOptionConfig holds option.Config values saved by overrideOptionConfig.
var savedOptionConfig struct {
	allowICMPFragNeeded         bool
	enableICMPRules             bool
	enableIPv4FragmentsTracking bool
	enableIPv6FragmentsTracking bool
	enableVTEP                  bool
	vtepCidrMask                netip.Addr
	routingMode                 string
	enableL2Announcements       bool
	l2AnnouncerLeaseDuration    time.Duration
	serviceNoBackendResponse    string
	nodePortNat46X64            bool
	enableNat46X64Gateway       bool
	enableExtendedIPProtocols   bool
	enableBPFMasquerade         bool
	enableIPv4Masquerade        bool
	enableIPv6Masquerade        bool
	enableRemoteNodeMasquerade  bool
	enableHealthDatapath        bool
}

// overrideOptionConfig saves all option.Config fields touched by the config
// tests, registers a t.Cleanup to restore them, then sets every field to a
// non-default value so each test exercises the full override path.
func overrideOptionConfig(t *testing.T) {
	t.Helper()
	savedOptionConfig.allowICMPFragNeeded = option.Config.AllowICMPFragNeeded
	savedOptionConfig.enableICMPRules = option.Config.EnableICMPRules
	savedOptionConfig.enableIPv4FragmentsTracking = option.Config.EnableIPv4FragmentsTracking
	savedOptionConfig.enableIPv6FragmentsTracking = option.Config.EnableIPv6FragmentsTracking
	savedOptionConfig.enableVTEP = option.Config.EnableVTEP
	savedOptionConfig.vtepCidrMask = option.Config.VtepCidrMask
	savedOptionConfig.routingMode = option.Config.RoutingMode
	savedOptionConfig.enableL2Announcements = option.Config.EnableL2Announcements
	savedOptionConfig.l2AnnouncerLeaseDuration = option.Config.L2AnnouncerLeaseDuration
	savedOptionConfig.serviceNoBackendResponse = option.Config.ServiceNoBackendResponse
	savedOptionConfig.nodePortNat46X64 = option.Config.NodePortNat46X64
	savedOptionConfig.enableNat46X64Gateway = option.Config.EnableNat46X64Gateway
	savedOptionConfig.enableExtendedIPProtocols = option.Config.EnableExtendedIPProtocols
	savedOptionConfig.enableBPFMasquerade = option.Config.EnableBPFMasquerade
	savedOptionConfig.enableIPv4Masquerade = option.Config.EnableIPv4Masquerade
	savedOptionConfig.enableIPv6Masquerade = option.Config.EnableIPv6Masquerade
	savedOptionConfig.enableRemoteNodeMasquerade = option.Config.EnableRemoteNodeMasquerade
	savedOptionConfig.enableHealthDatapath = option.Config.UnsafeDaemonConfigOption.EnableHealthDatapath

	t.Cleanup(func() {
		option.Config.AllowICMPFragNeeded = savedOptionConfig.allowICMPFragNeeded
		option.Config.EnableICMPRules = savedOptionConfig.enableICMPRules
		option.Config.EnableIPv4FragmentsTracking = savedOptionConfig.enableIPv4FragmentsTracking
		option.Config.EnableIPv6FragmentsTracking = savedOptionConfig.enableIPv6FragmentsTracking
		option.Config.EnableVTEP = savedOptionConfig.enableVTEP
		option.Config.VtepCidrMask = savedOptionConfig.vtepCidrMask
		option.Config.RoutingMode = savedOptionConfig.routingMode
		option.Config.EnableL2Announcements = savedOptionConfig.enableL2Announcements
		option.Config.L2AnnouncerLeaseDuration = savedOptionConfig.l2AnnouncerLeaseDuration
		option.Config.ServiceNoBackendResponse = savedOptionConfig.serviceNoBackendResponse
		option.Config.NodePortNat46X64 = savedOptionConfig.nodePortNat46X64
		option.Config.EnableNat46X64Gateway = savedOptionConfig.enableNat46X64Gateway
		option.Config.EnableExtendedIPProtocols = savedOptionConfig.enableExtendedIPProtocols
		option.Config.EnableBPFMasquerade = savedOptionConfig.enableBPFMasquerade
		option.Config.EnableIPv4Masquerade = savedOptionConfig.enableIPv4Masquerade
		option.Config.EnableIPv6Masquerade = savedOptionConfig.enableIPv6Masquerade
		option.Config.EnableRemoteNodeMasquerade = savedOptionConfig.enableRemoteNodeMasquerade
		option.Config.UnsafeDaemonConfigOption.EnableHealthDatapath = savedOptionConfig.enableHealthDatapath
	})

	option.Config.AllowICMPFragNeeded = true
	option.Config.EnableICMPRules = true
	option.Config.EnableIPv4FragmentsTracking = true
	option.Config.EnableIPv6FragmentsTracking = true
	option.Config.EnableVTEP = true
	option.Config.VtepCidrMask = netip.MustParseAddr("255.255.255.0")
	option.Config.RoutingMode = option.RoutingModeHybrid
	option.Config.EnableL2Announcements = true
	option.Config.L2AnnouncerLeaseDuration = time.Second
	option.Config.ServiceNoBackendResponse = option.ServiceNoBackendResponseReject
	option.Config.NodePortNat46X64 = true
	option.Config.EnableNat46X64Gateway = true
	option.Config.EnableExtendedIPProtocols = true
	option.Config.EnableBPFMasquerade = true
	option.Config.EnableIPv4Masquerade = true
	option.Config.EnableIPv6Masquerade = true
	option.Config.EnableRemoteNodeMasquerade = true
	option.Config.UnsafeDaemonConfigOption.EnableHealthDatapath = true
}

func TestCiliumHostConfig(t *testing.T) {
	overrideOptionConfig(t)

	lnc := &Config{
		DeviceMTU:              9000,
		HostEndpointID:         4242,
		DatapathIsNetkit:       true,
		EnableNodeEncryption:   true,
		EphemeralMin:           1024,
		SNATCollisionRetries:   5,
		EnablePolicyAccounting: true,
		TunnelProtocol:         2,
		TunnelPort:             8472,
		EnableWireguard:        true,
		WireguardIfIndex:       7,
		KPRConfig:              kpr.KPRConfig{KubeProxyReplacement: true},
	}

	ep := testutils.NewTestEndpoint(t)
	hc := CiliumHost(&ep, lnc).(*BPFHost)

	assert.Equal(t, uint16(9000), hc.DeviceMTU)
	assert.Equal(t, uint16(4242), hc.HostEPID)
	assert.True(t, hc.EnableExtendedIPProtocols)
	assert.True(t, hc.EnableNetkit)
	assert.True(t, hc.EnableNodeEncryption)
	assert.Equal(t, uint16(1024), hc.EphemeralMin)
	assert.Equal(t, uint16(5), hc.SNATCollisionRetries)
	assert.True(t, hc.EnablePolicyAccounting)
	assert.Equal(t, uint8(2), hc.TunnelProtocol)
	assert.Equal(t, uint16(8472), hc.TunnelPort)
	assert.Equal(t, uint32(7), hc.WGIfIndex)
	assert.Equal(t, uint16(wgtypes.ListenPort), hc.WGPort)
	assert.True(t, hc.AllowICMPFragNeeded)
	assert.True(t, hc.EnableICMPRule)
	assert.True(t, hc.EnableIPv4Fragments)
	assert.True(t, hc.EnableIPv6Fragments)
	assert.True(t, hc.EnableVTEP)
	assert.Equal(t, binary.NativeEndian.Uint32([]byte{255, 255, 255, 0}), hc.VTEPMask)
	assert.True(t, hc.HybridRoutingEnabled)
	assert.True(t, hc.EnableL2Announcements)
	assert.Equal(t, uint64(time.Second.Nanoseconds()), hc.L2AnnouncementsMaxLiveness)
	assert.True(t, hc.EnableServiceNoBackendResponse)
	assert.True(t, hc.EnableNAT46X64)
	assert.True(t, hc.EnableNAT46X64Gateway)

	// NAT46X64 fields require both the option and KPR.
	lnc.KPRConfig.KubeProxyReplacement = false
	hc = CiliumHost(&ep, lnc).(*BPFHost)
	assert.False(t, hc.EnableNAT46X64)
	assert.False(t, hc.EnableNAT46X64Gateway)

	lnc.KPRConfig.KubeProxyReplacement = true
	option.Config.NodePortNat46X64 = false
	option.Config.EnableNat46X64Gateway = false
	hc = CiliumHost(&ep, lnc).(*BPFHost)
	assert.False(t, hc.EnableNAT46X64)
	assert.False(t, hc.EnableNAT46X64Gateway)
}

func TestCiliumNetConfig(t *testing.T) {
	overrideOptionConfig(t)

	lnc := &Config{
		DeviceMTU:              9000,
		HostEndpointID:         4242,
		DatapathIsNetkit:       true,
		EnableNodeEncryption:   true,
		EphemeralMin:           1024,
		SNATCollisionRetries:   5,
		EnablePolicyAccounting: true,
		TunnelProtocol:         2,
		TunnelPort:             8472,
		EnableWireguard:        true,
		WireguardIfIndex:       7,
		KPRConfig:              kpr.KPRConfig{KubeProxyReplacement: true},
	}
	lnc.SvcRouteConfig.EnableNoServiceEndpointsRoutable = true

	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index:        1,
		HardwareAddr: net.HardwareAddr{0x01, 0x02, 0x03, 0x04, 0x05, 0x06},
	}}
	ep := testutils.NewTestEndpoint(t)
	hc := CiliumNet(&ep, lnc, link).(*BPFHost)

	assert.Equal(t, uint16(9000), hc.DeviceMTU)
	assert.Equal(t, uint16(4242), hc.HostEPID)
	assert.Equal(t, uint32(1), hc.InterfaceIfIndex)
	assert.True(t, hc.EnableExtendedIPProtocols)
	assert.True(t, hc.EnableNoServiceEndpointsRoutable)
	assert.True(t, hc.EnableNetkit)
	assert.True(t, hc.EnableNodeEncryption)
	assert.Equal(t, uint16(1024), hc.EphemeralMin)
	assert.Equal(t, uint16(5), hc.SNATCollisionRetries)
	assert.True(t, hc.EnablePolicyAccounting)
	assert.Equal(t, uint8(2), hc.TunnelProtocol)
	assert.Equal(t, uint16(8472), hc.TunnelPort)
	assert.Equal(t, uint32(7), hc.WGIfIndex)
	assert.Equal(t, uint16(wgtypes.ListenPort), hc.WGPort)
	assert.True(t, hc.AllowICMPFragNeeded)
	assert.True(t, hc.EnableICMPRule)
	assert.True(t, hc.EnableIPv4Fragments)
	assert.True(t, hc.EnableIPv6Fragments)
	assert.True(t, hc.EnableVTEP)
	assert.Equal(t, binary.NativeEndian.Uint32([]byte{255, 255, 255, 0}), hc.VTEPMask)
	assert.True(t, hc.HybridRoutingEnabled)
	assert.True(t, hc.EnableServiceNoBackendResponse)
	assert.True(t, hc.EnableNAT46X64)
	assert.True(t, hc.EnableNAT46X64Gateway)

	// NAT46X64 fields require both the option and KPR.
	lnc.KPRConfig.KubeProxyReplacement = false
	hc = CiliumNet(&ep, lnc, link).(*BPFHost)
	assert.False(t, hc.EnableNAT46X64)
	assert.False(t, hc.EnableNAT46X64Gateway)

	lnc.KPRConfig.KubeProxyReplacement = true
	option.Config.NodePortNat46X64 = false
	option.Config.EnableNat46X64Gateway = false
	hc = CiliumNet(&ep, lnc, link).(*BPFHost)
	assert.False(t, hc.EnableNAT46X64)
	assert.False(t, hc.EnableNAT46X64Gateway)
}

func TestNetdevConfig(t *testing.T) {
	overrideOptionConfig(t)

	lnc := &Config{
		DeviceMTU:              9000,
		HostEndpointID:         4242,
		DatapathIsNetkit:       true,
		EnableNodeEncryption:   true,
		EphemeralMin:           1024,
		SNATCollisionRetries:   5,
		EnablePolicyAccounting: true,
		TunnelProtocol:         2,
		TunnelPort:             8472,
		EnableWireguard:        true,
		WireguardIfIndex:       7,
		KPRConfig:              kpr.KPRConfig{KubeProxyReplacement: true},
		VLANFilter:             VLANFilter{Entries: []VLANFilterEntry{{IfIndex: 1, VLAN: 100}}},
	}
	lnc.SvcRouteConfig.EnableNoServiceEndpointsRoutable = true

	// Bridge link: also exercises ProxyRedirectViaCiliumNet = true.
	link := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{
		Index:        1,
		HardwareAddr: net.HardwareAddr{0x01, 0x02, 0x03, 0x04, 0x05, 0x06},
	}}
	masq4 := netip.MustParseAddr("10.0.0.1")
	masq6 := netip.MustParseAddr("fd00::1")

	ep := testutils.NewTestEndpoint(t)
	hc := Netdev(&ep, lnc, link, masq4, masq6).(*BPFHost)

	assert.Equal(t, uint16(9000), hc.DeviceMTU)
	assert.Equal(t, uint16(4242), hc.HostEPID)
	assert.Equal(t, uint32(1), hc.InterfaceIfIndex)
	assert.True(t, hc.EnableExtendedIPProtocols)
	assert.True(t, hc.EnableNoServiceEndpointsRoutable)
	assert.True(t, hc.EnableNetkit)
	assert.True(t, hc.EnableNodeEncryption)
	assert.Equal(t, uint16(1024), hc.EphemeralMin)
	assert.Equal(t, uint16(5), hc.SNATCollisionRetries)
	assert.True(t, hc.EnablePolicyAccounting)
	assert.Equal(t, uint8(2), hc.TunnelProtocol)
	assert.Equal(t, uint16(8472), hc.TunnelPort)
	assert.Equal(t, uint32(7), hc.WGIfIndex)
	assert.Equal(t, uint16(wgtypes.ListenPort), hc.WGPort)
	assert.True(t, hc.AllowICMPFragNeeded)
	assert.True(t, hc.EnableICMPRule)
	assert.True(t, hc.EnableIPv4Fragments)
	assert.True(t, hc.EnableIPv6Fragments)
	assert.True(t, hc.EnableVTEP)
	assert.Equal(t, binary.NativeEndian.Uint32([]byte{255, 255, 255, 0}), hc.VTEPMask)
	assert.True(t, hc.HybridRoutingEnabled)
	assert.True(t, hc.EnableL2Announcements)
	assert.Equal(t, uint64(time.Second.Nanoseconds()), hc.L2AnnouncementsMaxLiveness)
	assert.True(t, hc.EnableServiceNoBackendResponse)
	assert.True(t, hc.EnableNAT46X64)
	assert.True(t, hc.EnableNAT46X64Gateway)
	assert.Equal(t, masq4.As4(), hc.NATIPv4Masquerade.Addr)
	assert.Equal(t, masq6.As16(), hc.NATIPv6Masquerade.Addr)
	assert.True(t, hc.EnableRemoteNodeMasquerade)
	assert.True(t, hc.ProxyRedirectViaCiliumNet)
	assert.Equal(t, uint16(100), hc.VLANFilter.VLANIds[0])
	assert.True(t, hc.EnableHealthCheck)

	// Each gated field must be disabled when either side of its condition
	// is false.
	lnc.KPRConfig.KubeProxyReplacement = false
	option.Config.EnableBPFMasquerade = false
	hc = Netdev(&ep, lnc, link, masq4, masq6).(*BPFHost)
	assert.False(t, hc.EnableNAT46X64)
	assert.False(t, hc.EnableNAT46X64Gateway)
	assert.False(t, hc.EnableHealthCheck)
	assert.Zero(t, hc.NATIPv4Masquerade.Addr)
	assert.Zero(t, hc.NATIPv6Masquerade.Addr)
	assert.False(t, hc.EnableRemoteNodeMasquerade)

	lnc.KPRConfig.KubeProxyReplacement = true
	option.Config.NodePortNat46X64 = false
	option.Config.EnableNat46X64Gateway = false
	option.Config.UnsafeDaemonConfigOption.EnableHealthDatapath = false
	option.Config.EnableBPFMasquerade = true
	option.Config.EnableIPv4Masquerade = false
	option.Config.EnableIPv6Masquerade = false
	hc = Netdev(&ep, lnc, link, masq4, masq6).(*BPFHost)
	assert.False(t, hc.EnableNAT46X64)
	assert.False(t, hc.EnableNAT46X64Gateway)
	assert.False(t, hc.EnableHealthCheck)
	assert.Zero(t, hc.NATIPv4Masquerade.Addr)
	assert.Zero(t, hc.NATIPv6Masquerade.Addr)

	// Masquerade enabled, but no valid IPv4 masquerade address. Only IPv4 is
	// checked: netip.Addr{}.As16() returns zeros, so a missing IPv6 validity
	// check is not observable here.
	option.Config.EnableIPv4Masquerade = true
	hc = Netdev(&ep, lnc, link, netip.Addr{}, masq6).(*BPFHost)
	assert.Zero(t, hc.NATIPv4Masquerade.Addr)
}

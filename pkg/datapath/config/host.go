// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/byteorder"
	"github.com/cilium/cilium/pkg/datapath/types"
	endpoint "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/option"
	wgtypes "github.com/cilium/cilium/pkg/wireguard/types"
)

// CiliumHost returns a [BPFHost] for attaching bpf_host.c to cilium_host.
func CiliumHost(ep endpoint.Config, lnc *Config) any {
	cfg := NewBPFHost(NodeConfig(lnc))

	em := ep.GetNodeMAC()
	if !em.IsValid() {
		panic(fmt.Sprintf("invalid MAC address for cilium_host: %q", em))
	}
	cfg.InterfaceMAC.Addr = em

	cfg.InterfaceIfIndex = uint32(ep.GetIfIndex())
	cfg.DeviceMTU = uint16(lnc.DeviceMTU)

	cfg.SecurityLabel = ep.GetIdentity().Uint32()

	cfg.HostEPID = uint16(lnc.HostEndpointID)
	cfg.EnableServiceNoBackendResponse = option.Config.ServiceNoBackendResponseEnabled()
	cfg.EnableExtendedIPProtocols = option.Config.EnableExtendedIPProtocols
	cfg.EnableNetkit = lnc.DatapathIsNetkit
	cfg.EnableNAT46X64 = option.Config.NodePortNat46X64 && lnc.KPRConfig.KubeProxyReplacement
	cfg.EnableNAT46X64Gateway = option.Config.EnableNat46X64Gateway && lnc.KPRConfig.KubeProxyReplacement

	if lnc.EnableWireguard {
		cfg.WGIfIndex = lnc.WireguardIfIndex
		cfg.WGPort = wgtypes.ListenPort
	}
	cfg.EnableNodeEncryption = lnc.EnableNodeEncryption

	cfg.EnableVTEP = option.Config.EnableVTEP
	if option.Config.EnableVTEP {
		cfg.VTEPMask = byteorder.NetIPAddrToHost32(option.Config.VtepCidrMask)
	}

	if option.Config.EnableL2Announcements {
		cfg.EnableL2Announcements = true
		cfg.L2AnnouncementsMaxLiveness = uint64(option.Config.L2AnnouncerLeaseDuration.Nanoseconds())
	}

	cfg.AllowICMPFragNeeded = option.Config.AllowICMPFragNeeded
	cfg.EnableICMPRule = option.Config.EnableICMPRules

	cfg.EphemeralMin = lnc.EphemeralMin
	cfg.SNATCollisionRetries = lnc.SNATCollisionRetries

	cfg.EnableTraceNotify = ep.GetOptions().IsEnabled(option.TraceNotify)
	cfg.EnablePolicyAccounting = lnc.EnablePolicyAccounting
	cfg.EnableConntrackDirAccounting = option.Config.BPFConntrackDirAccounting
	cfg.EnableDropNotify = ep.GetOptions().IsEnabled(option.DropNotify)
	cfg.Debug = ep.GetOptions().IsEnabled(option.Debug)
	cfg.DebugTagged = ep.GetOptions().IsEnabled(option.DebugTagged)
	cfg.EnablePolicyAuditMode = ep.GetOptions().IsEnabled(option.PolicyAuditMode)
	cfg.EnablePolicyVerdictNotification = ep.GetOptions().IsEnabled(option.PolicyVerdictNotify)

	cfg.TunnelProtocol = lnc.TunnelProtocol
	cfg.TunnelPort = lnc.TunnelPort

	cfg.EnableIPv4Fragments = option.Config.EnableIPv4FragmentsTracking
	cfg.EnableIPv6Fragments = option.Config.EnableIPv6FragmentsTracking

	cfg.HybridRoutingEnabled = option.Config.RoutingMode == option.RoutingModeHybrid

	return cfg
}

// CiliumNet returns a [BPFHost] for attaching bpf_host.c to cilium_net.
func CiliumNet(ep endpoint.Config, lnc *Config, link netlink.Link) any {
	cfg := NewBPFHost(NodeConfig(lnc))

	cfg.SecurityLabel = ep.GetIdentity().Uint32()

	em, err := mac.FromHardwareAddr(link.Attrs().HardwareAddr)
	if err != nil {
		panic(fmt.Sprintf("invalid MAC address for %s: %s", link.Attrs().Name, err))
	}
	cfg.InterfaceMAC.Addr = em

	cfg.EnableServiceNoBackendResponse = option.Config.ServiceNoBackendResponseEnabled()
	cfg.EnableExtendedIPProtocols = option.Config.EnableExtendedIPProtocols
	cfg.EnableNoServiceEndpointsRoutable = lnc.SvcRouteConfig.EnableNoServiceEndpointsRoutable
	cfg.EnableNetkit = lnc.DatapathIsNetkit
	cfg.EnableNAT46X64 = option.Config.NodePortNat46X64 && lnc.KPRConfig.KubeProxyReplacement
	cfg.EnableNAT46X64Gateway = option.Config.EnableNat46X64Gateway && lnc.KPRConfig.KubeProxyReplacement

	ifindex := link.Attrs().Index
	cfg.InterfaceIfIndex = uint32(ifindex)
	cfg.DeviceMTU = uint16(lnc.DeviceMTU)

	cfg.HostEPID = uint16(lnc.HostEndpointID)

	if lnc.EnableWireguard {
		cfg.WGIfIndex = lnc.WireguardIfIndex
		cfg.WGPort = wgtypes.ListenPort
	}
	cfg.EnableNodeEncryption = lnc.EnableNodeEncryption

	cfg.EnableVTEP = option.Config.EnableVTEP
	if option.Config.EnableVTEP {
		cfg.VTEPMask = byteorder.NetIPAddrToHost32(option.Config.VtepCidrMask)
	}

	cfg.AllowICMPFragNeeded = option.Config.AllowICMPFragNeeded
	cfg.EnableICMPRule = option.Config.EnableICMPRules

	cfg.EphemeralMin = lnc.EphemeralMin
	cfg.SNATCollisionRetries = lnc.SNATCollisionRetries

	cfg.EnableTraceNotify = ep.GetOptions().IsEnabled(option.TraceNotify)
	cfg.EnablePolicyAccounting = lnc.EnablePolicyAccounting
	cfg.EnableConntrackDirAccounting = option.Config.BPFConntrackDirAccounting
	cfg.EnableDropNotify = ep.GetOptions().IsEnabled(option.DropNotify)
	cfg.Debug = ep.GetOptions().IsEnabled(option.Debug)
	cfg.DebugTagged = ep.GetOptions().IsEnabled(option.DebugTagged)
	cfg.EnablePolicyAuditMode = ep.GetOptions().IsEnabled(option.PolicyAuditMode)
	cfg.EnablePolicyVerdictNotification = ep.GetOptions().IsEnabled(option.PolicyVerdictNotify)

	cfg.TunnelProtocol = lnc.TunnelProtocol
	cfg.TunnelPort = lnc.TunnelPort

	cfg.EnableIPv4Fragments = option.Config.EnableIPv4FragmentsTracking
	cfg.EnableIPv6Fragments = option.Config.EnableIPv6FragmentsTracking

	cfg.HybridRoutingEnabled = option.Config.RoutingMode == option.RoutingModeHybrid

	return cfg
}

// Netdev returns a [BPFHost] for attaching bpf_host.c to an externally-facing
// network device.
func Netdev(ep endpoint.Config, lnc *Config, link netlink.Link, masq4, masq6 netip.Addr) any {
	cfg := NewBPFHost(NodeConfig(lnc))

	// External devices can be L2-less, in which case it won't have a MAC address
	// and its ethernet header length is set to 0.
	if em, err := mac.FromHardwareAddr(link.Attrs().HardwareAddr); err == nil {
		cfg.InterfaceMAC.Addr = em
	} else {
		cfg.EthHeaderLength = 0
	}

	cfg.SecurityLabel = ep.GetIdentity().Uint32()

	ifindex := link.Attrs().Index
	cfg.InterfaceIfIndex = uint32(ifindex)
	cfg.DeviceMTU = uint16(lnc.DeviceMTU)

	// Enable masquerading on external interfaces.
	if option.Config.EnableBPFMasquerade {
		if option.Config.EnableIPv4Masquerade && masq4.IsValid() {
			cfg.NATIPv4Masquerade.Addr = masq4.As4()
		}
		if option.Config.EnableIPv6Masquerade && masq6.IsValid() {
			cfg.NATIPv6Masquerade.Addr = masq6.As16()
		}
		// Masquerading IPv4 traffic from endpoints leaving the host.
		cfg.EnableRemoteNodeMasquerade = option.Config.EnableRemoteNodeMasquerade
	}

	cfg.EnableServiceNoBackendResponse = option.Config.ServiceNoBackendResponseEnabled()
	cfg.EnableExtendedIPProtocols = option.Config.EnableExtendedIPProtocols
	cfg.HostEPID = uint16(lnc.HostEndpointID)
	cfg.EnableNoServiceEndpointsRoutable = lnc.SvcRouteConfig.EnableNoServiceEndpointsRoutable
	cfg.EnableNetkit = lnc.DatapathIsNetkit
	cfg.EnableNAT46X64 = option.Config.NodePortNat46X64 && lnc.KPRConfig.KubeProxyReplacement
	cfg.EnableNAT46X64Gateway = option.Config.EnableNat46X64Gateway && lnc.KPRConfig.KubeProxyReplacement

	if lnc.EnableWireguard {
		cfg.WGIfIndex = lnc.WireguardIfIndex
		cfg.WGPort = wgtypes.ListenPort
	}
	cfg.EnableNodeEncryption = lnc.EnableNodeEncryption

	cfg.EnableVTEP = option.Config.EnableVTEP
	if option.Config.EnableVTEP {
		cfg.VTEPMask = byteorder.NetIPAddrToHost32(option.Config.VtepCidrMask)
	}

	if option.Config.EnableL2Announcements {
		cfg.EnableL2Announcements = true
		cfg.L2AnnouncementsMaxLiveness = uint64(option.Config.L2AnnouncerLeaseDuration.Nanoseconds())
	}

	cfg.AllowICMPFragNeeded = option.Config.AllowICMPFragNeeded
	cfg.EnableICMPRule = option.Config.EnableICMPRules

	cfg.EphemeralMin = lnc.EphemeralMin
	cfg.SNATCollisionRetries = lnc.SNATCollisionRetries

	cfg.EnableTraceNotify = ep.GetOptions().IsEnabled(option.TraceNotify) &&
		option.Config.EnableNetdevTracing
	cfg.EnablePolicyAccounting = lnc.EnablePolicyAccounting
	cfg.EnableConntrackDirAccounting = option.Config.BPFConntrackDirAccounting
	cfg.EnableDropNotify = ep.GetOptions().IsEnabled(option.DropNotify)
	cfg.Debug = ep.GetOptions().IsEnabled(option.Debug)
	cfg.DebugTagged = ep.GetOptions().IsEnabled(option.DebugTagged)
	cfg.EnablePolicyAuditMode = ep.GetOptions().IsEnabled(option.PolicyAuditMode)
	cfg.EnablePolicyVerdictNotification = ep.GetOptions().IsEnabled(option.PolicyVerdictNotify)

	cfg.TunnelProtocol = lnc.TunnelProtocol
	cfg.TunnelPort = lnc.TunnelPort

	cfg.EnableIPv4Fragments = option.Config.EnableIPv4FragmentsTracking
	cfg.EnableIPv6Fragments = option.Config.EnableIPv6FragmentsTracking

	cfg.HybridRoutingEnabled = option.Config.RoutingMode == option.RoutingModeHybrid

	switch link.(type) {
	case *netlink.Bridge:
		// When a bridge device has br_netfilter with bridge-nf-call-iptables=1,
		// the packet must be hairpinned via cilium_net instead of punting to the
		// stack, because ip_sabotage_in() would skip the TPROXY rule. We simplify
		// the logic by always hairpinning to the proxy when it's a bridge.
		cfg.ProxyRedirectViaCiliumNet = true
	}

	if option.Config.EnableEncryptionStrictModeEgress {
		cfg.StrictEgressEncryption = types.StrictEncryptionCfg{
			Enabled:          option.Config.EnableEncryptionStrictModeEgress,
			IPv4Net:          types.V4Addr{Addr: option.Config.EncryptionStrictEgressCIDR.Masked().Addr().As4()},
			IPv4EncryptIface: types.V4Addr{Addr: lnc.NodeIPv4.As4()},
			IPv4NetSize:      uint8(option.Config.EncryptionStrictEgressCIDR.Bits()),
			AllowRemoteNodes: option.Config.EncryptionStrictEgressAllowRemoteNodeIdentities,
		}
	}

	cfg.VLANFilter = vlanFilterConfig(lnc.VLANFilter, ifindex)

	if lnc.KPRConfig.KubeProxyReplacement {
		cfg.EnableHealthCheck = option.Config.UnsafeDaemonConfigOption.EnableHealthDatapath
	}

	return cfg
}

func vlanFilterConfig(filter VLANFilter, ifindex int) types.VLANFilterConfig {
	cfg := types.VLANFilterConfig{AllowAll: filter.AllowAll}

	vlanIndex := 0
	for _, entry := range filter.Entries {
		if entry.IfIndex != ifindex {
			continue
		}

		cfg.VLANIds[vlanIndex] = entry.VLAN
		vlanIndex++
	}

	return cfg
}

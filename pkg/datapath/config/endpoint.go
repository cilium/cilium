// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
	"github.com/cilium/cilium/pkg/byteorder"
	endpoint "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/option"
)

// Endpoint returns a [BPFLXC] for an Endpoint.
func Endpoint(ep endpoint.Config, lnc *Config) any {
	cfg := NewBPFLXC(NodeConfig(lnc))

	if ep.IPv4Address().IsValid() {
		cfg.EndpointIPv4.Addr = ep.IPv4Address().As4()
	}
	if ep.IPv6Address().IsValid() {
		cfg.EndpointIPv6.Addr = ep.IPv6Address().As16()
	}

	// Netkit devices can be L2-less, meaning they operate with a zero MAC
	// address. Unlike other L2-less devices, the ethernet header length remains
	// at its default non-zero value.
	em := ep.GetNodeMAC()
	if em.IsValid() {
		cfg.InterfaceMAC.Addr = em
	}

	cfg.InterfaceIfIndex = uint32(ep.GetIfIndex())
	cfg.DeviceMTU = uint16(lnc.DeviceMTU)

	cfg.EndpointID = uint16(ep.GetID())
	cfg.EndpointNetNSCookie = ep.GetEndpointNetNsCookie()

	cfg.SecurityLabel = ep.GetIdentity().Uint32()

	cfg.PolicyVerdictLogFilter = ep.GetPolicyVerdictLogFilter()

	cfg.HostEPID = uint16(lnc.HostEndpointID)
	cfg.EnableNoServiceEndpointsRoutable = lnc.SvcRouteConfig.EnableNoServiceEndpointsRoutable
	cfg.EnableExtendedIPProtocols = option.Config.EnableExtendedIPProtocols
	cfg.EnableNetkit = lnc.DatapathIsNetkit
	cfg.EnableNAT46X64 = option.Config.NodePortNat46X64 && lnc.KPRConfig.KubeProxyReplacement
	cfg.EnableNAT46X64Gateway = option.Config.EnableNat46X64Gateway && lnc.KPRConfig.KubeProxyReplacement

	cfg.EnableVTEP = option.Config.EnableVTEP
	if option.Config.EnableVTEP {
		cfg.VTEPMask = byteorder.NetIPAddrToHost32(option.Config.VtepCidrMask)
	}

	cfg.AllowICMPFragNeeded = option.Config.AllowICMPFragNeeded
	cfg.EnableICMPRule = option.Config.EnableICMPRules
	cfg.EnableSIPVerification = ep.GetOptions().IsEnabled(option.SourceIPVerification)
	cfg.EnableLRP = lnc.EnableLocalRedirectPolicy

	cfg.EphemeralMin = lnc.EphemeralMin
	cfg.SNATCollisionRetries = lnc.SNATCollisionRetries

	cfg.EnablePolicyAccounting = lnc.EnablePolicyAccounting
	cfg.EnableConntrackDirAccounting = option.Config.BPFConntrackDirAccounting
	cfg.EnableTraceNotify = ep.GetOptions().IsEnabled(option.TraceNotify)
	cfg.Debug = ep.GetOptions().IsEnabled(option.Debug)
	cfg.DebugTagged = ep.GetOptions().IsEnabled(option.DebugTagged)
	cfg.DebugLB = ep.GetOptions().IsEnabled(option.DebugLB)
	cfg.EnablePolicyAuditMode = ep.GetOptions().IsEnabled(option.PolicyAuditMode)
	cfg.EnableDropNotify = ep.GetOptions().IsEnabled(option.DropNotify)
	cfg.EnablePolicyVerdictNotification = ep.GetOptions().IsEnabled(option.PolicyVerdictNotify)

	cfg.MonitorAggregation = uint8(ep.GetOptions().GetValue(option.MonitorAggregation))

	if lnc.DatapathIsLayer2 {
		cfg.EnableARPResponder = !ep.RequireARPPassthrough()
	}

	cfg.TunnelProtocol = lnc.TunnelProtocol
	cfg.TunnelPort = lnc.TunnelPort

	cfg.RtInfo, _ = ep.GetRTInfo()

	cfg.EnableIPv4Fragments = option.Config.EnableIPv4FragmentsTracking
	cfg.EnableIPv6Fragments = option.Config.EnableIPv6FragmentsTracking

	cfg.EnableServiceNoBackendResponse = option.Config.ServiceNoBackendResponseEnabled()

	cfg.HybridRoutingEnabled = option.Config.RoutingMode == option.RoutingModeHybrid

	if lnc.KPRConfig.EnableSocketLB {
		cfg.SocketLB.EnableFull = !option.Config.UnsafeDaemonConfigOption.BPFSocketLBHostnsOnly
		cfg.SocketLB.HostNSOnly = option.Config.UnsafeDaemonConfigOption.BPFSocketLBHostnsOnly
		cfg.SocketLB.EnableTracing = option.Config.UnsafeDaemonConfigOption.EnableSocketLBTracing
	}

	cfg.EnableBPFRouting = ep.RequireBPFRouting()

	cfg.EnableMulticast = lnc.EnableMulticast

	return cfg
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/types"
	"github.com/cilium/cilium/pkg/option"
)

var (
	lxcLoadPermutations       = baseLXCPermutations()
	hostLoadPermutations      = baseHostPermutations()
	overlayLoadPermutations   = baseOverlayPermutations()
	sockLoadPermutations      = baseSockPermutations()
	wireguardLoadPermutations = baseWireguardPermutations()
	xdpLoadPermutations       = baseXDPPermutations()
)

func setDebugOptions(t *config.Node, v bool) {
	t.Debug, t.DebugLB, t.DebugTagged = v, v, v
}

// disableIPv4 is meant to be permuted right before disableIPv6, so that, for each IPv6 setting,
// loads with IPv4 enabled come first.
func disableIPv4(t *config.Node, v bool) {
	// Invert it so we get the IPv4-enabled permutations first.
	t.EnableIPv4 = !v
}

// disableIPv6 is meant to be the last permuted option, so that loads with IPv6 enabled come first.
func disableIPv6(t *config.Node, v bool) {
	// Invert it so we get the IPv6-enabled permutations first.
	t.EnableIPv6 = !v
}

func setBasePermutations(t *config.Node) {
	t.EnableBPFHostRouting = true
	t.IPv4SNATExclusion.DstAddr.Addr = [4]byte{0xff, 0xff, 0x00, 0x00}
	t.IPv4SNATExclusion.Bits = 16
	t.IPv4SNATExclusion.Enabled = true
	t.IPv6SNATExclusion.DstAddr.Addr = [16]byte{0xfa, 0xce, 0xff, 0xff, 0xff}
	t.IPv6SNATExclusion.DstMask.Addr = [16]byte{0xff, 0xff, 0xff, 0xff, 0xff}
	t.IPv6SNATExclusion.Enabled = true
	t.LBSelectionPerService = true
	t.MonitorAggregation = uint8(option.MonitorAggregationLevelMedium)
	t.MonitorReportInterval = 5
	t.MonitorReportFlags = 0xff
	t.TracingIPOptionType = 1
	t.EventsMapRateLimit = 1000
	t.EnableIdentityMark = true
	t.EnableTraceNotify = true
	t.TracePayloadLen = 128
	t.TracePayloadLenOverlay = 192
	t.EnableSCTP = true
	t.EnableHostFirewall = true
	t.EnableDropNotify = true
	t.EnableIPMasqAgentIPv4 = true
	t.EnableIPMasqAgentIPv6 = true
	t.EnableMasqueradeIPv4 = true
	t.EnableMasqueradeIPv6 = true
	t.SRv6Cfg = types.SRv6Config{
		Enable:         true,
		EnableSRHEncap: true,
	}
	t.DSRCfg = types.DSRConfig{
		Enable:           true,
		EnableICMPErrors: true,
		EnableByUser:     true,
		DispatchMode:     types.DSRDispatchModeDSRDispatchOpt,
	}
	t.EnableIPSec = true
	t.EnableWireguard = true
	t.EnableNodeport = true
	t.EnableNodeportAcceleration = true
	t.EnableL7LB = true
	t.EnableBandwidthManager = true
	t.EnableEgressGateway = true
	t.EnableActiveConnectionTracking = true
	t.EnableTunnelMode = true
}

func baseLXCPermutations() *loadPermutationBuilder {
	b := new(loadPermutationBuilder)
	b.addConstructor(func() any { return config.NewBPFLXC(*config.NewNode()) })
	b.addOptions(
		Always(func(t *config.BPFLXC, _ bool) {
			setBasePermutations(&t.Node)
			t.AllowICMPFragNeeded = true
			t.EnableICMPRule = true
			t.EnableConntrackAccounting = true
			t.EnableConntrackTelemetry = true
			t.EnableIPv4Fragments = true
			t.EnableIPv6Fragments = true
			t.EnableARPResponder = true
			t.EnableNetkit = false
			t.EnableVTEP = true
			t.EnableServiceNoBackendResponse = true
			t.EnableSIPVerification = true
			t.SocketLB.HostNSOnly = true
			t.SocketLB.EnableTracing = true
			t.EnableNAT46X64 = true
			t.EnableNAT46X64Gateway = true
			t.EnableBPFRouting = true
			t.EnablePolicyAuditMode = true
			t.EnablePolicyVerdictNotification = true
			t.EnableMulticast = true
		}),

		Increment(func(t *config.BPFLXC, v bool) { t.Node.PolicyDenyResponseEnabled = v }),
		Increment(func(t *config.BPFLXC, v bool) { t.HybridRoutingEnabled = v }),
		Increment(func(t *config.BPFLXC, v bool) { t.Node.EnableEndpointRoutes = v }),
		Increment(func(t *config.BPFLXC, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchGeneve
			}
		}),
		Increment(func(t *config.BPFLXC, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchIPIP
			}
		}),
		Increment(func(t *config.BPFLXC, v bool) { t.Node.EnableSharedPolicy = v }),
		IncrementOrPermute(func(t *config.BPFLXC, v bool) { t.EnableLRP = v }),
		Increment(func(t *config.BPFLXC, v bool) { setDebugOptions(&t.Node, v) }),
		Permute(func(t *config.BPFLXC, v bool) { disableIPv4(&t.Node, v) }),
		Permute(func(t *config.BPFLXC, v bool) { disableIPv6(&t.Node, v) }),
	)
	return b
}

func baseHostPermutations() *loadPermutationBuilder {
	b := new(loadPermutationBuilder)
	b.addConstructor(func() any { return config.NewBPFHost(*config.NewNode()) })
	b.addOptions(
		Always(func(t *config.BPFHost, _ bool) {
			setBasePermutations(&t.Node)
			t.AllowICMPFragNeeded = true
			t.EnableICMPRule = true
			t.EnableConntrackAccounting = true
			t.EnableConntrackTelemetry = true
			t.EnableIPv4Fragments = true
			t.EnableIPv6Fragments = true
			t.EnablePolicyAuditMode = true
			t.EnableL2Announcements = true
			t.EnableVTEP = true
			t.EnableServiceNoBackendResponse = true
			t.EnableNAT46X64 = true
			t.EnableNAT46X64Gateway = true
			t.EnablePolicyVerdictNotification = true
		}),

		Increment(func(t *config.BPFHost, v bool) { t.Node.PolicyDenyResponseEnabled = v }),
		Increment(func(t *config.BPFHost, v bool) { t.EnableRemoteNodeMasquerade = v }),
		Increment(func(t *config.BPFHost, v bool) {
			if v {
				t.EthHeaderLength = 0
			} else {
				t.EthHeaderLength = 14
			}
		}),
		Increment(func(t *config.BPFHost, v bool) { t.HybridRoutingEnabled = v }),
		Increment(func(t *config.BPFHost, v bool) { t.Node.EnableEndpointRoutes = v }),
		Increment(func(t *config.BPFHost, v bool) {
			if v {
				t.StrictEgressEncryption.Enabled = true
				t.StrictEgressEncryption.IPv4Net = types.V4Addr{Addr: [4]byte{192, 168, 0, 0}}
				t.StrictEgressEncryption.IPv4EncryptIface = types.V4Addr{Addr: [4]byte{10, 0, 0, 1}}
				t.StrictEgressEncryption.IPv4NetSize = 24
				t.StrictEgressEncryption.AllowRemoteNodes = true
			}
		}),
		Increment(func(t *config.BPFHost, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchGeneve
			}
		}),
		Increment(func(t *config.BPFHost, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchIPIP
			}
		}),
		Increment(func(t *config.BPFHost, v bool) { t.Node.EnableSharedPolicy = v }),
		IncrementOrPermute(func(t *config.BPFHost, v bool) { setDebugOptions(&t.Node, v) }),
		Permute(func(t *config.BPFHost, v bool) { disableIPv4(&t.Node, v) }),
		Permute(func(t *config.BPFHost, v bool) { disableIPv6(&t.Node, v) }),
	)
	return b
}

func baseOverlayPermutations() *loadPermutationBuilder {
	b := new(loadPermutationBuilder)
	b.addConstructor(func() any { return config.NewBPFOverlay(*config.NewNode()) })
	b.addOptions(
		Always(func(t *config.BPFOverlay, _ bool) {
			setBasePermutations(&t.Node)
			t.EnableConntrackAccounting = true
			t.EnableConntrackTelemetry = true
			t.EnableVTEP = true
			t.EnableServiceNoBackendResponse = true
			t.EnableNAT46X64 = true
			t.EnableNAT46X64Gateway = true
			t.EnableMulticast = true
		}),
		Increment(func(t *config.BPFOverlay, v bool) { t.Node.EnableEndpointRoutes = v }),
		Increment(func(t *config.BPFOverlay, v bool) { setDebugOptions(&t.Node, v) }),
		Increment(func(t *config.BPFOverlay, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchGeneve
			}
		}),
		Increment(func(t *config.BPFOverlay, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchIPIP
			}
		}),
		Permute(func(t *config.BPFOverlay, v bool) { disableIPv4(&t.Node, v) }),
		Permute(func(t *config.BPFOverlay, v bool) { disableIPv6(&t.Node, v) }),
	)
	return b
}

func baseSockPermutations() *loadPermutationBuilder {
	b := new(loadPermutationBuilder)
	b.addConstructor(func() any { return config.NewBPFSock(*config.NewNode()) })
	b.addOptions(
		Always(func(t *config.BPFSock, _ bool) {
			setBasePermutations(&t.Node)
			t.DisableExternalIPMitigation = false
			t.EnableIPv4Fragments = true
			t.EnableIPv6Fragments = true
			t.EnableConntrackTelemetry = true
			t.EnableVTEP = true
			t.EnableServiceNoBackendResponse = true
			t.SocketLB.HostNSOnly = true
			t.SocketLB.EnableTracing = true
			t.EnableNAT46X64 = true
			t.EnableNAT46X64Gateway = true
		}),
		Increment(func(t *config.BPFSock, v bool) {
			if v {
				t.MKEHost = option.HostExtensionMKE
			}
		}),
		IncrementOrPermute(func(t *config.BPFSock, v bool) { t.EnableLRP = v }),
		Increment(func(t *config.BPFSock, v bool) { setDebugOptions(&t.Node, v) }),
		Permute(func(t *config.BPFSock, v bool) { disableIPv4(&t.Node, v) }),
		Permute(func(t *config.BPFSock, v bool) { disableIPv6(&t.Node, v) }),
	)
	return b
}

func baseWireguardPermutations() *loadPermutationBuilder {
	b := new(loadPermutationBuilder)
	b.addConstructor(func() any { return config.NewBPFWireguard(*config.NewNode()) })
	b.addOptions(
		Always(func(t *config.BPFWireguard, _ bool) {
			setBasePermutations(&t.Node)
			t.EnableConntrackAccounting = true
			t.EnableConntrackTelemetry = true
			t.EnableIPv4Fragments = true
			t.EnableIPv6Fragments = true
			t.EnableVTEP = true
			t.EnableNAT46X64 = true
			t.EnableNAT46X64Gateway = true
			t.EnableServiceNoBackendResponse = true
		}),
		Increment(func(t *config.BPFWireguard, v bool) { t.Node.EnableEndpointRoutes = v }),
		Increment(func(t *config.BPFWireguard, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchGeneve
			}
		}),
		Increment(func(t *config.BPFWireguard, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchIPIP
			}
		}),
		Increment(func(t *config.BPFWireguard, v bool) { setDebugOptions(&t.Node, v) }),
		Permute(func(t *config.BPFWireguard, v bool) { disableIPv4(&t.Node, v) }),
		Permute(func(t *config.BPFWireguard, v bool) { disableIPv6(&t.Node, v) }),
	)
	return b
}

func baseXDPPermutations() *loadPermutationBuilder {
	b := new(loadPermutationBuilder)
	b.addConstructor(func() any { return config.NewBPFXDP(*config.NewNode()) })
	b.addOptions(
		Always(func(t *config.BPFXDP, _ bool) {
			setBasePermutations(&t.Node)
			t.EnableConntrackAccounting = true
			t.EnableConntrackTelemetry = true
			t.EnableIPv4Fragments = true
			t.EnableIPv6Fragments = true
			t.EnableVTEP = true
			t.EnableNAT46X64 = true
			t.EnableNAT46X64Gateway = true
			t.EnableServiceNoBackendResponse = true
		}),
		Increment(func(t *config.BPFXDP, v bool) { t.EnableXDPPrefilter = v }),
		Increment(func(t *config.BPFXDP, v bool) { setDebugOptions(&t.Node, v) }),
		Increment(func(t *config.BPFXDP, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchGeneve
			}
		}),
		Increment(func(t *config.BPFXDP, v bool) {
			if v {
				t.DSRCfg.DispatchMode = types.DSRDispatchModeDSRDispatchIPIP
			}
		}),
		Permute(func(t *config.BPFXDP, v bool) { disableIPv4(&t.Node, v) }),
		Permute(func(t *config.BPFXDP, v bool) { disableIPv6(&t.Node, v) }),
	)
	return b
}

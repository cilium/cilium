// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package socketlb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/api/v1/datapathplugins"
	dpbpf "github.com/cilium/cilium/bpf"
	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/byteorder"
	"github.com/cilium/cilium/pkg/cgroups"
	"github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/linux/sysctl"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/netns"
	"github.com/cilium/cilium/pkg/option"
)

const (
	Subsystem = "socketlb"

	Connect4     = "cil_sock4_connect"
	SendMsg4     = "cil_sock4_sendmsg"
	RecvMsg4     = "cil_sock4_recvmsg"
	GetPeerName4 = "cil_sock4_getpeername"
	PostBind4    = "cil_sock4_post_bind"
	PreBind4     = "cil_sock4_pre_bind"
	Connect6     = "cil_sock6_connect"
	SendMsg6     = "cil_sock6_sendmsg"
	RecvMsg6     = "cil_sock6_recvmsg"
	GetPeerName6 = "cil_sock6_getpeername"
	PostBind6    = "cil_sock6_post_bind"
	PreBind6     = "cil_sock6_pre_bind"
	SockRelease  = "cil_sock_release"

	socketPrefix = "bpf_sock"
	socketObj    = socketPrefix + ".o"
	socketConfig = socketPrefix + ".json"
)

var (
	cgroupProgs = []string{
		Connect4, SendMsg4, RecvMsg4, GetPeerName4,
		PostBind4, PreBind4, Connect6, SendMsg6,
		RecvMsg6, GetPeerName6, PostBind6, PreBind6,
		SockRelease}
)

// TODO: Clean up bpffs root logic and make this a var.
func cgroupLinkPath() string {
	return filepath.Join(bpf.CiliumPath(), Subsystem, "links/cgroup")
}

// File to dump the socketlb BPF configuration to.
var configDumpPath = filepath.Join(option.Config.StateDir, "bpf", socketConfig)

func cgroupPluginsLinkPath() string {
	return filepath.Join(bpf.CiliumPath(), Subsystem, "plugin_links/cgroup")
}

func attachmentContextSocket() *datapathplugins.AttachmentContext {
	return &datapathplugins.AttachmentContext{
		Context: &datapathplugins.AttachmentContext_Socket_{
			Socket: &datapathplugins.AttachmentContext_Socket{},
		},
	}
}

type collectionLoader interface {
	Load(ctx context.Context, logger *slog.Logger, spec *ebpf.CollectionSpec, opts *bpf.CollectionOptions, lnc *config.Config, attachmentContext *datapathplugins.AttachmentContext, pinsDir string) (*ebpf.Collection, func() error, func(), error)
}

// Enable attaches necessary bpf programs for socketlb based on ciliums config.
//
// On restart, Enable can also detach unnecessary programs if specific configuration
// options have changed.
func Enable(ctx context.Context, logger *slog.Logger, reg *registry.MapRegistry,
	collLoader collectionLoader, sysctl sysctl.Sysctl, lnc *config.Config) error {
	if err := os.MkdirAll(cgroupLinkPath(), 0777); err != nil {
		return fmt.Errorf("create bpffs link directory: %w", err)
	}

	objFile, err := dpbpf.Collections.Open(socketObj)
	if err != nil {
		return fmt.Errorf("opening eBPF ELF %s: %w", socketObj, err)
	}
	defer objFile.Close()

	spec, err := ebpf.LoadCollectionSpecFromReader(objFile.(io.ReaderAt))
	if err != nil {
		return fmt.Errorf("load CollectionSpec: %w", err)
	}

	cfg := config.NewBPFSock(config.NodeConfig(lnc))
	cfg.DisableExternalIPMitigation = option.Config.DisableExternalIPMitigation
	cfg.EnableNoServiceEndpointsRoutable = lnc.SvcRouteConfig.EnableNoServiceEndpointsRoutable
	cfg.EnableLRP = lnc.EnableLocalRedirectPolicy
	cfg.EnableNAT46X64 = option.Config.NodePortNat46X64 && lnc.KPRConfig.KubeProxyReplacement
	cfg.EnableNAT46X64Gateway = option.Config.EnableNat46X64Gateway && lnc.KPRConfig.KubeProxyReplacement
	cfg.EnableConntrackTelemetry = option.Config.BPFConntrackTelemetry

	cfg.TunnelProtocol = lnc.TunnelProtocol
	cfg.TunnelPort = lnc.TunnelPort

	if option.Config.EnableMKE && lnc.KPRConfig.KubeProxyReplacement {
		cfg.MKEHost = option.HostExtensionMKE
	}

	if cookie, err := netns.GetNetNSCookie(); err == nil {
		// When running in nested environments (e.g. Kind), cilium-agent does
		// not run in the host netns. So, in such cases the cookie comparison
		// based on bpf_get_netns_cookie(NULL) for checking whether a socket
		// belongs to a host netns does not work.
		//
		// To fix this, we derive the cookie of the netns in which cilium-agent
		// runs via getsockopt(...SO_NETNS_COOKIE...) and then use it in
		// ctx_in_hostns(). This is based on an assumption that cilium-agent
		// always runs with "hostNetwork: true".
		cfg.HostNetNSCookie = cookie
	}

	cfg.EnableVTEP = option.Config.EnableVTEP
	if option.Config.EnableVTEP {
		cfg.VTEPMask = byteorder.NetIPAddrToHost32(option.Config.VtepCidrMask)
	}

	if lnc.KPRConfig.EnableSocketLB {
		cfg.SocketLB.EnableFull = !option.Config.UnsafeDaemonConfigOption.BPFSocketLBHostnsOnly
		cfg.SocketLB.HostNSOnly = option.Config.UnsafeDaemonConfigOption.BPFSocketLBHostnsOnly
		cfg.SocketLB.EnableTracing = option.Config.UnsafeDaemonConfigOption.EnableSocketLBTracing
	}

	cfg.EnableServiceNoBackendResponse = option.Config.ServiceNoBackendResponseEnabled()

	if lnc.KPRConfig.KubeProxyReplacement {
		cfg.EnableHealthCheck = option.Config.UnsafeDaemonConfigOption.EnableHealthDatapath
	}

	coll, commit, cleanup, err := collLoader.Load(ctx, logger, spec, &bpf.CollectionOptions{
		MapRegistry: reg,
		Constants:   cfg,
		CollectionOptions: ebpf.CollectionOptions{
			Maps: ebpf.MapOptions{PinPath: bpf.TCGlobalsPath()},
		},
		ConfigDumpPath: configDumpPath,
	}, lnc, attachmentContextSocket(), cgroupPluginsLinkPath())
	if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
		if _, err := fmt.Fprintf(os.Stderr, "Verifier error: %s\nVerifier log: %+v\n", err, ve); err != nil {
			return fmt.Errorf("writing verifier log to stderr: %w", err)
		}
	}
	if err != nil {
		return fmt.Errorf("failed loading eBPF collection into the kernel: %w", err)
	}
	defer cleanup()
	defer coll.Close()

	// Map a program name to its enabled status. Programs disabled by default.
	enabled := make(map[string]bool)
	for _, p := range cgroupProgs {
		enabled[p] = false
	}

	if option.Config.EnableIPv4 {
		enabled[Connect4] = true
		enabled[SendMsg4] = true
		enabled[RecvMsg4] = true

		if option.Config.UnsafeDaemonConfigOption.EnableSocketLBPeer {
			enabled[GetPeerName4] = true
		}

		if lnc.KPRConfig.KubeProxyReplacement && option.Config.NodePortBindProtection {
			enabled[PostBind4] = true
		}

		if option.Config.UnsafeDaemonConfigOption.EnableHealthDatapath {
			enabled[PreBind4] = true
		}
	}

	// v6 will be non-nil if v6 support is compiled out.
	_, v6 := sysctl.ReadInt([]string{"net", "ipv6", "conf", "all", "forwarding"})

	if option.Config.EnableIPv6 ||
		(option.Config.EnableIPv4 && v6 == nil) {
		enabled[Connect6] = true
		enabled[SendMsg6] = true
		enabled[RecvMsg6] = true

		if option.Config.UnsafeDaemonConfigOption.EnableSocketLBPeer {
			enabled[GetPeerName6] = true
		}

		if lnc.KPRConfig.KubeProxyReplacement && option.Config.NodePortBindProtection {
			enabled[PostBind6] = true
		}

		if option.Config.UnsafeDaemonConfigOption.EnableHealthDatapath {
			enabled[PreBind6] = true
		}
	}

	enabled[SockRelease] = option.Config.EnableIPv4 || option.Config.EnableIPv6

	for p, s := range enabled {
		if s {
			if err := attachCgroup(logger, coll, p, cgroups.GetCgroupRoot(), cgroupLinkPath()); err != nil {
				return fmt.Errorf("cgroup attach: %w", err)
			}
			continue
		}
		if err := detachCgroup(logger, p, cgroups.GetCgroupRoot(), cgroupLinkPath()); err != nil {
			return fmt.Errorf("cgroup detach: %w", err)
		}
	}

	if err := commit(); err != nil {
		return fmt.Errorf("committing bpf pins: %w", err)
	}

	return nil
}

// Disable detaches all bpf programs for socketlb.
func Disable(logger *slog.Logger) error {
	for _, p := range cgroupProgs {
		if err := detachCgroup(logger, p, cgroups.GetCgroupRoot(), cgroupLinkPath()); err != nil {
			return fmt.Errorf("detach cgroup: %w", err)
		}
	}

	if err := bpf.Remove(filepath.Join(bpf.CiliumPath(), Subsystem)); err != nil {
		return fmt.Errorf("removing socketlb root bpffs  directory: %w", err)
	}

	return nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package iptables

import (
	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"

	"github.com/cilium/cilium/pkg/datapath/iptables/ipset"
	ipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/types"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
	wgTypes "github.com/cilium/cilium/pkg/wireguard/types"
)

var Cell = cell.Module(
	"iptables",
	"Handle iptables-related configuration for Cilium",

	// Manage "cilium_node_set_v4" and "cilium_node_set_v6" kernel IP sets to
	// collect IPv4 and IPv6 node addresses (respectively) and exclude traffic to
	// those IPs from being masqueraded.
	ipset.Cell,

	cell.Config(defaultConfig),
	cell.ProvidePrivate(func(
		cfg *option.DaemonConfig,
		tunnelCfg tunnel.Config,
		lbConfig loadbalancer.Config,
		ipsecCfg ipsec.Config,
		wgConfig wgTypes.Config,
		kprCfg kpr.KPRConfig,
	) SharedConfig {
		return SharedConfig{
			TunnelingEnabled:                cfg.TunnelingEnabled(),
			TunnelPort:                      tunnelCfg.Port(),
			EnableTunneledDSR:               lbConfig.LoadBalancerUsesDSR() && lbConfig.DSRDispatch == loadbalancer.DSRDispatchGeneve,
			NodeIpsetNeeded:                 cfg.NodeIpsetNeeded(),
			IptablesMasqueradingIPv4Enabled: cfg.IptablesMasqueradingIPv4Enabled(),
			IptablesMasqueradingIPv6Enabled: cfg.IptablesMasqueradingIPv6Enabled(),
			BPFMasqueradingIPv4Enabled:      cfg.EnableBPFMasquerade && cfg.EnableIPv4Masquerade,
			BPFMasqueradingIPv6Enabled:      cfg.EnableBPFMasquerade && cfg.EnableIPv6Masquerade,
			KubeProxyReplacement:            kprCfg.KubeProxyReplacement,

			EnableIPv4:                  cfg.EnableIPv4,
			EnableIPv6:                  cfg.EnableIPv6,
			EnableBPFTProxy:             cfg.EnableBPFTProxy,
			InstallNoConntrackIptRules:  cfg.InstallNoConntrackIptRules,
			EnableEndpointRoutes:        cfg.EnableEndpointRoutes,
			IPAM:                        cfg.IPAM,
			EnableIPSec:                 ipsecCfg.Enabled(),
			MasqueradeInterfaces:        cfg.MasqueradeInterfaces,
			EnableMasqueradeRouteSource: cfg.EnableMasqueradeRouteSource,
			EnableL7Proxy:               cfg.EnableL7Proxy,
			InstallIptRules:             cfg.InstallIptRules,
			EnableWireguard:             wgConfig.Enabled(),
		}
	}),
	cell.Provide(newManager),
)

type Config struct {
	// IPTablesLockTimeout defines the "-w" iptables option when the
	// iptables CLI is directly invoked from the Cilium agent.
	IPTablesLockTimeout time.Duration

	// DisableIptablesFeederRules specifies which chains will be excluded
	// when installing the feeder rules
	DisableIptablesFeederRules []string

	// IPTablesRandomFully defines the "--random-fully" iptables option when the
	// iptables CLI is directly invoked from the Cilium agent.
	IPTablesRandomFully bool

	// PrependIptablesChains, when enabled, prepends custom iptables chains instead of appending.
	PrependIptablesChains bool

	// EnableXTSocketFallback allows disabling of kernel's ip_early_demux
	// sysctl option if `xt_socket` kernel module is not available.
	EnableXTSocketFallback bool

	// IPTablesRemoveAWSRules enables the removal, on agent startup, of the
	// IPv4 iptables rules installed by the AWS VPC CNI plugin.
	IPTablesRemoveAWSRules bool
}

var defaultConfig = Config{
	IPTablesLockTimeout:        5 * time.Second,
	PrependIptablesChains:      true,
	DisableIptablesFeederRules: []string{},
	IPTablesRandomFully:        false,
	EnableXTSocketFallback:     true,
	IPTablesRemoveAWSRules:     false,
}

func (def Config) Flags(flags *pflag.FlagSet) {
	flags.Duration("iptables-lock-timeout", def.IPTablesLockTimeout, "Time to pass to each iptables invocation to wait for xtables lock acquisition")
	flags.StringSlice("disable-iptables-feeder-rules", def.DisableIptablesFeederRules, "Chains to ignore when installing feeder rules.")
	flags.Bool("iptables-random-fully", def.IPTablesRandomFully, "Set iptables flag random-fully on masquerading rules")
	flags.Bool("prepend-iptables-chains", def.PrependIptablesChains, "Prepend custom iptables chains instead of appending")
	flags.Bool("enable-xt-socket-fallback", def.EnableXTSocketFallback, "Enable fallback for missing xt_socket module")
	flags.Bool("iptables-remove-aws-rules", def.IPTablesRemoveAWSRules, "Remove the IPv4 iptables rules installed by the AWS VPC CNI plugin on startup")
}

type SharedConfig struct {
	TunnelingEnabled                bool
	TunnelPort                      uint16
	EnableTunneledDSR               bool
	NodeIpsetNeeded                 bool
	IptablesMasqueradingIPv4Enabled bool
	IptablesMasqueradingIPv6Enabled bool
	BPFMasqueradingIPv4Enabled      bool
	BPFMasqueradingIPv6Enabled      bool
	KubeProxyReplacement            bool

	EnableIPv4                  bool
	EnableIPv6                  bool
	EnableBPFTProxy             bool
	InstallNoConntrackIptRules  bool
	EnableEndpointRoutes        bool
	IPAM                        string
	EnableIPSec                 bool
	MasqueradeInterfaces        []string
	EnableMasqueradeRouteSource bool
	EnableL7Proxy               bool
	InstallIptRules             bool
	EnableWireguard             bool
}

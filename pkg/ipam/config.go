// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipam

import (
	"fmt"
	"net/netip"

	"github.com/spf13/pflag"

	"github.com/cilium/cilium/pkg/time"
)

const (
	// IPv4RangeName is the name of the option to set the per-node IPv4
	// endpoint prefix.
	IPv4RangeName = "ipv4-range"

	// IPv6RangeName is the name of the option to set the per-node IPv6
	// endpoint prefix.
	IPv6RangeName = "ipv6-range"

	// IPv6ClusterAllocCIDRName is the name of the option to set the IPv6 /64
	// CIDR used to derive per-node endpoint /96 CIDRs.
	IPv6ClusterAllocCIDRName = "ipv6-cluster-alloc-cidr"

	// CiliumNodeUpdateRateName is the name of the option to set the maximum
	// rate at which the CiliumNode custom resource is updated.
	CiliumNodeUpdateRateName = "ipam-cilium-node-update-rate"

	// MultiPoolPreAllocationName is the name of the option to set the
	// per-pool pre-allocation in multi-pool IPAM mode.
	MultiPoolPreAllocationName = "ipam-multi-pool-pre-allocation"

	// OnlyMasqueradeDefaultPoolName is the name of the option to only
	// masquerade flows from the default pool in multi-pool IPAM mode.
	OnlyMasqueradeDefaultPoolName = "only-masquerade-default-pool"

	// AutoCIDR indicates that the per-node endpoint prefix should be derived
	// automatically instead of being configured.
	AutoCIDR = "auto"

	// defaultMultiPoolPreAllocation is the pre-allocation applied to the
	// default pool when no pre-allocation is configured.
	defaultMultiPoolPreAllocation = "8"
)

// Config is the agent-side IPAM configuration.
type Config struct {
	IPv4Range                 string            `mapstructure:"ipv4-range"`
	IPv6Range                 string            `mapstructure:"ipv6-range"`
	IPv6ClusterAllocCIDR      netip.Prefix      `mapstructure:"ipv6-cluster-alloc-cidr"`
	CiliumNodeUpdateRate      time.Duration     `mapstructure:"ipam-cilium-node-update-rate"`
	MultiPoolPreAllocation    map[string]string `mapstructure:"ipam-multi-pool-pre-allocation"`
	OnlyMasqueradeDefaultPool bool              `mapstructure:"only-masquerade-default-pool"`
}

// DefaultConfig is the default agent-side IPAM configuration.
var DefaultConfig = Config{
	IPv4Range:                 AutoCIDR,
	IPv6Range:                 AutoCIDR,
	IPv6ClusterAllocCIDR:      netip.MustParsePrefix("f00d::/64"),
	CiliumNodeUpdateRate:      15 * time.Second,
	MultiPoolPreAllocation:    map[string]string{},
	OnlyMasqueradeDefaultPool: false,
}

func (def Config) Flags(flags *pflag.FlagSet) {
	flags.String(IPv4RangeName, def.IPv4Range, "Per-node IPv4 endpoint prefix, e.g. 10.16.0.0/16")
	flags.String(IPv6RangeName, def.IPv6Range, "Per-node IPv6 endpoint prefix, e.g. fd02:1:1::/96")
	flags.String(IPv6ClusterAllocCIDRName, def.IPv6ClusterAllocCIDR.String(), "IPv6 /64 CIDR used to allocate per node endpoint /96 CIDR")
	flags.Duration(CiliumNodeUpdateRateName, def.CiliumNodeUpdateRate, "Maximum rate at which the CiliumNode custom resource is updated")
	flags.StringToString(MultiPoolPreAllocationName, def.MultiPoolPreAllocation,
		fmt.Sprintf("Defines the minimum number of IPs a node should pre-allocate from each pool. "+
			"If unset, %s IPs are pre-allocated from the pool set by --ipam-default-ip-pool", defaultMultiPoolPreAllocation))
	flags.Bool(OnlyMasqueradeDefaultPoolName, def.OnlyMasqueradeDefaultPool,
		"When using multi-pool IPAM, only masquerade flows from the default IP pool. "+
			"This will preserve source IPs for pods from non-default IP pools. "+
			"Useful when combining multi-pool IPAM with BGP control plane. "+
			"This option must be combined with enable-bpf-masquerade.")
}

// Validate checks the configuration.
func (c Config) Validate() error {
	if !c.IPv6ClusterAllocCIDR.IsValid() {
		return fmt.Errorf("option --%s must be set", IPv6ClusterAllocCIDRName)
	}
	if c.IPv6ClusterAllocCIDR.Bits() != 64 {
		return fmt.Errorf("invalid CIDR value '%s' of option --%s: Prefix length must be /64",
			c.IPv6ClusterAllocCIDR, IPv6ClusterAllocCIDRName)
	}
	return nil
}

// IPv6ClusterAllocCIDRBase returns the base address of IPv6ClusterAllocCIDR.
func (c Config) IPv6ClusterAllocCIDRBase() netip.Addr {
	return c.IPv6ClusterAllocCIDR.Masked().Addr()
}

// MultiPoolPreAllocationOrDefault returns the configured multi-pool
// pre-allocation or, if none is configured, a default pre-allocation for
// defaultPool.
func (c Config) MultiPoolPreAllocationOrDefault(defaultPool string) map[string]string {
	if len(c.MultiPoolPreAllocation) == 0 {
		return map[string]string{defaultPool: defaultMultiPoolPreAllocation}
	}
	return c.MultiPoolPreAllocation
}

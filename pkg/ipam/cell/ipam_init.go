// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipamcell

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"

	datapathTables "github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/defaults"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipam"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/node"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/option"
)

type ipamInitializerParams struct {
	cell.In

	Logger              *slog.Logger
	DaemonConfig        *option.DaemonConfig
	IPAMConfig          ipam.Config
	DirectRoutingDevice datapathTables.DirectRoutingDevice
	DB                  *statedb.DB
	IPAM                *ipam.IPAM
	LocalNodeStore      *node.LocalNodeStore
}

type IPAMInitializer struct {
	logger              *slog.Logger
	daemonConfig        *option.DaemonConfig
	ipamConfig          ipam.Config
	directRoutingDevice datapathTables.DirectRoutingDevice
	db                  *statedb.DB
	ipam                *ipam.IPAM
	localNodeStore      *node.LocalNodeStore
}

func newIPAMInitializer(params ipamInitializerParams) *IPAMInitializer {
	return &IPAMInitializer{
		logger:              params.Logger,
		daemonConfig:        params.DaemonConfig,
		ipamConfig:          params.IPAMConfig,
		directRoutingDevice: params.DirectRoutingDevice,
		db:                  params.DB,
		ipam:                params.IPAM,
		localNodeStore:      params.LocalNodeStore,
	}
}

func (r *IPAMInitializer) ConfigureAndStartIPAM(ctx context.Context) error {
	// If the device has been specified, the IPv4AllocPrefix and the
	// IPv6AllocPrefix were already allocated before the k8s.Init().
	//
	// If the device hasn't been specified, k8s.Init() allocated the
	// IPv4AllocPrefix and the IPv6AllocPrefix from k8s node annotations.
	//
	// If k8s.Init() failed to retrieve the IPv4AllocPrefix we can try to derive
	// it from the node's addresses, preferring the router IP restored from the
	// CiliumNode resource.
	//
	// Then, we will calculate the IPv4 or IPv6 alloc prefix based on the IPv6
	// or IPv4 alloc prefix, respectively, retrieved by k8s node annotations.
	if r.ipamConfig.IPv4Range != ipam.AutoCIDR {
		allocCIDR, err := netip.ParsePrefix(r.ipamConfig.IPv4Range)
		if err != nil {
			return fmt.Errorf("invalid IPv4 allocation prefix --%s %q: %w",
				ipam.IPv4RangeName, r.ipamConfig.IPv4Range, err)
		}

		r.localNodeStore.Update(func(n *node.LocalNode) {
			n.IPv4AllocCIDR = nodeTypes.PrefixFrom(allocCIDR)
		})
	}

	if r.ipamConfig.IPv6Range != ipam.AutoCIDR {
		allocCIDR, err := netip.ParsePrefix(r.ipamConfig.IPv6Range)
		if err != nil {
			return fmt.Errorf("invalid IPv6 allocation prefix --%s %q: %w",
				ipam.IPv6RangeName, r.ipamConfig.IPv6Range, err)
		}

		r.localNodeStore.Update(func(n *node.LocalNode) {
			n.IPv6AllocCIDR = nodeTypes.PrefixFrom(allocCIDR)
		})
	}

	if err := r.AutoComplete(ctx); err != nil {
		return fmt.Errorf("cannot autocomplete node addresses: %w", err)
	}

	// start
	r.logger.Info("Initializing node addressing")
	// Set up ipam conf after init() because we might be running d.conf.KVStoreIPv4Registration
	return r.ipam.ConfigureAllocator(ctx)
}

func (r *IPAMInitializer) RestoreFinished() {
	r.ipam.RestoreFinished()
}

// AutoComplete completes the parts of addressing that can be auto derived
func (r *IPAMInitializer) AutoComplete(ctx context.Context) error {
	directRoutingDevice := ""
	drd, _ := r.directRoutingDevice.Get(ctx, r.db.ReadTxn())
	if drd != nil {
		directRoutingDevice = drd.Name
	}

	// initDefaultPrefix initializes the node address and allocation prefixes with
	// default values derived from the system. device can be set to the primary
	// network device of the system in which case the first address with global
	// scope will be regarded as the system's node address.
	r.localNodeStore.Update(func(n *node.LocalNode) {
		r.setDefaultPrefix(directRoutingDevice, n)
	})

	ln, err := r.localNodeStore.Get(ctx)
	if err != nil {
		return fmt.Errorf("failed to retrieve local node: %w", err)
	}

	if r.daemonConfig.EnableIPv6 && !ln.IPv6AllocCIDR.IsValid() {
		return fmt.Errorf("IPv6 allocation CIDR is not configured. Please specify --%s", ipam.IPv6RangeName)
	}

	if r.daemonConfig.EnableIPv4 && !ln.IPv4AllocCIDR.IsValid() {
		return fmt.Errorf("IPv4 allocation CIDR is not configured. Please specify --%s", ipam.IPv4RangeName)
	}

	return nil
}

func (r *IPAMInitializer) makeIPv6HostIP() netip.Addr {
	ipstr := "fc00::10CA:1"
	addr, err := netip.ParseAddr(ipstr)
	if err != nil {
		logging.Fatal(r.logger, "Unable to parse IP", logfields.Error, err, logfields.IPAddr, ipstr)
	}

	return addr
}

func (r *IPAMInitializer) setDefaultPrefix(device string, localNode *node.LocalNode) {
	if r.daemonConfig.EnableIPv4 {
		ip, err := node.FirstGlobalV4Addr(device, localNode.GetCiliumInternalIPv4().AsSlice())
		if err != nil {
			return
		}

		if !localNode.GetNodeIP(false).IsValid() {
			localNode.SetNodeInternalIP(iputil.AddrFromIP(ip))
		}

		ipv4range := localNode.IPv4AllocCIDR
		ipv6range := localNode.IPv6AllocCIDR

		if !ipv4range.IsValid() {
			// If the IPv6AllocRange is not nil then the IPv4 allocation should be
			// derived from the IPv6AllocRange.
			//                     vvvv vvvv
			// FD00:0000:0000:0000:0000:0000:0000:0000
			if ipv6range.IsValid() {
				b := ipv6range.Addr().As16()
				ip = net.IPv4(b[8], b[9], b[10], b[11])
			}
			v4range := fmt.Sprintf(defaults.DefaultIPv4Prefix+"/%d",
				ip.To4()[3], defaults.DefaultIPv4PrefixLen)
			allocCIDR, err := netip.ParsePrefix(v4range)
			if err != nil {
				logging.Panic(r.logger, "BUG: Invalid default IPv4 prefix",
					logfields.Error, err,
					logfields.V4Prefix, v4range,
				)
			}

			localNode.IPv4AllocCIDR = nodeTypes.PrefixFrom(allocCIDR)
			r.logger.Debug(
				"Using autogenerated IPv4 allocation range",
				logfields.V4Prefix, localNode.IPv4AllocCIDR,
			)
		}
	}

	if r.daemonConfig.EnableIPv6 {
		ipv4range := localNode.IPv4AllocCIDR
		ipv6range := localNode.IPv6AllocCIDR

		if !localNode.GetNodeIP(true).IsValid() {
			// Find a IPv6 node address first
			firstAddr, _ := node.FirstGlobalV6Addr(device, localNode.GetCiliumInternalIPv6().AsSlice())
			addr := iputil.AddrFromIP(firstAddr)
			if !addr.IsValid() {
				addr = r.makeIPv6HostIP()
			}
			localNode.SetNodeInternalIP(addr)
		}

		if !ipv6range.IsValid() {
			var allocCIDR netip.Prefix
			var logMessage string
			if ipv4range.IsValid() {
				// The IPv6 allocation should be derived from the IPv4 allocation.
				allocCIDR = ipv6AllocCIDRFromBase(r.ipamConfig.IPv6ClusterAllocCIDRBase(), localNode.IPv4AllocCIDR.Addr().As4())
				logMessage = "Using autogenerated IPv6 allocation range from IPv4 allocation"
			} else {
				// The IPv6 allocation is derived from the node's IPv6 address.
				nodeIP := localNode.GetNodeIP(true)
				if !nodeIP.IsValid() {
					// This should not happen, as we set the node IP above.
					logging.Panic(r.logger, "BUG: Node IPv6 address is not available to derive IPv6 pod CIDR")
				}

				// We use the last 4 bytes of the node's IPv6 address to build the pod CIDR.
				// This makes the allocation logic independent of IPv4.
				ip := nodeIP.As16()
				allocCIDR = ipv6AllocCIDRFromBase(r.ipamConfig.IPv6ClusterAllocCIDRBase(), [4]byte(ip[12:16]))
				logMessage = "Using autogenerated IPv6 allocation range from node IPv6"
			}

			localNode.IPv6AllocCIDR = nodeTypes.PrefixFrom(allocCIDR)
			r.logger.Debug(
				logMessage,
				logfields.V6Prefix, localNode.IPv6AllocCIDR,
			)
		}
	}
}

// ipv6AllocCIDRFromBase returns the per-node /96 IPv6 allocation CIDR made of
// the /64 cluster allocation base followed by suffix in bytes 8-11. This is
// the layout that the IPv4 allocation CIDR is derived back from in
// setDefaultPrefix.
func ipv6AllocCIDRFromBase(base netip.Addr, suffix [4]byte) netip.Prefix {
	addr := base.As16()
	copy(addr[8:12], suffix[:])
	return netip.PrefixFrom(netip.AddrFrom16(addr), 96)
}

// ValidatePostInit validates the entire addressing setup and completes it as
// required
func (r *IPAMInitializer) ValidatePostInit(ctx context.Context) error {
	ln, err := r.localNodeStore.Get(ctx)
	if err != nil {
		return fmt.Errorf("failed to retrieve local node: %w", err)
	}

	if r.daemonConfig.EnableIPv4 {
		if !ln.GetNodeIP(false).IsValid() {
			return fmt.Errorf("external IPv4 node address could not be derived, please configure via --ipv4-node")
		}
	}

	if r.daemonConfig.TunnelingEnabled() && !ln.GetNodeIP(false).IsValid() && !ln.GetNodeIP(true).IsValid() {
		return fmt.Errorf("external node address could not be derived, please configure via --ipv4-node or --ipv6-node")
	}

	if r.daemonConfig.EnableIPv4 && !ln.GetCiliumInternalIPv4().IsValid() {
		return fmt.Errorf("BUG: Internal IPv4 node address was not configured")
	}

	return nil
}

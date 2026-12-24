// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
	"net/netip"

	plugin "github.com/cilium/cilium/pkg/datapath/plugins/types"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/datapath/xdp"
	"github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/maglev"
	"github.com/cilium/cilium/pkg/slices"
	"github.com/cilium/cilium/pkg/svcrouteconfig"
)

type ChangeHandler interface {
	// NodeConfigurationChanged is called when the local node configuration
	// has changed
	NodeConfigurationChanged(config Config) error
}

// Config represents the configuration of the local node
//
// This configuration struct is immutable even when passed by reference.
// When the configuration is changed at runtime a new instance is allocated
// and passed down.
//
// +deepequal-gen=true
// +deepequal-gen:private-method=true
type Config struct {
	// ClusterID is the immutable identifier of the local cluster.
	ClusterID uint32

	// Number of bits of the identity reserved for the Cluster ID.
	ClusterIDBits uint32

	// NodeIPv4 is the primary IPv4 address of this node.
	// Mutable at runtime.
	// +deepequal-gen=false
	NodeIPv4 netip.Addr

	// NodeIPv6 is the primary IPv6 address of this node.
	// Mutable at runtime.
	// +deepequal-gen=false
	NodeIPv6 netip.Addr

	// CiliumInternalIPv4 is the internal IP address assigned to the cilium_host
	// interface.
	// Immutable at runtime.
	// +deepequal-gen=false
	CiliumInternalIPv4 netip.Addr

	// CiliumInternalIPv6 is the internal IP address assigned to the cilium_host
	// interface.
	// Immutable at runtime.
	// +deepequal-gen=false
	CiliumInternalIPv6 netip.Addr

	// Interface index of the cilium_host device
	CiliumHostIfIndex uint32

	// MAC address of the cilium_host device.
	CiliumHostMAC mac.MAC

	// Interface index of the cilium_net device
	CiliumNetIfIndex uint32

	// MAC address of the cilium_net device.
	CiliumNetMAC mac.MAC

	// NativeRoutingCIDRIPv4 is the v4 CIDR in which pod IPs are routable.
	// +deepequal-gen=false
	NativeRoutingCIDRIPv4 netip.Prefix

	// NativeRoutingCIDRIPv6 is the v4 CIDR in which pod IPs are routable.
	// +deepequal-gen=false
	NativeRoutingCIDRIPv6 netip.Prefix

	// LoopbackIPv4 is the source address used for SNAT when a Pod talks to itself
	// over a Service.
	//
	// Immutable at runtime.
	// +deepequal-gen=false
	ServiceLoopbackIPv4 netip.Addr

	// ServiceLoopbackIPv6 is the source address used for SNAT when a Pod talks to itself
	// over a Service.
	// Immutable at runtime.
	// +deepequal-gen=false
	ServiceLoopbackIPv6 netip.Addr

	// Devices is the native network devices selected for datapath use.
	// Mutable at runtime.
	Devices []*tables.Device

	// DirectRoutingDevice is the device used in direct routing mode.
	// Mutable at runtime.
	DirectRoutingDevice *tables.Device

	// LoadBalancerRSS contains the resolved source prefixes used for DSR IPIP RSS.
	// +deepequal-gen=false
	LoadBalancerRSS loadbalancer.RSSConfig

	// NodeAddresses are the IP addresses of the local node that are considered
	// as this node's addresses. From this set we pick the addresses that are
	// used as NodePort frontends and the addresses to use for BPF masquerading.
	// Mutable at runtime.
	NodeAddresses []tables.NodeAddress

	// DeriveMasqIPAddrFromDevice overrides the interface name to use for deriving
	// the masquerading IP address for the node.
	DeriveMasqIPAddrFromDevice string

	// SNATCollisionRetries is the maximum number of port allocation retries.
	// This field is immutable at runtime.
	SNATCollisionRetries uint16

	// HostEndpointID is the endpoint ID assigned to the host endpoint.
	// Immutable at runtime.
	HostEndpointID uint64

	// DeviceMTU is the MTU used on workload facing devices.
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	DeviceMTU int

	// RouteMTU is the MTU used on the network.
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	RouteMTU int

	// RoutePostEncryptMTU is the MTU without the encryption overhead
	// included.
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	RoutePostEncryptMTU int

	// AuxiliaryPrefixes is the list of auxiliary prefixes that should be
	// configured in addition to the node PodCIDR
	//
	// This field is mutable. The implementation of
	// NodeConfigurationChanged() must adjust the routes accordingly.
	AuxiliaryPrefixes []ip.Prefix

	// EnableIPv4 enables use of IPv4. Routing to the IPv4 allocation CIDR
	// of other nodes must be enabled.
	//
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	EnableIPv4 bool

	// EnableIPv6 enables use of IPv6. Routing to the IPv6 allocation CIDR
	// of other nodes must be enabled.
	//
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	EnableIPv6 bool

	// EnableEncapsulation enables use of encapsulation in communication
	// between nodes.
	//
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	EnableEncapsulation bool

	// EnableTunnelMode enables routing pod traffic towards remote nodes
	// through the tunnel. Differently from EnableEncapsulation, it can also
	// be set when tunneling is not the primary routing mode, but a feature
	// requires tunnel routing.
	EnableTunnelMode bool

	// Interface index of the VXLAN/GENEVE encapsulation device.
	EncapIfIndex uint32

	// Interface index of the IPv4 IPIP encapsulation device.
	Encap4IfIndex uint32

	// Interface index of the IPv6 IPIP encapsulation device.
	Encap6IfIndex uint32

	// RequiresNativeRouting returns true if the node requires native routing to setup.
	RequiresNativeRouting bool

	// TunnelProtocol is the datapath ID of the encapsulation protocol
	// (0 if disabled, 1 for VXLAN, 2 for Geneve).
	//
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	TunnelProtocol tunnel.BPFEncapProtocol

	// TunnelPort is the UDP port used by the tunnel protocol (0 if disabled).
	//
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	TunnelPort uint16

	// EnableAutoDirectRouting enables the use of direct routes for
	// communication between nodes if two nodes have direct L2
	// connectivity.
	//
	// EnableAutoDirectRouting must be compatible with EnableEncapsulation
	// and must provide a fallback to use encapsulation if direct routing
	// is not feasible and encapsulation is enabled.
	//
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	EnableAutoDirectRouting bool

	// DirectRoutingSkipUnreachable will skip any direct routes between
	// nodes if they have different L2 connectivity, only adding L2 routes
	// if the underlying L2 shares the same gateway.
	//
	// This field is immutable at runtime. The value will not change in
	// subsequent calls to NodeConfigurationChanged().
	DirectRoutingSkipUnreachable bool

	// EnableLocalNodeRoute enables installation of the route which points
	// the allocation prefix of the local node. Disabling this option is
	// useful when another component is responsible for the routing of the
	// allocation CIDR IPs into Cilium endpoints.
	EnableLocalNodeRoute bool

	// DatapathIsLayer2 holds the configuration for whether the underlying
	// connector to Pods on this node operate at Layer 2.
	DatapathIsLayer2 bool

	// DatapathIsNetkit holds the configuration for whether the underlying
	// connector to pods on this node is Netkit or not.
	DatapathIsNetkit bool

	// EnableWireguard is used to check if we need to attach to the native
	// device and to cilium_wg0.
	EnableWireguard bool

	// EnableNodeEncryption enables encryption for host-originated, non-pod traffic.
	EnableNodeEncryption bool

	// EnableBandwidthManager enables BPF bandwidth manager (EDT)
	EnableBandwidthManager bool

	// EnableQoS enables Network QoS marking of endpoint traffic.
	EnableQoS bool

	// Ephemeral port range minimun.
	EphemeralMin uint16

	// Index of the cilium_wg0 interface if enabled.
	WireguardIfIndex uint32

	// EnableIPSec enables IPSec routes
	EnableIPSec bool

	// EnablePolicyAccounting enables maintaining packet and byte counters for every
	// network endpoint.
	EnablePolicyAccounting bool

	// Enable per flow (conntrack) statistics
	EnableConntrackAccounting bool

	// IPv4PodSubnets is a list of IPv4 subnets that pod IPs are assigned from
	// these are then used when encryption is enabled to configure the node
	// for encryption over these subnets at node initialization.
	IPv4PodSubnets []ip.Prefix

	// IPv6PodSubnets is a list of IPv6 subnets that pod IPs are assigned from
	// these are then used when encryption is enabled to configure the node
	// for encryption over these subnets at node initialization.
	IPv6PodSubnets []ip.Prefix

	// VLANFilter contains the resolved VLAN bypass configuration for native devices.
	VLANFilter VLANFilter

	// XDPConfig holds configuration options to determine how the node should
	// handle XDP programs.
	XDPConfig xdp.Config

	// LBConfig holds the configuration options for load-balancing
	LBConfig loadbalancer.Config

	// EnableLocalRedirectPolicy enables redirect policies to redirect traffic within nodes.
	EnableLocalRedirectPolicy bool

	// Maglev configuration provides the maglev table sizes and seeds for
	// the BPF programs.
	MaglevConfig maglev.Config

	KPRConfig kpr.KPRConfig

	SvcRouteConfig svcrouteconfig.RoutesConfig

	Plugins plugin.Plugins

	// EnableMulticast enables multicast support.
	EnableMulticast bool

	// EnableActiveConnectionTracking enables active connection tracking support.
	EnableActiveConnectionTracking bool
}

// DeepEqual compares two LocalNodeConfiguration structs for equality.
func (cfg *Config) DeepEqual(other *Config) bool {
	if other == nil {
		return false
	}
	// Manually compare netip.Addr and netip.Prefix fields
	if cfg.NodeIPv4 != other.NodeIPv4 {
		return false
	}
	if cfg.NodeIPv6 != other.NodeIPv6 {
		return false
	}
	if cfg.CiliumInternalIPv4 != other.CiliumInternalIPv4 {
		return false
	}
	if cfg.CiliumInternalIPv6 != other.CiliumInternalIPv6 {
		return false
	}
	if cfg.ServiceLoopbackIPv4 != other.ServiceLoopbackIPv4 {
		return false
	}
	if cfg.ServiceLoopbackIPv6 != other.ServiceLoopbackIPv6 {
		return false
	}
	if cfg.NativeRoutingCIDRIPv4 != other.NativeRoutingCIDRIPv4 {
		return false
	}
	if cfg.NativeRoutingCIDRIPv6 != other.NativeRoutingCIDRIPv6 {
		return false
	}
	if cfg.LoadBalancerRSS != other.LoadBalancerRSS {
		return false
	}
	// Call generated `deepEqual` method which compares all other fields
	return cfg.deepEqual(other)
}

func (cfg *Config) DeviceNames() []string {
	return tables.DeviceNames(cfg.Devices)
}

func (cfg *Config) GetIPv4PodSubnets() []netip.Prefix {
	return slices.Map(cfg.IPv4PodSubnets, ip.Prefix.Unwrap)
}

func (cfg *Config) GetIPv6PodSubnets() []netip.Prefix {
	return slices.Map(cfg.IPv6PodSubnets, ip.Prefix.Unwrap)
}

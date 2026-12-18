// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/cilium/statedb"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/connector"
	ipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/types"
	"github.com/cilium/cilium/pkg/datapath/linux/sysctl"
	plugin "github.com/cilium/cilium/pkg/datapath/plugins/types"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/datapath/xdp"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/ip"
	ipamOption "github.com/cilium/cilium/pkg/ipam/option"
	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/maglev"
	"github.com/cilium/cilium/pkg/maps/nat"
	"github.com/cilium/cilium/pkg/mtu"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	cslices "github.com/cilium/cilium/pkg/slices"
	"github.com/cilium/cilium/pkg/svcrouteconfig"
	wgTypes "github.com/cilium/cilium/pkg/wireguard/types"
)

// newLocalNodeConfig constructs LocalNodeConfiguration from the global agent
// data sources.

// LocalNodeConfiguration encapsulates the datapath relevant part of dynamic
// state of the agent, which allows the datapath code to operate against a
// pure data struct rather than complex APIs. When this data changes a new
// LocalNodeConfiguration instance is generated. Previous LocalNodeConfiguration
// is never mutated in-place.
//
// Each returned watch channel is closed when the piece of state it tracks
// changes; the caller should wait on all of them. For recoverable errors, a
// single watch channel is returned that is closed once the failing condition
// changes.
func newLocalNodeConfig(
	ctx context.Context,
	daemon *option.DaemonConfig,
	localNode node.LocalNode,
	sysctlOps sysctl.Sysctl,
	clusterInfo cmtypes.ClusterInfo,
	tunnelCfg tunnel.Config,
	txn statedb.ReadTxn,
	directRoutingDevTbl tables.DirectRoutingDevice,
	devices statedb.Table[*tables.Device],
	nodeAddresses statedb.Table[tables.NodeAddress],
	masqInterface string,
	xdpConfig xdp.Config,
	lbConfig loadbalancer.Config,
	localRedirectPolicyEnabled bool,
	kprCfg kpr.KPRConfig,
	svcCfg svcrouteconfig.RoutesConfig,
	maglevConfig maglev.Config,
	mtuTbl statedb.Table[mtu.RouteMTU],
	wgAgent wgTypes.Agent,
	ipsecCfg ipsec.Config,
	bandwidthManagerEnabled bool,
	connectorConfig connector.Config,
	plugins plugin.Plugins,
	multicastEnabled bool,
	activeConnectionTrackingEnabled bool,
) (config.Config, []<-chan struct{}, error) {
	auxPrefixes := []ip.Prefix{}

	if daemon.IPv4ServiceRange.IsValid() {
		auxPrefixes = append(auxPrefixes, ip.PrefixFrom(daemon.IPv4ServiceRange))
	}

	if daemon.IPv6ServiceRange.IsValid() {
		auxPrefixes = append(auxPrefixes, ip.PrefixFrom(daemon.IPv6ServiceRange))
	}

	nativeDevices, _ := tables.SelectedDevices(devices, txn)
	// Explicitly bypassed VLANs may be represented by VLAN devices that are not
	// selected for datapath attachment. Watch all devices so adding or removing
	// such a VLAN causes the filter configuration to be recalculated.
	_, devsWatch := devices.AllWatch(txn)
	nodeAddrsIter, addrsWatch := nodeAddresses.AllWatch(txn)
	mtuRoute, _, mtuWatch, _ := mtuTbl.GetWatch(txn, mtu.MTURouteByPrefix(mtu.DefaultPrefixV4))

	vlanFilter, err := resolveVLANFilters(nativeDevices, daemon.VLANBPFBypass)
	if err != nil {
		return config.Config{}, []<-chan struct{}{devsWatch}, fmt.Errorf("resolving VLAN filters: %w", err)
	}

	watchChans := []<-chan struct{}{devsWatch, addrsWatch, mtuWatch}
	var directRoutingDevice *tables.Device
	if option.Config.DirectRoutingDeviceRequired(kprCfg, wgAgent.Enabled()) {
		drd, directRoutingDevWatch := directRoutingDevTbl.Get(ctx, txn)
		if drd == nil {
			// If the direct routing device is not present return the watch channel along with an error.
			// Watch channel will be closed when there is an update to the DirectRouting device configuration.
			return config.Config{}, []<-chan struct{}{directRoutingDevWatch}, errors.New("direct routing device required but not configured")
		}

		// Ensure the device has at least one usable address for the enabled
		// address families. If not, return the watch channel so we retry as
		// soon as the device's addresses change.
		if !directRoutingDeviceHasAddr(drd) {
			return config.Config{}, []<-chan struct{}{directRoutingDevWatch},
				fmt.Errorf("direct routing device %s has no usable addresses", drd.Name)
		}

		watchChans = append(watchChans, directRoutingDevWatch)
		directRoutingDevice = drd
	}

	var wgIndex uint32
	if wgAgent.Enabled() {
		var err error
		wgIndex, err = wgAgent.IfaceIndex()
		if err != nil {
			return config.Config{}, nil, fmt.Errorf("getting Wireguard device index: %w", err)
		}
	}

	ephemeralMin, err := getEphemeralPortRangeMin(sysctlOps)
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("getting ephemeral port range minimun: %w", err)
	}

	hostEndpointID, _ := node.GetEndpointID()

	ciliumHostDevice, _, hostWatch, ok := devices.GetWatch(txn, tables.DeviceByName(defaults.HostDevice))
	if !ok {
		return config.Config{}, []<-chan struct{}{hostWatch}, fmt.Errorf("failed to look up link '%s'", defaults.HostDevice)
	}
	watchChans = append(watchChans, hostWatch)
	ciliumHostMAC, err := mac.ParseMAC(ciliumHostDevice.HardwareAddr.String())
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("failed to parse hardware address of '%s': %w", defaults.HostDevice, err)
	}

	ciliumNetDevice, _, netWatch, ok := devices.GetWatch(txn, tables.DeviceByName(defaults.SecondHostDevice))
	if !ok {
		return config.Config{}, []<-chan struct{}{netWatch}, fmt.Errorf("failed to look up link '%s'", defaults.SecondHostDevice)
	}
	watchChans = append(watchChans, netWatch)
	ciliumNetMAC, err := mac.ParseMAC(ciliumNetDevice.HardwareAddr.String())
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("failed to parse hardware address of '%s': %w", defaults.SecondHostDevice, err)
	}

	var encapIfIndex uint32
	if tunnelCfg.EncapProtocol() != tunnel.Disabled {
		dev, _, watch, ok := devices.GetWatch(txn, tables.DeviceByName(tunnelCfg.DeviceName()))
		if !ok {
			return config.Config{}, []<-chan struct{}{watch}, fmt.Errorf("failed to look up VXLAN/GENEVE tunnel device '%s'", tunnelCfg.DeviceName())
		}
		watchChans = append(watchChans, watch)
		encapIfIndex = uint32(dev.Index)
	}

	var encap4IfIndex, encap6IfIndex uint32
	if daemon.UnsafeDaemonConfigOption.EnableIPIPDevices {
		if daemon.EnableIPv4 {
			dev, _, watch, ok := devices.GetWatch(txn, tables.DeviceByName(defaults.IPIPv4Device))
			if !ok {
				return config.Config{}, []<-chan struct{}{watch}, fmt.Errorf("failed to look up IPv4 IPIP device '%s'", defaults.IPIPv4Device)
			}
			watchChans = append(watchChans, watch)
			encap4IfIndex = uint32(dev.Index)
		}
		if daemon.EnableIPv6 {
			dev, _, watch, ok := devices.GetWatch(txn, tables.DeviceByName(defaults.IPIPv6Device))
			if !ok {
				return config.Config{}, []<-chan struct{}{watch}, fmt.Errorf("failed to look up IPv6 IPIP device '%s'", defaults.IPIPv6Device)
			}
			watchChans = append(watchChans, watch)
			encap6IfIndex = uint32(dev.Index)
		}
	}

	// Validate Encryption Strict Mode Egress
	nodeIPv4 := localNode.GetNodeIP(false)
	nodeIPv6 := localNode.GetNodeIP(true)
	if err := validateEncryptionStrictEgressNodeIPs(daemon, nodeIPv4, nodeIPv6); err != nil {
		return config.Config{}, nil, err
	}

	lbRSSCfg := loadbalancer.NewRSSConfig(
		daemon.UnsafeDaemonConfigOption.LoadBalancerRSSv4,
		daemon.UnsafeDaemonConfigOption.LoadBalancerRSSv6,
		directRoutingDevice,
	)

	return config.Config{
		ClusterID:                      localNode.ClusterID,
		ClusterIDBits:                  clusterInfo.GetClusterIDBits(),
		NodeIPv4:                       nodeIPv4,
		NodeIPv6:                       nodeIPv6,
		CiliumInternalIPv4:             localNode.GetCiliumInternalIPv4(),
		CiliumInternalIPv6:             localNode.GetCiliumInternalIPv6(),
		CiliumNetIfIndex:               uint32(ciliumNetDevice.Index),
		CiliumNetMAC:                   ciliumNetMAC,
		CiliumHostIfIndex:              uint32(ciliumHostDevice.Index),
		CiliumHostMAC:                  ciliumHostMAC,
		NativeRoutingCIDRIPv4:          localNode.RemoteSNATDstAddrExclusionCIDRv4(),
		NativeRoutingCIDRIPv6:          localNode.RemoteSNATDstAddrExclusionCIDRv6(),
		ServiceLoopbackIPv4:            localNode.Local.ServiceLoopbackIPv4,
		ServiceLoopbackIPv6:            localNode.Local.ServiceLoopbackIPv6,
		Devices:                        nativeDevices,
		NodeAddresses:                  statedb.Collect(nodeAddrsIter),
		DirectRoutingDevice:            directRoutingDevice,
		LoadBalancerRSS:                lbRSSCfg,
		DeriveMasqIPAddrFromDevice:     masqInterface,
		SNATCollisionRetries:           nat.SnatCollisionRetries,
		HostEndpointID:                 hostEndpointID,
		DeviceMTU:                      mtuRoute.DeviceMTU,
		RouteMTU:                       mtuRoute.RouteMTU,
		RoutePostEncryptMTU:            mtuRoute.RoutePostEncryptMTU,
		AuxiliaryPrefixes:              auxPrefixes,
		EnableIPv4:                     daemon.EnableIPv4,
		EnableIPv6:                     daemon.EnableIPv6,
		EnableEncapsulation:            daemon.TunnelingEnabled(),
		EnableTunnelMode:               tunnelCfg.RoutingEnabled(),
		EncapIfIndex:                   encapIfIndex,
		Encap4IfIndex:                  encap4IfIndex,
		Encap6IfIndex:                  encap6IfIndex,
		RequiresNativeRouting:          daemon.RequiresNativeRouting(),
		TunnelProtocol:                 tunnelCfg.EncapProtocol().ToDpID(),
		TunnelPort:                     tunnelCfg.Port(),
		EnableAutoDirectRouting:        daemon.EnableAutoDirectRouting,
		EphemeralMin:                   uint16(ephemeralMin),
		DirectRoutingSkipUnreachable:   daemon.DirectRoutingSkipUnreachable,
		EnableLocalNodeRoute:           daemon.EnableLocalNodeRoute && daemon.IPAM != ipamOption.IPAMENI && daemon.IPAM != ipamOption.IPAMAzure && daemon.IPAM != ipamOption.IPAMAlibabaCloud,
		EnableWireguard:                wgAgent.Enabled(),
		EnableNodeEncryption:           wgAgent.Enabled() && daemon.NodeEncryptionEnabled(),
		EnableBandwidthManager:         bandwidthManagerEnabled,
		EnablePolicyAccounting:         daemon.PolicyAccounting,
		WireguardIfIndex:               wgIndex,
		EnableIPSec:                    ipsecCfg.Enabled(),
		EnableConntrackAccounting:      daemon.BPFConntrackAccounting,
		IPv4PodSubnets:                 podSubnets(cslices.Map(daemon.IPv4PodSubnets, ip.PrefixFrom), localNode.Local.IPv4PodSubnets),
		IPv6PodSubnets:                 podSubnets(cslices.Map(daemon.IPv6PodSubnets, ip.PrefixFrom), localNode.Local.IPv6PodSubnets),
		XDPConfig:                      xdpConfig,
		LBConfig:                       lbConfig,
		EnableLocalRedirectPolicy:      localRedirectPolicyEnabled,
		KPRConfig:                      kprCfg,
		SvcRouteConfig:                 svcCfg,
		MaglevConfig:                   maglevConfig,
		DatapathIsLayer2:               connectorConfig.GetOperationalMode().IsLayer2(),
		DatapathIsNetkit:               connectorConfig.GetOperationalMode().IsNetkit(),
		VLANFilter:                     vlanFilter,
		Plugins:                        plugins,
		EnableMulticast:                multicastEnabled,
		EnableActiveConnectionTracking: activeConnectionTrackingEnabled,
	}, watchChans, nil
}

func validateEncryptionStrictEgressNodeIPs(daemon *option.DaemonConfig, nodeIPv4, nodeIPv6 netip.Addr) error {
	if !daemon.EnableEncryptionStrictModeEgress {
		return nil
	}

	for _, prefix := range daemon.EncryptionStrictEgressCIDRs {
		nodeIP, family := nodeIPv4, "IPv4"
		if prefix.Addr().Is6() {
			nodeIP, family = nodeIPv6, "IPv6"
		}

		if !nodeIP.IsValid() {
			return fmt.Errorf("unable to determine node %s address required by strict CIDR %s", family, prefix)
		}
		if prefix.Contains(nodeIP) && !daemon.EncryptionStrictEgressAllowRemoteNodeIdentities {
			return fmt.Errorf("encryption strict mode is enabled but the node's %s address %s is within strict CIDR %s; this will cause the node to drop its own traffic; either disable strict egress encryption or set --%s=true",
				family, nodeIP, prefix, option.EncryptionStrictEgressAllowRemoteNodeIdentities)
		}
	}

	return nil
}

// podSubnets returns the explicitly configured pod subnets, falling back to
// the ones derived from the cloud provider. The derived subnets are empty for
// every IPAM mode that does not allocate pod IPs out of cloud provider
// subnets, so no mode check is needed here.
func podSubnets(configured, derived []ip.Prefix) []ip.Prefix {
	if len(configured) > 0 {
		return configured
	}
	return derived
}

// getEphemeralPortRangeMin returns the minimum ephemeral port from
// net.ipv4.ip_local_port_range.
func getEphemeralPortRangeMin(sysctl sysctl.Sysctl) (int, error) {
	ephemeralPortRangeStr, err := sysctl.Read([]string{"net", "ipv4", "ip_local_port_range"})
	if err != nil {
		return 0, fmt.Errorf("unable to read net.ipv4.ip_local_port_range: %w", err)
	}
	ephemeralPortRange := strings.Split(ephemeralPortRangeStr, "\t")
	if len(ephemeralPortRange) != 2 {
		return 0, fmt.Errorf("invalid ephemeral port range: %s", ephemeralPortRangeStr)
	}
	ephemeralPortMin, err := strconv.Atoi(ephemeralPortRange[0])
	if err != nil {
		return 0, fmt.Errorf("unable to parse min port value %s for ephemeral range: %w",
			ephemeralPortRange[0], err)
	}

	return ephemeralPortMin, nil
}

// directRoutingDeviceHasAddr returns true if the device has at least one
// usable address for the enabled address families.
func directRoutingDeviceHasAddr(dev *tables.Device) bool {
	for _, addr := range dev.Addrs {
		if addr.Addr.IsUnspecified() {
			continue
		}
		if option.Config.EnableIPv4 && addr.Addr.Is4() {
			return true
		}
		if option.Config.EnableIPv6 && addr.Addr.Is6() {
			return true
		}
	}
	return false
}

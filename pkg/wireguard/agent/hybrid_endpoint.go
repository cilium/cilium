// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package agent

import (
	"net"
	"net/netip"

	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/node"
)

// hybridEndpoint returns the endpoint of a peer in hybrid routing mode. The
// nodes inside the native routing CIDR reach each other by their node IPs. A
// node outside of it has no route to these addresses and contacts the peer by
// its ExternalIP instead. The peer is then allowed to send from this address:
// it is the source in the outer header of its tunnel packets.
//
// It must be called before the node IPs and the endpoint of peer are updated.
func (a *Agent) hybridEndpoint(nodeName string, peer *peerConfig, endpoint *net.UDPAddr) *net.UDPAddr {
	if !a.config.TunnelingEnabled || !a.config.RequiresNativeRouting {
		return endpoint
	}

	nodeIP := iputil.AddrFromIP(endpoint.IP)
	used := peer.usedExternalIP()
	externalIP := a.externalIPToContact(nodeName, nodeIP, used)

	// The endpoint is written to the kernel only together with an allowed IP.
	if used.IsValid() && used != externalIP {
		peer.queueAllowedIPsRemove(netip.PrefixFrom(used, used.BitLen()))
		peer.queueAllowedIPsInsert(netip.PrefixFrom(nodeIP, nodeIP.BitLen()))
	}
	if !externalIP.IsValid() {
		return endpoint
	}
	if externalIP != used {
		peer.queueAllowedIPsInsert(netip.PrefixFrom(externalIP, externalIP.BitLen()))
		a.logger.Info(
			"Contacting peer by its ExternalIP, its node IP is inside the native routing CIDR",
			logfields.NodeName, nodeName,
			logfields.Endpoint, externalIP,
		)
	}
	return &net.UDPAddr{IP: externalIP.AsSlice(), Port: endpoint.Port}
}

// sharedAddressSpace is the range of carrier-grade NAT, RFC 6598.
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// externalIPToContact returns the ExternalIP to contact a node by, or the zero
// value if its node IP is to be used. The ExternalIP used so far is kept when
// the node lost it: the node IP is out of reach from here anyway.
func (a *Agent) externalIPToContact(nodeName string, nodeIP, used netip.Addr) netip.Addr {
	nativeCIDR := a.config.IPv4NativeRoutingCIDR
	if nodeIP.Is6() {
		nativeCIDR = a.config.IPv6NativeRoutingCIDR
	}
	if !nativeCIDR.Contains(nodeIP) {
		return netip.Addr{}
	}

	txn := a.db.ReadTxn()
	local, _, found := a.nodes.Get(txn, node.LocalNodeQuery)
	if !found {
		return netip.Addr{}
	}
	localIP, localExternalIP := nodeIPs(local, nodeIP.Is6())
	if !localIP.IsValid() || nativeCIDR.Contains(localIP) {
		return netip.Addr{}
	}

	remote, _, found := a.nodes.Get(txn, node.NodeByName(nodeName))
	if !found {
		return used
	}
	_, externalIP := nodeIPs(remote, nodeIP.Is6())
	if !externalIP.IsGlobalUnicast() || externalIP.IsPrivate() ||
		sharedAddressSpace.Contains(externalIP) || nativeCIDR.Contains(externalIP) ||
		externalIP == localIP || externalIP == localExternalIP {
		a.logger.Warn(
			"Peer has no usable ExternalIP, its node IP is inside the native routing CIDR and may be out of reach",
			logfields.NodeName, nodeName,
		)
		return used
	}
	return externalIP
}

func nodeIPs(n *node.Node, ipv6 bool) (nodeIP, externalIP netip.Addr) {
	if ipv6 {
		return n.GetNodeIP(true), n.GetNodeExternalIPv6()
	}
	return n.GetNodeIP(false), n.GetNodeExternalIPv4()
}

// usedExternalIP returns the ExternalIP the peer is contacted by, or the zero
// value if its endpoint is the node IP.
func (p *peerConfig) usedExternalIP() netip.Addr {
	if p.endpoint == nil || p.endpoint.IP.Equal(p.nodeIPv4) || p.endpoint.IP.Equal(p.nodeIPv6) {
		return netip.Addr{}
	}
	return iputil.AddrFromIP(p.endpoint.IP)
}

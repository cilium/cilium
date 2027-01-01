// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"context"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	endpointtypes "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/netns"
)

func (e *Endpoint) configureServiceLoopbackRoute(ctx context.Context) error {
	if !e.IPv6.Is6() || e.IsHost() || e.containerNetnsPath == "" ||
		e.IsProperty(endpointtypes.PropertyAtHostNS) ||
		e.IsProperty(endpointtypes.PropertyFakeEndpoint) ||
		e.IsProperty(endpointtypes.PropertySkipBPFPolicy) {
		return nil
	}

	localNode, err := e.localNodeStore.Get(ctx)
	if err != nil {
		return err
	}
	if localNode.Local == nil || !localNode.Local.ServiceLoopbackIPv6.IsLinkLocalUnicast() {
		return nil
	}
	loopback := localNode.Local.ServiceLoopbackIPv6

	ns, err := netns.OpenPinned(e.containerNetnsPath)
	if err != nil {
		return fmt.Errorf("open endpoint network namespace: %w", err)
	}
	defer ns.Close()

	return ns.Do(func() error {
		link, err := safenetlink.LinkByName(e.containerIfName)
		if err != nil {
			return err
		}
		switch link.Type() {
		case "veth", "netkit":
		default:
			return nil
		}

		addrs, err := safenetlink.AddrList(link, netlink.FAMILY_V6)
		if err != nil {
			return err
		}
		source := e.IPv6.AsSlice()
		if !slices.ContainsFunc(addrs, func(addr netlink.Addr) bool { return addr.IP.Equal(source) }) {
			return fmt.Errorf("endpoint IPv6 address %s is not assigned to %s", e.IPv6, e.containerIfName)
		}

		// Wildcard UDP replies otherwise select a link-local source, which fails
		// endpoint source validation. Keep the hairpin SNAT identity unchanged.
		route := netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       netipx.AddrIPNet(loopback),
			Src:       source,
			Table:     unix.RT_TABLE_MAIN,
			Protocol:  unix.RTPROT_STATIC,
		}
		routes, err := safenetlink.RouteListFiltered(netlink.FAMILY_V6, &route,
			netlink.RT_FILTER_OIF|netlink.RT_FILTER_DST|netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		// Respect an existing explicit route on this interface.
		if len(routes) != 0 {
			return nil
		}
		// Append permits separate, interface-scoped routes in multi-interface Pods.
		return netlink.RouteAppend(&route)
	})
}

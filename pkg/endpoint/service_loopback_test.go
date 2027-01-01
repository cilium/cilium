// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	endpointtypes "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/compute"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
	"github.com/cilium/cilium/pkg/time"
)

func serviceLoopbackEndpoint(ns *netns.NetNS, ifName, podIP, loopback string) *Endpoint {
	localNode := node.LocalNode{
		Local: &node.LocalNodeInfo{ServiceLoopbackIPv6: netip.MustParseAddr(loopback)},
	}
	return &Endpoint{
		IPv6:               netip.MustParseAddr(podIP),
		containerIfName:    ifName,
		containerNetnsPath: fmt.Sprintf("/proc/self/fd/%d", ns.FD()),
		localNodeStore:     node.NewTestLocalNodeStore(localNode),
	}
}

func TestServiceLoopbackRouteSkipped(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Endpoint)
	}{
		{"IPv4 only", func(e *Endpoint) { e.IPv6 = netip.Addr{} }},
		{"host", func(e *Endpoint) { e.isHost = true }},
		{"missing namespace", func(e *Endpoint) { e.containerNetnsPath = "" }},
		{"without policy datapath", func(e *Endpoint) {
			e.properties = map[string]any{endpointtypes.PropertySkipBPFPolicy: true}
		}},
		{"host namespace", func(e *Endpoint) { e.properties = map[string]any{endpointtypes.PropertyAtHostNS: true} }},
		{"fake endpoint", func(e *Endpoint) { e.properties = map[string]any{endpointtypes.PropertyFakeEndpoint: true} }},
		{"global loopback", func(e *Endpoint) {
			n := node.LocalNode{Local: &node.LocalNodeInfo{ServiceLoopbackIPv6: netip.MustParseAddr("2001:db8::1")}}
			e.localNodeStore = node.NewTestLocalNodeStore(n)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := &Endpoint{IPv6: netip.MustParseAddr("fd00::2"), containerNetnsPath: "/nonexistent"}
			tc.change(ep)
			require.NoError(t, ep.configureServiceLoopbackRoute(t.Context()))
		})
	}
}

func configureLoopbackTestLink(name string, addresses ...string) error {
	link, err := safenetlink.LinkByName(name)
	if err != nil {
		return err
	}
	for _, address := range addresses {
		addr, err := netlink.ParseAddr(address)
		if err != nil {
			return err
		}
		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(link, addr); err != nil {
			return err
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return err
	}
	return netlink.RouteAdd(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	})
}

func TestPrivilegedServiceLoopbackUDPSource(t *testing.T) {
	testutils.PrivilegedTest(t)

	for _, tc := range []struct{ podIP, loopback string }{
		{"fd00:10:244::2", "fe80::1"},
		{"2001:db8::2", "fe80::1"},
		{"fd00:10:244::2", "fe80::42"},
	} {
		t.Run(tc.podIP+"/"+tc.loopback, func(t *testing.T) {
			podNS, peerNS := netns.NewNetNS(t), netns.NewNetNS(t)
			require.NoError(t, podNS.Do(func() error {
				return netlink.LinkAdd(&netlink.Veth{
					LinkAttrs:     netlink.LinkAttrs{Name: "eth0"},
					PeerName:      "eth0",
					PeerNamespace: netlink.NsFd(peerNS.FD()),
				})
			}))
			require.NoError(t, podNS.Do(func() error {
				return configureLoopbackTestLink("eth0", tc.podIP+"/64", "fe80::2/64")
			}))
			require.NoError(t, peerNS.Do(func() error {
				return configureLoopbackTestLink("eth0", tc.loopback+"/128")
			}))

			var wildcard, bound, receiver *net.UDPConn
			require.NoError(t, podNS.Do(func() error {
				var err error
				wildcard, err = net.ListenUDP("udp6", &net.UDPAddr{})
				if err != nil {
					return err
				}
				bound, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(tc.podIP)})
				return err
			}))
			defer wildcard.Close()
			defer bound.Close()
			require.NoError(t, peerNS.Do(func() error {
				var err error
				receiver, err = net.ListenUDP("udp6", &net.UDPAddr{})
				return err
			}))
			defer receiver.Close()

			probe := func(sender *net.UDPConn, want string) {
				t.Helper()
				require.NoError(t, receiver.SetReadDeadline(time.Now().Add(5*time.Second)))
				require.NoError(t, podNS.Do(func() error {
					_, err := sender.WriteToUDP([]byte("reply"), &net.UDPAddr{
						IP: net.ParseIP(tc.loopback), Zone: "eth0",
						Port: receiver.LocalAddr().(*net.UDPAddr).Port,
					})
					return err
				}))
				var data [32]byte
				n, source, err := receiver.ReadFromUDP(data[:])
				require.NoError(t, err)
				require.Equal(t, "reply", string(data[:n]))
				if want == "" {
					require.True(t, source.IP.IsLinkLocalUnicast())
				} else {
					require.Equal(t, netip.MustParseAddr(want), source.AddrPort().Addr().WithZone(""))
				}
			}
			probe(wildcard, "")
			probe(bound, tc.podIP)

			endpointPolicy := &policy.EndpointPolicy{}
			ep := newRegenTestEndpoint(t, &policy.Repository{}, endpointPolicy)
			config := serviceLoopbackEndpoint(podNS, "eth0", tc.podIP, tc.loopback)
			ep.IPv6, ep.containerIfName = config.IPv6, config.containerIfName
			ep.containerNetnsPath, ep.localNodeStore = config.containerNetnsPath, config.localNodeStore
			ep.policyFetcher = &compute.IdentityPolicyComputer{}

			regenerate := func() {
				t.Helper()
				ep.buildMutex.Lock()
				defer ep.buildMutex.Unlock()
				_, err := ep.regenerateBPF(&regenerationContext{
					parentContext: t.Context(),
					datapathRegenerationContext: &datapathRegenerationContext{
						regenerationLevel: regeneration.RegenerateWithDatapath,
						policyResult:      &policyGenerateResult{endpointPolicy: endpointPolicy},
						ctCleaned:         make(chan struct{}),
					},
				})
				require.ErrorContains(t, err, "endpoint has nil policyMapFactory")
			}
			regenerate()
			probe(wildcard, tc.podIP)
			probe(bound, tc.podIP)

			// Reconcile an existing endpoint and repair a missing route on the
			// same socket, without changing its peer or relaxing source validation.
			require.NoError(t, podNS.Do(func() error {
				routes, err := safenetlink.RouteList(nil, netlink.FAMILY_V6)
				if err != nil {
					return err
				}
				for _, route := range routes {
					if route.Dst != nil && route.Dst.String() == tc.loopback+"/128" {
						return netlink.RouteDel(&route)
					}
				}
				return fmt.Errorf("service loopback route is missing")
			}))
			probe(wildcard, "")
			regenerate()
			probe(wildcard, tc.podIP)
			probe(bound, tc.podIP)
		})
	}
}

func TestPrivilegedServiceLoopbackRoutes(t *testing.T) {
	testutils.PrivilegedTest(t)
	ns := netns.NewNetNS(t)
	require.NoError(t, ns.Do(func() error {
		if err := netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "eth0"}, PeerName: "eth1",
		}); err != nil {
			return err
		}
		for i, name := range []string{"eth0", "eth1"} {
			link, err := safenetlink.LinkByName(name)
			if err != nil {
				return err
			}
			addr, err := netlink.ParseAddr(fmt.Sprintf("fd00::%d/128", i+2))
			if err != nil {
				return err
			}
			addr.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(link, addr); err != nil {
				return err
			}
			if err := netlink.LinkSetUp(link); err != nil {
				return err
			}
		}
		return nil
	}))

	first := serviceLoopbackEndpoint(ns, "eth0", "fd00::2", "fe80::1")
	second := serviceLoopbackEndpoint(ns, "eth1", "fd00::3", "fe80::1")
	// Endpoint-routes mode delegates routing to Linux but still uses hairpin SNAT.
	disabled := false
	first.DatapathConfiguration.RequireBPFRouting = &disabled
	for range 2 {
		require.NoError(t, first.configureServiceLoopbackRoute(t.Context()))
		require.NoError(t, second.configureServiceLoopbackRoute(t.Context()))
	}
	require.NoError(t, ns.Do(func() error {
		routes, err := safenetlink.RouteListFiltered(netlink.FAMILY_V6,
			&netlink.Route{Dst: &net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(128, 128)}},
			netlink.RT_FILTER_DST)
		if err != nil {
			return err
		}
		require.Len(t, routes, 2)
		for _, route := range routes {
			link, err := netlink.LinkByIndex(route.LinkIndex)
			if err != nil {
				return err
			}
			if link.Attrs().Name == "eth0" {
				require.Equal(t, net.ParseIP("fd00::2"), route.Src)
			} else {
				require.Equal(t, net.ParseIP("fd00::3"), route.Src)
			}
		}
		return nil
	}))

	t.Run("preserve explicit route", func(t *testing.T) {
		var before []netlink.Route
		require.NoError(t, ns.Do(func() error {
			link, err := safenetlink.LinkByName("eth0")
			if err != nil {
				return err
			}
			if err := netlink.RouteAdd(&netlink.Route{
				LinkIndex: link.Attrs().Index,
				Dst:       &net.IPNet{IP: net.ParseIP("fe80::42"), Mask: net.CIDRMask(128, 128)},
				Src:       net.ParseIP("fd00::2"),
				Priority:  42, MTU: 1280, Protocol: unix.RTPROT_BOOT,
			}); err != nil {
				return err
			}
			before, err = safenetlink.RouteList(nil, netlink.FAMILY_V6)
			return err
		}))
		ep := serviceLoopbackEndpoint(ns, "eth0", "fd00::2", "fe80::42")
		require.NoError(t, ep.configureServiceLoopbackRoute(t.Context()))
		require.NoError(t, ns.Do(func() error {
			after, err := safenetlink.RouteList(nil, netlink.FAMILY_V6)
			require.Equal(t, before, after)
			return err
		}))
	})
	t.Run("missing address", func(t *testing.T) {
		ep := serviceLoopbackEndpoint(ns, "eth0", "fd00::99", "fe80::1")
		require.ErrorContains(t, ep.configureServiceLoopbackRoute(t.Context()), "not assigned")
	})
	t.Run("missing interface", func(t *testing.T) {
		ep := serviceLoopbackEndpoint(ns, "missing", "fd00::2", "fe80::1")
		require.Error(t, ep.configureServiceLoopbackRoute(t.Context()))
	})
	t.Run("missing namespace", func(t *testing.T) {
		ep := serviceLoopbackEndpoint(ns, "eth0", "fd00::2", "fe80::1")
		ep.containerNetnsPath = "/nonexistent"
		require.ErrorContains(t, ep.configureServiceLoopbackRoute(t.Context()), "open endpoint network namespace")
	})
}

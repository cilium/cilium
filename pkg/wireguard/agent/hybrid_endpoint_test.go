// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package agent

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	routeReconciler "github.com/cilium/cilium/pkg/datapath/linux/route/reconciler"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/node/addressing"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/source"
)

const (
	localName  = "local"
	remoteName = "remote"
)

// hybridTest is an agent in hybrid routing mode with a node table.
type hybridTest struct {
	*testing.T
	agent   *Agent
	wg      *fakeWgClient
	nodes   statedb.RWTable[*node.Node]
	ipCache *ipcache.IPCache
	routes  *fakeRoutes
	devices statedb.RWTable[*tables.Device]
}

func newHybridTest(t *testing.T, mode string, localIPs ...nodeTypes.Address) *hybridTest {
	db := statedb.New()
	nodes, err := node.NewNodeTable(db)
	require.NoError(t, err)
	devices, err := tables.NewDeviceTable(db)
	require.NoError(t, err)

	cfg := (&config{RoutingMode: mode}).toAgentConfig()
	cfg.IPv4NativeRoutingCIDR = netip.MustParsePrefix("10.16.0.0/12")
	cfg.IPv6NativeRoutingCIDR = netip.MustParsePrefix("fd00:16::/32")
	wg := newFakeWgClient()
	a, ipCache := newTestAgent(t.Context(), hivetest.Logger(t), wg, cfg)
	t.Cleanup(func() { require.NoError(t, ipCache.Shutdown()) })
	a.db, a.nodes = db, nodes

	h := &hybridTest{T: t, agent: a, wg: wg, nodes: nodes, ipCache: ipCache, devices: devices, routes: &fakeRoutes{byPrefix: map[netip.Prefix]routeReconciler.DesiredRoute{}}}
	a.hybridRoutes = newHybridRoutes(h.routes, nil, devices, func() (uint32, error) { return 7, nil })
	routerIPs := []nodeTypes.Address{
		nodeTypes.NewAddress(addressing.NodeCiliumInternalIP, netip.MustParseAddr("10.16.128.8")),
		nodeTypes.NewAddress(addressing.NodeCiliumInternalIP, netip.MustParseAddr("fd00:16:128::8")),
	}
	h.insert(&node.Node{
		Node:  nodeTypes.Node{Name: localName, IPAddresses: append(routerIPs, localIPs...)},
		Local: &node.LocalNodeInfo{},
	})
	return h
}

func (h *hybridTest) insert(n *node.Node) {
	h.Helper()
	txn := h.agent.db.WriteTxn(h.nodes)
	_, _, err := h.nodes.Insert(txn, n)
	require.NoError(h, err)
	txn.Commit()
}

// update reconciles the remote node with the given addresses.
func (h *hybridTest) update(ips ...nodeTypes.Address) {
	h.Helper()
	n := &node.Node{Node: nodeTypes.Node{Name: remoteName, WireguardPubKey: k8s1PubKey, IPAddresses: ips}}
	h.insert(n)
	require.NoError(h, h.agent.Update(h.Context(), h.agent.db.ReadTxn(), 1, n))
}

// requirePeer checks what the kernel was told about the remote node.
func (h *hybridTest) requirePeer(endpoint string, allowed ...string) {
	h.Helper()
	key, err := wgtypes.ParseKey(k8s1PubKey)
	require.NoError(h, err)
	peer := h.wg.peers[key]
	require.Equal(h, endpoint, peer.Endpoint.IP.String())
	require.Equal(h, 51871, peer.Endpoint.Port)
	var ips []string
	for _, ip := range peer.AllowedIPs {
		ips = append(ips, ip.IP.String())
	}
	require.ElementsMatch(h, allowed, ips)
}

func internal(ip string) nodeTypes.Address {
	return nodeTypes.Address{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr(ip))}
}

func external(ip string) nodeTypes.Address {
	return nodeTypes.Address{Type: addressing.NodeExternalIP, IP: iputil.AddrFrom(netip.MustParseAddr(ip))}
}

func TestHybridEndpoint_OutsideNodeUsesExternalIP(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.requirePeer("198.51.100.11", "10.16.1.3", "198.51.100.11")
}

func TestHybridEndpoint_InsideNodeIsNotAffected(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("10.16.2.3"), external("198.51.100.12"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.requirePeer("10.16.1.3", "10.16.1.3")
}

func TestHybridEndpoint_OtherModesAreNotAffected(t *testing.T) {
	for _, mode := range []string{option.RoutingModeNative, option.RoutingModeTunnel} {
		t.Run(mode, func(t *testing.T) {
			h := newHybridTest(t, mode, internal("203.0.113.21"))
			h.update(internal("10.16.1.3"), external("198.51.100.11"))
			h.requirePeer("10.16.1.3", "10.16.1.3")
		})
	}
}

func TestHybridEndpoint_UnknownLocalNodeIP(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid)
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.requirePeer("10.16.1.3", "10.16.1.3")
}

func TestHybridEndpoint_UnusableExternalIP(t *testing.T) {
	for name, ips := range map[string][]nodeTypes.Address{
		"missing":                 {},
		"inside the native CIDR":  {external("10.16.2.3")},
		"the one of this node":    {external("203.0.113.21")},
		"loopback":                {external("127.0.0.1")},
		"link-local":              {external("169.254.1.1")},
		"multicast":               {external("224.0.0.1")},
		"private":                 {external("10.1.2.3")},
		"carrier-grade NAT":       {external("100.64.0.1")},
		"unspecified":             {external("0.0.0.0")},
		"the public one is local": {external("203.0.113.99")},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"), external("203.0.113.99"))
			h.update(append(ips, internal("10.16.1.3"))...)
			h.requirePeer("10.16.1.3", "10.16.1.3")
		})
	}
}

func TestHybridEndpoint_ExternalIPChanges(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.update(internal("10.16.1.3"), external("198.51.100.12"))
	h.requirePeer("198.51.100.12", "10.16.1.3", "198.51.100.12")
}

// The node IP of the peer is out of reach from here, so an endpoint that
// worked is better than none.
func TestHybridEndpoint_LostExternalIPIsKept(t *testing.T) {
	for name, ips := range map[string][]nodeTypes.Address{
		"missing":  {internal("10.16.1.3")},
		"unusable": {internal("10.16.1.3"), external("10.16.1.3")},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
			h.update(internal("10.16.1.3"), external("198.51.100.11"))
			h.update(ips...)
			h.update(ips...)
			h.requirePeer("198.51.100.11", "10.16.1.3", "198.51.100.11")
			require.Equal(t, "198.51.100.11", h.agent.peerByNodeName[remoteName].endpoint.IP.String())
		})
	}
}

func TestHybridEndpoint_PeerLeavesNativeCIDR(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.update(internal("198.51.100.12"), external("198.51.100.11"))
	h.requirePeer("198.51.100.12", "198.51.100.12")

	h = newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.update(internal("198.51.100.11"))
	h.requirePeer("198.51.100.11", "198.51.100.11")
}

// countingWgClient counts the writes to the kernel.
type countingWgClient struct {
	*fakeWgClient
	writes int
}

func (c *countingWgClient) ConfigureDevice(name string, cfg wgtypes.Config) error {
	c.writes++
	return c.fakeWgClient.ConfigureDevice(name, cfg)
}

func TestHybridEndpoint_SameAddressesAreNotWrittenAgain(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	wg := &countingWgClient{fakeWgClient: h.wg}
	h.agent.wgClient = wg
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	require.Equal(t, 1, wg.writes)
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	require.Equal(t, 1, wg.writes)
}

func TestHybridEndpoint_NodeIPBecomesExternalIP(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("198.51.100.11"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.requirePeer("198.51.100.11", "10.16.1.3", "198.51.100.11")
}

func TestHybridEndpoint_IPv6(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("2001:db8:1::21"))
	h.agent.config.UnderlayProtocol = tunnel.IPv6
	h.update(internal("fd00:16::3"), external("2001:db8:2::11"))
	h.requirePeer("2001:db8:2::11", "fd00:16::3", "2001:db8:2::11")
	h.update(internal("fd00:16::3"), external("2001:db8:2::12"))
	h.requirePeer("2001:db8:2::12", "fd00:16::3", "2001:db8:2::12")
}

func TestHybridEndpoint_Log(t *testing.T) {
	var log bytes.Buffer
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.agent.logger = slog.New(slog.NewTextHandler(&log, nil))
	lines := func() []string {
		defer log.Reset()
		var out []string
		for line := range strings.Lines(log.String()) {
			_, line, _ = strings.Cut(line, " level=")
			out = append(out, strings.TrimSpace(line))
		}
		return out
	}

	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	require.Equal(t, []string{`INFO msg="Contacting peer by its ExternalIP, its node IP is inside the native routing CIDR" nodeName=remote endpoint=198.51.100.11`}, lines())
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	require.Empty(t, lines())
	h.update(internal("10.16.1.3"))
	require.Equal(t, []string{`WARN msg="Peer has no usable ExternalIP, its node IP is inside the native routing CIDR and may be out of reach" nodeName=remote`}, lines())
}

func TestHybridEndpoint_NodeIPChangesWithoutExternalIP(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"))
	h.update(internal("10.16.1.4"))
	h.requirePeer("10.16.1.4", "10.16.1.4")

	h = newHybridTest(t, option.RoutingModeHybrid, internal("2001:db8:1::21"))
	h.agent.config.UnderlayProtocol = tunnel.IPv6
	h.update(internal("fd00:16::3"))
	h.update(internal("fd00:16::4"))
	h.requirePeer("fd00:16::4", "fd00:16::4")
}

// The addresses of a node are in the ipcache with its node IP as the host when
// the host firewall or the node encryption is enabled. The ipcache may be ahead
// of the node or behind it.
func (h *hybridTest) ipCacheUpsert(ip string) {
	h.Helper()
	_, err := h.ipCache.Upsert(ip+"/32", net.ParseIP("10.16.1.3"), 0, nil, ipcache.Identity{ID: 6, Source: source.Kubernetes})
	require.NoError(h, err)
}

func TestHybridEndpoint_ExternalIPChangesInIPCacheFirst(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.ipCacheUpsert("198.51.100.12")
	h.update(internal("10.16.1.3"), external("198.51.100.12"))
	h.requirePeer("198.51.100.12", "10.16.1.3", "198.51.100.12")
}

func TestHybridEndpoint_LostExternalIPLeavesIPCache(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.ipCacheUpsert("198.51.100.11")
	h.ipCacheUpsert("198.51.100.99")
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.update(internal("10.16.1.3"))
	h.ipCache.Delete("198.51.100.11/32", source.Kubernetes)
	h.ipCache.Delete("198.51.100.99/32", source.Kubernetes)
	h.requirePeer("198.51.100.11", "10.16.1.3", "198.51.100.11")
}

func TestHybridEndpoint_LocalNodeMovesInside(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.insert(&node.Node{
		Node:  nodeTypes.Node{Name: localName, IPAddresses: []nodeTypes.Address{internal("10.16.2.3")}},
		Local: &node.LocalNodeInfo{},
	})
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.requirePeer("10.16.1.3", "10.16.1.3")
}

func TestHybridEndpoint_PeerLosesOneAddressFamily(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"), internal("2001:db8:1::21"))
	h.update(internal("10.16.1.3"), internal("fd00:16::3"))
	h.update(internal("fd00:16::3"))
	require.Equal(t, "fd00:16::3", h.agent.peerByNodeName[remoteName].endpoint.IP.String())
}

func TestHybridEndpoint_NoNativeRoutingCIDR(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.agent.config.IPv4NativeRoutingCIDR = netip.Prefix{}
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.requirePeer("10.16.1.3", "10.16.1.3")
}

// failingWgClient refuses the first writes to the kernel.
type failingWgClient struct {
	*fakeWgClient
	failures int
}

func (c *failingWgClient) ConfigureDevice(name string, cfg wgtypes.Config) error {
	if c.failures > 0 {
		c.failures--
		return errors.New("refused")
	}
	return c.fakeWgClient.ConfigureDevice(name, cfg)
}

func TestHybridEndpoint_RefusedWriteIsRepeated(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.agent.wgClient = &failingWgClient{fakeWgClient: h.wg, failures: 1}

	n := &node.Node{Node: nodeTypes.Node{Name: remoteName, WireguardPubKey: k8s1PubKey,
		IPAddresses: []nodeTypes.Address{internal("10.16.1.3"), external("198.51.100.12")}}}
	h.insert(n)
	require.Error(t, h.agent.Update(t.Context(), h.agent.db.ReadTxn(), 1, n))
	h.requirePeer("198.51.100.11", "10.16.1.3", "198.51.100.11")
	h.update(n.IPAddresses...)
	h.requirePeer("198.51.100.12", "10.16.1.3", "198.51.100.12")
}

func TestHybridEndpoint_PublicNativeRoutingCIDR(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.agent.config.IPv4NativeRoutingCIDR = netip.MustParsePrefix("198.51.100.0/24")
	h.update(internal("198.51.100.3"), external("198.51.100.4"))
	h.requirePeer("198.51.100.3", "198.51.100.3")
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package agent

import (
	"bytes"
	"context"
	"iter"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/cilium/cilium/pkg/datapath/tunnel"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/source"
	"github.com/cilium/cilium/pkg/wireguard/types"
)

type fakeWgClient struct {
	allowedIPs map[netip.Prefix]wgtypes.Key
	peers      map[wgtypes.Key]wgtypes.Peer
}

func newFakeWgClient(peers ...wgtypes.Peer) *fakeWgClient {
	wgc := &fakeWgClient{
		allowedIPs: make(map[netip.Prefix]wgtypes.Key),
		peers:      make(map[wgtypes.Key]wgtypes.Peer),
	}
	for _, peer := range peers {
		wgc.upsertPeer(peer.PublicKey, peer.Endpoint, peer.AllowedIPs)
	}
	return wgc
}

func (f *fakeWgClient) Close() error {
	return nil
}

func (f *fakeWgClient) Devices() ([]*wgtypes.Device, error) {
	return nil, nil
}

func (f *fakeWgClient) Device(name string) (*wgtypes.Device, error) {
	if name != types.IfaceName {
		return nil, unix.ENODEV
	}

	return &wgtypes.Device{
		Name:  name,
		Peers: slices.Collect(maps.Values(f.peers)),
	}, nil
}

func (f *fakeWgClient) ConfigureDevice(name string, cfg wgtypes.Config) error {
	if name != types.IfaceName {
		return unix.ENODEV
	}

	if cfg.ReplacePeers {
		clear(f.peers)
	}

	for _, peer := range cfg.Peers {
		if peer.Remove {
			for _, ip := range f.peers[peer.PublicKey].AllowedIPs {
				delete(f.allowedIPs, ipnetToPrefix(ip))
			}
			delete(f.peers, peer.PublicKey)
			continue
		}

		if peer.ReplaceAllowedIPs {
			return unix.ENOTSUP
		}

		f.upsertPeer(peer.PublicKey, peer.Endpoint, peer.AllowedIPs)
	}

	return nil
}

func (f *fakeWgClient) upsertPeer(pubKey wgtypes.Key, endpoint *net.UDPAddr, allowedIPs []net.IPNet) {
	for _, ip := range allowedIPs {
		// Steal the IP from another peer potentially.
		if key, exists := f.allowedIPs[ipnetToPrefix(ip)]; exists && key != pubKey {
			oldPeer := f.peers[key]
			oldPeer.AllowedIPs = filterAllowedIPs(oldPeer.AllowedIPs, []net.IPNet{ip})
			f.peers[key] = oldPeer
		}

		f.allowedIPs[ipnetToPrefix(ip)] = pubKey
	}

	f.peers[pubKey] = wgtypes.Peer{
		PublicKey:  pubKey,
		Endpoint:   endpoint,
		AllowedIPs: mergeAllowedIPs(f.peers[pubKey].AllowedIPs, allowedIPs),
	}
}

func mergeAllowedIPs(a, b []net.IPNet) []net.IPNet {
	mergedMap := map[netip.Prefix]net.IPNet{}

	for _, ip := range a {
		mergedMap[ipnetToPrefix(ip)] = ip
	}

	for _, ip := range b {
		mergedMap[ipnetToPrefix(ip)] = ip
	}

	merged := make([]net.IPNet, 0, len(mergedMap))

	for _, ip := range mergedMap {
		merged = append(merged, ip)
	}

	return merged
}

func filterAllowedIPs(ips []net.IPNet, filter []net.IPNet) []net.IPNet {
	filterMap := map[netip.Prefix]net.IPNet{}

	for _, ip := range filter {
		filterMap[ipnetToPrefix(ip)] = ip
	}

	var filtered []net.IPNet
	for _, ip := range ips {
		if _, ok := filterMap[ipnetToPrefix(ip)]; ok {
			continue
		}

		filtered = append(filtered, ip)
	}

	return filtered
}

var (
	k8s1NodeName = "k8s1"
	k8s1PubKey   = "YKQF5gwcQrsZWzxGd4ive+IeCOXjPN4aS9jiMSpAlCg="
	k8s1NodeIPv4 = net.ParseIP("192.168.60.11")
	k8s1NodeIPv6 = net.ParseIP("fd01::b")

	k8s2NodeName   = "k8s2"
	k8s2PubKey     = "lH+Xsa0JClu1syeBVbXN0LZNQVB6rTPBzbzWOHwQLW4="
	k8s2PubKey2    = "UXTzl/X85VYxk03PCtu8JlPbEl+jgqq4M1hkdVp/dCA="
	k8s2NodeIPv4   = net.ParseIP("192.168.60.12")
	k8s2NodeIPv4_2 = net.ParseIP("192.168.60.13")
	k8s2NodeIPv6   = net.ParseIP("fd01::c")
	k8s2NodeIPv6_2 = net.ParseIP("fd01::d")

	pod1IPv4Str = "10.0.0.1"
	pod1IPv4    = iputil.IPToPrefix(net.ParseIP(pod1IPv4Str))
	pod1IPv6Str = "fd00::1"
	pod1IPv6    = iputil.IPToPrefix(net.ParseIP(pod1IPv6Str))
	pod2IPv4Str = "10.0.0.2"
	pod2IPv4    = iputil.IPToPrefix(net.ParseIP(pod2IPv4Str))
	pod2IPv6Str = "fd00::2"
	pod2IPv6    = iputil.IPToPrefix(net.ParseIP(pod2IPv6Str))
	pod3IPv4Str = "10.0.0.3"
	pod3IPv4    = iputil.IPToPrefix(net.ParseIP(pod3IPv4Str))
	pod3IPv6Str = "fd00::3"
	pod3IPv6    = iputil.IPToPrefix(net.ParseIP(pod3IPv6Str))
	pod4IPv4Str = "10.0.0.4"
	pod4IPv4    = iputil.IPToPrefix(net.ParseIP(pod4IPv4Str))
	pod4IPv6Str = "fd00::4"
	pod4IPv6    = iputil.IPToPrefix(net.ParseIP(pod4IPv6Str))
)

func containsIP(allowedIPs iter.Seq[net.IPNet], ipnet *net.IPNet) bool {
	for allowedIP := range allowedIPs {
		if allowedIP.IP.Equal(ipnet.IP) && bytes.Equal(allowedIP.Mask, ipnet.Mask) {
			return true
		}
	}
	return false
}

func newTestAgent(ctx context.Context, logger *slog.Logger, wgClient wireguardClient, config Config) (*Agent, *ipcache.IPCache) {
	ipCache := ipcache.NewIPCache(&ipcache.Configuration{
		Context: ctx,
		Logger:  logger,
	})
	wgAgent := &Agent{
		logger:           logger,
		config:           config,
		wgClient:         wgClient,
		ipCache:          ipCache,
		listenPort:       types.ListenPort,
		peerByNodeName:   map[string]*peerConfig{},
		nodeNameByNodeIP: map[string]string{},
		nodeNameByPubKey: map[wgtypes.Key]string{},
	}
	// Mimic the same condition in Agent.Init
	if wgAgent.needsIPCache() {
		ipCache.AddListener(wgAgent)
	}
	return wgAgent, ipCache
}

// expectation holds AllowedIPs expected for a peer (node) upon calling CheckExpectations.
type expectation struct {
	Subject    string
	AllowedIPs []*net.IPNet
}

// config holds test parameters of a specific routing scenario.
type config struct {
	Name         string
	RoutingMode  string
	Fallback     bool
	Expectations [][]expectation
}

// toAgentConfig returns the needed config for the WireGuard agent.
func (c *config) toAgentConfig() Config {
	return Config{
		UserConfig: UserConfig{
			EnableConfig: EnableConfig{
				EnableWireguard: true,
			},
			WireguardTrackAllIPsFallback: c.Fallback,
			WireguardPersistentKeepalive: 0,
			NodeEncryptionOptOutLabels:   "",
		},

		StateDir:              "",
		EnableIPv4:            true,
		EnableIPv6:            true,
		TunnelingEnabled:      c.RoutingMode != option.RoutingModeNative,
		RequiresNativeRouting: c.RoutingMode != option.RoutingModeTunnel,
		EncryptNode:           false,
	}
}

// CheckExpectations is used to assert that all current expectations are met.
func (c *config) CheckExpectations(fn func(e expectation)) {
	defer func() { c.Expectations = c.Expectations[1:] }()
	for _, e := range c.Expectations[0] {
		fn(e)
	}
}

// Expectations in TestAgent_PeerConfig are checked as follows:
// 1. assertion on peer k8s1 after IPCache updates before updatePeer
// 2. assertion on both peers k8s1 and k8s2 after IPCache updates blocked by a concurrent updatePeer
func TestAgent_PeerConfig(t *testing.T) {
	var (
		k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx = iputil.IPToPrefix(k8s1NodeIPv4), iputil.IPToPrefix(k8s1NodeIPv6)
		k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx = iputil.IPToPrefix(k8s2NodeIPv4), iputil.IPToPrefix(k8s2NodeIPv6)

		nativeRoutingAllowedIPs = [][]expectation{
			// entry 1
			{{k8s1NodeName, []*net.IPNet{k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx, pod1IPv4, pod1IPv6, pod2IPv4, pod2IPv6}}},
			// entry 2
			{
				{k8s1NodeName, []*net.IPNet{k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx, pod2IPv4, pod2IPv6}},
				{k8s2NodeName, []*net.IPNet{k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx, pod3IPv4, pod3IPv6}},
			},
		}

		tunnelRoutingAllowedIPs = [][]expectation{
			// entry 1
			{{k8s1NodeName, []*net.IPNet{k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}}},
			// entry 2
			{
				{k8s1NodeName, []*net.IPNet{k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2NodeName, []*net.IPNet{k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx}},
			},
		}
	)

	for _, c := range []config{
		{"NativeRouting", option.RoutingModeNative, false, nativeRoutingAllowedIPs},
		{"HybridRouting", option.RoutingModeHybrid, false, nativeRoutingAllowedIPs},
		{"TunnelRouting With Fallback", option.RoutingModeTunnel, true, nativeRoutingAllowedIPs},
		{"TunnelRouting Without Fallback", option.RoutingModeTunnel, false, tunnelRoutingAllowedIPs},
	} {
		t.Run(c.Name, func(t *testing.T) {
			wgAgent, ipCache := newTestAgent(t.Context(), hivetest.Logger(t), newFakeWgClient(), c.toAgentConfig())
			defer ipCache.Shutdown()

			// Test that IPCache updates before updatePeer are handled correctly
			ipCache.Upsert(pod1IPv4Str, k8s1NodeIPv4, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})
			ipCache.Upsert(pod1IPv6Str, k8s1NodeIPv6, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})
			ipCache.Upsert(pod2IPv4Str, k8s1NodeIPv4, 0, nil, ipcache.Identity{ID: 2, Source: source.Kubernetes})
			ipCache.Upsert(pod2IPv6Str, k8s1NodeIPv6, 0, nil, ipcache.Identity{ID: 2, Source: source.Kubernetes})

			err := wgAgent.updatePeer(k8s1NodeName, k8s1PubKey, k8s1NodeIPv4, k8s1NodeIPv6)
			require.NoError(t, err)

			assertAllowedIPs := func(e expectation) {
				node := wgAgent.peerByNodeName[e.Subject]
				wantLen := len(e.AllowedIPs)
				require.Equal(t, wantLen, node.allowedIPs.Len())
				for _, ipn := range e.AllowedIPs {
					require.True(t, node.allowedIPs.Has(ipnetToPrefix(*ipn)))
				}
			}

			k8s1 := wgAgent.peerByNodeName[k8s1NodeName]
			require.NotNil(t, k8s1)
			require.Equal(t, k8s1NodeIPv4, k8s1.nodeIPv4)
			require.Equal(t, k8s1NodeIPv6, k8s1.nodeIPv6)
			require.Equal(t, k8s1PubKey, k8s1.pubKey.String())
			c.CheckExpectations(assertAllowedIPs) // checks entry 1

			// Tests that IPCache updates are blocked by a concurrent updatePeer.
			// We test this by issuing an updatePeer request while holding
			// the agent lock (meaning the updatePeer call will first take the IPCache
			// lock and then wait for the agent lock to become available),
			// then issuing an IPCache update (which will be blocked because
			// updatePeer already holds the IPCache lock), and then releasing the
			// agent lock to allow both operations to proceed.
			wgAgent.Lock()

			agentUpdated := make(chan struct{})
			agentUpdatePending := make(chan struct{})
			go func() {
				close(agentUpdatePending)
				err = wgAgent.updatePeer(k8s2NodeName, k8s2PubKey, k8s2NodeIPv4, k8s2NodeIPv6)
				require.NoError(t, err)
				close(agentUpdated)
			}()

			// wait for the above goroutine to be scheduled
			<-agentUpdatePending

			ipCacheUpdated := make(chan struct{})
			ipCacheUpdatePending := make(chan struct{})
			go func() {
				close(ipCacheUpdatePending)
				// Insert pod3
				ipCache.Upsert(pod3IPv4Str, k8s2NodeIPv4, 0, nil, ipcache.Identity{ID: 3, Source: source.Kubernetes})
				ipCache.Upsert(pod3IPv6Str, k8s2NodeIPv6, 0, nil, ipcache.Identity{ID: 3, Source: source.Kubernetes})
				// Update pod2
				ipCache.Upsert(pod2IPv4Str, k8s1NodeIPv4, 0, nil, ipcache.Identity{ID: 22, Source: source.Kubernetes})
				ipCache.Upsert(pod2IPv6Str, k8s1NodeIPv6, 0, nil, ipcache.Identity{ID: 22, Source: source.Kubernetes})
				// Delete pod1
				ipCache.Delete(pod1IPv4Str, source.Kubernetes)
				ipCache.Delete(pod1IPv6Str, source.Kubernetes)
				close(ipCacheUpdated)
			}()

			// wait for the above goroutine to be scheduled
			<-ipCacheUpdatePending

			// At this point we know both goroutines have been scheduled. We assume
			// that they are now both blocked by checking they haven't closed the
			// channel yet. Thus once release the lock we expect them to make progress,
			// unless the agent does not need to observe IPCache events: in this case,
			// IPCache updates are not locked by the agent.
			select {
			case <-agentUpdated:
				t.Fatal("agent update not blocked by agent lock")
			case <-ipCacheUpdated:
				if wgAgent.needsIPCache() {
					t.Fatal("ipcache update not blocked by agent lock")
				}
			default:
			}

			wgAgent.Unlock()

			// Ensure that both operations succeeded without a deadlock
			<-agentUpdated
			<-ipCacheUpdated

			k8s1 = wgAgent.peerByNodeName[k8s1NodeName]
			require.Equal(t, k8s1NodeIPv4, k8s1.nodeIPv4)
			require.Equal(t, k8s1NodeIPv6, k8s1.nodeIPv6)
			require.Equal(t, k8s1PubKey, k8s1.pubKey.String())

			k8s2 := wgAgent.peerByNodeName[k8s2NodeName]
			require.Equal(t, k8s2NodeIPv4, k8s2.nodeIPv4)
			require.Equal(t, k8s2NodeIPv6, k8s2.nodeIPv6)
			require.Equal(t, k8s2PubKey, k8s2.pubKey.String())
			c.CheckExpectations(assertAllowedIPs) // checks entry 2

			// Tests that duplicate public keys are rejected (k8s2 imitates k8s1)
			err = wgAgent.updatePeer(k8s2NodeName, k8s1PubKey, k8s2NodeIPv4, k8s2NodeIPv6)
			require.ErrorContains(t, err, "detected duplicate public key")

			// Node Deletion
			wgAgent.deletePeer(k8s1NodeName)
			wgAgent.deletePeer(k8s2NodeName)
			require.Empty(t, wgAgent.peerByNodeName)
			require.Empty(t, wgAgent.nodeNameByNodeIP)
			require.Empty(t, wgAgent.nodeNameByPubKey)
		})
	}
}

// Expectations in TestAgent_PeerConfig are checked as follows:
// 1. assertion on peer k8s1 after a few ipcache upserts/removal while preserving the restored ones
// 2. assertion on peer k8s1 after more ipcache upserts/removal
// 3. assertion on both peers k8s1 and k8s2 after associating previously restored allowed IPs with a different peer
// 4. assertion on both peers k8s1 and k8s2 after running the GC process
// 5. assertion on both peers k8s1 and k8s2 after a public key change in k8s2 results in deletion of the old peer entry
// 6. assertion on both peers k8s1 and k8s2 after a node IP change gets reflected
// 7. assertion on both peers k8s1 and k8s2 after a public key change in k8s2 and node IP change gets reflected
func TestAgent_AllowedIPsRestoration(t *testing.T) {
	var (
		k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx       = iputil.IPToPrefix(k8s1NodeIPv4), iputil.IPToPrefix(k8s1NodeIPv6)
		k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx       = iputil.IPToPrefix(k8s2NodeIPv4), iputil.IPToPrefix(k8s2NodeIPv6)
		k8s2NodeIPv4_2_Pfx, k8s2NodeIPv6_2_Pfx = iputil.IPToPrefix(k8s2NodeIPv4_2), iputil.IPToPrefix(k8s2NodeIPv6_2)

		nativeRoutingAllowedIPs = [][]expectation{
			// entry 1
			{{k8s1PubKey, []*net.IPNet{pod1IPv4, pod3IPv4, pod4IPv4, pod1IPv6, pod2IPv6, pod3IPv6, pod4IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}}},
			// entry 2
			{{k8s1PubKey, []*net.IPNet{pod2IPv4, pod3IPv4, pod4IPv4, pod1IPv6, pod2IPv6, pod3IPv6, pod4IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}}},
			// entry 3
			{
				{k8s1PubKey, []*net.IPNet{pod2IPv4, pod3IPv4, pod1IPv6, pod2IPv6, pod3IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey, []*net.IPNet{pod4IPv4, pod4IPv6, k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx}},
			},
			// entry 4
			{
				{k8s1PubKey, []*net.IPNet{pod2IPv4, pod1IPv6, pod2IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey, []*net.IPNet{pod4IPv4, pod4IPv6, k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx}},
			},
			// entry 5
			{
				{k8s1PubKey, []*net.IPNet{pod2IPv4, pod1IPv6, pod2IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey2, []*net.IPNet{pod4IPv4, pod4IPv6, k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx}},
			},
			// entry 6
			{
				{k8s1PubKey, []*net.IPNet{pod2IPv4, pod1IPv6, pod2IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey2, []*net.IPNet{pod4IPv4, pod4IPv6, k8s2NodeIPv4_2_Pfx, k8s2NodeIPv6_2_Pfx}},
			},
			// entry 7
			{
				{k8s1PubKey, []*net.IPNet{pod2IPv4, pod1IPv6, pod2IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey, []*net.IPNet{pod4IPv4, pod4IPv6, k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx}},
			},
		}

		tunnelRoutingAllowedIPs = [][]expectation{
			// entry 1
			{{k8s1PubKey, []*net.IPNet{pod1IPv4, pod3IPv4, pod4IPv4, pod2IPv6, pod3IPv6, pod4IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}}},
			// entry 2
			{{k8s1PubKey, []*net.IPNet{pod1IPv4, pod3IPv4, pod4IPv4, pod2IPv6, pod3IPv6, pod4IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}}},
			// entry 3
			{
				{k8s1PubKey, []*net.IPNet{pod1IPv4, pod3IPv4, pod4IPv4, pod2IPv6, pod3IPv6, pod4IPv6, k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey, []*net.IPNet{k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx}},
			},
			// entry 4
			{
				{k8s1PubKey, []*net.IPNet{k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey, []*net.IPNet{k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx}},
			},
			// entry 5
			{
				{k8s1PubKey, []*net.IPNet{k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey2, []*net.IPNet{k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx}},
			},
			// entry 6
			{
				{k8s1PubKey, []*net.IPNet{k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey2, []*net.IPNet{k8s2NodeIPv4_2_Pfx, k8s2NodeIPv6_2_Pfx}},
			},
			// entry 7
			{
				{k8s1PubKey, []*net.IPNet{k8s1NodeIPv4Pfx, k8s1NodeIPv6Pfx}},
				{k8s2PubKey, []*net.IPNet{k8s2NodeIPv4Pfx, k8s2NodeIPv6Pfx}},
			},
		}
	)

	for _, c := range []config{
		{"NativeRouting", option.RoutingModeNative, false, nativeRoutingAllowedIPs},
		{"HybridRouting", option.RoutingModeHybrid, false, nativeRoutingAllowedIPs},
		{"TunnelRouting With Fallback", option.RoutingModeTunnel, true, nativeRoutingAllowedIPs},
		{"TunnelRouting Without Fallback", option.RoutingModeTunnel, false, tunnelRoutingAllowedIPs},
	} {
		t.Run(c.Name, func(t *testing.T) {
			key1, err := wgtypes.ParseKey(k8s1PubKey)
			require.NoError(t, err, "Failed to parse WG key")

			wgClient := newFakeWgClient(wgtypes.Peer{
				PublicKey: key1,
				AllowedIPs: []net.IPNet{
					*pod1IPv4, *pod3IPv4, *pod2IPv6, *pod3IPv6,
					*pod4IPv4, *pod4IPv6, *k8s1NodeIPv4Pfx, *k8s1NodeIPv6Pfx,
				},
			})

			wgAgent, ipCache := newTestAgent(t.Context(), hivetest.Logger(t), wgClient, c.toAgentConfig())
			defer ipCache.Shutdown()

			assertAllowedIPs := func(e expectation) {
				key, err := wgtypes.ParseKey(e.Subject)
				require.NoError(t, err, "Failed to parse WG key")
				require.Contains(t, wgClient.peers, key, "The information about the peer should have been upserted")
				allowedIPs := wgClient.peers[key].AllowedIPs
				require.Len(t, allowedIPs, len(e.AllowedIPs), "AllowedIPs not updated correctly")
				for _, ip := range e.AllowedIPs {
					require.True(t, containsIP(slices.Values(allowedIPs), ip), "AllowedIPs does not contain %s", ip.String())
				}
			}

			ipCache.Upsert(pod1IPv4Str, k8s1NodeIPv4, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})
			ipCache.Upsert(pod1IPv6Str, k8s1NodeIPv6, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})

			err = wgAgent.updatePeer(k8s1NodeName, k8s1PubKey, k8s1NodeIPv4, k8s1NodeIPv6)
			require.NoError(t, err, "Failed to update peer")

			// Assert that the AllowedIPs are updated correctly, preserving the restored ones
			c.CheckExpectations(assertAllowedIPs) // checks entry 1

			// Perform a few ipcache upserts/removal, and assert the AllowedIPs correctness again
			ipCache.Upsert(pod2IPv4Str, k8s1NodeIPv4, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})
			ipCache.Upsert(pod2IPv6Str, k8s1NodeIPv6, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})
			ipCache.Delete(pod1IPv4Str, source.Kubernetes)
			c.CheckExpectations(assertAllowedIPs) // checks entry 2

			// Associate previously restored allowed IPs with a different peer, and
			// assert that the updates are propagated correctly, without flipping.
			ipCache.Upsert(pod4IPv4Str, k8s2NodeIPv4, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})
			err = wgAgent.updatePeer(k8s2NodeName, k8s2PubKey, k8s2NodeIPv4, k8s2NodeIPv6)
			require.NoError(t, err, "Failed to update peer")
			ipCache.Upsert(pod4IPv6Str, k8s2NodeIPv6, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})

			// We explicitly trigger updatePeer here to cause the allowed IPs to be
			// synchronized, so that we can test that the cache got correctly updated.
			err = wgAgent.updatePeer(k8s1NodeName, k8s1PubKey, k8s1NodeIPv4, k8s1NodeIPv6)
			require.NoError(t, err, "Failed to update peer")

			c.CheckExpectations(assertAllowedIPs) // checks entry 3

			// Run the GC process, and assert the AllowedIPs correctness again
			require.NoError(t, wgAgent.restoreFinished())
			c.CheckExpectations(assertAllowedIPs) // checks entry 4

			// Ensure that a public key change results in deletion of the old peer entry.
			err = wgAgent.updatePeer(k8s2NodeName, k8s2PubKey2, k8s2NodeIPv4, k8s2NodeIPv6)
			require.NoError(t, err)
			c.CheckExpectations(assertAllowedIPs) // checks entry 5

			// Ensure that a node IP change gets reflected
			err = wgAgent.updatePeer(k8s2NodeName, k8s2PubKey2, k8s2NodeIPv4_2, k8s2NodeIPv6_2)
			require.NoError(t, err)
			c.CheckExpectations(assertAllowedIPs) // checks entry 6

			// Ensure that a public key change and node IP change gets reflected.
			err = wgAgent.updatePeer(k8s2NodeName, k8s2PubKey, k8s2NodeIPv4, k8s2NodeIPv6)
			require.NoError(t, err)
			c.CheckExpectations(assertAllowedIPs) // checks entry 7

			// Ensure that a node IP change gets reflected
			err = wgAgent.updatePeer(k8s2NodeName, wgDummyPeerKey.String(), k8s2NodeIPv4_2, k8s2NodeIPv6_2)
			require.Error(t, err, "node %q is not allowed to use the dummy peer key", k8s2NodeName)
		})
	}
}

func TestAgent_PeerEndpointSelection(t *testing.T) {
	tests := []struct {
		name         string
		config       Config
		nodeIPv4     net.IP
		nodeIPv6     net.IP
		expectError  bool
		expectedIP   net.IP
		expectedPort int
	}{
		{
			name: "IPv6 underlay with dual-stack selects IPv6 endpoint",
			config: Config{
				UserConfig: UserConfig{
					EnableConfig: EnableConfig{EnableWireguard: true},
				},
				EnableIPv4:       true,
				EnableIPv6:       true,
				TunnelingEnabled: true,
				UnderlayProtocol: tunnel.IPv6,
			},
			nodeIPv4:     k8s1NodeIPv4,
			nodeIPv6:     k8s1NodeIPv6,
			expectedIP:   k8s1NodeIPv6,
			expectedPort: types.ListenPort,
		},
		{
			name: "IPv4 underlay with dual-stack selects IPv4 endpoint",
			config: Config{
				UserConfig: UserConfig{
					EnableConfig: EnableConfig{EnableWireguard: true},
				},
				EnableIPv4:       true,
				EnableIPv6:       true,
				TunnelingEnabled: true,
				UnderlayProtocol: tunnel.IPv4,
			},
			nodeIPv4:     k8s1NodeIPv4,
			nodeIPv6:     k8s1NodeIPv6,
			expectedIP:   k8s1NodeIPv4,
			expectedPort: types.ListenPort,
		},
		{
			name: "Auto underlay with dual-stack selects IPv4 endpoint",
			config: Config{
				UserConfig: UserConfig{
					EnableConfig: EnableConfig{EnableWireguard: true},
				},
				EnableIPv4:       true,
				EnableIPv6:       true,
				TunnelingEnabled: true,
				UnderlayProtocol: tunnel.Auto,
			},
			nodeIPv4:     k8s1NodeIPv4,
			nodeIPv6:     k8s1NodeIPv6,
			expectedIP:   k8s1NodeIPv4,
			expectedPort: types.ListenPort,
		},
		{
			name: "Empty underlay with dual-stack selects IPv4 endpoint",
			config: Config{
				UserConfig: UserConfig{
					EnableConfig: EnableConfig{EnableWireguard: true},
				},
				EnableIPv4:       true,
				EnableIPv6:       true,
				TunnelingEnabled: true,
				UnderlayProtocol: tunnel.UnderlayProtocol(""),
			},
			nodeIPv4:     k8s1NodeIPv4,
			nodeIPv6:     k8s1NodeIPv6,
			expectedIP:   k8s1NodeIPv4,
			expectedPort: types.ListenPort,
		},
		{
			name: "Native routing with dual-stack selects IPv4 endpoint",
			config: Config{
				UserConfig: UserConfig{
					EnableConfig: EnableConfig{EnableWireguard: true},
				},
				EnableIPv4:       true,
				EnableIPv6:       true,
				TunnelingEnabled: false,
				UnderlayProtocol: tunnel.IPv6,
			},
			nodeIPv4:     k8s1NodeIPv4,
			nodeIPv6:     k8s1NodeIPv6,
			expectedIP:   k8s1NodeIPv4,
			expectedPort: types.ListenPort,
		},
		{
			name: "IPv6 underlay with IPv6-only cluster selects IPv6 endpoint",
			config: Config{
				UserConfig: UserConfig{
					EnableConfig: EnableConfig{EnableWireguard: true},
				},
				EnableIPv4:       false,
				EnableIPv6:       true,
				TunnelingEnabled: true,
				UnderlayProtocol: tunnel.IPv6,
			},
			nodeIPv4:     nil,
			nodeIPv6:     k8s1NodeIPv6,
			expectedIP:   k8s1NodeIPv6,
			expectedPort: types.ListenPort,
		},
		{
			name: "IPv6 underlay without nodeIPv6 falls back to IPv4",
			config: Config{
				UserConfig: UserConfig{
					EnableConfig: EnableConfig{EnableWireguard: true},
				},
				EnableIPv4:       true,
				EnableIPv6:       true,
				TunnelingEnabled: true,
				UnderlayProtocol: tunnel.IPv6,
			},
			nodeIPv4:     k8s1NodeIPv4,
			nodeIPv6:     nil,
			expectedIP:   k8s1NodeIPv4,
			expectedPort: types.ListenPort,
		},
		{
			name: "IPv4-only cluster selects IPv4 endpoint",
			config: Config{
				UserConfig: UserConfig{
					EnableConfig: EnableConfig{EnableWireguard: true},
				},
				EnableIPv4:       true,
				EnableIPv6:       false,
				TunnelingEnabled: true,
				UnderlayProtocol: tunnel.IPv4,
			},
			nodeIPv4:     k8s1NodeIPv4,
			nodeIPv6:     nil,
			expectedIP:   k8s1NodeIPv4,
			expectedPort: types.ListenPort,
		},
		{
			name: "No node IPs returns error",
			config: Config{
				UserConfig: UserConfig{
					EnableConfig: EnableConfig{EnableWireguard: true},
				},
				EnableIPv4:       true,
				EnableIPv6:       true,
				TunnelingEnabled: true,
				UnderlayProtocol: tunnel.IPv4,
			},
			nodeIPv4:    nil,
			nodeIPv6:    nil,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wgAgent, _ := newTestAgent(t.Context(), hivetest.Logger(t), newFakeWgClient(), tt.config)

			err := wgAgent.updatePeer(k8s1NodeName, k8s1PubKey, tt.nodeIPv4, tt.nodeIPv6)

			if tt.expectError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)

			peer := wgAgent.peerByNodeName[k8s1NodeName]
			require.NotNil(t, peer)
			require.NotNil(t, peer.endpoint)
			require.Equal(t, tt.expectedIP.String(), peer.endpoint.IP.String())
			require.Equal(t, tt.expectedPort, peer.endpoint.Port)
		})
	}
}

func TestAgent_DeletePeerWithSharedNodeIP(t *testing.T) {
	key1, err := wgtypes.ParseKey(k8s1PubKey)
	require.NoError(t, err)
	for _, cfg := range []config{{RoutingMode: option.RoutingModeTunnel}, {RoutingMode: option.RoutingModeNative}} {
		for _, tc := range []struct {
			name               string
			k8s1IPv4, k8s1IPv6 net.IP
			k8s2IPv4, k8s2IPv6 net.IP
		}{
			{"IPv4 shared", k8s1NodeIPv4, nil, k8s1NodeIPv4, nil},
			{"IPv6 shared", nil, k8s1NodeIPv6, nil, k8s1NodeIPv6},
			{"dual-stack, both shared", k8s1NodeIPv4, k8s1NodeIPv6, k8s1NodeIPv4, k8s1NodeIPv6},
			{"dual-stack, only IPv4 shared", k8s1NodeIPv4, k8s1NodeIPv6, k8s1NodeIPv4, k8s2NodeIPv6},
		} {
			t.Run(cfg.RoutingMode+"/"+tc.name, func(t *testing.T) {
				wgClient := newFakeWgClient()
				wgAgent, ipCache := newTestAgent(t.Context(), hivetest.Logger(t), wgClient, cfg.toAgentConfig())
				defer ipCache.Shutdown()

				var pods []*net.IPNet
				if tc.k8s1IPv4 != nil {
					ipCache.Upsert(pod1IPv4Str, tc.k8s1IPv4, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})
					pods = append(pods, pod1IPv4)
				}
				if tc.k8s1IPv6 != nil {
					ipCache.Upsert(pod1IPv6Str, tc.k8s1IPv6, 0, nil, ipcache.Identity{ID: 1, Source: source.Kubernetes})
					pods = append(pods, pod1IPv6)
				}

				require.NoError(t, wgAgent.updatePeer(k8s1NodeName, k8s1PubKey, tc.k8s1IPv4, tc.k8s1IPv6))
				// k8s2 plays the old node: added last, so it takes the shared IPs.
				require.NoError(t, wgAgent.updatePeer(k8s2NodeName, k8s2PubKey, tc.k8s2IPv4, tc.k8s2IPv6))

				if tc.k8s1IPv4 != nil {
					ipCache.Upsert(pod2IPv4Str, tc.k8s1IPv4, 0, nil, ipcache.Identity{ID: 2, Source: source.Kubernetes})
					pods = append(pods, pod2IPv4)
				}
				if tc.k8s1IPv6 != nil {
					ipCache.Upsert(pod2IPv6Str, tc.k8s1IPv6, 0, nil, ipcache.Identity{ID: 2, Source: source.Kubernetes})
					pods = append(pods, pod2IPv6)
				}

				require.NoError(t, wgAgent.deletePeer(k8s2NodeName))

				// Every k8s1 node IP, shared or not, must still belong to k8s1.
				for _, ip := range []net.IP{tc.k8s1IPv4, tc.k8s1IPv6} {
					if ip == nil {
						continue
					}
					owner, found := wgClient.allowedIPs[ipnetToPrefix(*iputil.IPToPrefix(ip))]
					require.True(t, found, "%s must still be in AllowedIPs after deleting the other node that shared it", ip)
					require.Equal(t, key1, owner, "%s must belong to the remaining node's peer", ip)
					require.Equal(t, k8s1NodeName, wgAgent.nodeNameByNodeIP[ip.String()],
						"%s must still map to the remaining node after the other node is deleted", ip)
				}

				// Tracked pod IPs belonging to k8s1 must also be restored
				if cfg.RoutingMode == option.RoutingModeNative {
					for _, pod := range pods {
						owner, found := wgClient.allowedIPs[ipnetToPrefix(*iputil.IPToPrefix(pod.IP))]
						require.True(t, found, "%s pod IP must still be in AllowedIPs after deleting the other node with a shared host IP", pod.String())
						require.Equal(t, key1, owner, "%s pod IP must belong to the remaining node's peer", pod.String())
					}
				}

				// Node IPs only k8s2 had must be gone.
				for _, ip := range []net.IP{tc.k8s2IPv4, tc.k8s2IPv6} {
					if ip == nil || ip.Equal(tc.k8s1IPv4) || ip.Equal(tc.k8s1IPv6) {
						continue
					}
					_, found := wgClient.allowedIPs[ipnetToPrefix(*iputil.IPToPrefix(ip))]
					require.False(t, found, "%s of the deleted node must be removed from AllowedIPs", ip)
					require.NotContains(t, wgAgent.nodeNameByNodeIP, ip.String())
				}
			})
		}
	}
}

func ipnetToPrefix(ipn net.IPNet) netip.Prefix {
	cidr, _ := ipn.Mask.Size()
	return netip.PrefixFrom(netipx.MustFromStdIP(ipn.IP), cidr)
}

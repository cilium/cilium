// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package agent

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	"github.com/stretchr/testify/require"

	routeReconciler "github.com/cilium/cilium/pkg/datapath/linux/route/reconciler"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/node/addressing"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/option"
)

// fakeRoutes are the routes the agent asked for.
type fakeRoutes struct {
	byPrefix map[netip.Prefix]routeReconciler.DesiredRoute
	deleted  []netip.Prefix
	err      error
}

func (f *fakeRoutes) UpsertRoute(r routeReconciler.DesiredRoute) error {
	if f.err == nil {
		f.byPrefix[r.Prefix] = r
	}
	return f.err
}

func (f *fakeRoutes) DeleteRoute(r routeReconciler.DesiredRoute) error {
	if f.err == nil {
		delete(f.byPrefix, r.Prefix)
		f.deleted = append(f.deleted, r.Prefix)
	}
	return f.err
}

// requireRoutes checks the routes, each as "destination source".
func (h *hybridTest) requireRoutes(want map[string]string) {
	h.Helper()
	expected := map[netip.Prefix]routeReconciler.DesiredRoute{}
	for prefix, src := range want {
		p := netip.MustParsePrefix(prefix)
		expected[p] = routeReconciler.DesiredRoute{
			Prefix:        p,
			Src:           netip.MustParseAddr(src),
			Device:        &tables.Device{Index: 7},
			Scope:         routeReconciler.SCOPE_LINK,
			AdminDistance: routeReconciler.AdminDistanceDefault,
		}
	}
	require.Equal(h, expected, h.routes.byPrefix)
}

func TestHybridRoute(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.requireRoutes(map[string]string{"10.16.1.3/32": "10.16.128.8"})
}

// The node IP is the way to the peer itself here: a route into the device
// would lead its packets into the device again.
func TestHybridRoute_PeerContactedByNodeIP(t *testing.T) {
	for name, tc := range map[string]struct {
		local string
		ips   []nodeTypes.Address
	}{
		"no ExternalIP":            {"203.0.113.21", []nodeTypes.Address{internal("10.16.1.3")}},
		"unusable ExternalIP":      {"203.0.113.21", []nodeTypes.Address{internal("10.16.1.3"), external("10.1.2.3")}},
		"peer outside":             {"203.0.113.21", []nodeTypes.Address{internal("203.0.113.22"), external("198.51.100.22")}},
		"this node inside as well": {"10.16.2.3", []nodeTypes.Address{internal("10.16.1.3"), external("198.51.100.11")}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHybridTest(t, option.RoutingModeHybrid, internal(tc.local))
			h.update(tc.ips...)
			h.requireRoutes(nil)
		})
	}
}

func TestHybridRoute_IPv6(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("2001:db8:1::21"))
	h.agent.config.UnderlayProtocol = tunnel.IPv6
	h.update(internal("fd00:16::3"), external("2001:db8:2::11"))
	h.requireRoutes(map[string]string{"fd00:16::3/128": "fd00:16:128::8"})
}

func TestHybridRoute_UnknownRouterIP(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid)
	h.insert(&node.Node{
		Node:  nodeTypes.Node{Name: localName, IPAddresses: []nodeTypes.Address{internal("203.0.113.21")}},
		Local: &node.LocalNodeInfo{},
	})
	n := &node.Node{Node: nodeTypes.Node{Name: remoteName, WireguardPubKey: k8s1PubKey,
		IPAddresses: []nodeTypes.Address{internal("10.16.1.3"), external("198.51.100.11")}}}
	h.insert(n)
	require.ErrorContains(t, h.agent.Update(t.Context(), h.agent.db.ReadTxn(), 1, n), "router IP is not known yet")
	h.requireRoutes(nil)
}

func TestHybridRoute_IsRemoved(t *testing.T) {
	for name, change := range map[string]func(h *hybridTest){
		"the node leaves the native CIDR": func(h *hybridTest) { h.update(internal("203.0.113.22")) },
		"the node is deleted": func(h *hybridTest) {
			require.NoError(h, h.agent.Delete(h.Context(), h.agent.db.ReadTxn(), 1, &node.Node{Node: nodeTypes.Node{Name: remoteName}}))
		},
		"the node has no key any more": func(h *hybridTest) {
			require.NoError(h, h.agent.Update(h.Context(), h.agent.db.ReadTxn(), 1, &node.Node{Node: nodeTypes.Node{Name: remoteName}}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
			h.update(internal("10.16.1.3"), external("198.51.100.11"))
			change(h)
			h.requireRoutes(nil)
		})
	}
}

func TestHybridRoute_NodeIPChanges(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.update(internal("10.16.1.4"), external("198.51.100.11"))
	h.requireRoutes(map[string]string{"10.16.1.4/32": "10.16.128.8"})
}

// A route that stays is not removed even for a moment, and a removed one is
// removed once.
func TestHybridRoute_RepeatedUpdate(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	require.Empty(t, h.routes.deleted)
	h.update(internal("203.0.113.22"))
	h.update(internal("203.0.113.22"))
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.16.1.3/32")}, h.routes.deleted)
}

// The node reconciler repeats what has failed.
func TestHybridRoute_Errors(t *testing.T) {
	ips := []nodeTypes.Address{internal("10.16.1.3"), external("198.51.100.11")}
	n := &node.Node{Node: nodeTypes.Node{Name: remoteName, WireguardPubKey: k8s1PubKey, IPAddresses: ips}}
	broken := errors.New("broken")

	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.insert(n)
	ifIndex := h.agent.hybridRoutes.ifIndex
	h.agent.hybridRoutes.ifIndex = func() (uint32, error) { return 0, broken }
	require.ErrorIs(t, h.agent.Update(t.Context(), h.agent.db.ReadTxn(), 1, n), broken)
	h.requireRoutes(nil)

	h.agent.hybridRoutes.ifIndex = ifIndex
	h.routes.err = broken
	require.ErrorIs(t, h.agent.Update(t.Context(), h.agent.db.ReadTxn(), 1, n), broken)
	h.routes.err = nil
	h.update(ips...)
	h.requireRoutes(map[string]string{"10.16.1.3/32": "10.16.128.8"})

	h.routes.err = broken
	require.ErrorIs(t, h.agent.Delete(t.Context(), h.agent.db.ReadTxn(), 1, n), broken)
	h.routes.err = nil
	require.NoError(t, h.agent.Delete(t.Context(), h.agent.db.ReadTxn(), 1, n))
	h.requireRoutes(nil)
}

func TestHybridRoute_UnknownLocalNode(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	txn := h.agent.db.WriteTxn(h.nodes)
	local, _, _ := h.nodes.Get(txn, node.LocalNodeQuery)
	_, _, err := h.nodes.Delete(txn, local)
	require.NoError(t, err)
	txn.Commit()
	require.ErrorContains(t, h.agent.updateHybridRoute(remoteName), "local node is not known yet")
}

// doneNodes is a node reconciler that has tried every node by the end of the
// wait.
type doneNodes struct {
	reconciler.Reconciler[*node.Node]
	wait func()
}

func (d doneNodes) WaitUntilReconciled(_ context.Context, rev statedb.Revision) (statedb.Revision, statedb.Revision, error) {
	d.wait()
	return rev, 0, nil
}

// The routes of the previous run must stay until the nodes are known.
func TestHybridRoutes_Start(t *testing.T) {
	for name, tc := range map[string]struct {
		mode    string
		enabled bool
		want    bool
	}{
		"hybrid":             {option.RoutingModeHybrid, true, true},
		"native":             {option.RoutingModeNative, true, false},
		"tunnel":             {option.RoutingModeTunnel, true, false},
		"WireGuard disabled": {option.RoutingModeHybrid, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			var (
				manager *routeReconciler.DesiredRouteManager
				db      *statedb.DB
				desired statedb.Table[*routeReconciler.DesiredRoute]
			)
			hv := hive.New(
				routeReconciler.TableCell,
				cell.Provide(func() reconciler.Reconciler[*routeReconciler.DesiredRoute] { return nil }),
				cell.Invoke(func(m *routeReconciler.DesiredRouteManager, d *statedb.DB, tbl statedb.Table[*routeReconciler.DesiredRoute]) {
					manager, db, desired = m, d, tbl
				}),
			)
			require.NoError(t, hv.Populate(hivetest.Logger(t)))

			h := newHybridTest(t, tc.mode)
			h.agent.config.EnableWireguard = tc.enabled
			h.agent.hybridRoutes = nil
			txn := h.agent.db.WriteTxn(h.nodes)
			nodesKnown := h.nodes.RegisterInitializer(txn, "test")
			txn.Commit()

			require.NoError(t, h.agent.registerHybridRoutes(manager, h.devices))
			require.Equal(t, tc.want, h.agent.hybridRoutes != nil)
			pending := func() bool { return len(desired.PendingInitializers(db.ReadTxn())) > 0 }
			require.Equal(t, tc.want, pending())
			if !tc.want {
				require.NoError(t, h.agent.refreshHybridRoutes(t.Context(), nil))
			}
			h.agent.nodesReconciler = doneNodes{wait: func() { require.True(t, pending(), "the routes are not there yet") }}

			if tc.want {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				require.NoError(t, h.agent.finishHybridRoutes(ctx, nil))
				require.True(t, pending(), "the nodes are not known yet")
			}
			txn = h.agent.db.WriteTxn(h.nodes)
			nodesKnown(txn)
			txn.Commit()
			require.NoError(t, h.agent.finishHybridRoutes(t.Context(), nil))
			require.False(t, pending())
		})
	}
}

// A node that comes back under another name is there before the former one is
// deleted.
func TestHybridRoute_NodeIsRenamed(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	renamed := &node.Node{Node: nodeTypes.Node{Name: "renamed", WireguardPubKey: k8s2PubKey,
		IPAddresses: []nodeTypes.Address{internal("10.16.1.3"), external("198.51.100.11")}}}
	h.insert(renamed)
	require.NoError(t, h.agent.Update(t.Context(), h.agent.db.ReadTxn(), 1, renamed))
	require.NoError(t, h.agent.Delete(t.Context(), h.agent.db.ReadTxn(), 1, &node.Node{Node: nodeTypes.Node{Name: remoteName}}))
	h.requireRoutes(map[string]string{"10.16.1.3/32": "10.16.128.8"})

	require.NoError(t, h.agent.Delete(t.Context(), h.agent.db.ReadTxn(), 1, renamed))
	h.requireRoutes(nil)
}

func TestHybridRoute_OneOfTwoNodesIsDeleted(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	second := &node.Node{Node: nodeTypes.Node{Name: "second", WireguardPubKey: k8s2PubKey,
		IPAddresses: []nodeTypes.Address{internal("10.16.2.3"), external("198.51.100.12")}}}
	h.insert(second)
	require.NoError(t, h.agent.Update(t.Context(), h.agent.db.ReadTxn(), 1, second))
	h.requireRoutes(map[string]string{"10.16.1.3/32": "10.16.128.8", "10.16.2.3/32": "10.16.128.8"})
	require.NoError(t, h.agent.Delete(t.Context(), h.agent.db.ReadTxn(), 1, second))
	h.requireRoutes(map[string]string{"10.16.1.3/32": "10.16.128.8"})
}

// startRefresher runs the job until the end of the test.
func (h *hybridTest) startRefresher() {
	health, _ := cell.NewSimpleHealth()
	go func() { _ = h.agent.refreshHybridRoutes(h.Context(), health) }()
	synctest.Wait()
}

func (h *hybridTest) setHostDevice(ip string) {
	h.Helper()
	txn := h.agent.db.WriteTxn(h.devices)
	_, _, err := h.devices.Insert(txn, &tables.Device{Index: 5, Name: defaults.HostDevice,
		Addrs: []tables.DeviceAddress{{Addr: netip.MustParseAddr(ip)}}})
	require.NoError(h, err)
	txn.Commit()
	synctest.Wait()
}

// After a reboot the kernel rejects the routes until their source is assigned,
// and the route manager repeats them less and less often.
func TestHybridRoute_RouterIPIsAssignedLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
		h.update(internal("10.16.1.3"), external("198.51.100.11"))
		h.startRefresher()
		clear(h.routes.byPrefix)
		h.setHostDevice("10.16.128.8")
		h.requireRoutes(map[string]string{"10.16.1.3/32": "10.16.128.8"})
	})
}

// The router IP of the previous run is replaced after the nodes are known when
// it cannot be allocated again.
func TestHybridRoute_RouterIPChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
		h.update(internal("10.16.1.3"), external("198.51.100.11"))
		h.startRefresher()
		h.insert(&node.Node{
			Node: nodeTypes.Node{Name: localName, IPAddresses: []nodeTypes.Address{internal("203.0.113.21"),
				nodeTypes.NewAddress(addressing.NodeCiliumInternalIP, netip.MustParseAddr("10.16.128.9"))}},
			Local: &node.LocalNodeInfo{},
		})
		h.routes.err = errors.New("broken")
		h.setHostDevice("10.16.128.10")
		h.routes.err = nil
		h.setHostDevice("10.16.128.9")
		h.requireRoutes(map[string]string{"10.16.1.3/32": "10.16.128.9"})
	})
}

func TestHybridRoute_LostExternalIP(t *testing.T) {
	h := newHybridTest(t, option.RoutingModeHybrid, internal("203.0.113.21"))
	h.update(internal("10.16.1.3"), external("198.51.100.11"))
	h.update(internal("10.16.1.3"))
	h.requireRoutes(map[string]string{"10.16.1.3/32": "10.16.128.8"})
}

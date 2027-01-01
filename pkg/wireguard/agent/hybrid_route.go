// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"

	routeReconciler "github.com/cilium/cilium/pkg/datapath/linux/route/reconciler"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/defaults"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/wireguard/types"
)

// routeManager is the part of [routeReconciler.DesiredRouteManager] in use.
type routeManager interface {
	UpsertRoute(routeReconciler.DesiredRoute) error
	DeleteRoute(routeReconciler.DesiredRoute) error
}

// hybridRoutes are the routes into the WireGuard device to the node IPs of the
// peers contacted by their ExternalIPs: there is no other way to these
// addresses from here. The packets of the tunnel to such a peer take the route
// too. The node IP of a peer contacted by it has no such route: it would lead
// the packets of WireGuard into the device again.
type hybridRoutes struct {
	manager routeManager
	owner   *routeReconciler.RouteOwner
	devices statedb.Table[*tables.Device]
	ifIndex func() (uint32, error)
	finish  func()
	byNode  map[string]routeReconciler.DesiredRoute
}

func newHybridRoutes(manager routeManager, owner *routeReconciler.RouteOwner, devices statedb.Table[*tables.Device], ifIndex func() (uint32, error)) *hybridRoutes {
	return &hybridRoutes{
		manager: manager,
		owner:   owner,
		devices: devices,
		ifIndex: ifIndex,
		byNode:  map[string]routeReconciler.DesiredRoute{},
	}
}

// registerHybridRoutes makes the agent route the peers in hybrid routing mode.
// The route manager does not remove the routes of the previous run until
// finishHybridRoutes is called.
func (a *Agent) registerHybridRoutes(manager *routeReconciler.DesiredRouteManager, devices statedb.Table[*tables.Device]) error {
	if !a.Enabled() || !a.config.TunnelingEnabled || !a.config.RequiresNativeRouting {
		return nil
	}
	owner, err := manager.RegisterOwner("wireguard-agent")
	if err != nil {
		return fmt.Errorf("failed to register the owner of the routes: %w", err)
	}
	a.hybridRoutes = newHybridRoutes(manager, owner, devices, a.IfaceIndex)
	initializer := manager.RegisterInitializer("wireguard-agent")
	a.hybridRoutes.finish = func() { manager.FinalizeInitializer(initializer) }
	return nil
}

// finishHybridRoutes waits for the routes to the nodes known at the start.
func (a *Agent) finishHybridRoutes(ctx context.Context, _ cell.Health) error {
	if a.hybridRoutes == nil {
		return nil
	}
	_, initialized := a.nodes.Initialized(a.db.ReadTxn())
	select {
	case <-ctx.Done():
		return nil
	case <-initialized:
	}
	if _, _, err := a.nodesReconciler.WaitUntilReconciled(ctx, a.nodes.Revision(a.db.ReadTxn())); err != nil {
		return fmt.Errorf("waiting for the node reconciliation: %w", err)
	}
	a.hybridRoutes.finish()
	return nil
}

// updateHybridRoute brings the route to a node in line with its peer. It must
// be called after the peer is updated or deleted.
func (a *Agent) updateHybridRoute(nodeName string) error {
	if a.hybridRoutes == nil {
		return nil
	}
	a.Lock()
	defer a.Unlock()

	peer := a.peerByNodeName[nodeName]
	if peer == nil || !peer.usedExternalIP().IsValid() {
		return a.hybridRoutes.delete(nodeName)
	}
	local, _, found := a.nodes.Get(a.db.ReadTxn(), node.LocalNodeQuery)
	if !found {
		return errors.New("the local node is not known yet") // The node reconciler repeats.
	}
	nodeIP, routerIP := iputil.AddrFromIP(peer.nodeIPv4), local.GetCiliumInternalIPv4()
	if peer.usedExternalIP().Is6() {
		nodeIP, routerIP = iputil.AddrFromIP(peer.nodeIPv6), local.GetCiliumInternalIPv6()
	}
	if !routerIP.IsValid() {
		return errors.New("the router IP is not known yet")
	}
	return a.hybridRoutes.upsert(nodeName, nodeIP, routerIP)
}

// refreshHybridRoutes asks for the routes anew when the device with the router
// IP has changed. The kernel rejects a route until its source is assigned, and
// after a reboot this is long after the nodes are known.
func (a *Agent) refreshHybridRoutes(ctx context.Context, health cell.Health) error {
	if a.hybridRoutes == nil {
		return nil
	}
	for {
		_, _, changed, _ := a.hybridRoutes.devices.GetWatch(a.db.ReadTxn(), tables.DeviceByName(defaults.HostDevice))
		if err := a.updateHybridRoutes(); err != nil {
			health.Degraded("Failed to refresh the routes", err)
		} else {
			health.OK("Routes are up to date")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		}
	}
}

func (a *Agent) updateHybridRoutes() error {
	a.RLock()
	names := slices.Collect(maps.Keys(a.hybridRoutes.byNode))
	a.RUnlock()

	var errs error
	for _, name := range names {
		errs = errors.Join(errs, a.updateHybridRoute(name))
	}
	return errs
}

func (r *hybridRoutes) upsert(nodeName string, nodeIP, routerIP netip.Addr) error {
	ifIndex, err := r.ifIndex()
	if err != nil {
		return fmt.Errorf("failed to find device %s: %w", types.IfaceName, err)
	}
	route := routeReconciler.DesiredRoute{
		Owner:  r.owner,
		Prefix: netip.PrefixFrom(nodeIP, nodeIP.BitLen()),
		// The router IP is reached through the tunnel from everywhere, so the
		// answer comes back the same way.
		Src:           routerIP,
		Device:        &tables.Device{Index: int(ifIndex)},
		Scope:         routeReconciler.SCOPE_LINK,
		AdminDistance: routeReconciler.AdminDistanceDefault,
	}
	if r.byNode[nodeName].Prefix != route.Prefix {
		if err := r.delete(nodeName); err != nil {
			return err
		}
	}
	if err := r.manager.UpsertRoute(route); err != nil {
		return err
	}
	r.byNode[nodeName] = route
	return nil
}

func (r *hybridRoutes) delete(nodeName string) error {
	route, found := r.byNode[nodeName]
	if !found {
		return nil
	}
	for other, theirs := range r.byNode {
		if other != nodeName && theirs.Prefix == route.Prefix {
			delete(r.byNode, nodeName)
			return nil
		}
	}
	if err := r.manager.DeleteRoute(route); err != nil {
		return err
	}
	delete(r.byNode, nodeName)
	return nil
}

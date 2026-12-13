// Copyright (C) 2014-2021 Nippon Telegraph and Telephone Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"fmt"
	"log/slog"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osrg/gobgp/v4/internal/pkg/debuglog"
	"github.com/osrg/gobgp/v4/internal/pkg/gr"
	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

const (
	flopThreshold = time.Second * 30
)

type peerGroup struct {
	Conf             *oc.PeerGroup
	dynamicNeighbors map[string]*oc.DynamicNeighbor
}

func newPeerGroup(c *oc.PeerGroup) *peerGroup {
	return &peerGroup{
		Conf:             c,
		dynamicNeighbors: make(map[string]*oc.DynamicNeighbor),
	}
}

func (pg *peerGroup) AddDynamicNeighbor(c *oc.DynamicNeighbor) {
	pg.dynamicNeighbors[c.Config.Prefix.String()] = c
}

func (pg *peerGroup) DeleteDynamicNeighbor(prefix string) {
	delete(pg.dynamicNeighbors, prefix)
}

func newDynamicPeer(g *oc.Global, neighborAddress string, pg *oc.PeerGroup, loc *table.TableManager, policy *table.RoutingPolicy, logger *slog.Logger) *peer {
	if pg.TcpAo.Config.Keychain != "" {
		debuglog.Log(logger, "TCP-AO dynamic neighbors are not supported",
			slog.String("Topic", "Peer"),
			slog.String("Key", neighborAddress))
		return nil
	}
	conf := oc.Neighbor{
		Config: oc.NeighborConfig{
			PeerGroup: pg.Config.PeerGroupName,
		},
		State: oc.NeighborState{
			NeighborAddress: netip.MustParseAddr(neighborAddress),
		},
	}
	if err := oc.OverwriteNeighborConfigWithPeerGroup(&conf, pg); err != nil {
		debuglog.Log(logger, "Can't overwrite neighbor config",
			slog.String("Topic", "Peer"),
			slog.String("Key", neighborAddress),
			slog.String("Error", err.Error()))
		return nil
	}
	if err := oc.SetDefaultNeighborConfigValues(&conf, pg, g); err != nil {
		debuglog.Log(logger, "Can't set default config",
			slog.String("Topic", "Peer"),
			slog.String("Key", neighborAddress),
			slog.String("Error", err.Error()))
		return nil
	}

	// A dynamic neighbor exists only because the remote connected in, and it is
	// deleted when that session goes down. It must never dial out, so set this
	// after the peer group is applied. The peer group does not get a say.
	conf.Transport.Config.PassiveMode = true

	return newPeer(g, &conf, bgp.BGP_FSM_ACTIVE, loc, policy, nil, logger)
}

// pathIDSet is the set of path identifiers advertised for a destination
// to a peer with ADD-PATH. A destination in the RIB never gives local ID
// 0 to a path, so a peer with ADD-PATH does not get ID 0.
//
// peer.sentPaths stores a *pathIDSet for each destination sent to the
// peer. A peer without ADD-PATH sends only ID 0, so the value is nil. For
// a peer with ADD-PATH, a pathIDSet is allocated when the first ID is
// sent.
//
// IDs below 64 are kept as bits of the bits field, and ids holds only IDs
// from 64. A destination gives the smallest free local ID to a new path,
// so ids is used only when a destination has 64 or more paths.
//
// Values of this type MUST only be accessed with peer.routeRefreshInProgress
// held for writing, or with it held for reading and the propagation bucket
// lock of the destination held. For a peer attached to a VRF, several VPN
// destinations that differ only in the RD share one entry, and
// propagateBucket gives all of them the same bucket.
type pathIDSet struct {
	bits uint64
	ids  []uint32
}

func newPathIDSet(ids ...uint32) *pathIDSet {
	s := &pathIDSet{}
	for _, id := range ids {
		s.add(id)
	}
	return s
}

func (s *pathIDSet) len() int {
	if s == nil {
		return 1
	}
	return bits.OnesCount64(s.bits) + len(s.ids)
}

func (s *pathIDSet) has(id uint32) bool {
	if s == nil {
		return id == 0
	}
	if id < 64 {
		return s.bits&(1<<id) != 0
	}
	return slices.Contains(s.ids, id)
}

// add adds id to a non-nil set. It returns false if id is already in it.
func (s *pathIDSet) add(id uint32) bool {
	if s.has(id) {
		return false
	}
	if id < 64 {
		s.bits |= 1 << id
	} else {
		s.ids = append(s.ids, id)
	}
	return true
}

// remove removes id from a non-nil set. It returns false if id is not in it.
func (s *pathIDSet) remove(id uint32) bool {
	if !s.has(id) {
		return false
	}
	if id < 64 {
		s.bits &^= 1 << id
		return true
	}
	i := slices.Index(s.ids, id)
	last := len(s.ids) - 1
	s.ids[i] = s.ids[last]
	s.ids = s.ids[:last]
	return true
}

type peer struct {
	tableId string
	fsm     *fsm
	// Policy IDs are updated with assignments under the server lock.
	importPolicyID string
	exportPolicyID string
	// configuredConf is the neighbor configuration as the caller passed it,
	// before SetDefaultNeighborConfigValues merged the peer group, the global
	// configuration and the derived values into it. updatePeerGroup merges
	// this copy again when the peer group changes, so that the group can
	// replace the values the neighbor did not set itself. A dynamic neighbor
	// does not have one: it is built from the peer group every time it
	// connects. Only the management goroutine reads and writes it.
	configuredConf    oc.Neighbor
	adjRibIn          *table.AdjRib
	policy            *table.RoutingPolicy
	localRib          *table.TableManager
	peerInfo          atomic.Pointer[table.PeerInfo]
	prefixLimitWarned map[bgp.Family]bool // protected by fsm.lock
	// map[table.PathDestLocalKey]*pathIDSet, with inner pathIDSets protected
	// by the matching server propagation bucket for the route prefix.
	// All methods that read or mutate a pathIDSet value (updateRoutes,
	// addSentPathID, deleteSentPathID, hasPathAlreadyBeenSent) MUST be
	// called under the bucket lock for that prefix
	// (sharedData.propagateBucket).
	sentPaths sync.Map
	// map[bgp.Family]*atomic.Int64, number of paths in sentPaths per family.
	// Keyed by the local family (RF_IPv4_UC for a VRF peer), as updateRoutes
	// sees paths after ToLocal().
	advertisedCount sync.Map
	// grHelper keeps the graceful restart of the peer. grMu protects it and
	// the timers that run for it. grMu is held only around a call to
	// grHelper and the Stop or AfterFunc of a timer. No other lock is
	// taken, no route is changed, and no mgmtOperation is queued while it
	// is held.
	grMu           sync.Mutex
	grHelper       gr.Helper
	grRestartTimer *time.Timer
	grLLGRTimers   map[bgp.Family]*time.Timer
	// Route Target Membership handler after import policy (for constrained VPN distribution).
	rtmHandler *table.RouteTargetMembershipHandler
	// Route refresh in progress, during an established session or route refresh, this need to be atomic to avoid out of order updates
	routeRefreshInProgress sync.RWMutex
	// deferralCancel stops the deferral timer of the current session.
	// Protected by fsm.lock.
	deferralCancel context.CancelFunc
}

// cloneNeighborConfig copies a neighbor configuration deeply enough to be
// kept across a merge. SetDefaultNeighborConfigValues writes into the
// AfiSafis elements in place, so the slice must not stay shared.
func cloneNeighborConfig(c *oc.Neighbor) oc.Neighbor {
	conf := *c
	conf.AfiSafis = slices.Clone(c.AfiSafis)
	return conf
}

func newPeer(g *oc.Global, conf *oc.Neighbor, state bgp.FSMState, loc *table.TableManager, policy *table.RoutingPolicy, tcpAo *tcpAoKeyBinding, logger *slog.Logger) *peer {
	peer := &peer{
		localRib:          loc,
		policy:            policy,
		fsm:               newFSM(g, conf, state, logger.With(slog.String("Topic", "Peer"), slog.String("Key", conf.State.NeighborAddress.String()))),
		prefixLimitWarned: make(map[bgp.Family]bool),
	}
	if peer.isRouteServerClient() {
		peer.tableId = conf.State.NeighborAddress.String()
	} else {
		peer.tableId = table.GLOBAL_RIB_NAME
	}
	peer.importPolicyID = peer.tableId
	peer.exportPolicyID = peer.tableId
	rfs, _ := oc.AfiSafis(conf.AfiSafis).ToRfList()
	peer.adjRibIn = table.NewAdjRib(logger, rfs)
	peer.rtmHandler = table.NewRouteTargetMembershipHandler()
	peer.fsm.tcpAoKeyBinding.Store(tcpAo)
	return peer
}

func (peer *peer) AdminState() adminState {
	return peer.fsm.adminState.Load()
}

func (peer *peer) State() bgp.FSMState {
	return peer.fsm.state.Load()
}

func (peer *peer) AS() uint32 {
	conf := peer.fsm.pConf.ReadOnly()
	return conf.State.PeerAs
}

func (peer *peer) neighborAddress() netip.Addr {
	conf := peer.fsm.pConf.ReadOnly()
	return conf.State.NeighborAddress
}

func (peer *peer) ID() string {
	return peer.neighborAddress().String()
}

func (peer *peer) routerID() netip.Addr {
	conf := peer.fsm.pConf.ReadOnly()
	if conf.State.RemoteRouterId.IsValid() {
		return conf.State.RemoteRouterId
	}
	return netip.Addr{}
}

func (peer *peer) TableID() string {
	return peer.tableId
}

// updatePolicyIDs resolves assignments only when they change, under the server lock.
// A regular peer has an assignment when its policy list is non-empty or its
// default action is explicitly set. Otherwise it uses the global assignment.
func (peer *peer) updatePolicyIDs() {
	peer.importPolicyID = peer.tableId
	peer.exportPolicyID = peer.tableId
	if peer.isRouteServerClient() {
		return
	}
	id := peer.ID()
	def, policies, _ := peer.policy.GetPolicyAssignment(id, table.POLICY_DIRECTION_IMPORT)
	if len(policies) != 0 || def != table.ROUTE_TYPE_NONE {
		peer.importPolicyID = id
	}
	def, policies, _ = peer.policy.GetPolicyAssignment(id, table.POLICY_DIRECTION_EXPORT)
	if len(policies) != 0 || def != table.ROUTE_TYPE_NONE {
		peer.exportPolicyID = id
	}
}

func (peer *peer) allowAsPathLoopLocal() bool {
	conf := peer.fsm.pConf.ReadOnly()
	return conf.AsPathOptions.Config.AllowAsPathLoopLocal
}

func (peer *peer) isIBGPPeer() bool {
	conf := peer.fsm.pConf.ReadOnly()
	return conf.State.PeerType == oc.PEER_TYPE_INTERNAL
}

func (peer *peer) isRouteServerClient() bool {
	conf := peer.fsm.pConf.ReadOnly()
	return conf.RouteServer.Config.RouteServerClient
}

func (peer *peer) isSecondaryRouteEnabled() bool {
	conf := peer.fsm.pConf.ReadOnly()
	return conf.RouteServer.Config.RouteServerClient && conf.RouteServer.Config.SecondaryRoute
}

func (peer *peer) isRouteReflectorClient() bool {
	conf := peer.fsm.pConf.ReadOnly()
	return conf.RouteReflector.Config.RouteReflectorClient
}

func (peer *peer) isGracefulRestartEnabled() bool {
	conf := peer.fsm.pConf.ReadOnly()
	return conf.GracefulRestart.State.Enabled
}

func (peer *peer) getAddPathMode(family bgp.Family) (bool, bgp.BGPAddPathMode) {
	if mode, y := peer.fsm.familyMap.Load().(map[bgp.Family]bgp.BGPAddPathMode)[family]; y {
		return true, mode
	}
	return false, 0
}

func (peer *peer) isAddPathReceiveEnabled(family bgp.Family) bool {
	enabled, mode := peer.getAddPathMode(family)
	return enabled && mode&bgp.BGP_ADD_PATH_RECEIVE > 0
}

func (peer *peer) isAddPathSendEnabled(family bgp.Family) bool {
	enabled, mode := peer.getAddPathMode(family)
	return enabled && mode&bgp.BGP_ADD_PATH_SEND > 0
}

func (peer *peer) IsFamilyEnabled(family bgp.Family) bool {
	y, _ := peer.getAddPathMode(family)
	return y
}

func (peer *peer) getAddPathSendMax(family bgp.Family) uint8 {
	conf := peer.fsm.pConf.ReadOnly()
	for _, a := range conf.AfiSafis {
		if a.State.Family == family {
			return a.AddPaths.Config.SendMax
		}
	}
	return 0
}

func (peer *peer) advertisedCounter(family bgp.Family) *atomic.Int64 {
	if c, ok := peer.advertisedCount.Load(family); ok {
		return c.(*atomic.Int64)
	}
	c, _ := peer.advertisedCount.LoadOrStore(family, new(atomic.Int64))
	return c.(*atomic.Int64)
}

// advertisedRoutes returns the number of paths currently advertised for the families.
// resetAdvertisedRoutes never runs concurrently with updateRoutes (routeRefreshInProgress),
// so the sum is never transiently negative.
func (peer *peer) advertisedRoutes(families []bgp.Family) int {
	n := 0
	for _, f := range families {
		if c, ok := peer.advertisedCount.Load(f); ok {
			n += int(c.(*atomic.Int64).Load())
		}
	}
	return n
}

func (peer *peer) advertisedPathID(path *table.Path) uint32 {
	if peer.isAddPathSendEnabled(path.GetFamily()) {
		return path.LocalID()
	}
	return 0
}

func (peer *peer) updateRoutes(paths ...*table.Path) {
	if len(paths) == 0 {
		return
	}
	for _, path := range paths {
		if path == nil || path.IsEOR() {
			continue
		}
		destLocalKey := path.GetDestLocalKey()
		pathID := peer.advertisedPathID(path)
		if path.IsWithdraw {
			if peer.deleteSentPathID(destLocalKey, pathID) {
				peer.advertisedCounter(path.GetFamily()).Add(-1)
			}
		} else if peer.addSentPathID(destLocalKey, pathID) {
			peer.advertisedCounter(path.GetFamily()).Add(1)
		}
	}
}

// addSentPathID adds id to the set of IDs sent for key. It returns false if
// id is already in the set.
func (peer *peer) addSentPathID(key table.PathDestLocalKey, id uint32) bool {
	v, ok := peer.sentPaths.Load(key)
	if !ok {
		var s *pathIDSet
		if id != 0 {
			s = newPathIDSet(id)
		}
		peer.sentPaths.Store(key, s)
		return true
	}
	s := v.(*pathIDSet)
	if s == nil {
		if id == 0 {
			return false
		}
		peer.logStaleSentPath(key, id)
		peer.sentPaths.Store(key, newPathIDSet(0, id))
		return true
	}
	return s.add(id)
}

// deleteSentPathID removes id from the set of IDs sent for key, and deletes
// key when the set is empty. It returns false if id is not in the set.
func (peer *peer) deleteSentPathID(key table.PathDestLocalKey, id uint32) bool {
	v, ok := peer.sentPaths.Load(key)
	if !ok {
		return false
	}
	s := v.(*pathIDSet)
	if s == nil {
		if id != 0 {
			peer.logStaleSentPath(key, id)
			return false
		}
		peer.sentPaths.Delete(key)
		return true
	}
	if !s.remove(id) {
		return false
	}
	if s.len() == 0 {
		peer.sentPaths.Delete(key)
	}
	return true
}

// logStaleSentPath logs a non-zero ID for a key with a nil value. A nil
// value is stored only without ADD-PATH, and a non-zero ID comes only with
// ADD-PATH. The ADD-PATH mode changes only with a new session, and the
// previous session must have cleared sentPaths. So the key was left from a
// previous session, and what is recorded as sent to the peer is wrong.
func (peer *peer) logStaleSentPath(key table.PathDestLocalKey, id uint32) {
	peer.fsm.logger.Error("sent routes of a previous session were not cleared",
		slog.String("Family", key.Family.String()),
		slog.String("Prefix", key.Prefix),
		slog.Uint64("PathID", uint64(id)))
}

func (peer *peer) hasPathAlreadyBeenSent(path *table.Path) bool {
	if path == nil {
		return false
	}
	destLocalKey := path.GetDestLocalKey()
	identifiers, dstExist := peer.sentPaths.Load(destLocalKey)
	if !dstExist {
		return false
	}
	return identifiers.(*pathIDSet).has(peer.advertisedPathID(path))
}

func (peer *peer) resetAdvertisedRoutes() {
	peer.sentPaths.Clear()
	peer.advertisedCount.Clear()
}

func (peer *peer) isDynamicNeighbor() bool {
	return isDynamicNeighborConf(peer.fsm.pConf.ReadOnly())
}

// isDynamicNeighborConf is the identity check behind isDynamicNeighbor. A
// dynamic neighbor has no configured address or interface of its own.
func isDynamicNeighborConf(conf *oc.Neighbor) bool {
	return !conf.Config.NeighborAddress.IsValid() && conf.Config.NeighborInterface == ""
}

func (peer *peer) getRtcEORWait() bool {
	v := peer.fsm.rtcEORWait.Load()
	debuglog.Log(peer.fsm.logger, "Get rtcEORWait", slog.Bool("Data", v))
	return v
}

func (peer *peer) setRtcEORWait(waiting bool) {
	peer.fsm.rtcEORWait.Store(waiting)
	debuglog.Log(peer.fsm.logger, "Set rtcEORWait", slog.Bool("Data", waiting))
}

func (peer *peer) configuredRFlist() []bgp.Family {
	conf := peer.fsm.pConf.ReadOnly()
	rfs, _ := oc.AfiSafis(conf.AfiSafis).ToRfList()
	return rfs
}

func (peer *peer) negotiatedRFList() []bgp.Family {
	rfmap := peer.fsm.familyMap.Load().(map[bgp.Family]bgp.BGPAddPathMode)

	l := make([]bgp.Family, 0, len(rfmap))
	for family := range rfmap {
		l = append(l, family)
	}
	return l
}

func (peer *peer) toGlobalFamilies(families []bgp.Family) []bgp.Family {
	conf := peer.fsm.pConf.ReadOnly()
	if conf.Config.Vrf != "" {
		fs := make([]bgp.Family, 0, len(families))
		for _, f := range families {
			switch f {
			case bgp.RF_IPv4_UC:
				fs = append(fs, bgp.RF_IPv4_VPN)
			case bgp.RF_IPv6_UC:
				fs = append(fs, bgp.RF_IPv6_VPN)
			case bgp.RF_FS_IPv4_UC:
				fs = append(fs, bgp.RF_FS_IPv4_VPN)
			case bgp.RF_FS_IPv6_UC:
				fs = append(fs, bgp.RF_FS_IPv6_VPN)
			default:
				peer.fsm.logger.Warn("invalid family configured for neighbor with vrf",
					slog.String("Family", f.String()),
					slog.String("VRF", conf.Config.Vrf))
			}
		}
		families = fs
	}
	return families
}

func classifyFamilies(all, part []bgp.Family) ([]bgp.Family, []bgp.Family) {
	a := []bgp.Family{}
	b := []bgp.Family{}
	for _, f := range all {
		p := true
		if slices.Contains(part, f) {
			p = false
			a = append(a, f)
		}
		if p {
			b = append(b, f)
		}
	}
	return a, b
}

func (peer *peer) llgrFamilies() ([]bgp.Family, []bgp.Family) {
	conf := peer.fsm.pConf.ReadOnly()
	list := []bgp.Family{}
	for _, a := range conf.AfiSafis {
		if a.LongLivedGracefulRestart.State.Enabled {
			list = append(list, a.State.Family)
		}
	}
	return classifyFamilies(peer.configuredRFlist(), list)
}

// grNegotiated returns what the current session negotiated, for the graceful
// restart of the peer.
func (peer *peer) grNegotiated() gr.Negotiated {
	return peer.fsm.grNegotiated()
}

// grRestarting reports whether the stale routes of some family of the peer
// are kept for a graceful restart.
func (peer *peer) grRestarting() bool {
	peer.grMu.Lock()
	defer peer.grMu.Unlock()
	return peer.grHelper.Restarting()
}

// stopGRTimers stops all the graceful restart timers of the peer. It is
// called when the peer is deleted.
func (peer *peer) stopGRTimers() {
	peer.grMu.Lock()
	defer peer.grMu.Unlock()
	if peer.grRestartTimer != nil {
		peer.grRestartTimer.Stop()
		peer.grRestartTimer = nil
	}
	for f, t := range peer.grLLGRTimers {
		t.Stop()
		delete(peer.grLLGRTimers, f)
	}
}

// extendedNexthopFamily reports whether the peer advertised the Extended
// Next Hop Encoding capability (RFC 8950) for the family with next hop AFI
// IPv6.
func (peer *peer) extendedNexthopFamily(family bgp.Family) bool {
	peer.fsm.lock.Lock()
	defer peer.fsm.lock.Unlock()
	for _, c := range peer.fsm.capMap[bgp.BGP_CAP_EXTENDED_NEXTHOP] {
		enhe, ok := c.(*bgp.CapExtendedNexthop)
		if !ok {
			continue
		}
		for _, t := range enhe.Tuples {
			if t.NLRIAFI == family.Afi() && t.NLRISAFI == uint16(family.Safi()) && t.NexthopAFI == bgp.AFI_IP6 {
				return true
			}
		}
	}
	return false
}

func (peer *peer) isLLGREnabledFamily(family bgp.Family) bool {
	conf := peer.fsm.pConf.ReadOnly()
	llgrEnabled := conf.GracefulRestart.Config.LongLivedEnabled
	if !llgrEnabled {
		return false
	}
	fs, _ := peer.llgrFamilies()
	return slices.Contains(fs, family)
}

func (peer *peer) markLLGRStale(fs []bgp.Family) []*table.Path {
	return peer.adjRibIn.MarkLLGRStaleOrDrop(fs)
}

// stopDeferralTimer stops the deferral timer that startDeferralTimer started
// for the current session, if there is one.
func (peer *peer) stopDeferralTimer() {
	peer.fsm.lock.Lock()
	if peer.deferralCancel != nil {
		peer.deferralCancel()
		peer.deferralCancel = nil
	}
	peer.fsm.lock.Unlock()
}

// Returns true if the peer is interested in this path according to BGP RTC
// (i.e., has advertised the relevant RT).
func (peer *peer) interestedIn(path *table.Path) bool {
	return peer.rtmHandler.InterestedIn(path)
}

func (peer *peer) filterPathFromSourcePeer(path *table.Path) *table.Path {
	// Consider 3 peers - A, B, C and prefix P originated by C. Parallel eBGP
	// sessions exist between A & B, and both have a single session with C.
	//
	// When A receives the withdraw from C, we enter this func for each peer of
	// A, with the following:
	// peer: [C, B #1, B #2]
	// path: new best for P facing B
	//
	// Our comparison between peer identifier and path source ID must be router
	// ID-based (not neighbor address), otherwise we will return early. If we
	// return early for one of the two sessions facing B
	// (whichever is not the new best path), we fail to send a withdraw towards
	// B, and the route is "stuck".
	//
	// The router ID alone does not identify a router. RFC 6286 Section 2.1
	// says "The BGP Identifier is a 4-octet, unsigned, non-zero integer that
	// should be unique within an AS." Two eBGP peers in different ASes may
	// use the same router ID, and a path from one of them must still be sent
	// to the other. The AS is the one the peer sent in its OPEN message, so
	// the two sessions facing B above still have the same AS and ID.
	src := path.GetSource()
	if peer.routerID() != src.ID || peer.AS() != src.AS {
		return path
	}

	// The path is not sent back to its source. If the path advertised to the
	// peer before was another one, the caller withdraws it.
	if !peer.isRouteServerClient() && peer.isRouteReflectorClient() && path.GetFamily() == bgp.RF_RTC_UC {
		// When the peer is a Route Reflector client and the given path
		// contains the Route Tartget Membership NLRI, the path should not
		// be withdrawn in order to signal the client to distribute routes
		// with the specific RT to Route Reflector.
		return path
	}
	debuglog.Log(peer.fsm.logger, "From me, ignore",
		slog.String("Topic", "Peer"),
		slog.Any("Key", debuglog.Lazy(peer.neighborAddress())),
		slog.Any("Data", debuglog.Lazy(path)))
	return nil
}

func (peer *peer) sendNotification(msg *bgp.BGPMessage) {
	nonblockSendChannel(peer.fsm.notification, msg)
}

// reset passes ResetPeer to the FSM. A reset that is not handled yet makes
// a new one unnecessary, so the new one is dropped.
func (peer *peer) reset(communication []byte) {
	nonblockSendChannel(peer.fsm.resetCh, communication)
}

// needs to be called under fsm.lock
func (peer *peer) isPrefixLimit(k bgp.Family, c *oc.PrefixLimitConfig) bool {
	if maxPrefixes := int(c.MaxPrefixes); maxPrefixes > 0 {
		count := peer.adjRibIn.Count([]bgp.Family{k})
		pct := int(c.ShutdownThresholdPct)

		warned := peer.prefixLimitWarned[k]
		if pct > 0 && !warned && count > maxPrefixes*pct/100 {
			peer.prefixLimitWarned[k] = true
			peer.fsm.logger.Warn("prefix limit reached",
				slog.String("Family", k.String()),
				slog.Int("Pct", pct))
		}

		if count > maxPrefixes {
			peer.fsm.logger.Warn("prefix limit reached", slog.String("Family", k.String()))
			return true
		}
	}
	return false
}

// needs to be called under fsm.lock and fms.pConf.Update() need to be called after
func (peer *peer) updatePrefixLimitConfig(conf *oc.Neighbor, c []oc.AfiSafi) (bool, error) {
	x := conf.AfiSafis
	y := c
	if len(x) != len(y) {
		return false, fmt.Errorf("changing supported afi-safi is not allowed")
	}
	m := make(map[bgp.Family]oc.PrefixLimitConfig)
	for _, e := range x {
		m[e.State.Family] = e.PrefixLimit.Config
	}
	reachLimit := false
	for _, e := range y {
		if p, ok := m[e.State.Family]; !ok {
			return false, fmt.Errorf("changing supported afi-safi is not allowed")
		} else if !p.Equal(&e.PrefixLimit.Config) {
			peer.fsm.logger.Warn("update prefix limit configuration",
				slog.String("AddressFamily", string(e.Config.AfiSafiName)),
				slog.Uint64("OldMaxPrefixes", uint64(p.MaxPrefixes)),
				slog.Uint64("NewMaxPrefixes", uint64(e.PrefixLimit.Config.MaxPrefixes)),
				slog.Int("OldShutdownThresholdPct", int(p.ShutdownThresholdPct)),
				slog.Int("NewShutdownThresholdPct", int(e.PrefixLimit.Config.ShutdownThresholdPct)))

			peer.prefixLimitWarned[e.State.Family] = false
			if peer.isPrefixLimit(e.State.Family, &e.PrefixLimit.Config) {
				reachLimit = true
			}
		}
	}
	conf.AfiSafis = c
	return reachLimit, nil
}

// loopCheckGlobals holds what the ingress loop checks need from outside the
// peer. The confederation values and the router ID live in gConf behind
// fsm.lock, and the cluster IDs come from the server, so read them once per
// UPDATE rather than once per path.
type loopCheckGlobals struct {
	confedEnabled bool
	confedID      uint32
	routerID      netip.Addr
	clusterIDs    map[netip.Addr]struct{}
}

func (peer *peer) loopCheckGlobals(clusterIDs map[netip.Addr]struct{}) loopCheckGlobals {
	peer.fsm.lock.Lock()
	defer peer.fsm.lock.Unlock()
	return loopCheckGlobals{
		confedEnabled: peer.fsm.gConf.Confederation.Config.Enabled,
		confedID:      peer.fsm.gConf.Confederation.Config.Identifier,
		routerID:      peer.fsm.gConf.Config.RouterId,
		clusterIDs:    clusterIDs,
	}
}

// detectsLoop reports whether the path came back through us: our own AS in the
// AS_PATH, our own BGP identifier as the ORIGINATOR_ID, or one of our cluster
// IDs in the CLUSTER_LIST.
//
// The three checks sit here rather than in the caller's loop because the
// CLUSTER_LIST one walks a list of its own. Leaving the path from inside that
// inner loop took a labelled continue, and the next check added to the caller
// would have had to remember the label.
func (peer *peer) detectsLoop(path *table.Path, g loopCheckGlobals) bool {
	// A withdrawal carries no attributes, so none of the checks below can fire.
	if path.IsWithdraw {
		return false
	}

	conf := peer.fsm.pConf.ReadOnly()

	// RFC4271 9.1.2 Phase 2: Route Selection
	//
	// If the AS_PATH attribute of a BGP route contains an AS loop, the BGP
	// route should be excluded from the Phase 2 decision function.
	//
	// RFC 5065 Section 4: a Confederation ID counts as our own AS.
	if aspath := path.GetAsPath(); aspath != nil {
		localAS := conf.Config.LocalAs
		allowOwnAS := int(conf.AsPathOptions.Config.AllowOwnAs)
		if hasOwnASLoop(localAS, allowOwnAS, aspath, g.confedID, g.confedEnabled) {
			return true
		}
	}

	if conf.State.PeerType != oc.PEER_TYPE_INTERNAL {
		return false
	}

	// RFC4456 8. Avoiding Routing Information Loops
	// A router that recognizes the ORIGINATOR_ID attribute SHOULD
	// ignore a route received with its BGP Identifier as the ORIGINATOR_ID.
	if path.GetOriginatorID() == g.routerID {
		debuglog.Log(peer.fsm.logger, "Originator ID is mine, ignore",
			slog.Any("OriginatorID", debuglog.Lazy(path.GetOriginatorID())),
			slog.Any("Data", debuglog.Lazy(path)))
		return true
	}

	if conf.RouteServer.Config.RouteServerClient {
		return false
	}

	// RFC4456 8. Avoiding Routing Information Loops
	// If the local CLUSTER_ID is found in the CLUSTER_LIST, the advertisement received SHOULD be ignored.
	for _, clusterID := range path.GetClusterList() {
		if _, found := g.clusterIDs[clusterID]; found {
			debuglog.Log(peer.fsm.logger, "cluster list path attribute has a local cluster id, ignore",
				slog.Any("ClusterID", debuglog.Lazy(clusterID)),
				slog.Any("Data", debuglog.Lazy(path)))
			return true
		}
	}

	return false
}

// hasOwnNexthop reports whether the next hop of the path is the local address
// of the session.
//
// RFC 4271 5.1.3: "A BGP speaker SHALL NOT install a route with itself as the
// next hop." RFC 4271 uses "install" for the Loc-RIB and the Routing Table,
// not for the Adj-RIB-In. We read the sentence that way, so the path is
// rejected like a looped one: it stays in the Adj-RIB-In and is kept out of
// the Loc-RIB.
//
// The local address of the session is the only address we know to be ours,
// so a next hop of another family than the session is not checked. Like FRR,
// only the unicast and multicast families are checked. The next hop of the
// other families is not an address in our routing table.
//
// Two instances on one host can use the same address and differ only in the
// port. The address then does not tell us from the peer, so the check is
// skipped when the peer has our address.
func (peer *peer) hasOwnNexthop(path *table.Path, info *table.PeerInfo) bool {
	if path.IsWithdraw || info == nil || !info.LocalAddress.IsValid() {
		return false
	}
	if f := path.GetFamily(); f != bgp.RF_IPv4_UC && f != bgp.RF_IPv6_UC &&
		f != bgp.RF_IPv4_MC && f != bgp.RF_IPv6_MC {
		return false
	}
	// The addresses are IPv4-mapped when an IPv4 session is accepted on an
	// IPv6 socket, and a link-local one has a zone.
	local := info.LocalAddress.Unmap().WithZone("")
	if info.Address.Unmap().WithZone("") == local {
		return false
	}
	nexthop := path.GetNexthop()
	if nexthop.Unmap().WithZone("") != local {
		return false
	}
	debuglog.Log(peer.fsm.logger, "next hop is our own address, ignore",
		slog.Any("Nexthop", debuglog.Lazy(nexthop)),
		slog.Any("Data", debuglog.Lazy(path)))
	return true
}

// handleUpdate turns an UPDATE into paths to propagate. The second return
// value holds withdrawals for paths the Adj-RIB-In had accepted before and now
// rejects, which the caller must propagate as well. They are kept apart from
// the first one because the peer did not send them.
func (peer *peer) handleUpdate(e *fsmMsg, localClusterIDs map[netip.Addr]struct{}) ([]*table.Path, []*table.Path, []bgp.Family, bool) {
	m := e.MsgData.(*bgp.BGPMessage)
	update := m.Body.(*bgp.BGPUpdate)

	treatAsWithdraw := e.handling == bgp.ERROR_HANDLING_TREAT_AS_WITHDRAW

	debuglog.Log(peer.fsm.logger, "received update",
		slog.Any("nlri", update.NLRI),
		slog.Any("withdrawals", update.WithdrawnRoutes),
		slog.Any("path_attributes", update.PathAttributes))

	peer.fsm.lock.Lock()
	conf := peer.fsm.pConf.ReadCopy()
	conf.Timers.State.UpdateRecvTime = time.Now().Unix()
	peer.fsm.pConf.Update(&conf)
	peer.fsm.lock.Unlock()
	info := peer.peerInfo.Load()
	pathList := table.ProcessMessage(m, info, e.timestamp, treatAsWithdraw)
	if len(pathList) > 0 {
		paths := make([]*table.Path, 0, len(pathList))
		eor := []bgp.Family{}
		conf := peer.fsm.pConf.ReadOnly()
		loopGlobals := peer.loopCheckGlobals(localClusterIDs)
		for _, path := range pathList {
			if path.IsEOR() {
				family := path.GetFamily()
				debuglog.Log(peer.fsm.logger, "EOR received", slog.Any("AddressFamily", debuglog.Lazy(family)))
				eor = append(eor, family)
				continue
			}
			if peer.detectsLoop(path, loopGlobals) || peer.hasOwnNexthop(path, info) {
				path.SetRejected(true)
				continue
			}
			paths = append(paths, path)
		}
		withdrawals := peer.adjRibIn.Update(pathList)
		peer.fsm.lock.Lock()
		for _, af := range conf.AfiSafis {
			if isLimit := peer.isPrefixLimit(af.State.Family, &af.PrefixLimit.Config); isLimit {
				peer.fsm.lock.Unlock()
				return nil, nil, nil, true
			}
		}
		peer.fsm.lock.Unlock()
		return paths, withdrawals, eor, false
	}
	return nil, nil, nil, false
}

func (peer *peer) startFSM(wg *sync.WaitGroup, callback fsmCallback) {
	peer.fsm.start(wg, callback)
}

func (peer *peer) stopFSM() {
	peer.fsm.stop()
}

func (peer *peer) StaleAll(rfList []bgp.Family) []*table.Path {
	return peer.adjRibIn.StaleAll(rfList)
}

func (peer *peer) PassConn(conn net.Conn) {
	select {
	case peer.fsm.connCh <- conn:
	default:
		conn.Close()
		peer.fsm.logger.Warn("accepted conn is closed to avoid be blocked")
	}
}

func (peer *peer) DropAll(rfList []bgp.Family) []*table.Path {
	for _, rf := range rfList {
		if rf == bgp.RF_RTC_UC {
			peer.rtmHandler.Reset()
			break
		}
	}
	return peer.adjRibIn.Drop(rfList)
}

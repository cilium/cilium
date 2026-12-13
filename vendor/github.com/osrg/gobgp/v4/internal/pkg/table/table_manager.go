// Copyright (C) 2014 Nippon Telegraph and Telephone Corporation.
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

package table

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dgryski/go-farm"
	"github.com/osrg/gobgp/v4/internal/pkg/debuglog"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

const (
	GLOBAL_RIB_NAME = "global"
)

func ProcessMessage(m *bgp.BGPMessage, peerInfo *PeerInfo, timestamp time.Time, treatAsWithdraw bool) []*Path {
	update := m.Body.(*bgp.BGPUpdate)

	if y, f := update.IsEndOfRib(); y {
		// this message has no normal updates or withdrawals.
		return []*Path{NewEOR(f)}
	}

	// The attributes that an external peer must not send are removed here,
	// once for the update, before the paths share them. A route server
	// client is left alone.
	//
	// RFC 4271 5.1.5: "If it is contained in an UPDATE message that is
	// received from an external peer, then this attribute MUST be ignored
	// by the receiving speaker, except in the case of BGP Confederations
	// [RFC3065]."
	//
	// RFC 7606 7.9: "if the ORIGINATOR_ID attribute is received from an
	// external neighbor, it SHALL be discarded using the approach of
	// "attribute discard"". 7.10 says the same for CLUSTER_LIST. We would
	// otherwise act on them when reflecting the route.
	//
	// RFC 8097 2: "By default, implementations MUST drop the origin
	// validation state extended community if received from an External
	// BGP (EBGP) peer, without processing it further."
	external := peerInfo != nil && peerInfo.PeerType == oc.PEER_TYPE_EXTERNAL && !peerInfo.RouteServerClient

	// A peer in a Member-AS of our confederation has PeerType external, but
	// RFC 4271 5.1.5, quoted above, ignores LOCAL_PREF from an external peer
	// "except in the case of BGP Confederations".
	//
	// RFC 5065 5.3: "Path selection criteria for information received from
	// members inside a confederation MUST follow the same rules used for
	// information received from members inside the same autonomous system,
	// as specified in [BGP-4]."
	//
	// ORIGINATOR_ID and CLUSTER_LIST keep the external condition. RFC 7606
	// 7.9 and 7.10, quoted above, discard an attribute "received from an
	// external neighbor", and the RFCs do not say whether a peer in a
	// Member-AS is an external neighbor. We read it as external. BIRD reads
	// it the same way, and FRR does not.
	confed := peerInfo != nil && peerInfo.Confederation

	// The next hops are kept out of the path attributes, so all the paths
	// of the update share one attribute list and one hash.
	attrs := make([]bgp.PathAttributeInterface, 0, len(update.PathAttributes))
	var nexthop *bgp.PathAttributeNextHop
	var reach *bgp.PathAttributeMpReachNLRI
	var unreach *bgp.PathAttributeMpUnreachNLRI
	for _, attr := range update.PathAttributes {
		switch a := attr.(type) {
		case *bgp.PathAttributeNextHop:
			nexthop = a
		case *bgp.PathAttributeMpReachNLRI:
			reach = a
		case *bgp.PathAttributeMpUnreachNLRI:
			unreach = a
		case *bgp.PathAttributeLocalPref:
			if !external || confed {
				attrs = append(attrs, attr)
			}
		case *bgp.PathAttributeOriginatorId, *bgp.PathAttributeClusterList:
			if !external {
				attrs = append(attrs, attr)
			}
		case *bgp.PathAttributeExtendedCommunities:
			if !external || !slices.ContainsFunc(a.Value, isOriginValidationState) {
				attrs = append(attrs, attr)
				break
			}
			// The received attribute is left as it is.
			if exts := slices.DeleteFunc(slices.Clone(a.Value), isOriginValidationState); len(exts) != 0 {
				attrs = append(attrs, bgp.NewPathAttributeExtendedCommunities(exts))
			}
		default:
			attrs = append(attrs, attr)
		}
	}

	if treatAsWithdraw {
		attrs = []bgp.PathAttributeInterface{}
	}

	// one hash shared by every path of this update; must stay in sync
	// with Path.updateHash (farm.Hash64 over the path attributes)
	var hash uint64
	if len(attrs) != 0 {
		total := bytes.NewBuffer(make([]byte, 0))
		for _, a := range attrs {
			b, _ := a.Serialize()
			total.Write(b)
		}
		hash = farm.Hash64(total.Bytes())
	}

	listLen := len(update.NLRI) + len(update.WithdrawnRoutes)
	if reach != nil {
		listLen += len(reach.Value)
	}
	if unreach != nil {
		listLen += len(unreach.Value)
	}

	pathList := make([]*Path, 0, listLen)

	// The NLRIs in the NLRI field use NEXT_HOP, and the NLRIs in
	// MP_REACH_NLRI do not. RFC 4760 3: "An UPDATE message that carries no
	// NLRI, other than the one encoded in the MP_REACH_NLRI attribute,
	// SHOULD NOT carry the NEXT_HOP attribute. If such a message contains
	// the NEXT_HOP attribute, the BGP speaker that receives the message
	// SHOULD ignore this attribute."
	var v4Nexthops *Nexthops
	if nexthop != nil && !treatAsWithdraw {
		v4Nexthops = &Nexthops{global: nexthop.Value}
	}
	for _, nlri := range update.NLRI {
		p := NewPath(bgp.RF_IPv4_UC, peerInfo, bgp.PathNLRI{NLRI: nlri.NLRI}, treatAsWithdraw, attrs, timestamp, false)
		p.remoteID = nlri.ID
		p.nh = v4Nexthops
		p.SetHash(hash)
		pathList = append(pathList, p)
	}

	if reach != nil {
		family := bgp.NewFamily(reach.AFI, reach.SAFI)
		// RFC 2545 allows a 32 byte next hop that carries a link-local
		// address after the global one. Keep it, it is the only usable
		// next hop when the peer has no global address on the link.
		var mpNexthops *Nexthops
		if !treatAsWithdraw {
			mpNexthops = newMpReachNexthops(reach.Nexthop, reach.LinkLocalNexthop)
		}
		for _, nlri := range reach.Value {
			p := NewPath(family, peerInfo, bgp.PathNLRI{NLRI: nlri.NLRI}, treatAsWithdraw, attrs, timestamp, false)
			p.remoteID = nlri.ID
			p.nh = mpNexthops
			p.SetHash(hash)
			pathList = append(pathList, p)
		}
	}

	for _, nlri := range update.WithdrawnRoutes {
		p := NewPath(bgp.RF_IPv4_UC, peerInfo, bgp.PathNLRI{NLRI: nlri.NLRI}, true, []bgp.PathAttributeInterface{}, timestamp, false)
		p.remoteID = nlri.ID
		pathList = append(pathList, p)
	}

	if unreach != nil {
		family := bgp.NewFamily(unreach.AFI, unreach.SAFI)

		for _, nlri := range unreach.Value {
			p := NewPath(family, peerInfo, bgp.PathNLRI{NLRI: nlri.NLRI}, true, []bgp.PathAttributeInterface{}, timestamp, false)
			p.remoteID = nlri.ID
			pathList = append(pathList, p)
		}
	}

	return pathList
}

func isOriginValidationState(ec bgp.ExtendedCommunityInterface) bool {
	_, ok := ec.(*bgp.ValidationExtended)
	return ok
}

type TableManager struct {
	mu             sync.RWMutex // protects tables and vrfs maps
	tables         map[bgp.Family]*Table
	vrfs           map[string]*Vrf
	rfList         []bgp.Family
	maxPathCounted atomic.Uint64
	logger         *slog.Logger
	// selectionOptions and useMultiplePaths are set once at construction
	// and never modified, so they can be read without holding mu.
	selectionOptions oc.RouteSelectionOptionsConfig
	useMultiplePaths oc.UseMultiplePathsConfig
}

func NewTableManager(logger *slog.Logger, rfList []bgp.Family, selectionOptions oc.RouteSelectionOptionsConfig, useMultiplePaths oc.UseMultiplePathsConfig) *TableManager {
	t := &TableManager{
		mu:               sync.RWMutex{},
		tables:           make(map[bgp.Family]*Table),
		vrfs:             make(map[string]*Vrf),
		rfList:           rfList,
		logger:           logger,
		selectionOptions: selectionOptions,
		useMultiplePaths: useMultiplePaths,
	}
	for _, rf := range rfList {
		t.tables[rf] = NewTable(logger, rf)
	}
	return t
}

// The accessors below report the options this table manager was built with.
// The values are set once in NewTableManager and never modified, so no lock
// is needed. A nil manager returns the zero value. BgpServer creates its RIBs
// in StartBgp, and some APIs can be called before that.

func (manager *TableManager) SelectionOptions() oc.RouteSelectionOptionsConfig {
	if manager == nil {
		return oc.RouteSelectionOptionsConfig{}
	}
	return manager.selectionOptions
}

func (manager *TableManager) MultiplePathsOptions() oc.UseMultiplePathsConfig {
	if manager == nil {
		return oc.UseMultiplePathsConfig{}
	}
	return manager.useMultiplePaths
}

func (manager *TableManager) DisableBestPathSelection() bool {
	return manager.SelectionOptions().DisableBestPathSelection
}

func (manager *TableManager) UseMultiplePathsEnabled() bool {
	return manager.MultiplePathsOptions().Enabled
}

// GetRFlist returns the list of routing families supported by the table manager.
// no lock is needed as rfList is not mutable, callers must treat the result as read-only.
func (manager *TableManager) GetRFlist() []bgp.Family {
	return manager.rfList
}

func (manager *TableManager) AddVrf(name string, id uint32, rd bgp.RouteDistinguisherInterface, importRt, exportRt []bgp.ExtendedCommunityInterface, info *PeerInfo) ([]*Path, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	if _, ok := manager.vrfs[name]; ok {
		return nil, fmt.Errorf("vrf %s already exists", name)
	}
	rtMap, err := newRouteTargetMap(importRt)
	if err != nil {
		return nil, err
	}
	debuglog.Log(manager.logger, "add vrf",
		slog.String("Topic", "Vrf"),
		slog.String("Key", name),
		slog.Any("Rd", debuglog.Lazy(rd)),
		slog.Any("ImportRt", rtMap.ToSlice()),
		slog.Any("ExportRt", exportRt),
	)
	manager.vrfs[name] = &Vrf{
		Name:     name,
		Id:       id,
		Rd:       rd,
		ImportRt: rtMap,
		ExportRt: exportRt,
	}
	msgs := make([]*Path, 0, len(importRt))
	for _, target := range importRt {
		nlri := bgp.NewRouteTargetMembershipNLRI(info.AS, target)
		pattr := make([]bgp.PathAttributeInterface, 0, 2)
		pattr = append(pattr, bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_IGP))
		path := NewPath(bgp.RF_RTC_UC, info, bgp.PathNLRI{NLRI: nlri}, false, pattr, time.Now(), false)
		path.setNexthops(Nexthops{global: netip.IPv4Unspecified()})
		msgs = append(msgs, path)
	}
	return msgs, nil
}

func (manager *TableManager) DeleteVrf(name string) ([]*Path, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	if _, ok := manager.vrfs[name]; !ok {
		return nil, fmt.Errorf("vrf %s not found", name)
	}
	msgs := make([]*Path, 0)
	vrf := manager.vrfs[name]
	for _, t := range manager.tables {
		msgs = append(msgs, t.deletePathsByVrf(vrf)...)
	}
	debuglog.Log(manager.logger, "delete vrf",
		slog.String("Topic", "Vrf"),
		slog.String("Key", vrf.Name),
		slog.Any("Rd", debuglog.Lazy(vrf.Rd)),
		slog.Any("ImportRt", vrf.ImportRt.ToSlice()),
		slog.Any("ExportRt", vrf.ExportRt),
		slog.Any("MplsLabel", vrf.MplsLabel),
	)
	delete(manager.vrfs, name)
	rtcTable := manager.tables[bgp.RF_RTC_UC]
	msgs = append(msgs, rtcTable.deleteRTCPathsByVrf(vrf, manager.vrfs)...)
	return msgs, nil
}

func (manager *TableManager) Update(newPath *Path) []*Update {
	if newPath == nil || newPath.IsEOR() {
		return nil
	}

	// Except for a special case with EVPN, we'll have one destination.
	updates := make([]*Update, 0, 1)
	family := newPath.GetFamily()

	manager.mu.RLock()
	defer manager.mu.RUnlock()

	table, ok := manager.tables[family]
	if !ok {
		return updates
	}

	if update := table.update(newPath, manager.selectionOptions); update != nil {
		updates = append(updates, update)
	}
	if family == bgp.RF_EVPN {
		for _, p := range manager.handleMacMobility(newPath) {
			if update := table.update(p, manager.selectionOptions); update != nil {
				updates = append(updates, update)
			}
		}
	}
	return updates
}

// EVPN MAC MOBILITY HANDLING
//
// RFC7432 15. MAC Mobility
//
// A PE receiving a MAC/IP Advertisement route for a MAC address with a
// different Ethernet segment identifier and a higher sequence number
// than that which it had previously advertised withdraws its MAC/IP
// Advertisement route.
// ......
// If the PE is the originator of the MAC route and it receives the same
// MAC address with the same sequence number that it generated, it will
// compare its own IP address with the IP address of the remote PE and
// will select the lowest IP.  If its own route is not the best one, it
// will withdraw the route.
//
// RFC7432 15.2. Sticky MAC Addresses
//
// There are scenarios in which it is desired to configure some MAC
// addresses as static so that they are not subjected to MAC moves.  In
// such scenarios, these MAC addresses are advertised with a MAC
// Mobility extended community where the static flag is set to 1 and the
// sequence number is set to zero.
func (manager *TableManager) handleMacMobility(path *Path) []*Path {
	pathList := make([]*Path, 0)
	nlri := path.GetNlri().(*bgp.EVPNNLRI)
	if path.IsWithdraw || path.IsLocal() || nlri.RouteType != bgp.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT {
		return nil
	}

	f := func(p *Path) (bgp.EthernetSegmentIdentifier, uint32, net.HardwareAddr, int, netip.Addr) {
		nlri := p.GetNlri().(*bgp.EVPNNLRI)
		d := nlri.RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute)
		ecs := p.GetExtCommunities()
		seq := -1
		for _, ec := range ecs {
			if t, st := ec.GetTypes(); t == bgp.EC_TYPE_EVPN && st == bgp.EC_SUBTYPE_MAC_MOBILITY {
				seq = int(ec.(*bgp.MacMobilityExtended).Sequence)
				break
			}
		}
		return d.ESI, d.ETag, d.MacAddress, seq, p.GetSource().Address
	}
	e1, et1, m1, s1, i1 := f(path)

	// Extract the route targets to scope the lookup to the MAC-VRF with the MAC address.
	// This will help large EVPN instances where a single MAC is present in a lot of MAC-VRFs (e.g.
	// an anycast router).
	// A route may have multiple route targets, to target multiple MAC-VRFs (e.g. in both an L2VNI
	// and L3VNI in the VXLAN case).
	var paths []*Path
	for _, ec := range path.GetRouteTargets() {
		paths = append(paths, manager.GetPathListWithMac(GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_EVPN}, ec, m1)...)
	}

	for _, path2 := range paths {
		if !path2.IsLocal() || path2.GetNlri().(*bgp.EVPNNLRI).RouteType != bgp.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT {
			continue
		}
		// A local static MAC is not moved, whatever the received route
		// carries.
		if path2.IsStickyMac() {
			continue
		}
		e2, et2, m2, s2, i2 := f(path2)
		if et1 == et2 && bytes.Equal(m1, m2) && !bytes.Equal(e1.Value, e2.Value) {
			if s1 > s2 || s1 == s2 && i1.Compare(i2) < 0 {
				pathList = append(pathList, path2.Clone(true))
			}
		}
	}
	return pathList
}

// getTables returns the list of tables for the given routing families.
// must be called under read lock
func (manager *TableManager) getTables(list ...bgp.Family) []*Table {
	l := make([]*Table, 0, len(manager.tables))
	if len(list) == 0 {
		for _, v := range manager.tables {
			l = append(l, v)
		}
		return l
	}
	for _, f := range list {
		if t, ok := manager.tables[f]; ok {
			l = append(l, t)
		}
	}
	return l
}

// updateMaxPathCounted updates the estimated maximum number of paths counted.
func (manager *TableManager) updateMaxPathCounted(pathCount int) {
	count := manager.maxPathCounted.Load()
	if count < uint64(pathCount) {
		manager.maxPathCounted.Store(uint64(pathCount))
		return
	}
	// save half of the last maximum counted number of paths as the new limit
	// to avoid unlimited maximum path count growth for life time of the process
	if uint64(pathCount) < count/2 {
		manager.maxPathCounted.Store(count / 2)
		return
	}
}

func (manager *TableManager) GetBestPathList(id string, as uint32, rfList []bgp.Family) []*Path {
	if manager.selectionOptions.DisableBestPathSelection {
		// Note: If best path selection disabled, there is no best path.
		return nil
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()

	paths := make([]*Path, 0, manager.maxPathCounted.Load())
	for _, t := range manager.getTables(rfList...) {
		paths = append(paths, t.Bests(id, as)...)
	}
	manager.updateMaxPathCounted(len(paths))
	return paths
}

func (manager *TableManager) GetBestMultiPathList(id string, rfList []bgp.Family) [][]*Path {
	if !manager.useMultiplePaths.Enabled || manager.selectionOptions.DisableBestPathSelection {
		// Note: If multi path not enabled or best path selection disabled,
		// there is no best multi path.
		return nil
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()

	paths := make([][]*Path, 0, manager.maxPathCounted.Load())
	for _, t := range manager.getTables(rfList...) {
		paths = append(paths, t.MultiBests(id)...)
	}
	manager.updateMaxPathCounted(len(paths))
	return paths
}

func (manager *TableManager) GetPathList(id string, as uint32, rfList []bgp.Family) []*Path {
	manager.mu.RLock()
	defer manager.mu.RUnlock()

	paths := make([]*Path, 0, manager.maxPathCounted.Load())
	for _, t := range manager.getTables(rfList...) {
		paths = append(paths, t.GetKnownPathList(id, as)...)
	}
	manager.updateMaxPathCounted(len(paths))
	return paths
}

// GetPathListByDestination returns the same paths as GetPathList, with one
// list for each destination. Each list has the best path first.
func (manager *TableManager) GetPathListByDestination(id string, as uint32, rfList []bgp.Family) [][]*Path {
	manager.mu.RLock()
	defer manager.mu.RUnlock()

	var lists [][]*Path
	for _, t := range manager.getTables(rfList...) {
		lists = append(lists, t.GetKnownPathListByDestination(id, as)...)
	}
	return lists
}

// GetPathListByRT returns the known paths of each destination in rfList that
// has a path with the Route Target rt, as GetKnownPathListByRT does. Only the
// tables of the families that carry Route Targets return paths.
func (manager *TableManager) GetPathListByRT(id string, as uint32, rt bgp.ExtendedCommunityInterface, rfList []bgp.Family) [][]*Path {
	manager.mu.RLock()
	defer manager.mu.RUnlock()

	var lists [][]*Path
	for _, t := range manager.getTables(rfList...) {
		lists = append(lists, t.GetKnownPathListByRT(id, as, rt)...)
	}
	return lists
}

func (manager *TableManager) GetPathListWithMac(id string, as uint32, rfList []bgp.Family, rt bgp.ExtendedCommunityInterface, mac net.HardwareAddr) []*Path {
	manager.mu.RLock()
	defer manager.mu.RUnlock()

	paths := make([]*Path, 0, manager.maxPathCounted.Load())
	for _, t := range manager.getTables(rfList...) {
		paths = append(paths, t.GetKnownPathListWithMac(id, as, rt, mac, false)...)
	}
	manager.updateMaxPathCounted(len(paths))
	return paths
}

func (manager *TableManager) GetPathListWithNexthop(id string, rfList []bgp.Family, nexthop netip.Addr) []*Path {
	manager.mu.RLock()
	defer manager.mu.RUnlock()

	paths := make([]*Path, 0, manager.maxPathCounted.Load())
	for _, rf := range rfList {
		if t, ok := manager.tables[rf]; ok {
			for _, path := range t.GetKnownPathList(id, 0) {
				if path.GetNexthop() == nexthop {
					paths = append(paths, path)
				}
			}
		}
	}
	manager.updateMaxPathCounted(len(paths))
	return paths
}

func (manager *TableManager) GetPathListWithSource(id string, rfList []bgp.Family, source *PeerInfo) []*Path {
	manager.mu.RLock()
	defer manager.mu.RUnlock()

	paths := make([]*Path, 0, manager.maxPathCounted.Load())
	for _, rf := range rfList {
		if t, ok := manager.tables[rf]; ok {
			for _, path := range t.GetKnownPathList(id, 0) {
				if path.GetSource().Equal(source) {
					paths = append(paths, path)
				}
			}
		}
	}
	manager.updateMaxPathCounted(len(paths))
	return paths
}

func (manager *TableManager) GetDestination(path *Path) *destination {
	if path == nil {
		return nil
	}
	family := path.GetFamily()

	manager.mu.RLock()
	defer manager.mu.RUnlock()

	t, ok := manager.tables[family]
	if !ok {
		return nil
	}
	return t.GetDestination(path.GetNlri())
}

// GetTable returns the routing table for the given address family.
// Thread-safe: uses RLock internally.
func (manager *TableManager) GetTable(family bgp.Family) (*Table, bool) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	tbl, ok := manager.tables[family]
	return tbl, ok
}

// SetTable sets the routing table for the given address family.
// Thread-safe: uses Lock internally.
func (manager *TableManager) SetTable(family bgp.Family, tbl *Table) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.tables[family] = tbl
}

// GetVrf returns the VRF with the given name.
// Thread-safe: uses RLock internally.
func (manager *TableManager) GetVrf(name string) (*Vrf, bool) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	vrf, ok := manager.vrfs[name]
	return vrf, ok
}

// GetAllVrfs returns a copy of all VRF names.
// Thread-safe: uses RLock internally.
func (manager *TableManager) GetAllVrfs() []string {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	names := make([]string, 0, len(manager.vrfs))
	for name := range manager.vrfs {
		names = append(names, name)
	}
	return names
}

// GetAllVrfsMap returns a shallow copy of the VRFs map.
// Thread-safe: uses RLock internally.
// Note: The Vrf objects themselves are shared, so callers should not modify them.
func (manager *TableManager) GetAllVrfsMap() map[string]*Vrf {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	vrfs := make(map[string]*Vrf, len(manager.vrfs))
	for name, vrf := range manager.vrfs {
		vrfs[name] = vrf
	}
	return vrfs
}

// GetAllTablesMap returns a shallow copy of the routing tables map.
// Thread-safe: uses RLock internally.
// Note: The Table objects themselves are shared, so callers should not modify them.
func (manager *TableManager) GetAllTablesMap() map[bgp.Family]*Table {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	tables := make(map[bgp.Family]*Table, len(manager.tables))
	for family, tbl := range manager.tables {
		tables[family] = tbl
	}
	return tables
}

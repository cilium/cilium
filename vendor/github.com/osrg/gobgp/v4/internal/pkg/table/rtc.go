package table

import (
	"slices"
	"sync"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// rtmKey uniquely identifies an RT membership entry within an rtPrefix bucket.
// With ADD-PATH, the same (AS, RT) NLRI can appear with different path IDs;
// both fields are required so a withdraw of one path-ID or different AS does not cancel others.
type rtmKey struct {
	as     uint32
	pathID uint32
}

// rtPrefix is the key of an RT membership: the length of the RTC NLRI and the
// Route Target part of its prefix. The origin AS is not part of the key, it
// is kept in rtmKey. bits holds the first len-32 bits of the Route Target and
// zero in the rest. The length keeps NLRIs that differ only in length apart:
// the default RT (/0), an NLRI without a Route Target (/32), an all-zero Route
// Target (/96) and a short prefix such as /40 all have zero bits.
type rtPrefix struct {
	len  uint8
	bits uint64
}

// rtMask returns the mask of the Route Target part of an RTC NLRI of length
// l. An NLRI of length 32 or less has no Route Target part, so its mask is
// zero and it matches every Route Target.
func rtMask(l uint8) uint64 {
	if l <= 32 {
		return 0
	}
	return ^uint64(0) << (bgp.RouteTargetMembershipPrefixLen - int(l))
}

// rtLen returns the length of the Route Target part of an RTC NLRI of
// length l. The default RT (/0) and an NLRI with the origin AS only (/32)
// both have none, so they cover the same Route Targets: all of them.
func rtLen(l uint8) uint8 {
	if l <= 32 {
		return 0
	}
	return l - 32
}

// routeTargetTypes are the Type Fields of a Route Target, as the first 16
// bits of a Route Target key. RFC 4360 Section 4: "The value of the
// high-order octet of the Type field for the Route Target Community can be
// 0x00, 0x01, or 0x02. The value of the low-order octet of the Type field
// for this community is 0x02."
var routeTargetTypes = [...]uint64{
	uint64(bgp.EC_TYPE_TRANSITIVE_TWO_OCTET_AS_SPECIFIC)<<56 | uint64(bgp.EC_SUBTYPE_ROUTE_TARGET)<<48,
	uint64(bgp.EC_TYPE_TRANSITIVE_IP4_SPECIFIC)<<56 | uint64(bgp.EC_SUBTYPE_ROUTE_TARGET)<<48,
	uint64(bgp.EC_TYPE_TRANSITIVE_FOUR_OCTET_AS_SPECIFIC)<<56 | uint64(bgp.EC_SUBTYPE_ROUTE_TARGET)<<48,
}

// rtPrefixOf returns the rtPrefix of nlri. It returns false when the NLRI
// has an invalid length, or when it cannot contain any Route Target.
func rtPrefixOf(nlri *bgp.RouteTargetMembershipNLRI) (rtPrefix, bool) {
	// RFC 4684 Section 4: the prefix is 0 to 96 bits, and other than the
	// zero-length default route target it is at least 32 bits.
	if nlri.Length != 0 && nlri.Length < 32 || nlri.Length > bgp.RouteTargetMembershipPrefixLen {
		return rtPrefix{}, false
	}
	key, err := nlri.RouteTargetKey()
	if err != nil {
		return rtPrefix{}, false
	}
	// A received NLRI has its trailing bits cleared already, but one built
	// locally keeps the whole Route Target whatever its length is.
	mask := rtMask(nlri.Length)
	bits := key & mask
	// Only a Route Target is looked up, so a prefix that contains none is
	// never matched. Keep such an NLRI out. A prefix that covers only part
	// of the Type Field, or none of it, is kept when that part fits a Route
	// Target type.
	typeMask := mask & (0xffff << 48)
	for _, t := range routeTargetTypes {
		if bits&typeMask == t&typeMask {
			return rtPrefix{len: nlri.Length, bits: bits}, true
		}
	}
	return rtPrefix{}, false
}

// rtmSet tracks which (AS, pathID) pairs are present per rtPrefix.
// Set semantics make ADD-PATH or different AS withdrawals safe: removing one path-ID does not
// affect others sharing the same prefix, and spurious removes are no-ops.
// An internal RWMutex protects the membership state.
type rtmSet struct {
	mu sync.RWMutex
	m  map[rtPrefix]map[rtmKey]struct{}
	// count[l] is the number of prefixes of length l in m. A length is
	// deleted when its count drops to zero, so that InterestedIn looks up only
	// the lengths in use. There are only a few of them in practice.
	count map[uint8]int
	// masks contains one entry per active length. Default memberships come
	// first so InterestedIn can recognize them without scanning the list.
	// Like m and count, it is protected by mu.
	masks []rtMembershipMask
}

type rtMembershipMask struct {
	length uint8
	mask   uint64
}

func newRtmSet() *rtmSet {
	return &rtmSet{
		m:     make(map[rtPrefix]map[rtmKey]struct{}),
		count: make(map[uint8]int),
	}
}

func (s *rtmSet) add(path *Path) {
	if s == nil {
		return
	}
	if path.GetFamily() != bgp.RF_RTC_UC {
		return
	}
	nlri, ok := path.GetNlri().(*bgp.RouteTargetMembershipNLRI)
	if !ok {
		return
	}
	prefix, ok := rtPrefixOf(nlri)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	keys, ok := s.m[prefix]
	if !ok {
		keys = make(map[rtmKey]struct{})
		s.m[prefix] = keys
		if s.count[prefix.len] == 0 {
			entry := rtMembershipMask{length: prefix.len, mask: rtMask(prefix.len)}
			s.masks = append(s.masks, entry)
			if prefix.len <= 32 {
				copy(s.masks[1:], s.masks[:len(s.masks)-1])
				s.masks[0] = entry
			}
		}
		s.count[prefix.len]++
	}
	keys[rtmKey{as: nlri.AS, pathID: path.remoteID}] = struct{}{}
}

func (s *rtmSet) sub(path *Path) {
	if s == nil {
		return
	}
	if path.GetFamily() != bgp.RF_RTC_UC {
		return
	}
	nlri, ok := path.GetNlri().(*bgp.RouteTargetMembershipNLRI)
	if !ok {
		return
	}
	prefix, ok := rtPrefixOf(nlri)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	keys, ok := s.m[prefix]
	if !ok {
		return
	}
	delete(keys, rtmKey{as: nlri.AS, pathID: path.remoteID})
	if len(keys) == 0 {
		delete(s.m, prefix)
		s.count[prefix.len]--
		if s.count[prefix.len] == 0 {
			delete(s.count, prefix.len)
			for i, entry := range s.masks {
				if entry.length == prefix.len {
					copy(s.masks[i:], s.masks[i+1:])
					s.masks = s.masks[:len(s.masks)-1]
					break
				}
			}
		}
	}
}

// has reports whether prefix itself is present.
func (s *rtmSet) has(prefix rtPrefix) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.m[prefix]) > 0
}

// covers reports whether a present prefix contains every Route Target that
// prefix contains. That is a prefix whose Route Target part is not longer
// than the one of prefix and matches it.
func (s *rtmSet) covers(prefix rtPrefix) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for l := range s.count {
		if rtLen(l) > rtLen(prefix.len) {
			continue
		}
		if len(s.m[rtPrefix{len: l, bits: prefix.bits & rtMask(l)}]) > 0 {
			return true
		}
	}
	return false
}

func (s *rtmSet) reset() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = make(map[rtPrefix]map[rtmKey]struct{})
	s.count = make(map[uint8]int)
	s.masks = nil
}

// vpnRTIndex maps a Route Target to the destinations that have a path with
// the Route Target. A destination is in the set of a Route Target while at
// least one of its paths has the Route Target, whether that path is the best
// path or not. It does not choose the paths to send: the caller reads the
// paths of each destination and chooses them for each peer.
//
// The index is changed only by Table.update, under the shard lock of the
// destination. A destination is removed from every set when its last path
// goes away, so the index never holds a destination that left the table.
type vpnRTIndex struct {
	mu  sync.RWMutex
	rts map[uint64]map[*destination]struct{} // Route Target key -> destinations
}

func newVPNRTIndex() *vpnRTIndex {
	return &vpnRTIndex{rts: make(map[uint64]map[*destination]struct{})}
}

// routeTargetKeys returns the sorted keys of the Route Targets of paths,
// without duplicates.
func routeTargetKeys(paths ...*Path) []uint64 {
	var keys []uint64
	for _, path := range paths {
		for _, ext := range path.GetExtCommunities() {
			if !isRouteTarget(ext) {
				continue
			}
			if key, err := bgp.ExtCommRouteTargetKey(ext); err == nil {
				keys = append(keys, key)
			}
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

// update changes the sets that dest is in after newPath was applied to dest
// and oldPath, if any, was removed from it. One update changes only these two
// paths. A Route Target of newPath is added. A Route Target of oldPath is
// removed only when no path left in dest has it. A withdrawal received from a
// peer has no attributes, so the Route Targets to remove are taken from
// oldPath, not from newPath. The caller must hold the shard lock of dest.
func (idx *vpnRTIndex) update(dest *destination, newPath, oldPath *Path) {
	if idx == nil {
		return
	}
	var newKeys, oldKeys []uint64
	if !newPath.IsWithdraw {
		newKeys = routeTargetKeys(newPath)
	}
	if oldPath != nil {
		oldKeys = routeTargetKeys(oldPath)
	}
	if slices.Equal(newKeys, oldKeys) {
		return
	}
	var add, remove []uint64
	for _, key := range newKeys {
		if _, ok := slices.BinarySearch(oldKeys, key); !ok {
			add = append(add, key)
		}
	}
	for _, key := range oldKeys {
		if _, ok := slices.BinarySearch(newKeys, key); !ok {
			remove = append(remove, key)
		}
	}
	if len(remove) > 0 {
		// Keep the Route Targets that another path of dest still has.
		left := routeTargetKeys(dest.knownPathList...)
		remove = slices.DeleteFunc(remove, func(key uint64) bool {
			_, ok := slices.BinarySearch(left, key)
			return ok
		})
	}
	if len(add) == 0 && len(remove) == 0 {
		return
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	for _, key := range remove {
		if dests, ok := idx.rts[key]; ok {
			delete(dests, dest)
			if len(dests) == 0 {
				delete(idx.rts, key)
			}
		}
	}
	for _, key := range add {
		dests, ok := idx.rts[key]
		if !ok {
			dests = make(map[*destination]struct{})
			idx.rts[key] = dests
		}
		dests[dest] = struct{}{}
	}
}

// destinations returns the destinations that have a path with rt. The caller
// must hold the shard lock of a destination to read it.
func (idx *vpnRTIndex) destinations(rt bgp.ExtendedCommunityInterface) []*destination {
	if idx == nil || rt == nil {
		return nil
	}
	key, err := bgp.ExtCommRouteTargetKey(rt)
	if err != nil {
		return nil
	}
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	dests := make([]*destination, 0, len(idx.rts[key]))
	for dest := range idx.rts[key] {
		dests = append(dests, dest)
	}
	return dests
}

// RouteTargetMembershipHandler tracks Route Target membership NLRI keys learned from a
// peer that count for RTC constrained route distribution, after import policy.
type RouteTargetMembershipHandler struct {
	s *rtmSet
}

func NewRouteTargetMembershipHandler() *RouteTargetMembershipHandler {
	return &RouteTargetMembershipHandler{s: newRtmSet()}
}

// InterestedIn reports whether a default membership or any Route Target of
// path matches. It acquires the read lock once for the entire lookup
// to avoid repeated lock/unlock operations.
func (handler *RouteTargetMembershipHandler) InterestedIn(path *Path) bool {
	if handler == nil || handler.s == nil {
		return false
	}
	s := handler.s
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.masks) == 0 {
		return false
	}
	if s.masks[0].length <= 32 {
		return true
	}
	for _, ext := range path.GetExtCommunities() {
		if !isRouteTarget(ext) {
			continue
		}
		key, err := bgp.ExtCommRouteTargetKey(ext)
		if err != nil {
			continue
		}
		for _, entry := range s.masks {
			if len(s.m[rtPrefix{len: entry.length, bits: key & entry.mask}]) > 0 {
				return true
			}
		}
	}
	return false
}

// SyncAfterImport updates the set from the RTC path as seen after import policy:
// accepted advertisements add membership; withdrawals (including import rejects
// represented as withdrawals) remove it.
func (handler *RouteTargetMembershipHandler) SyncAfterImport(path *Path) {
	if handler == nil || handler.s == nil {
		return
	}
	if path == nil || path.IsEOR() || path.GetFamily() != bgp.RF_RTC_UC {
		return
	}
	if path.IsWithdraw {
		handler.s.sub(path)
	} else {
		handler.s.add(path)
	}
}

// Covers reports whether the peer advertised RT memberships that contain
// every Route Target nlri contains, so that advertising or withdrawing nlri
// alone changes nothing for the peer. It returns false for an NLRI that
// rtmSet does not keep.
func (handler *RouteTargetMembershipHandler) Covers(nlri *bgp.RouteTargetMembershipNLRI) bool {
	if handler == nil || handler.s == nil {
		return false
	}
	prefix, ok := rtPrefixOf(nlri)
	if !ok {
		return false
	}
	return handler.s.covers(prefix)
}

// RouteTargetMembershipContains reports whether nlri contains one of the
// Route Targets of path.
func RouteTargetMembershipContains(nlri *bgp.RouteTargetMembershipNLRI, path *Path) bool {
	prefix, ok := rtPrefixOf(nlri)
	if !ok {
		return false
	}
	mask := rtMask(prefix.len)
	for _, rt := range path.GetExtCommunities() {
		if !isRouteTarget(rt) {
			continue
		}
		key, err := bgp.ExtCommRouteTargetKey(rt)
		if err != nil {
			continue
		}
		if key&mask == prefix.bits {
			return true
		}
	}
	return false
}

// Reset clears all tracked memberships (e.g. when Adj-RIB-In for RTC is dropped).
func (handler *RouteTargetMembershipHandler) Reset() {
	if handler == nil || handler.s == nil {
		return
	}
	handler.s.reset()
}

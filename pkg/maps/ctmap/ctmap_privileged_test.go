// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/fake"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/stream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/maps/nat"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/tuple"
	"github.com/cilium/cilium/pkg/types"
	"github.com/cilium/cilium/pkg/u8proto"
)

func init() {
	InitMapInfo(nil, nil)
}

func setupCTMap(tb testing.TB) {
	testutils.PrivilegedTest(tb)
	logger := hivetest.Logger(tb)

	bpf.CheckOrMountFS(logger, "")
	err := rlimit.RemoveMemlock()
	require.NoError(tb, err)
}

func BenchmarkMapBatchLookup(b *testing.B) {
	m := newMap(MapNameTCP4Global+"_test", mapTypeIPv4TCPGlobal)
	err := m.OpenOrCreate()
	assert.NoError(b, m.Map.Unpin())
	assert.NoError(b, err)

	_ = populateFakeDataCTMap4(b, m, option.CTMapEntriesGlobalTCPDefault)

	b.ReportAllocs()

	for b.Loop() {
		count, err := m.Count(context.TODO())
		assert.NoError(b, err)
		assert.LessOrEqual(b, count, option.CTMapEntriesGlobalAnyDefault)
		assert.NotZero(b, count)
	}
}

func BenchmarkPrivileged_MapUpdate(b *testing.B) {
	setupCTMap(b)

	m := newMap(MapNameTCP4Global+"_test", mapTypeIPv4TCPGlobal)
	err := m.OpenOrCreate()
	defer m.Map.Unpin()
	require.NoError(b, err)

	key := &CtKey4Global{
		tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				DestAddr:   types.IPv4{0xa, 0x10, 0xc5, 0xf0},
				SourceAddr: types.IPv4{0xa, 0x10, 0x9d, 0xb3},
				DestPort:   0,
				SourcePort: 0,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	value := &CtEntry{
		Packets:          4 + 4,
		Bytes:            216 + 216,
		Lifetime:         37459,
		Flags:            SeenNonSyn | RxClosing,
		RevNAT:           0,
		TxFlagsSeen:      0x02,
		RxFlagsSeen:      0x14,
		SourceSecurityID: 40653,
		LastTxReport:     15856,
		LastRxReport:     15856,
	}

	require.Less(b, b.N, 0xFFFF*0xFFFF)
	for i := 0; b.Loop(); i++ {
		key.DestPort = uint16(i % 0xFFFF)
		key.SourcePort = uint16(i / 0xFFFF)
		err := m.Map.Update(key, value)
		require.NoError(b, err)
	}

	a1 := make([]CtKey, 1)
	a2 := make([]*CtEntry, 1)
	dumped := 0

	// Also account the cost of casting from MapKey to TupleKey
	cb := func(k bpf.MapKey, v bpf.MapValue) {
		key := k.(CtKey)
		value := v.(*CtEntry)
		a1[0] = key
		a2[0] = value
		dumped++
	}

	b.ResetTimer()
	err = m.DumpWithCallback(cb)
	require.NoError(b, err)

	observable4, next4, complete4 := stream.Multicast[GCEvent]()
	observable6, next6, complete6 := stream.Multicast[GCEvent]()
	observable4.Observe(context.Background(), NatMapNext4, func(error) {})
	observable6.Observe(context.Background(), NatMapNext6, func(error) {})
	t := m.Flush(next4, next6)
	complete4(nil)
	complete6(nil)

	// The map is an LRU, so once b.N exceeds its capacity older entries are
	// evicted and fewer than b.N remain. Compare against what is actually in it.
	require.NotZero(b, dumped)
	require.Equal(b, dumped, t)
}

// TestPrivilegedCtGcIcmp tests whether ICMP NAT entries are removed upon a removal of
// their CT entry (GH#12625).
func TestPrivilegedCtGcIcmp(t *testing.T) {
	setupCTMap(t)

	// Init maps
	natMap := nat.NewMap(nil, "cilium_nat_any4_test", nat.IPv4, 1000)
	err := natMap.OpenOrCreate()
	require.NoError(t, err)
	defer natMap.Map.Unpin()

	ctMapName := MapNameAny4Global + "_test"
	mapInfo[mapTypeIPv4AnyGlobal] = mapAttributes{
		natMap: natMap, natMapLock: mapInfo[mapTypeIPv4AnyGlobal].natMapLock,
	}

	ctMap := newMap(ctMapName, mapTypeIPv4AnyGlobal)
	err = ctMap.OpenOrCreate()
	require.NoError(t, err)
	defer ctMap.Map.Unpin()

	// Create the following entries and check that they get GC-ed:
	//	- CT:	ICMP OUT 192.168.61.11:38193 -> 192.168.61.12:0 <..>
	//	- NAT:	ICMP IN 192.168.61.12:0 -> 192.168.61.11:38193 XLATE_DST <..>
	//	 		ICMP OUT 192.168.61.11:38193 -> 192.168.61.12:0 XLATE_SRC <..>

	ctKey := &CtKey4Global{
		tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{192, 168, 61, 12},
				DestAddr:   types.IPv4{192, 168, 61, 11},
				SourcePort: 0x3195,
				DestPort:   0,
				NextHeader: u8proto.ICMP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	ctVal := &CtEntry{
		Packets:  1,
		Bytes:    216,
		Lifetime: 37459,
	}
	err = ctMap.Map.Update(ctKey, ctVal)
	require.NoError(t, err)

	natKey := &nat.NatKey4{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				DestAddr:   types.IPv4{192, 168, 61, 12},
				SourceAddr: types.IPv4{192, 168, 61, 11},
				DestPort:   0,
				SourcePort: 0x3195,
				NextHeader: u8proto.ICMP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	natVal := &nat.NatEntry4{
		Created: 37400,
		NeedsCT: 1,
		Addr:    types.IPv4{192, 168, 61, 11},
		Port:    0x3195,
	}
	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)
	natKey = &nat.NatKey4{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{192, 168, 61, 12},
				DestAddr:   types.IPv4{192, 168, 61, 11},
				SourcePort: 0,
				DestPort:   0x3195,
				NextHeader: u8proto.ICMP,
				Flags:      tuple.TUPLE_F_IN,
			},
		},
	}
	natVal = &nat.NatEntry4{
		Created: 37400,
		NeedsCT: 1,
		Addr:    types.IPv4{192, 168, 61, 11},
		Port:    0x3195,
	}
	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)

	buf := make(map[string][]string)
	err = ctMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 1)

	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 2)

	// GC and check whether NAT entries have been collected
	filter := GCFilter{
		RemoveExpired: true,
		Time:          39000,
	}
	mcast, next, complete := stream.Multicast[GCEvent]()
	mcast.Observe(context.Background(), NatMapNext4, func(err error) {})
	stats := ctMap.doGCForFamily(filter, next, nil, false)
	complete(nil)
	require.NotEqual(t, stats.Finished, stats.Started)
	require.Equal(t, uint32(0), stats.aliveEntries)
	require.Equal(t, uint32(1), stats.deleted)

	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Empty(t, buf)
}

// TestPrivilegedCtGcTcp tests whether TCP SNAT entries are removed upon a removal of
// their CT entry.
func TestPrivilegedCtGcTcp(t *testing.T) {
	setupCTMap(t)
	// Init maps
	natMap := nat.NewMap(nil, "cilium_nat_any4_test", nat.IPv4, 1000)
	err := natMap.OpenOrCreate()
	require.NoError(t, err)
	defer natMap.Map.Unpin()

	ctMapName := MapNameTCP4Global + "_test"
	mapInfo[mapTypeIPv4TCPGlobal] = mapAttributes{
		natMap: natMap, natMapLock: mapInfo[mapTypeIPv4TCPGlobal].natMapLock,
	}

	ctMap := newMap(ctMapName, mapTypeIPv4TCPGlobal)
	err = ctMap.OpenOrCreate()
	require.NoError(t, err)
	defer ctMap.Map.Unpin()

	// Create the following entries and check that they get GC-ed:
	//	- CT:	TCP OUT 192.168.61.11:38193 -> 192.168.61.12:80 <..>
	//	- NAT: 	TCP OUT 192.168.61.11:38193 -> 192.168.61.12:80 XLATE_SRC 192.168.61.11:38194
	//		TCP IN 192.168.61.12:80 -> 192.168.61.11:38194 XLATE_DST 192.168.61.11:38193

	ctKey := &CtKey4Global{
		tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{192, 168, 61, 12},
				DestAddr:   types.IPv4{192, 168, 61, 11},
				SourcePort: 0x3195,
				DestPort:   0x50,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	ctVal := &CtEntry{
		Packets:  1,
		Bytes:    216,
		Lifetime: 37459,
	}
	err = ctMap.Map.Update(ctKey, ctVal)
	require.NoError(t, err)

	natKey := &nat.NatKey4{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				DestAddr:   types.IPv4{192, 168, 61, 12},
				SourceAddr: types.IPv4{192, 168, 61, 11},
				DestPort:   0x50,
				SourcePort: 0x3195,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	natVal := &nat.NatEntry4{
		Created: 37400,
		NeedsCT: 1,
		Addr:    types.IPv4{192, 168, 61, 11},
		Port:    0x3295,
	}
	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)
	natKey = &nat.NatKey4{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{192, 168, 61, 12},
				DestAddr:   types.IPv4{192, 168, 61, 11},
				SourcePort: 0x50,
				DestPort:   0x3295,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_IN,
			},
		},
	}
	natVal = &nat.NatEntry4{
		Created: 37400,
		NeedsCT: 1,
		Addr:    types.IPv4{192, 168, 61, 11},
		Port:    0x3195,
	}
	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)

	buf := make(map[string][]string)
	err = ctMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 1)

	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 2)

	// GC and check whether NAT entries have been collected
	filter := GCFilter{
		RemoveExpired: true,
		Time:          39000,
	}
	mcast, next, complete := stream.Multicast[GCEvent]()
	mcast.Observe(context.Background(), NatMapNext4, func(err error) {})
	stats := ctMap.doGCForFamily(filter, next, nil, false)
	complete(nil)
	require.NotEqual(t, stats.Finished, stats.Started)
	require.Equal(t, uint32(0), stats.aliveEntries)
	require.Equal(t, uint32(1), stats.deleted)

	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Empty(t, buf)
}

// TestPrivilegedCtGcReopenedEntry verifies that purgeCtEntry skips deleting an
// entry that the GC filter no longer selects when re-looked up, and deletes it
// otherwise.
//
// purgeCtEntry is only reached after cleanup() has already selected the entry
// for deletion from the batch-read snapshot. The subtests that call it directly
// stand in for that decision: each one seeds the map with the value the
// datapath left behind after the batch read, so the re-lookup is what decides.
func TestPrivilegedCtGcReopenedEntry(t *testing.T) {
	setupCTMap(t)

	ctMapName := MapNameTCP4Global + "_test"
	ctMap := newMap(ctMapName, mapTypeIPv4TCPGlobal)
	err := ctMap.OpenOrCreate()
	require.NoError(t, err)
	defer ctMap.Map.Unpin()

	key := &CtKey4Global{
		tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{192, 168, 61, 12},
				DestAddr:   types.IPv4{192, 168, 61, 11},
				SourcePort: 0x3195,
				DestPort:   0x50,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}

	// The periodic GC filter: entries with Lifetime below Time are expired.
	expired := GCFilter{RemoveExpired: true, Time: 40000}

	t.Run("reopened entry is not deleted", func(t *testing.T) {
		// GC captured this entry as expired, then the datapath reopened it and
		// refreshed Lifetime past the filter's reference time.
		err := ctMap.Map.Update(key, &CtEntry{Packets: 5, Bytes: 600, Lifetime: 50000})
		require.NoError(t, err)

		scratch := &CtEntry{}

		err = ctMap.purgeCtEntry(key, key, scratch, expired, nil, func(GCEvent) {}, nil)
		require.ErrorIs(t, err, errDeferredReopened)

		_, err = ctMap.Map.Lookup(key)
		require.NoError(t, err, "reopened entry must not be deleted")

		require.NoError(t, ctMap.Map.Delete(key))
	})

	t.Run("unchanged entry is deleted", func(t *testing.T) {
		// Nothing touched the entry after the batch read, so the re-lookup sees
		// the same expired value GC captured.
		live := &CtEntry{Packets: 1, Bytes: 216, Lifetime: 38000}
		err := ctMap.Map.Update(key, live)
		require.NoError(t, err)

		scratch := &CtEntry{}

		err = ctMap.purgeCtEntry(key, key, scratch, expired, nil, func(GCEvent) {}, nil)
		require.NoError(t, err)

		_, err = ctMap.Map.Lookup(key)
		require.Error(t, err, "unchanged entry must be deleted")
	})

	t.Run("refreshed but still expired entry is deleted", func(t *testing.T) {
		// The datapath touched the entry after the batch read, but the refreshed
		// Lifetime is still below the filter's reference time, so the re-lookup
		// still selects it.
		err := ctMap.Map.Update(key, &CtEntry{Packets: 5, Bytes: 600, Lifetime: 39000})
		require.NoError(t, err)

		scratch := &CtEntry{}

		err = ctMap.purgeCtEntry(key, key, scratch, expired, nil, func(GCEvent) {}, nil)
		require.NoError(t, err)

		_, err = ctMap.Map.Lookup(key)
		require.Error(t, err, "entry that is still expired must be deleted")
	})

	t.Run("entry matched by IP is deleted regardless of Lifetime", func(t *testing.T) {
		// scrubIPsInConntrackTableLocked() selects on IPs only, so a Lifetime
		// refreshed past expiry after the batch read must not defer the delete.
		err := ctMap.Map.Update(key, &CtEntry{Packets: 5, Bytes: 600, Lifetime: 50000})
		require.NoError(t, err)

		scratch := &CtEntry{}
		matchIPs := GCFilter{MatchIPs: map[NetAddr]struct{}{
			{Addr: netip.MustParseAddr("192.168.61.11")}: {},
		}}

		err = ctMap.purgeCtEntry(key, key, scratch, matchIPs, nil, func(GCEvent) {}, nil)
		require.NoError(t, err)

		_, err = ctMap.Map.Lookup(key)
		require.Error(t, err, "entry matched by IP must be deleted")
	})

	t.Run("missing entry surfaces the lookup error", func(t *testing.T) {
		// The previous subtest deleted the entry, just as an LRU eviction
		// between the batch read and the delete would have.
		scratch := &CtEntry{}

		err := ctMap.purgeCtEntry(key, key, scratch, expired, nil, func(GCEvent) {}, nil)
		require.ErrorIs(t, err, ebpf.ErrKeyNotExist)
	})

	// The subtests above drive purgeCtEntry directly. The ones below pin how
	// cleanup() sorts each outcome into gcStats, which is what the
	// cilium_datapath_conntrack_gc_entries gauge reports.

	t.Run("cleanup counts a reopened entry as alive", func(t *testing.T) {
		// Live value: the datapath reopened the entry mid-pass.
		err := ctMap.Map.Update(key, &CtEntry{Packets: 5, Bytes: 600, Lifetime: 50000})
		require.NoError(t, err)

		stats := gcStats{logger: ctMap.Logger}
		cb := ctMap.cleanup(expired, nil, &stats, func(GCEvent) {}, false)
		// The callback sees the expired snapshot, as the batch read captured it.
		cb(key, &CtEntry{Packets: 1, Bytes: 216, Lifetime: 38000})

		require.Equal(t, uint32(1), stats.aliveEntries, "deferred delete must count as alive")
		require.Equal(t, uint32(0), stats.deleted)
		require.Equal(t, uint32(0), stats.skipped)

		_, err = ctMap.Map.Lookup(key)
		require.NoError(t, err, "reopened entry must not be deleted")

		require.NoError(t, ctMap.Map.Delete(key))
	})

	t.Run("cleanup counts an expired entry as deleted", func(t *testing.T) {
		live := &CtEntry{Packets: 1, Bytes: 216, Lifetime: 38000}
		err := ctMap.Map.Update(key, live)
		require.NoError(t, err)

		stats := gcStats{logger: ctMap.Logger}
		cb := ctMap.cleanup(expired, nil, &stats, func(GCEvent) {}, false)
		cb(key, live)

		require.Equal(t, uint32(1), stats.deleted)
		require.Equal(t, uint32(0), stats.aliveEntries)
		require.Equal(t, uint32(0), stats.skipped)
	})

	t.Run("cleanup counts a missing key as skipped", func(t *testing.T) {
		// The previous subtest deleted the entry, just as an LRU eviction
		// between the batch read and the delete would have.
		stats := gcStats{logger: ctMap.Logger}
		cb := ctMap.cleanup(expired, nil, &stats, func(GCEvent) {}, false)
		cb(key, &CtEntry{Packets: 1, Bytes: 216, Lifetime: 38000})

		require.Equal(t, uint32(1), stats.skipped)
		require.Equal(t, uint32(0), stats.aliveEntries)
		require.Equal(t, uint32(0), stats.deleted)
	})
}

// TestPrivilegedCtGcDsr tests whether DSR NAT entries are removed upon a removal of
// their CT entry (== CT_EGRESS).
func TestPrivilegedCtGcDsr(t *testing.T) {
	setupCTMap(t)

	// Init maps
	natMap := nat.NewMap(nil, "cilium_nat_any4_test", nat.IPv4, 1000)
	err := natMap.OpenOrCreate()
	require.NoError(t, err)
	defer natMap.Map.Unpin()

	ctMapName := MapNameTCP4Global + "_test"
	mapInfo[mapTypeIPv4TCPGlobal] = mapAttributes{
		natMap: natMap, natMapLock: mapInfo[mapTypeIPv4TCPGlobal].natMapLock,
	}

	ctMap := newMap(ctMapName, mapTypeIPv4TCPGlobal)
	err = ctMap.OpenOrCreate()
	require.NoError(t, err)
	defer ctMap.Map.Unpin()

	// Create the following entries and check that they get GC-ed:
	//	- CT:	TCP OUT 1.1.1.1:1111 -> 192.168.61.11:8080 <..>
	//	- NAT: 	TCP OUT 192.168.61.11:8080 -> 1.1.1.1:1111 XLATE_SRC 2.2.2.2:80

	ctKey := &CtKey4Global{
		tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{192, 168, 61, 11},
				DestAddr:   types.IPv4{1, 1, 1, 1},
				SourcePort: 0x5704,
				DestPort:   0x901f,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	ctVal := &CtEntry{
		Packets:  1,
		Bytes:    216,
		Lifetime: 37459,
		Flags:    DSRInternal,
	}
	err = ctMap.Map.Update(ctKey, ctVal)
	require.NoError(t, err)

	natKey := &nat.NatKey4{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				DestAddr:   types.IPv4{1, 1, 1, 1},
				SourceAddr: types.IPv4{192, 168, 61, 11},
				DestPort:   0x5704,
				SourcePort: 0x901f,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	natVal := &nat.NatEntry4{
		Created: 37400,
		Addr:    types.IPv4{2, 2, 2, 2},
		Port:    0x50,
	}
	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)

	buf := make(map[string][]string)
	err = ctMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 1)

	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 1)

	// GC and check whether NAT entry has been collected
	filter := GCFilter{
		RemoveExpired: true,
		Time:          39000,
	}
	mcast, next, complete := stream.Multicast[GCEvent]()
	mcast.Observe(context.Background(), NatMapNext4, func(err error) {})
	stats := ctMap.doGCForFamily(filter, next, nil, false)
	complete(nil)
	require.Equal(t, uint32(0), stats.aliveEntries)
	require.Equal(t, uint32(1), stats.deleted)

	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Empty(t, buf)
}

// TestOrphanNat checks whether dangling NAT entries are GC'd (GH#12686)
func TestPrivilegedOrphanNatGC(t *testing.T) {
	setupCTMap(t)

	// Init maps
	natMap := nat.NewMap(nil, "cilium_nat_any4_test", nat.IPv4, 1000)
	err := natMap.OpenOrCreate()
	require.NoError(t, err)
	defer natMap.Map.Unpin()

	ctMapAnyName := MapNameAny4Global + "_test"
	mapInfo[mapTypeIPv4AnyGlobal] = mapAttributes{
		natMap: natMap, natMapLock: mapInfo[mapTypeIPv4AnyGlobal].natMapLock,
	}
	ctMapAny := newMap(ctMapAnyName, mapTypeIPv4AnyGlobal)
	err = ctMapAny.OpenOrCreate()
	require.NoError(t, err)
	defer ctMapAny.Map.Unpin()

	ctMapTCPName := MapNameTCP4Global + "_test"
	mapInfo[mapTypeIPv4TCPGlobal] = mapAttributes{
		natMap: natMap, natMapLock: mapInfo[mapTypeIPv4TCPGlobal].natMapLock,
	}
	ctMapTCP := newMap(ctMapTCPName, mapTypeIPv4TCPGlobal)
	err = ctMapTCP.OpenOrCreate()
	require.NoError(t, err)
	defer ctMapTCP.Map.Unpin()

	// Create the following entries and check that SNAT entries are NOT GC-ed
	// (as we have the CT entry which they belong to):
	//
	// - Host local traffic (no SNAT):
	//		CT:		UDP OUT 10.23.32.45:54864 -> 10.23.53.48:8472
	//		NAT:	UDP IN  10.23.53.48:8472 -> 10.23.32.45:54865 XLATE_DST 10.23.32.45:54864
	//	 			UDP OUT 10.23.32.45:54864 -> 10.23.53.48:8472 XLATE_SRC 10.23.32.45:54865
	//
	// The example above covers other SNAT cases. E.g. (not used in unit tests below, just
	// to show for completion):
	//
	// - NodePort request from outside (subject to NodePort SNAT):
	// 		CT: 	TCP OUT 192.168.61.1:63000 -> 10.0.1.99:80
	// 		NAT: 	TCP IN 10.0.1.99:80 -> 10.0.0.134:63000 XLATE_DST 192.168.61.1:63000
	// 		NAT: 	TCP OUT 192.168.61.1:63000 -> 10.0.1.99:80 XLATE_SRC 10.0.0.134:63000
	//
	// - Local endpoint request to outside (subject to BPF-masq):
	//		CT: 	TCP OUT 10.0.1.99:34520 -> 1.1.1.1:80
	//		NAT: 	TCP IN 1.1.1.1:80 -> 10.0.2.15:34520 XLATE_DST 10.0.1.99:34520
	//				TCP OUT 10.0.1.99:34520 -> 1.1.1.1:80 XLATE_SRC 10.0.2.15:34520

	ctKey := &CtKey4Global{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				DestAddr:   types.IPv4{10, 23, 32, 45},
				SourceAddr: types.IPv4{10, 23, 53, 48},
				SourcePort: 0x50d6,
				DestPort:   0x1821,
				NextHeader: u8proto.UDP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	ctVal := &CtEntry{
		Packets:  1,
		Bytes:    216,
		Lifetime: 37459,
	}
	err = ctMapAny.Map.Update(ctKey, ctVal)
	require.NoError(t, err)

	natKey := &nat.NatKey4{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{10, 23, 32, 45},
				DestAddr:   types.IPv4{10, 23, 53, 48},
				SourcePort: 0x50d6,
				DestPort:   0x1821,
				NextHeader: u8proto.UDP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	natVal := &nat.NatEntry4{
		Created: 37400,
		NeedsCT: 1,
		Addr:    types.IPv4{10, 23, 32, 45},
		Port:    0x51d6,
	}
	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)
	natKey = &nat.NatKey4{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				DestAddr:   types.IPv4{10, 23, 32, 45},
				SourceAddr: types.IPv4{10, 23, 53, 48},
				DestPort:   0x51d6,
				SourcePort: 0x1821,
				NextHeader: u8proto.UDP,
				Flags:      tuple.TUPLE_F_IN,
			},
		},
	}
	natVal = &nat.NatEntry4{
		Created: 37400,
		NeedsCT: 1,
		Addr:    types.IPv4{10, 23, 32, 45},
		Port:    0x50d6,
	}
	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)

	stats := PurgeOrphanNATEntries(ctMapTCP, ctMapAny)
	require.Equal(t, uint32(1), stats.IngressAlive)
	require.Equal(t, uint32(0), stats.IngressDeleted)
	require.Equal(t, uint32(1), stats.EgressAlive)
	require.Equal(t, uint32(0), stats.EgressDeleted)
	// Check that both entries haven't removed
	buf := make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 2)

	// Now remove the CT entry which should remove both NAT entries
	err = ctMapAny.Map.Delete(ctKey)
	require.NoError(t, err)
	stats = PurgeOrphanNATEntries(ctMapTCP, ctMapAny)
	require.Equal(t, uint32(1), stats.IngressDeleted)
	require.Equal(t, uint32(0), stats.IngressAlive)
	require.Equal(t, uint32(1), stats.EgressDeleted)
	require.Equal(t, uint32(0), stats.EgressAlive)
	// Check that both orphan NAT entries have been removed
	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Empty(t, buf)

	// Create only CT_INGRESS NAT entry which should be removed
	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)

	stats = PurgeOrphanNATEntries(ctMapTCP, ctMapAny)
	require.Equal(t, uint32(1), stats.IngressDeleted)
	require.Equal(t, uint32(0), stats.EgressDeleted)
	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Empty(t, buf)

	// Test DSR (new, tracked by nodeport.h)
	//
	// Create the following entries and check that SNAT entries are NOT GC-ed
	// (as we have the CT entry which they belong to):
	//
	//     CT:	TCP OUT  10.0.2.10:50000  -> 10.20.30.40:1234
	//     NAT:	TCP OUT 10.20.30.40:1234 -> 10.0.2.10:50000 XLATE_SRC 10.0.2.20:40000

	ctKey = &CtKey4Global{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				DestAddr:   types.IPv4{10, 0, 2, 10},
				SourceAddr: types.IPv4{10, 20, 30, 40},
				SourcePort: 0x50c3,
				DestPort:   0xd204,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	ctVal = &CtEntry{
		Packets:  1,
		Bytes:    216,
		Lifetime: 37459,
		Flags:    DSRInternal,
	}
	err = ctMapTCP.Map.Update(ctKey, ctVal)
	require.NoError(t, err)

	natKey = &nat.NatKey4{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{10, 20, 30, 40},
				DestAddr:   types.IPv4{10, 0, 2, 10},
				SourcePort: 0xd204,
				DestPort:   0x50c3,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	natVal = &nat.NatEntry4{
		Created: 37400,
		Addr:    types.IPv4{10, 0, 2, 20},
		Port:    0x409c,
	}
	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)

	stats = PurgeOrphanNATEntries(ctMapTCP, ctMapTCP)
	require.Equal(t, uint32(0), stats.IngressAlive)
	require.Equal(t, uint32(0), stats.IngressDeleted)
	require.Equal(t, uint32(1), stats.EgressAlive)
	require.Equal(t, uint32(0), stats.EgressDeleted)
	// Check that the entry hasn't been removed
	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 1)

	// Now remove the CT entry which should remove the NAT entry
	err = ctMapTCP.Map.Delete(ctKey)
	require.NoError(t, err)
	stats = PurgeOrphanNATEntries(ctMapTCP, ctMapTCP)
	require.Equal(t, uint32(0), stats.IngressAlive)
	require.Equal(t, uint32(0), stats.IngressDeleted)
	require.Equal(t, uint32(0), stats.EgressAlive)
	require.Equal(t, uint32(1), stats.EgressDeleted)
	// Check that the orphan NAT entry has been removed
	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Empty(t, buf)

	// When a connection is re-opened and switches from DSR to local-backend,
	// its CT entry gets re-created but uses the same CT tuple as key.
	//
	// Validate that we clean up the stale DSR NAT entry in such a case.
	ctVal.Flags = 0

	err = ctMapTCP.Map.Update(ctKey, ctVal)
	require.NoError(t, err)

	err = natMap.Map.Update(natKey, natVal)
	require.NoError(t, err)

	stats = PurgeOrphanNATEntries(ctMapTCP, ctMapTCP)
	require.Equal(t, uint32(0), stats.IngressAlive)
	require.Equal(t, uint32(0), stats.IngressDeleted)
	require.Equal(t, uint32(0), stats.EgressAlive)
	require.Equal(t, uint32(1), stats.EgressDeleted)
	// Check that the orphan NAT entry has been removed
	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Empty(t, buf)

	// Let's check IPv6

	natMapV6 := nat.NewMap(nil, "cilium_nat_any6_test", nat.IPv6, 1000)
	err = natMapV6.OpenOrCreate()
	require.NoError(t, err)
	defer natMapV6.Map.Unpin()

	ctMapAnyName = MapNameAny6Global + "_test"
	mapInfo[mapTypeIPv6AnyGlobal] = mapAttributes{
		natMap: natMapV6, natMapLock: mapInfo[mapTypeIPv6AnyGlobal].natMapLock,
	}
	ctMapAnyV6 := newMap(ctMapAnyName, mapTypeIPv6AnyGlobal)
	err = ctMapAnyV6.OpenOrCreate()
	require.NoError(t, err)
	defer ctMapAnyV6.Map.Unpin()

	ctMapTCPName = MapNameTCP6Global + "_test"
	mapInfo[mapTypeIPv6TCPGlobal] = mapAttributes{
		natMap: natMapV6, natMapLock: mapInfo[mapTypeIPv6TCPGlobal].natMapLock,
	}
	ctMapTCPV6 := newMap(ctMapTCPName, mapTypeIPv6TCPGlobal)
	err = ctMapTCP.OpenOrCreate()
	require.NoError(t, err)
	defer ctMapTCPV6.Map.Unpin()

	natKeyV6 := &nat.NatKey6{
		TupleKey6Global: tuple.TupleKey6Global{
			TupleKey6: tuple.TupleKey6{
				SourceAddr: types.IPv6{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
				DestAddr:   types.IPv6{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
				SourcePort: 0x50d6,
				DestPort:   0x1821,
				NextHeader: u8proto.UDP,
				Flags:      tuple.TUPLE_F_IN,
			},
		},
	}
	natValV6 := &nat.NatEntry6{
		Created: 37400,
		NeedsCT: 1,
		Addr:    types.IPv6{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2},
		Port:    0x51d6,
	}
	err = natMapV6.Map.Update(natKeyV6, natValV6)
	require.NoError(t, err)

	stats = PurgeOrphanNATEntries(ctMapTCPV6, ctMapAnyV6)
	require.Equal(t, uint32(1), stats.IngressDeleted)
	require.Equal(t, uint32(0), stats.EgressDeleted)
	buf = make(map[string][]string)
	err = natMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Empty(t, buf)
}

// TestCount checks whether the CT map batch lookup dumps the count of the
// entire map.
func TestPrivilegedCount(t *testing.T) {
	testutils.PrivilegedTest(t)

	// Set the max size of the map explicitly so we can provide enough buffer
	// for the LRU map to avoid eviction that makes the assertions within this
	// test indeterministic and consequently cause flakes.
	prev := option.Config.CTMapEntriesGlobalTCP
	defer func() { option.Config.CTMapEntriesGlobalTCP = prev }()
	option.Config.CTMapEntriesGlobalTCP = 524288
	size := 8192 // choose a reasonbly large map that does not make test time too long.

	m := newMap(MapNameTCP4Global+"_test", mapTypeIPv4TCPGlobal)
	err := m.OpenOrCreate()
	assert.NoError(t, err)
	assert.NoError(t, m.Map.Unpin())

	cache := populateFakeDataCTMap4(t, m, size)
	initial := len(cache)

	batchCount, err := m.Count(context.TODO())
	assert.Equal(t, initial, batchCount)
	assert.NoError(t, err)

	toDelete := size / 4
	for k := range cache {
		if err := m.Delete(k); err != nil {
			t.Fatal(err)
		}
		delete(cache, k)

		batchCount, err := m.Count(context.TODO())
		assert.Equal(t, len(cache), batchCount)
		assert.NoError(t, err)

		toDelete--
		if toDelete <= 0 {
			break
		}
	}

	batchCount, err = m.Count(context.TODO())
	assert.Equal(t, len(cache), batchCount)
	assert.NoError(t, err)

	var count int
	assert.NoError(t, m.DumpWithCallback(func(_ bpf.MapKey, _ bpf.MapValue) { count++ }))
	assert.Equal(t, count, batchCount)
	assert.Equal(t, len(cache), batchCount)
}

// TestPrivilegedCtGCWithNetworkID tests the injection of additional CT maps for GC
func TestPrivilegedCtNetworkID(t *testing.T) {
	setupCTMap(t)

	ctMap := NewGlobalMap("cilium_ct_network_10_test", MapConfig{TCP: true, IPv6: false}, WithNetworkID(10))

	ctMapSpec := NewGlobalMapSpec(MapConfig{TCP: true, IPv6: false})
	require.Equal(t, ctMap.Map.Type(), ctMapSpec.Type)
	require.Equal(t, ctMap.Map.KeySize(), ctMapSpec.KeySize)
	require.Equal(t, ctMap.Map.ValueSize(), ctMapSpec.ValueSize)
	require.Equal(t, ctMap.Map.MaxEntries(), ctMapSpec.MaxEntries)
	require.Equal(t, ctMap.Map.Flags(), ctMapSpec.Flags)

	err := ctMap.OpenOrCreate()
	require.NoError(t, err)
	defer ctMap.Map.Unpin()

	// Add entry about to expire
	ctKey := &CtKey4Global{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				DestAddr:   types.IPv4{10, 0, 2, 10},
				SourceAddr: types.IPv4{10, 20, 30, 40},
				SourcePort: 0x50c3,
				DestPort:   0xd204,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	ctVal := &CtEntry{
		Packets:  1,
		Bytes:    216,
		Lifetime: 37459,
	}
	err = ctMap.Map.Update(ctKey, ctVal)
	require.NoError(t, err)

	// Add non-expired entry to be matched by GCFilter
	ctKey = &CtKey4Global{
		tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{192, 168, 61, 11},
				DestAddr:   types.IPv4{1, 1, 1, 1},
				SourcePort: 0x5704,
				DestPort:   0x901f,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	ctVal = &CtEntry{
		Packets:  3,
		Bytes:    360,
		Lifetime: 40000,
	}
	err = ctMap.Map.Update(ctKey, ctVal)
	require.NoError(t, err)

	// Add non-expired entry to be kept alive
	ctKey = &CtKey4Global{
		tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				SourceAddr: types.IPv4{192, 168, 61, 12},
				DestAddr:   types.IPv4{192, 168, 61, 11},
				SourcePort: 0x3195,
				DestPort:   0x50,
				NextHeader: u8proto.TCP,
				Flags:      tuple.TUPLE_F_OUT,
			},
		},
	}
	ctVal = &CtEntry{
		Packets:  1,
		Bytes:    216,
		Lifetime: 50000,
	}
	err = ctMap.Map.Update(ctKey, ctVal)
	require.NoError(t, err)

	buf := make(map[string][]string)
	err = ctMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 3)

	// GC and check whether NAT entries have been collected
	filter := GCFilter{
		RemoveExpired: true,
		Time:          39000,
		MatchIPs: map[NetAddr]struct{}{
			{Addr: netip.MustParseAddr("1.1.1.1"), NetID: 10}:      {}, // to be deleted
			{Addr: netip.MustParseAddr("192.168.61.12"), NetID: 0}: {}, // to be kept alive (wrong net ID)
		},
		EmitCTEntryCB: func(srcIP, dstIP NetAddr, srcPort, dstPort uint16, nextHdr, flags uint8, entry *CtEntry) {
			// Assert the correct entry is kept alive
			require.Equal(t, NetAddr{Addr: netip.MustParseAddr("192.168.61.11"), NetID: 10}, srcIP)
			require.Equal(t, NetAddr{Addr: netip.MustParseAddr("192.168.61.12"), NetID: 10}, dstIP)
			require.Equal(t, uint32(50000), entry.Lifetime)
		},
	}

	callBacks := 0
	mcast, next, complete := stream.Multicast[GCEvent]()
	mcast.Observe(context.Background(), func(event GCEvent) {
		require.Nil(t, event.NatMap)
		callBacks++
	}, func(err error) {})
	stats := ctMap.doGCForFamily(filter, next, nil, false)
	complete(nil)
	require.Equal(t, uint32(1), stats.aliveEntries)
	require.Equal(t, uint32(2), stats.deleted)
	require.Equal(t, 2, callBacks)

	buf = make(map[string][]string)
	err = ctMap.Map.Dump(buf)
	require.NoError(t, err)
	require.Len(t, buf, 1)
}

func populateFakeDataCTMap4(tb testing.TB, m CtMap, size int) map[*CtKey4Global]struct{} {
	tb.Helper()

	protos := []int{int(u8proto.ANY), int(u8proto.ICMP), int(u8proto.TCP), int(u8proto.UDP), int(u8proto.ICMPv6), int(u8proto.SCTP)}
	flags := []int{tuple.TUPLE_F_IN, tuple.TUPLE_F_OUT, tuple.TUPLE_F_RELATED, tuple.TUPLE_F_SERVICE}
	genKey := func() *CtKey4Global {
		return &CtKey4Global{
			TupleKey4Global: tuple.TupleKey4Global{
				TupleKey4: tuple.TupleKey4{
					DestAddr:   netip.MustParseAddr(fake.IP(fake.WithIPv4())).As4(),
					SourceAddr: netip.MustParseAddr(fake.IP(fake.WithIPv4())).As4(),
					DestPort:   uint16(fake.Port()),
					SourcePort: uint16(fake.Port()),
					NextHeader: u8proto.U8proto(protos[rand.IntN(len(protos))]),
					Flags:      uint8(flags[rand.IntN(len(flags))]),
				},
			},
		}
	}
	value := &CtEntry{
		Packets:          4 + 4,
		Bytes:            216 + 216,
		Lifetime:         37459,
		Flags:            SeenNonSyn | RxClosing,
		RevNAT:           0,
		TxFlagsSeen:      0x02,
		RxFlagsSeen:      0x14,
		SourceSecurityID: 40653,
		LastTxReport:     15856,
		LastRxReport:     15856,
	}

	cache := make(map[*CtKey4Global]struct{}, size)
	for len(cache) < size {
		key := genKey()
		if _, needGenerate := cache[key]; needGenerate {
			continue
		}
		if err := m.Update(key, value); err != nil {
			tb.Fatal(err)
		}
		cache[key] = struct{}{}
	}

	return cache
}

func BenchmarkPrivilegedCtGcTcpXL(t *testing.B) {
	benchmarkCtGc(t, 1<<24, false) // max size
}

func BenchmarkPrivilegedCtGcTcpL(t *testing.B) {
	benchmarkCtGc(t, 1<<22, false)
}

func BenchmarkPrivilegedCtGcTcpDefault(t *testing.B) {
	benchmarkCtGc(t, option.CTMapEntriesGlobalTCPDefault, false)
}

func BenchmarkPrivilegedCtGcTcpM(t *testing.B) {
	benchmarkCtGc(t, 1<<17, false)
}

// The *Expired variants populate entries that are already expired at GC time,
// so GC actually deletes them and the per-entry re-lookup + delete path runs.
// The non-Expired variants above keep entries live, so GC walks but deletes
// nothing.
func BenchmarkPrivilegedCtGcTcpXLExpired(t *testing.B) {
	benchmarkCtGc(t, 1<<24, true) // max size
}

func BenchmarkPrivilegedCtGcTcpLExpired(t *testing.B) {
	benchmarkCtGc(t, 1<<22, true)
}

func BenchmarkPrivilegedCtGcTcpDefaultExpired(t *testing.B) {
	benchmarkCtGc(t, option.CTMapEntriesGlobalTCPDefault, true)
}

func BenchmarkPrivilegedCtGcTcpMExpired(t *testing.B) {
	benchmarkCtGc(t, 1<<17, true)
}

func benchmarkCtGc(t *testing.B, size int, expireAll bool) {
	for t.Loop() {
		t.StopTimer()
		setupCTMap(t)
		// Init maps
		natMap := nat.NewMap(nil, "cilium_nat_any4_test", nat.IPv4, size)
		err := natMap.OpenOrCreate()
		assert.NoError(t, err)
		defer natMap.Map.Unpin()

		ctMapName := MapNameTCP4Global + "_test"
		mapInfo[mapTypeIPv4TCPGlobal] = mapAttributes{
			natMap: natMap, natMapLock: mapInfo[mapTypeIPv4TCPGlobal].natMapLock,
		}

		prev := option.Config.CTMapEntriesGlobalTCP
		option.Config.CTMapEntriesGlobalTCP = size
		defer func() {
			option.Config.CTMapEntriesGlobalTCP = prev
		}()
		ctMap := newMap(ctMapName, mapTypeIPv4TCPGlobal)
		err = ctMap.OpenOrCreate()
		assert.NoError(t, err)
		defer ctMap.Map.Unpin()

		t.Logf("populating test map (size=%d)", size)
		for i := range size {
			var dest types.IPv4
			dest[0] = byte(i >> 24)
			dest[1] = byte(i >> 16)
			dest[2] = byte(i >> 8)
			dest[3] = byte(i)
			ctKey := &CtKey4Global{
				tuple.TupleKey4Global{
					TupleKey4: tuple.TupleKey4{
						SourceAddr: types.IPv4{192, 168, 61, 12},
						DestAddr:   dest,
						SourcePort: 0x3195,
						DestPort:   0x50,
						NextHeader: u8proto.TCP,
						Flags:      tuple.TUPLE_F_OUT,
					},
				},
			}
			ctVal := &CtEntry{
				Packets:  1,
				Bytes:    216,
				Lifetime: 2,
			}
			if expireAll {
				// Lifetime 0 < GCFilter.Time (1) below, so GC deletes every
				// entry and the delete path is exercised for the whole map.
				ctVal.Lifetime = 0
			}
			err = ctMap.Map.Update(ctKey, ctVal)
			assert.NoError(t, err)
		}
		// GC and check whether NAT entries have been collected
		filter := GCFilter{
			RemoveExpired: true,
			Time:          1,
		}

		t.Logf("starting gc")
		defer t.Logf("done gc pass!")
		t.StartTimer()
		ctMap.doGCForFamily(filter, func(g GCEvent) {}, nil, false)
	}
}

// TestPrivilegedCtGcStatsEntry verifies that both the GC and a flush delete the
// stats entry along with the expired CT entry.
func TestPrivilegedCtGcStatsEntry(t *testing.T) {
	setupCTMap(t)

	ctMap := newMap(MapNameTCP4Global+"_test", mapTypeIPv4TCPGlobal)
	ctMap.stats = newStatsMap(MapNameTCP4Global+"_stats_test", statsMapType(mapTypeIPv4TCPGlobal))
	require.NoError(t, ctMap.OpenOrCreate())
	require.NoError(t, ctMap.stats.OpenOrCreate())
	defer ctMap.Map.Unpin()
	defer ctMap.stats.Unpin()

	key := &CtKey4Global{
		tuple.TupleKey4Global{
			SourceAddr: types.IPv4{192, 168, 61, 12},
			DestAddr:   types.IPv4{192, 168, 61, 11},
			SourcePort: 0x3195,
			DestPort:   0x50,
			NextHeader: u8proto.TCP,
			Flags:      tuple.TUPLE_F_OUT,
		},
	}
	seed := func(t *testing.T) {
		require.NoError(t, ctMap.Map.Update(key, &CtEntry{Packets: 1, Bytes: 216, Lifetime: 38000}))
		require.NoError(t, ctMap.stats.Update(key, &CtStats{RxPackets: 1, RxBytes: 216}))
	}

	t.Run("gc", func(t *testing.T) {
		seed(t)
		err := ctMap.purgeCtEntry(key, key, &CtEntry{}, GCFilter{RemoveExpired: true, Time: 40000}, nil, func(GCEvent) {}, nil)
		require.NoError(t, err)
		_, err = ctMap.Map.Lookup(key)
		require.Error(t, err, "CT entry must be deleted")
		_, err = ctMap.stats.Lookup(key)
		require.Error(t, err, "stats entry must be deleted")
	})

	t.Run("flush", func(t *testing.T) {
		seed(t)
		require.Equal(t, 1, ctMap.Flush(func(GCEvent) {}, func(GCEvent) {}))
		_, err := ctMap.Map.Lookup(key)
		require.Error(t, err, "CT entry must be deleted")
		_, err = ctMap.stats.Lookup(key)
		require.Error(t, err, "stats entry must be deleted")
	})
}

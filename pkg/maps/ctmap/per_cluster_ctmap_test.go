// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"testing"

	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/testutils"
)

func setup(tb testing.TB) {
	testutils.PrivilegedTest(tb)
	logger := hivetest.Logger(tb)

	bpf.CheckOrMountFS(logger, "")
	require.NoError(tb, rlimit.RemoveMemlock(), "Failed to set memlock rlimit")

	// Override the map names to avoid clashing with the real ones.
	ClusterOuterMapNameTestOverride("test")
}

func BenchmarkPrivilegedPerClusterCTMapUpdate(b *testing.B) {
	setup(b)

	om := newPerClusterCTMap(mapTypeIPv4TCPGlobal, true)
	require.NotNil(b, om, "Failed to initialize map")

	require.NoError(b, om.OpenOrCreate(), "Failed to create outer map")
	b.Cleanup(func() {
		require.NoError(b, om.Close())
		require.NoError(b, CleanupPerClusterCTMaps(true, true), "Failed to cleanup maps")
	})

	for b.Loop() {
		require.NoError(b, om.createClusterCTMap(1), "Failed to create map")
	}

	b.StopTimer()
}

func BenchmarkPrivilegedPerClusterCTMapLookup(b *testing.B) {
	setup(b)

	om := newPerClusterCTMap(mapTypeIPv4TCPGlobal, true)
	require.NotNil(b, om, "Failed to initialize map")

	require.NoError(b, om.OpenOrCreate(), "Failed to create outer map")
	b.Cleanup(func() {
		require.NoError(b, om.Close())
		require.NoError(b, CleanupPerClusterCTMaps(true, true), "Failed to cleanup maps")
	})

	require.NoError(b, om.createClusterCTMap(1), "Failed to create map")

	key := &PerClusterCTMapKey{1}
	for b.Loop() {
		_, err := om.Lookup(key)
		require.NoError(b, err, "Failed to lookup element")
	}

	b.StopTimer()
}

func TestPrivilegedPerClusterCTMaps(t *testing.T) {
	setup(t)
	logger := hivetest.Logger(t)

	maps := NewPerClusterCTMaps(true, true, true)
	for _, om := range []*PerClusterCTMap{maps.tcp4, maps.any4, maps.tcp6, maps.any6} {
		require.NotNil(t, om, "Failed to initialize maps")
	}

	require.NoError(t, maps.OpenOrCreate(), "Failed to create outer maps")
	for _, om := range []*PerClusterCTMap{maps.tcp4, maps.any4, maps.tcp6, maps.any6} {
		require.FileExists(t, bpf.MapPath(logger, om.Map.Name()), "Failed to create outer maps")
		require.FileExists(t, bpf.MapPath(logger, om.stats.Name()), "Failed to create outer stats maps")
	}

	t.Cleanup(func() {
		require.NoError(t, maps.Close())
		require.NoError(t, CleanupPerClusterCTMaps(true, true), "Failed to cleanup maps")
	})

	// ClusterID 0 should never be used
	require.Error(t, maps.CreateClusterCTMaps(0), "ClusterID 0 should never be used")
	require.Error(t, maps.DeleteClusterCTMaps(0), "ClusterID 0 should never be used")
	_, err := GetClusterCTMaps(0, true, true)
	require.Error(t, err, "ClusterID 0 should never be used")

	// ClusterID beyond the ClusterIDMax should never be used
	require.Error(t, maps.CreateClusterCTMaps(cmtypes.ClusterIDMax+1), "ClusterID beyond the ClusterIDMax should never be used")
	require.Error(t, maps.DeleteClusterCTMaps(cmtypes.ClusterIDMax+1), "ClusterID beyond the ClusterIDMax should never be used")
	_, err = GetClusterCTMaps(cmtypes.ClusterIDMax+1, true, true)
	require.Error(t, err, "ClusterID beyond the ClusterIDMax should never be used")

	// Basic update
	require.NoError(t, maps.CreateClusterCTMaps(1), "Failed to create maps")
	require.NoError(t, maps.CreateClusterCTMaps(cmtypes.ClusterIDMax), "Failed to create maps")

	for _, id := range []uint32{1, cmtypes.ClusterIDMax} {
		for _, om := range []*PerClusterCTMap{maps.tcp4, maps.any4, maps.tcp6, maps.any6} {
			// After update, the outer map should be updated with the inner map
			value, err := om.Lookup(&PerClusterCTMapKey{id})
			require.NoError(t, err, "Outer map not updated correctly (id=%v, map=%v)", id, om.Name())
			require.NotZero(t, value, "Outer map not updated correctly (id=%v, map=%v)", id, om.Name())

			// After update, the inner map should exist
			require.FileExists(t, bpf.MapPath(logger, om.newInnerMap(id).Map.Name()), "Inner map not correctly present (id=%v, map=%v)", id, om.Name())

			// Same for the stats maps
			value, err = om.stats.Lookup(&PerClusterCTMapKey{id})
			require.NoError(t, err, "Outer stats map not updated correctly (id=%v, map=%v)", id, om.stats.Name())
			require.NotZero(t, value, "Outer stats map not updated correctly (id=%v, map=%v)", id, om.stats.Name())
			require.FileExists(t, bpf.MapPath(logger, ClusterInnerStatsMapName(om.m, id)), "Inner stats map not correctly present (id=%v, map=%v)", id, om.Name())
		}

		// After update, it should be possible to get and open the inner map
		ims, err := GetClusterCTMaps(id, true, true)
		require.Len(t, ims, 4, "Retrieved an incorrect number of inner maps")
		for _, im := range ims {
			require.NotNil(t, im, "Failed to get inner map (id=%v, map=%v)", id, im.Name())
			require.NoError(t, err, "Failed to get inner map (id=%v, map=%v)", id, im.Name())
			_, err = OpenCTMap(im)
			require.NoError(t, err, "Failed to open inner map (id=%v, map=%v)", id, im.Name())
			require.NotNil(t, im.StatsMap(), "Failed to open inner stats map (id=%v, map=%v)", id, im.Name())
			im.Close()
		}
	}

	// An update for an already existing entry should succeed
	require.NoError(t, maps.CreateClusterCTMaps(cmtypes.ClusterIDMax), "Failed to create maps")

	// Basic get all
	ims := maps.GetAllClusterCTMaps()
	require.Len(t, ims, 4, "Retrieved an unexpected number of maps")

	// Basic delete
	require.NoError(t, maps.DeleteClusterCTMaps(1), "Failed to delete maps")
	require.NoError(t, maps.DeleteClusterCTMaps(cmtypes.ClusterIDMax), "Failed to delete maps")

	for _, id := range []uint32{1, cmtypes.ClusterIDMax} {
		for _, om := range []*PerClusterCTMap{maps.tcp4, maps.any4, maps.tcp6, maps.any6} {
			// After delete, the outer map shouldn't contain the entry
			_, err := om.Lookup(&PerClusterCTMapKey{id})
			require.Error(t, err, "Outer map not updated correctly (id=%v, map=%v)", id, om.Name())

			// After delete, the inner map should not exist
			require.NoFileExists(t, bpf.MapPath(logger, om.newInnerMap(id).Map.Name()), "Inner map not correctly deleted (id=%v, map=%v)", id, om.Name())

			// Same for the stats maps
			_, err = om.stats.Lookup(&PerClusterCTMapKey{id})
			require.Error(t, err, "Outer stats map not updated correctly (id=%v, map=%v)", id, om.stats.Name())
			require.NoFileExists(t, bpf.MapPath(logger, ClusterInnerStatsMapName(om.m, id)), "Inner stats map not correctly deleted (id=%v, map=%v)", id, om.Name())
		}

		// After delete, it should be no longer be possible to open the inner map
		ims, err := GetClusterCTMaps(id, true, true)
		require.Len(t, ims, 4, "Retrieved an incorrect number of inner maps")
		for _, im := range ims {
			require.NotNil(t, im, "Failed to get inner map (id=%v, map=%v)", id, im.Name())
			require.NoError(t, err, "Failed to get inner map (id=%v, map=%v)", id, im.Name())
			require.Error(t, im.Open(), "Should have failed to open inner map (id=%v, map=%v)", id, im.Name())
		}
	}

	// A deletion for an already deleted entry should succeed
	require.NoError(t, maps.DeleteClusterCTMaps(cmtypes.ClusterIDMax), "Failed to delete maps")
}

func TestPrivilegedPerClusterCTMapsCleanup(t *testing.T) {
	setup(t)
	logger := hivetest.Logger(t)

	tests := []struct {
		name            string
		ipv4, ipv6      bool
		present, absent []mapType
	}{
		{
			name:    "IPv4",
			ipv4:    true,
			present: []mapType{mapTypeIPv6TCPGlobal},
			absent:  []mapType{mapTypeIPv4TCPGlobal},
		},
		{
			name:    "IPv6",
			ipv6:    true,
			present: []mapType{mapTypeIPv4TCPGlobal},
			absent:  []mapType{mapTypeIPv6TCPGlobal},
		},
		{
			name:   "dual",
			ipv4:   true,
			ipv6:   true,
			absent: []mapType{mapTypeIPv4TCPGlobal, mapTypeIPv6TCPGlobal},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Pick up edge and middle values since filling all slots consumes too much memory.
			ids := []uint32{1, 128, cmtypes.ClusterIDMax}
			gm := NewPerClusterCTMaps(true, true, true)

			require.NoError(t, gm.OpenOrCreate(), "Failed to create outer maps")
			t.Cleanup(func() {
				require.NoError(t, gm.Close())
				// This also ensures that the cleanup succeeds even if the outer maps don't exist
				require.NoError(t, CleanupPerClusterCTMaps(true, true), "Failed to cleanup maps")
			})

			for _, id := range ids {
				require.NoError(t, gm.CreateClusterCTMaps(id), "Failed to create maps (id=%v)", id)
			}

			require.NoError(t, CleanupPerClusterCTMaps(tt.ipv4, tt.ipv6), "Failed to cleanup maps")

			for _, typ := range tt.present {
				for _, id := range ids {
					require.FileExists(t, bpf.MapPath(logger, ClusterInnerMapName(typ, id)), "Inner map should not have been deleted (id=%v, type=%v)", id, typ.name())
				}
				require.FileExists(t, bpf.MapPath(logger, ClusterOuterMapName(typ)), "Outer map should not have been deleted (type=%v)", typ.name())
			}

			for _, typ := range tt.absent {
				for _, id := range ids {
					require.NoFileExists(t, bpf.MapPath(logger, ClusterInnerMapName(typ, id)), "Inner map should have been deleted (id=%v, type=%v)", id, typ.name())
					require.NoFileExists(t, bpf.MapPath(logger, ClusterInnerStatsMapName(typ, id)), "Inner stats map should have been deleted (id=%v, type=%v)", id, typ.name())
				}
				require.NoFileExists(t, bpf.MapPath(logger, ClusterOuterMapName(typ)), "Outer map should have been deleted (type=%v)", typ.name())
				require.NoFileExists(t, bpf.MapPath(logger, ClusterOuterStatsMapName(typ)), "Outer stats map should have been deleted (type=%v)", typ.name())
			}
		})
	}
}

func TestPrivilegedPerClusterCTMapsStatsDisabled(t *testing.T) {
	setup(t)
	logger := hivetest.Logger(t)

	const id = uint32(1)
	types := []mapType{mapTypeIPv4TCPGlobal, mapTypeIPv4AnyGlobal, mapTypeIPv6TCPGlobal, mapTypeIPv6AnyGlobal}

	t.Cleanup(func() {
		require.NoError(t, CleanupPerClusterCTMaps(true, true), "Failed to cleanup maps")
	})

	disabled := NewPerClusterCTMaps(true, true, false)
	require.NoError(t, disabled.OpenOrCreate(), "Failed to create outer maps")
	t.Cleanup(func() { require.NoError(t, disabled.Close()) })
	require.NoError(t, disabled.CreateClusterCTMaps(id), "Failed to create maps")

	for _, typ := range types {
		require.FileExists(t, bpf.MapPath(logger, ClusterOuterMapName(typ)), "Outer map should exist (type=%v)", typ.name())
		require.FileExists(t, bpf.MapPath(logger, ClusterInnerMapName(typ, id)), "Inner map should exist (type=%v)", typ.name())
		require.NoFileExists(t, bpf.MapPath(logger, ClusterOuterStatsMapName(typ)), "Outer stats map should not exist (type=%v)", typ.name())
		require.NoFileExists(t, bpf.MapPath(logger, ClusterInnerStatsMapName(typ, id)), "Inner stats map should not exist (type=%v)", typ.name())
	}

	ims, err := GetClusterCTMaps(id, true, true)
	require.NoError(t, err, "Failed to get inner maps")
	for _, im := range ims {
		_, err = OpenCTMap(im)
		require.NoError(t, err, "Failed to open inner map (map=%v)", im.Name())
		require.Nil(t, im.StatsMap(), "Inner map should not be paired with a stats map (map=%v)", im.Name())
		im.Close()
	}
}

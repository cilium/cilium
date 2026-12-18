// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"fmt"

	"github.com/cilium/cilium/pkg/bpf"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/ebpf"
)

// StatsMap is a CT stats side map to hold per-direction statistic, using the
// same key as the CT map it is paired with.
type StatsMap interface {
	Name() string
	LookupInto(key bpf.MapKey, value bpf.MapValue) error
	DumpWithCallback(bpf.DumpCallback) error
	DeleteAll() error
}

type statsMap struct {
	*bpf.Map

	mapType statsMapType
}

func newStatsMap(mapName string, m statsMapType) *statsMap {
	return &statsMap{
		Map: bpf.NewMap(
			mapName,
			ebpf.LRUHash,
			m.key(),
			m.value(),
			m.maxEntries(),
			bpf.GetMapMemoryFlags(ebpf.LRUHash),
		),
		mapType: m,
	}
}

// DisabledStatsMaps returns the names of the CT stats maps that are not in use
// with the given configuration. Their pins, possibly left over from when they
// were in use, must be removed, as OpenCTMap would otherwise keep pairing the
// CT maps with stale stats maps.
func DisabledStatsMaps(ipv4, ipv6, statsEnabled bool) []string {
	var types []mapType
	if !ipv4 || !statsEnabled {
		types = append(types, mapTypeIPv4TCPGlobal, mapTypeIPv4AnyGlobal)
	}
	if !ipv6 || !statsEnabled {
		types = append(types, mapTypeIPv6TCPGlobal, mapTypeIPv6AnyGlobal)
	}

	names := make([]string, 0, len(types)*(2+int(cmtypes.ClusterIDMax)))
	for _, typ := range types {
		names = append(names, globalStatsMapName(typ), ClusterOuterStatsMapName(typ))
		for id := uint32(1); id <= cmtypes.ClusterIDMax; id++ {
			names = append(names, ClusterInnerStatsMapName(typ, id))
		}
	}
	return names
}

func globalStatsMapName(typ mapType) string {
	switch typ {
	case mapTypeIPv4TCPGlobal:
		return maps.CiliumGlobalCTStatsTCP4
	case mapTypeIPv4AnyGlobal:
		return maps.CiliumGlobalCTStatsAny4
	case mapTypeIPv6TCPGlobal:
		return maps.CiliumGlobalCTStatsTCP6
	case mapTypeIPv6AnyGlobal:
		return maps.CiliumGlobalCTStatsAny6
	}
	panic(fmt.Sprintf("unexpected CT map type %v", typ))
}

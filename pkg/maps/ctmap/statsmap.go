// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/ebpf"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/metrics"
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
	var names []string
	if !ipv4 || !statsEnabled {
		names = append(names, maps.CiliumGlobalCTStatsTCP4, maps.CiliumGlobalCTStatsAny4)
	}
	if !ipv6 || !statsEnabled {
		names = append(names, maps.CiliumGlobalCTStatsTCP6, maps.CiliumGlobalCTStatsAny6)
	}
	return names
}

// pruneStatsEntry deletes the stats entry paired with a removed CT entry, and
// accounts for its traffic in the GC counters, so that it is not lost.
func (m *Map) pruneStatsEntry(key CtKey) {
	if m.stats == nil {
		return
	}

	// The lookup is not atomic with the delete, as LookupAndDelete is not
	// supported by all kernels: traffic accounted in between is not reported.
	var value CtStats
	lookupErr := m.stats.LookupInto(key, &value)

	deleted, err := m.stats.SilentDelete(key)
	if err != nil {
		m.Logger.Debug("Unable to delete CT stats entry",
			logfields.Error, err,
			logfields.Key, key.ToHost(),
		)
		return
	}
	if !deleted || lookupErr != nil {
		return
	}

	family, protocol := gcFamilyIPv4, gcProtocolAny
	if m.mapType.isIPv6() {
		family = gcFamilyIPv6
	}
	if m.mapType.isTCP() {
		protocol = gcProtocolTCP
	}
	recordStatsGC(family.String(), protocol.String(), &value)
}

func recordStatsGC(family, protocol string, v *CtStats) {
	metrics.ConntrackStatsGCPackets.WithLabelValues(family, protocol, metricsDeleted, metricsIngress).Add(float64(v.RxPackets))
	metrics.ConntrackStatsGCPackets.WithLabelValues(family, protocol, metricsDeleted, metricsEgress).Add(float64(v.TxPackets))
	metrics.ConntrackStatsGCBytes.WithLabelValues(family, protocol, metricsDeleted, metricsIngress).Add(float64(v.RxBytes))
	metrics.ConntrackStatsGCBytes.WithLabelValues(family, protocol, metricsDeleted, metricsEgress).Add(float64(v.TxBytes))
}

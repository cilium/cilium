// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/container/ttlcache"
	"github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/ebpf"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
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

func (v *CtStats) add(other *CtStats) {
	v.RxPackets += other.RxPackets
	v.RxBytes += other.RxBytes
	v.TxPackets += other.TxPackets
	v.TxBytes += other.TxBytes
}

// statsCollector is a prometheus.Collector that walks the global CT stats maps
// to expose what the alive CT entries account for. It is not tied to the CT GC.
// The maps are walked at most once per ttl, no matter how often it is scraped.
//
// What is cached is the resulting metrics, not the content of the maps. We
// definitively want to reconsider this once extending the userspace Hubble
// counterpart to export such data, but for now this is more memory safe.
//
// Known limitation: the entries are summed as they are, without being
// deduplicated. The datapath may account the same connection twice, as
// TUPLE_F_IN and TUPLE_F_OUT entries with RX and TX swapped (e.g., pod to pod
// traffic within the same node), and the service entries (TUPLE_F_SERVICE) are
// a different hop of the same traffic, so the totals may overcount. Fixing it
// requires the whole set of entries, which is another reason to move to a
// snapshot.
type statsCollector struct {
	logger  *slog.Logger
	maps    CTMaps
	metrics *ttlcache.Cache[[]prometheus.Metric]

	packetsDesc *prometheus.Desc
	bytesDesc   *prometheus.Desc
	entriesDesc *prometheus.Desc
}

func newStatsCollector(logger *slog.Logger, maps CTMaps, ttl time.Duration) *statsCollector {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc(
			prometheus.BuildFQName(metrics.Namespace, metrics.SubsystemDatapath, name), help, labels, nil)
	}
	c := &statsCollector{
		logger: logger,
		maps:   maps,
		packetsDesc: desc("conntrack_stats_packets",
			"Current number of packets accounted for by the alive connection tracking entries "+
				"labeled by datapath family, protocol, status and direction",
			metrics.LabelDatapathFamily, metrics.LabelProtocol, metrics.LabelStatus, metrics.LabelDirection),
		bytesDesc: desc("conntrack_stats_bytes",
			"Current number of bytes accounted for by the alive connection tracking entries "+
				"labeled by datapath family, protocol, status and direction",
			metrics.LabelDatapathFamily, metrics.LabelProtocol, metrics.LabelStatus, metrics.LabelDirection),
		entriesDesc: desc("conntrack_stats_entries",
			"Current number of alive connection tracking entries with stats "+
				"labeled by datapath family, protocol and status",
			metrics.LabelDatapathFamily, metrics.LabelProtocol, metrics.LabelStatus),
	}
	c.metrics = ttlcache.New(ttl, c.compute)
	return c
}

func (c *statsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.packetsDesc
	ch <- c.bytesDesc
	ch <- c.entriesDesc
}

func (c *statsCollector) Collect(ch chan<- prometheus.Metric) {
	// On failure the previous metrics, if any, are returned.
	ms, err := c.metrics.Get(context.Background())
	if err != nil {
		c.logger.Warn("Failed to refresh CT stats metrics", logfields.Error, err)
	}
	for _, m := range ms {
		ch <- m
	}
}

func (c *statsCollector) compute(context.Context) ([]prometheus.Metric, error) {
	var ms []prometheus.Metric
	for _, m := range c.maps.ActiveMaps() {
		sm := m.StatsMap()
		if sm == nil {
			continue
		}

		family, protocol := gcFamilyIPv4, gcProtocolAny
		if m.mapType.isIPv6() {
			family = gcFamilyIPv6
		}
		if m.mapType.isTCP() {
			protocol = gcProtocolTCP
		}
		mm, err := c.collectMap(sm, family.String(), protocol.String())
		if err != nil {
			c.logger.Warn("Failed to collect CT stats metrics",
				logfields.Error, err,
				logfields.BPFMapName, sm.Name(),
			)
			continue
		}
		ms = append(ms, mm...)
	}
	return ms, nil
}

func (c *statsCollector) collectMap(sm StatsMap, family, protocol string) ([]prometheus.Metric, error) {
	var (
		total   CtStats
		entries uint64
	)
	err := sm.DumpWithCallback(func(_ bpf.MapKey, v bpf.MapValue) {
		total.add(v.(*CtStats))
		entries++
	})
	if err != nil {
		return nil, fmt.Errorf("dump %s: %w", sm.Name(), err)
	}

	var ms []prometheus.Metric
	gauge := func(desc *prometheus.Desc, v uint64, labels ...string) {
		ms = append(ms, prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, float64(v), labels...))
	}
	gauge(c.packetsDesc, total.RxPackets, family, protocol, metricsAlive, metricsIngress)
	gauge(c.packetsDesc, total.TxPackets, family, protocol, metricsAlive, metricsEgress)
	gauge(c.bytesDesc, total.RxBytes, family, protocol, metricsAlive, metricsIngress)
	gauge(c.bytesDesc, total.TxBytes, family, protocol, metricsAlive, metricsEgress)
	gauge(c.entriesDesc, entries, family, protocol, metricsAlive)
	return ms, nil
}

// registerStatsCollector registers the collector of the alive CT stats, if the
// CT stats maps are in use.
func registerStatsCollector(logger *slog.Logger, cfg *option.DaemonConfig, statsCfg statsConfig, registry *metrics.Registry, maps CTMaps) {
	if !cfg.BPFConntrackTelemetry {
		return
	}
	if err := registry.Register(newStatsCollector(logger, maps, statsCfg.ConntrackTelemetryCacheTTL)); err != nil {
		logger.Error("Failed to register the CT stats collector, "+
			"cilium_datapath_conntrack_stats metrics will not be collected",
			logfields.Error, err,
		)
	}
}

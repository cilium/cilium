// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"fmt"
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/ebpf"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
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
// at scrape time, to expose what the alive CT entries account for. It is not
// tied to the CT GC, so the values are as fresh as the last scrape.
type statsCollector struct {
	logger *slog.Logger
	maps   CTMaps

	// mutex serializes the scrapes, to dump each map at most once at a time.
	mutex lock.Mutex

	packetsDesc *prometheus.Desc
	bytesDesc   *prometheus.Desc
	entriesDesc *prometheus.Desc
}

func newStatsCollector(logger *slog.Logger, maps CTMaps) *statsCollector {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc(
			prometheus.BuildFQName(metrics.Namespace, metrics.SubsystemDatapath, name), help, labels, nil)
	}
	return &statsCollector{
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
}

func (c *statsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.packetsDesc
	ch <- c.bytesDesc
	ch <- c.entriesDesc
}

func (c *statsCollector) Collect(ch chan<- prometheus.Metric) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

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
		if err := c.collectMap(ch, sm, family.String(), protocol.String()); err != nil {
			c.logger.Warn("Failed to collect CT stats metrics",
				logfields.Error, err,
				logfields.BPFMapName, sm.Name(),
			)
		}
	}
}

func (c *statsCollector) collectMap(ch chan<- prometheus.Metric, sm StatsMap, family, protocol string) error {
	var (
		total   CtStats
		entries uint64
	)
	err := sm.DumpWithCallback(func(_ bpf.MapKey, v bpf.MapValue) {
		total.add(v.(*CtStats))
		entries++
	})
	if err != nil {
		return fmt.Errorf("dump %s: %w", sm.Name(), err)
	}

	gauge := func(desc *prometheus.Desc, v uint64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, float64(v), labels...)
	}
	gauge(c.packetsDesc, total.RxPackets, family, protocol, metricsAlive, metricsIngress)
	gauge(c.packetsDesc, total.TxPackets, family, protocol, metricsAlive, metricsEgress)
	gauge(c.bytesDesc, total.RxBytes, family, protocol, metricsAlive, metricsIngress)
	gauge(c.bytesDesc, total.TxBytes, family, protocol, metricsAlive, metricsEgress)
	gauge(c.entriesDesc, entries, family, protocol, metricsAlive)
	return nil
}

// registerStatsCollector registers the collector of the alive CT stats, if the
// CT stats maps are in use.
func registerStatsCollector(logger *slog.Logger, cfg *option.DaemonConfig, registry *metrics.Registry, maps CTMaps) {
	if !cfg.BPFConntrackTelemetry {
		return
	}
	if err := registry.Register(newStatsCollector(logger, maps)); err != nil {
		logger.Error("Failed to register the CT stats collector, "+
			"cilium_datapath_conntrack_stats metrics will not be collected",
			logfields.Error, err,
		)
	}
}

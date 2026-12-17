// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"errors"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/metrics"
)

func TestDisabledStatsMaps(t *testing.T) {
	// The global and outer per-cluster maps, plus one inner map per cluster ID.
	perType := 2 + int(cmtypes.ClusterIDMax)
	ipv4 := []string{
		maps.CiliumGlobalCTStatsTCP4,
		maps.CiliumGlobalCTStatsAny4,
	}
	ipv6 := []string{
		maps.CiliumGlobalCTStatsTCP6,
		maps.CiliumGlobalCTStatsAny6,
	}

	tests := []struct {
		name                  string
		ipv4, ipv6, enabled   bool
		wantTypes             int
		contains, notContains []string
	}{
		{name: "in use", ipv4: true, ipv6: true, enabled: true, notContains: append(ipv4, ipv6...)},
		{name: "disabled", ipv4: true, ipv6: true, wantTypes: 4, contains: append(ipv4, ipv6...)},
		{name: "no ipv4", ipv6: true, enabled: true, wantTypes: 2, contains: ipv4, notContains: ipv6},
		{name: "no ipv6", ipv4: true, enabled: true, wantTypes: 2, contains: ipv6, notContains: ipv4},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DisabledStatsMaps(tt.ipv4, tt.ipv6, tt.enabled)
			require.Len(t, got, tt.wantTypes*perType)
			require.Subset(t, got, tt.contains)
			for _, name := range tt.notContains {
				require.NotContains(t, got, name)
			}
		})
	}
}

func TestRecordStatsGC(t *testing.T) {
	lm := metrics.NewLegacyMetrics()
	lm.ConntrackStatsGCPackets.SetEnabled(true)
	lm.ConntrackStatsGCBytes.SetEnabled(true)

	// Counters accumulate over multiple pruned entries, per direction.
	recordStatsGC("ipv4", "TCP", &CtStats{RxPackets: 1, RxBytes: 10, TxPackets: 2, TxBytes: 20})
	recordStatsGC("ipv4", "TCP", &CtStats{RxPackets: 3, RxBytes: 30, TxPackets: 4, TxBytes: 40})
	recordStatsGC("ipv6", "ANY", &CtStats{RxPackets: 5, RxBytes: 50, TxPackets: 6, TxBytes: 60})

	for _, tt := range []struct {
		family, protocol, direction string
		packets, bytes              float64
	}{
		{"ipv4", "TCP", metricsIngress, 4, 40},
		{"ipv4", "TCP", metricsEgress, 6, 60},
		{"ipv6", "ANY", metricsIngress, 5, 50},
		{"ipv6", "ANY", metricsEgress, 6, 60},
	} {
		lbls := []string{tt.family, tt.protocol, metricsDeleted, tt.direction}
		require.Equal(t, tt.packets, testutil.ToFloat64(lm.ConntrackStatsGCPackets.WithLabelValues(lbls...)))
		require.Equal(t, tt.bytes, testutil.ToFloat64(lm.ConntrackStatsGCBytes.WithLabelValues(lbls...)))
	}
}

type fakeStatsMap struct {
	values []*CtStats
	err    error
}

func (f *fakeStatsMap) Name() string { return "fake" }

func (f *fakeStatsMap) LookupInto(bpf.MapKey, bpf.MapValue) error { return nil }

func (f *fakeStatsMap) DumpWithCallback(cb bpf.DumpCallback) error {
	for _, v := range f.values {
		cb(nil, v)
	}
	return f.err
}

func TestStatsCollectorCollectMap(t *testing.T) {
	c := newStatsCollector(hivetest.Logger(t), nil, time.Hour)
	sm := &fakeStatsMap{values: []*CtStats{
		{RxPackets: 1, RxBytes: 10, TxPackets: 2, TxBytes: 20},
		{RxPackets: 3, RxBytes: 30, TxPackets: 4, TxBytes: 40},
	}}

	ch := make(chan prometheus.Metric, 16)
	ms, err := c.collectMap(sm, "ipv4", "TCP")
	require.NoError(t, err)
	for _, m := range ms {
		ch <- m
	}
	close(ch)

	// Values are keyed by the descriptor and the direction label, if any.
	type id struct {
		desc      *prometheus.Desc
		direction string
	}
	got := map[id]float64{}
	for m := range ch {
		var d dto.Metric
		require.NoError(t, m.Write(&d))
		var direction string
		for _, l := range d.Label {
			switch l.GetName() {
			case metrics.LabelDirection:
				direction = l.GetValue()
			case metrics.LabelStatus:
				require.Equal(t, metricsAlive, l.GetValue())
			}
		}
		got[id{m.Desc(), direction}] = d.Gauge.GetValue()
	}
	require.Equal(t, map[id]float64{
		{c.packetsDesc, metricsIngress}: 4,
		{c.packetsDesc, metricsEgress}:  6,
		{c.bytesDesc, metricsIngress}:   40,
		{c.bytesDesc, metricsEgress}:    60,
		{c.entriesDesc, ""}:             2,
	}, got)

	// A failed dump is reported and nothing is exposed.
	ms, err = c.collectMap(&fakeStatsMap{err: errors.New("boom")}, "ipv4", "TCP")
	require.Error(t, err)
	require.Empty(t, ms)
}

type countingCTMaps struct{ calls int }

func (c *countingCTMaps) ActiveMaps() []*Map {
	c.calls++
	return nil
}

func TestStatsCollectorCache(t *testing.T) {
	maps := &countingCTMaps{}
	c := newStatsCollector(hivetest.Logger(t), maps, time.Hour)

	// The maps are walked once per ttl, no matter how many scrapes.
	for range 3 {
		ch := make(chan prometheus.Metric, 16)
		c.Collect(ch)
	}
	require.Equal(t, 1, maps.calls)
}

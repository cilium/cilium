// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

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

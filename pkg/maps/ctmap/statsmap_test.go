// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"testing"

	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/maps"
)

func TestDisabledStatsMaps(t *testing.T) {
	// The global and outer per-cluster maps, plus one inner map per cluster ID.
	perType := 2 + int(cmtypes.ClusterIDMax)
	ipv4 := []string{
		maps.CiliumGlobalCTStatsTCP4,
		maps.CiliumGlobalCTStatsAny4,
		ClusterOuterStatsMapName(mapTypeIPv4TCPGlobal),
		ClusterInnerStatsMapName(mapTypeIPv4AnyGlobal, cmtypes.ClusterIDMax),
	}
	ipv6 := []string{
		maps.CiliumGlobalCTStatsTCP6,
		maps.CiliumGlobalCTStatsAny6,
		ClusterOuterStatsMapName(mapTypeIPv6TCPGlobal),
		ClusterInnerStatsMapName(mapTypeIPv6AnyGlobal, cmtypes.ClusterIDMax),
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

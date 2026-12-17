// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"context"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/hive"
	mapregistry "github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/option"
)

func TestConfigureStatsMaps(t *testing.T) {
	const tcpSize, anySize = 1 << 18, 1 << 17
	ctMaps := map[string]struct {
		stats string
		size  uint32
	}{
		maps.CiliumCT4Global:    {maps.CiliumGlobalCTStatsTCP4, tcpSize},
		maps.CiliumCT6Global:    {maps.CiliumGlobalCTStatsTCP6, tcpSize},
		maps.CiliumCTAny4Global: {maps.CiliumGlobalCTStatsAny4, anySize},
		maps.CiliumCTAny6Global: {maps.CiliumGlobalCTStatsAny6, anySize},
	}

	for name, enabled := range map[string]bool{"enabled": true, "disabled": false} {
		t.Run(name, func(t *testing.T) {
			var reg *mapregistry.MapRegistry
			h := hive.New(
				mapregistry.Cell,
				cell.Provide(func() *option.DaemonConfig {
					return &option.DaemonConfig{
						CTMapEntriesGlobalTCP: tcpSize,
						CTMapEntriesGlobalAny: anySize,
						BPFConntrackTelemetry: enabled,
					}
				}),
				cell.Invoke(configure),
				cell.Invoke(func(r *mapregistry.MapRegistry) { reg = r }),
			)
			log := hivetest.Logger(t)
			require.NoError(t, h.Start(log, t.Context()))
			t.Cleanup(func() { require.NoError(t, h.Stop(log, context.Background())) })

			for ct, want := range ctMaps {
				spec, err := reg.Get(ct)
				require.NoError(t, err)
				require.Equal(t, want.size, spec.MaxEntries, ct)

				if !enabled {
					_, err = reg.GetPatch(want.stats)
					require.ErrorIs(t, err, mapregistry.ErrMapNotFound, want.stats)
					continue
				}
				stats, err := reg.Get(want.stats)
				require.NoError(t, err)
				require.Equal(t, want.size, stats.MaxEntries, want.stats)
				require.Equal(t, spec.Flags, stats.Flags, want.stats)
			}
		})
	}
}

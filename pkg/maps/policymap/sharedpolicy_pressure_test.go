// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package policymap

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
)

type fakePressureGauge struct {
	value float64
}

func (g *fakePressureGauge) Set(value float64) { g.value = value }

// TestSharedPolicyMapPressure checks that the pressure metric of the shared policy map is the
// share of its maximum entries that the map holds: a rule set that endpoints share counts
// once, and the entries of an unused rule set count until they are deleted.
func TestSharedPolicyMapPressure(t *testing.T) {
	f, shared, _ := setupSharedPolicyFactory(t)
	gauge := &fakePressureGauge{}
	f.sharedMapPressure = gauge
	f.sharedMapMaxEntries = 10

	pressure := func() float64 {
		t.Helper()
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		entries := 0
		require.NoError(t, shared.DumpWithCallback(func(bpf.MapKey, bpf.MapValue) { entries++ }))
		require.Equal(t, float64(entries)/10, gauge.value, "the metric counts the entries in the map")
		return gauge.value
	}
	require.Zero(t, pressure())

	rules := append(createTestRules(100, 80), createTestRules(101, 80)...)
	require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(rules)))
	require.Equal(t, 0.2, pressure())

	// Endpoints with the same policy share its entries.
	require.NoError(t, f.SyncEndpointOverlay(2, entriesOf(rules)))
	require.Equal(t, 0.2, pressure())

	require.NoError(t, f.SyncEndpointOverlay(3, entriesOf(createTestRules(102, 80))))
	require.Equal(t, 0.3, pressure())

	// The entries of a rule set that could not be deleted are still in the map.
	shared.deleteErr = errors.New("delete failed")
	require.NoError(t, f.removeEndpointOverlay(3))
	require.Equal(t, 0.3, pressure())

	// The next update deletes them.
	shared.deleteErr = nil
	require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(rules)))
	require.Equal(t, 0.2, pressure())

	// The entries of a rule set are deleted when its last endpoint is locked down.
	require.NoError(t, f.LockdownEndpoint(1))
	require.Equal(t, 0.2, pressure())
	require.NoError(t, f.LockdownEndpoint(2))
	require.Zero(t, pressure())
}

// TestRegisterSharedPolicyPressure checks that the pressure metric of the shared policy map is
// set up only with a metrics registry, and that it is reported as the bpf_map_pressure metric
// of the shared policy map only when utilization exceeds the configured threshold.
func TestRegisterSharedPolicyPressure(t *testing.T) {
	reported := func(t *testing.T, reg *metrics.Registry) (float64, bool) {
		t.Helper()
		families, err := reg.Gather()
		require.NoError(t, err)
		for _, family := range families {
			if family.GetName() != "cilium_bpf_map_pressure" {
				continue
			}
			for _, m := range family.GetMetric() {
				for _, l := range m.GetLabel() {
					if l.GetName() == metrics.LabelMapName && l.GetValue() == SharedPolicyMapName {
						return m.GetGauge().GetValue(), true
					}
				}
			}
		}
		return 0, false
	}

	setEntries := func(t *testing.T, f *factory, n int) {
		t.Helper()
		if n == 0 {
			require.NoError(t, f.LockdownEndpoint(1))
			return
		}
		var rules []ruleWithEntry
		for i := range n {
			rules = append(rules, createTestRules(uint32(100+i), 80)...)
		}
		require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(rules)))
	}

	for _, tc := range []struct {
		name      string
		registry  bool
		threshold float64
		jobs      int
		atOrBelow int // entries out of 20 at or below threshold (not reported)
		above     int // entries out of 20 above threshold (reported)
	}{
		{
			name:      "default threshold",
			registry:  true,
			threshold: DefaultPolicyMapPressureMetricsThreshold,
			jobs:      1,
			atOrBelow: 2, // 0.10 == 0.1
			above:     3, // 0.15 > 0.1
		},
		{
			name:      "zero threshold",
			registry:  true,
			threshold: 0,
			jobs:      1,
			atOrBelow: 0, // 0.0 == 0
			above:     1, // 0.05 > 0
		},
		{
			name:      "custom threshold",
			registry:  true,
			threshold: 0.5,
			jobs:      1,
			atOrBelow: 10, // 0.50 == 0.5
			above:     11, // 0.55 > 0.5
		},
		{
			name:      "negative threshold falls back to default",
			registry:  true,
			threshold: -0.2,
			jobs:      1,
			atOrBelow: 2, // 0.10 == 0.1
			above:     3, // 0.15 > 0.1
		},
		{
			name:      "no metrics registry",
			registry:  false,
			threshold: DefaultPolicyMapPressureMetricsThreshold,
			jobs:      0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &factory{logger: hivetest.Logger(t)}
			g := &fakeJobGroup{}
			var reg *metrics.Registry
			if tc.registry {
				reg = metrics.NewRegistry(metrics.RegistryParams{Logger: hivetest.Logger(t)})
			}
			// Without a reconciliation interval, only the pressure metric adds a job.
			f.registerSharedPolicy(&cell.DefaultLifecycle{}, &registry.MapRegistry{}, g, 0, reg, tc.threshold)
			require.Len(t, g.jobs, tc.jobs)
			if !tc.registry {
				require.Nil(t, f.sharedMapPressure)
				require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
				return
			}

			// The maps are opened on start, use fake ones instead.
			f.sharedMap, f.overlayMap = newFakeBPFMap(), newFakeBPFMap()
			f.sharedMapMaxEntries = 20

			// At or below threshold: not reported.
			setEntries(t, f, tc.atOrBelow)
			require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
			_, ok := reported(t, reg)
			require.False(t, ok)

			// Above threshold: reported with exact utilization.
			setEntries(t, f, tc.above)
			require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
			value, ok := reported(t, reg)
			require.True(t, ok)
			require.InDelta(t, float64(tc.above)/20.0, value, 1e-9)

			// Dropping back to or below threshold unregisters the metric.
			setEntries(t, f, tc.atOrBelow)
			require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
			_, ok = reported(t, reg)
			require.False(t, ok)
		})
	}
}

// TestSharedPolicyPressureThresholdFromHive checks that createFactory applies an optional
// PressureMetricThreshold provided through hive, and defaults to
// DefaultPolicyMapPressureMetricsThreshold when none is provided.
func TestSharedPolicyPressureThresholdFromHive(t *testing.T) {
	for _, tc := range []struct {
		name      string
		provided  *PressureMetricThreshold
		atOrBelow int // out of 20
		above     int // out of 20
	}{
		{
			name:      "default when not provided",
			provided:  nil,
			atOrBelow: 2, // 0.10
			above:     3, // 0.15
		},
		{
			name:      "zero threshold provided",
			provided:  new(PressureMetricThreshold(0)),
			atOrBelow: 0, // 0.00
			above:     1, // 0.05
		},
		{
			name:      "custom threshold provided",
			provided:  new(PressureMetricThreshold(0.5)),
			atOrBelow: 10, // 0.50
			above:     11, // 0.55
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := metrics.NewRegistry(metrics.RegistryParams{Logger: hivetest.Logger(t)})
			var created Factory
			cells := []cell.Cell{
				cell.Provide(
					func() *registry.MapRegistry { return &registry.MapRegistry{} },
					func() *StatsMap { return nil },
					func() PolicyConfig { return DefaultPolicyConfig },
					func() *option.DaemonConfig { return &option.DaemonConfig{EnableSharedPolicy: true} },
					func() *metrics.Registry { return reg },
					createFactory,
				),
				cell.Invoke(func(f Factory) { created = f }),
			}
			if tc.provided != nil {
				v := tc.provided
				cells = append(cells, cell.Provide(func() *PressureMetricThreshold { return v }))
			}
			h := hive.New(cells...)
			require.NoError(t, h.Populate(hivetest.Logger(t)))

			f := created.(*factory)
			f.sharedMap, f.overlayMap = newFakeBPFMap(), newFakeBPFMap()
			f.sharedMapMaxEntries = 20

			setEntries := func(n int) {
				if n == 0 {
					require.NoError(t, f.LockdownEndpoint(1))
					return
				}
				var rules []ruleWithEntry
				for i := range n {
					rules = append(rules, createTestRules(uint32(200+i), 80)...)
				}
				require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(rules)))
			}
			hasMetric := func() bool {
				families, err := reg.Gather()
				require.NoError(t, err)
				for _, family := range families {
					if family.GetName() != "cilium_bpf_map_pressure" {
						continue
					}
					for _, m := range family.GetMetric() {
						for _, l := range m.GetLabel() {
							if l.GetName() == metrics.LabelMapName && l.GetValue() == SharedPolicyMapName {
								return true
							}
						}
					}
				}
				return false
			}

			setEntries(tc.atOrBelow)
			require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
			require.False(t, hasMetric())

			setEntries(tc.above)
			require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
			require.True(t, hasMetric())
		})
	}
}

// TestSharedPolicyMapPressureWarnings checks that warning logs are emitted only when the
// shared policy map pressure crosses the 90% warning threshold or reaches 100%, and re-arm
// once utilization drops back below the threshold.
func TestSharedPolicyMapPressureWarnings(t *testing.T) {
	f, _, _ := setupSharedPolicyFactory(t)
	var logs bytes.Buffer
	f.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.sharedMapPressure = &fakePressureGauge{}
	f.sharedMapMaxEntries = 20

	setEntries := func(n int) {
		t.Helper()
		var rules []ruleWithEntry
		for i := range n {
			rules = append(rules, createTestRules(uint32(100+i), 80)...)
		}
		require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(rules)))
	}
	tick := func() string {
		t.Helper()
		logs.Reset()
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		return logs.String()
	}

	// Below 90%: debug only, no warning.
	setEntries(17) // 0.85
	out := tick()
	require.Contains(t, out, "level=DEBUG")
	require.NotContains(t, out, "level=WARN")

	// Unchanged: nothing logged.
	require.Empty(t, tick())

	// Crossing 90%: logs warning once with map details.
	setEntries(18) // 0.90
	out = tick()
	require.Contains(t, out, "level=WARN")
	require.Contains(t, out, "Shared policy map nearing capacity")
	require.Contains(t, out, "bpfMapName="+SharedPolicyMapName)
	require.Contains(t, out, "entries=18")
	require.Contains(t, out, "maximum=20")
	require.Contains(t, out, "value=0.9")

	// Still between 90% and 100%: does not repeat warning.
	setEntries(19) // 0.95
	out = tick()
	require.Contains(t, out, "level=DEBUG")
	require.NotContains(t, out, "level=WARN")

	// Reaching 100%: logs full warning once.
	setEntries(20) // 1.0
	out = tick()
	require.Contains(t, out, "level=WARN")
	require.Contains(t, out, "Shared policy map is full")
	require.Contains(t, out, "entries=20")
	require.Contains(t, out, "value=1")

	// Staying at 100%: does not repeat warning.
	require.Empty(t, tick())

	// Dropping from 100% to 95%: does not re-warn "nearing capacity" on the way down.
	setEntries(19) // 0.95
	out = tick()
	require.Contains(t, out, "level=DEBUG")
	require.NotContains(t, out, "level=WARN")

	// Dropping below 90% re-arms the warning.
	setEntries(17) // 0.85
	out = tick()
	require.Contains(t, out, "level=DEBUG")
	require.NotContains(t, out, "level=WARN")

	setEntries(18) // 0.90
	out = tick()
	require.Contains(t, out, "level=WARN")
	require.Contains(t, out, "Shared policy map nearing capacity")

	// Jumping directly from below 90% to 100% logs only "is full".
	setEntries(10) // 0.50
	_ = tick()
	setEntries(20) // 1.0
	out = tick()
	require.Contains(t, out, "level=WARN")
	require.Contains(t, out, "Shared policy map is full")
	require.NotContains(t, out, "nearing capacity")
}

// TestSharedPolicyMapPressureOverflow checks that the shared policy map pressure metric reports
// values above 1.0 when policy syncs fail with ENOSPC, deduplicates identical overflowing rule
// sets, accounts for shared vs solo rule set replacement, keeps reporting overflow across
// LockdownEndpoint, clears once the endpoint fits or is removed, and logs the full-map warning.
func TestSharedPolicyMapPressureOverflow(t *testing.T) {
	makeRules := func(base uint32, n int) []ruleWithEntry {
		var rules []ruleWithEntry
		for i := range n {
			rules = append(rules, createTestRules(base+uint32(i), 80)...)
		}
		return rules
	}

	t.Run("new endpoints deduplicated and distinct", func(t *testing.T) {
		f, shared, _ := setupSharedPolicyFactory(t)
		var logs bytes.Buffer
		f.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		gauge := &fakePressureGauge{}
		f.sharedMapPressure = gauge
		shared.maxEntries = 10
		f.sharedMapMaxEntries = 10

		// 7 entries in map (0.7).
		require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(makeRules(100, 7))))
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 0.7, gauge.value, 1e-9)

		// New endpoint desires 6 entries -> ENOSPC; map rolls back to 7, pressure reports 13/10 = 1.3.
		logs.Reset()
		rulesB := makeRules(200, 6)
		require.ErrorIs(t, f.SyncEndpointOverlay(2, entriesOf(rulesB)), ErrSharedPolicyMapFull)
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 1.3, gauge.value, 1e-9)
		require.Contains(t, logs.String(), "Shared policy map is full")
		require.Contains(t, logs.String(), "entries=13")

		// Second endpoint desiring the identical overflowing policy is deduplicated -> stays 1.3.
		require.ErrorIs(t, f.SyncEndpointOverlay(3, entriesOf(rulesB)), ErrSharedPolicyMapFull)
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 1.3, gauge.value, 1e-9)

		// Third endpoint desiring a distinct 5-entry policy adds 5 -> 18/10 = 1.8.
		require.ErrorIs(t, f.SyncEndpointOverlay(4, entriesOf(makeRules(300, 5))), ErrSharedPolicyMapFull)
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 1.8, gauge.value, 1e-9)

		// Removing ep 4 drops back to 1.3.
		require.NoError(t, f.removeEndpointOverlay(4))
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 1.3, gauge.value, 1e-9)

		// Removing ep 1 frees room; before ep 2/3 retry, desired is 6/10 = 0.6.
		require.NoError(t, f.removeEndpointOverlay(1))
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 0.6, gauge.value, 1e-9)

		// Once ep 2 and ep 3 sync successfully, overflow state clears and actual is 0.6.
		require.NoError(t, f.SyncEndpointOverlay(2, entriesOf(rulesB)))
		require.NoError(t, f.SyncEndpointOverlay(3, entriesOf(rulesB)))
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 0.6, gauge.value, 1e-9)
	})

	t.Run("solo growth vs shared divergence vs batch update", func(t *testing.T) {
		f, shared, _ := setupSharedPolicyFactory(t)
		gauge := &fakePressureGauge{}
		f.sharedMapPressure = gauge
		shared.maxEntries = 10
		f.sharedMapMaxEntries = 10

		// Single endpoint grows from 9 to 12 entries -> steady desired is 12/10 = 1.2 (not 2.1).
		rules9 := makeRules(100, 9)
		rules12 := makeRules(100, 12)
		require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(rules9)))
		require.ErrorIs(t, f.SyncEndpointOverlay(1, entriesOf(rules12)), ErrSharedPolicyMapFull)
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 1.2, gauge.value, 1e-9)

		// Adding ep 2 on rules9: now ep 2 keeps rules9 while ep 1 wants rules12 -> 9+12 = 21/10 = 2.1.
		require.NoError(t, f.SyncEndpointOverlay(2, entriesOf(rules9)))
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 2.1, gauge.value, 1e-9)

		// When ep 2 also wants rules12, nobody wants rules9 anymore -> steady desired is 12/10 = 1.2.
		errs := f.SyncEndpointOverlays([]*EndpointOverlay{
			f.PrepareEndpointOverlay(1, entriesOf(rules12)),
			f.PrepareEndpointOverlay(2, entriesOf(rules12)),
		})
		require.ErrorIs(t, errs[0], ErrSharedPolicyMapFull)
		require.ErrorIs(t, errs[1], ErrSharedPolicyMapFull)
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 1.2, gauge.value, 1e-9)

		// Both recover via in-place batch update when policy shrinks to 8 entries -> 0.8.
		rules8 := makeRules(100, 8)
		errs = f.SyncEndpointOverlays([]*EndpointOverlay{
			f.PrepareEndpointOverlay(1, entriesOf(rules8)),
			f.PrepareEndpointOverlay(2, entriesOf(rules8)),
		})
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 0.8, gauge.value, 1e-9)
	})

	t.Run("disjoint replacement headroom overflow", func(t *testing.T) {
		f, shared, _ := setupSharedPolicyFactory(t)
		gauge := &fakePressureGauge{}
		f.sharedMapPressure = gauge
		shared.maxEntries = 10
		f.sharedMapMaxEntries = 10

		// ep 1 has 3 entries, ep 2 has 4 entries (7/10).
		require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(makeRules(100, 3))))
		require.NoError(t, f.SyncEndpointOverlay(2, entriesOf(makeRules(200, 4))))

		// ep 2 wants 5 disjoint entries: steady state is 8, but add-before-delete needs 12 -> ENOSPC.
		// Pressure reports peak 12/10 = 1.2 so operators see overflow (> 1.0).
		require.ErrorIs(t, f.SyncEndpointOverlay(2, entriesOf(makeRules(300, 5))), ErrSharedPolicyMapFull)
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 1.2, gauge.value, 1e-9)

		// Once ep 1 is removed, peak is 4+5=9 <= 10 and steady is 5 -> drops to 0.5.
		require.NoError(t, f.removeEndpointOverlay(1))
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 0.5, gauge.value, 1e-9)
	})

	t.Run("lockdown preserves overflow pressure until recovery or removal", func(t *testing.T) {
		f, shared, _ := setupSharedPolicyFactory(t)
		gauge := &fakePressureGauge{}
		f.sharedMapPressure = gauge
		shared.maxEntries = 10
		f.sharedMapMaxEntries = 10

		// ep 1 has 5 entries, then fails to grow to 15 and is locked down.
		require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(makeRules(100, 5))))
		require.ErrorIs(t, f.SyncEndpointOverlay(1, entriesOf(makeRules(100, 15))), ErrSharedPolicyMapFull)
		require.NoError(t, f.LockdownEndpoint(1))

		// Old 5 entries were released, but pressure still reports 15/10 = 1.5 during lockdown.
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 1.5, gauge.value, 1e-9)

		// Policy shrinks to 12 (still ENOSPC) -> pressure updates to 1.2.
		require.ErrorIs(t, f.SyncEndpointOverlay(1, entriesOf(makeRules(100, 12))), ErrSharedPolicyMapFull)
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.InDelta(t, 1.2, gauge.value, 1e-9)

		// Removing the locked-down endpoint clears its overflow state -> 0.0.
		require.NoError(t, f.removeEndpointOverlay(1))
		require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
		require.Zero(t, gauge.value)
	})
}

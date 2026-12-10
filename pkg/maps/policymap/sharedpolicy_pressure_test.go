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
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/metrics"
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
// of the shared policy map.
func TestRegisterSharedPolicyPressure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		registry bool
		jobs     int
	}{
		{name: "enabled", registry: true, jobs: 1},
		{name: "no metrics registry", registry: false, jobs: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &factory{logger: hivetest.Logger(t)}
			g := &fakeJobGroup{}
			var reg *metrics.Registry
			if tc.registry {
				reg = metrics.NewRegistry(metrics.RegistryParams{Logger: hivetest.Logger(t)})
			}
			// Without a reconciliation interval, only the pressure metric adds a job.
			f.registerSharedPolicy(&cell.DefaultLifecycle{}, &registry.MapRegistry{}, g, 0, reg)
			require.Len(t, g.jobs, tc.jobs)
			if !tc.registry {
				require.Nil(t, f.sharedMapPressure)
				require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
				return
			}

			// The maps are opened on start, use fake ones instead.
			f.sharedMap, f.overlayMap = newFakeBPFMap(), newFakeBPFMap()
			f.sharedMapMaxEntries = 4
			require.NoError(t, f.SyncEndpointOverlay(1, entriesOf(createTestRules(100, 80))))
			require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))

			reported := func() (float64, bool) {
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
			value, ok := reported()
			require.True(t, ok)
			require.Equal(t, 0.25, value)

			// An empty shared policy map is not reported.
			require.NoError(t, f.LockdownEndpoint(1))
			require.NoError(t, f.updateSharedPolicyMapPressure(context.Background()))
			_, ok = reported()
			require.False(t, ok)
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

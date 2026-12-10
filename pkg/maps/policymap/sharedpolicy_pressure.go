// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package policymap

import (
	"context"

	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

const (
	// sharedPolicyMapPressureInterval is how often the pressure metric of the shared policy map
	// is updated. Like the pressure metric of the per-endpoint policy maps, it is updated more
	// often than the default Prometheus scrape interval of 15s.
	sharedPolicyMapPressureInterval = 10 * time.Second

	// sharedPolicyMapPressureWarnThreshold is the utilization ratio at which the agent logs a
	// warning that the shared policy map is nearing capacity, matching the per-endpoint policy
	// map pressure warning threshold.
	sharedPolicyMapPressureWarnThreshold = 0.9
)

// metricsGauge is the gauge of the pressure metric of the shared policy map.
type metricsGauge interface {
	Set(value float64)
}

// entryCount returns the number of entries that the rule sets have in the shared policy map,
// including the entries of unused rule sets that could not be deleted yet.
func (a *RuleSetAllocator) entryCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	n := 0
	for _, entry := range a.byID {
		n += len(entry.rules)
	}
	return n
}

// updateSharedPolicyMapPressure sets the pressure metric of the shared policy map to the
// share of its maximum entries that are in use, and logs a warning when utilization crosses
// the capacity warning threshold or reaches full capacity. Endpoints that use the shared
// policy map have no per-endpoint policy map, so they don't report the per-endpoint pressure
// metric.
func (f *factory) updateSharedPolicyMapPressure(context.Context) error {
	if f.sharedMapPressure == nil || f.allocator == nil || f.sharedMapMaxEntries == 0 {
		return nil
	}
	entries := f.allocator.entryCount()
	val := float64(entries) / float64(f.sharedMapMaxEntries)
	f.sharedMapPressure.Set(val)

	prev := f.sharedMapPressurePrev
	f.sharedMapPressurePrev = val
	if f.logger == nil {
		return nil
	}
	if prev < 1.0 && val >= 1.0 {
		f.logger.Warn("Shared policy map is full",
			logfields.BPFMapName, SharedPolicyMapName,
			logfields.Entries, entries,
			logfields.Maximum, f.sharedMapMaxEntries,
			logfields.Value, val,
		)
	} else if prev < sharedPolicyMapPressureWarnThreshold && val >= sharedPolicyMapPressureWarnThreshold {
		f.logger.Warn("Shared policy map nearing capacity",
			logfields.BPFMapName, SharedPolicyMapName,
			logfields.Entries, entries,
			logfields.Maximum, f.sharedMapMaxEntries,
			logfields.Value, val,
		)
	} else if prev != val {
		f.logger.Debug("Shared policy map pressure set",
			logfields.BPFMapName, SharedPolicyMapName,
			logfields.Entries, entries,
			logfields.Maximum, f.sharedMapMaxEntries,
			logfields.Value, val,
		)
	}
	return nil
}

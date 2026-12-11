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

// entryCount returns the required number of entries for the shared policy map: the entries
// currently stored in the map (including unused rule sets pending deletion), accounting for
// deduplicated desired entries of endpoints whose latest sync failed because the map was full.
// When overflowing, this can exceed maxEntries so the pressure metric reports values > 1.0.
func (a *RuleSetAllocator) entryCount(maxEntries uint32) int {
	a.mu.Lock()
	defer a.mu.Unlock()

	actual := 0
	for _, entry := range a.byID {
		actual += len(entry.rules)
	}
	if len(a.overflowByEP) == 0 {
		return actual
	}

	overflowRefs := make(map[uint32]int, len(a.overflowByEP))
	overflowHashes := make(map[ruleSetKey]int, len(a.overflowByEP))
	for epID, ov := range a.overflowByEP {
		if id, ok := a.epToRuleSetID[epID]; ok {
			overflowRefs[id]++
		}
		if _, exists := a.rulesets[ov.hash]; !exists {
			overflowHashes[ov.hash] = ov.count
		}
	}

	overflowTotal := 0
	for _, count := range overflowHashes {
		overflowTotal += count
	}

	steady := actual + overflowTotal
	for id, entry := range a.byID {
		if entry.refcount > 0 && overflowRefs[id] == entry.refcount {
			steady -= len(entry.rules)
		}
	}

	if maxEntries > 0 {
		// If steady-state desired entries already exceed maxEntries, report steady-state
		// (e.g. a single endpoint growing from 9 to 12 in a 10-entry map reports 12, not 21).
		if steady > int(maxEntries) {
			return steady
		}
		// If steady-state fits, check whether the peak during add-before-delete replacement
		// exceeds maxEntries so the metric still reports > 1.0 while the update cannot fit.
		if peak := actual + overflowTotal; peak > int(maxEntries) {
			return peak
		}
	}
	return max(actual, steady)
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
	entries := f.allocator.entryCount(f.sharedMapMaxEntries)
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

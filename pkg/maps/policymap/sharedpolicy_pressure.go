// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package policymap

import (
	"context"

	"github.com/cilium/cilium/pkg/time"
)

// sharedPolicyMapPressureInterval is how often the pressure metric of the shared policy map
// is updated. Like the pressure metric of the per-endpoint policy maps, it is updated more
// often than the default Prometheus scrape interval of 15s.
const sharedPolicyMapPressureInterval = 10 * time.Second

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
// share of its maximum entries that are in use. Endpoints that use the shared policy map
// have no per-endpoint policy map, so they don't report the per-endpoint pressure metric.
func (f *factory) updateSharedPolicyMapPressure(context.Context) error {
	if f.sharedMapPressure == nil || f.allocator == nil || f.sharedMapMaxEntries == 0 {
		return nil
	}
	f.sharedMapPressure.Set(float64(f.allocator.entryCount()) / float64(f.sharedMapMaxEntries))
	return nil
}

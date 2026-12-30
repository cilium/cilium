// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoints

import (
	"iter"

	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/loadbalancer"
)

type EndpointsNamespacedName = string

// Cache stores the latest non-empty EndpointSlices seen by a reflector.
type Cache struct {
	byName map[EndpointsNamespacedName]Endpoints
	// Index slice names so Orphans only visits slices of the affected service.
	byService map[loadbalancer.ServiceName]sets.Set[EndpointsNamespacedName]
}

func (cache *Cache) IsEmpty() bool {
	return len(cache.byName) == 0
}

func (cache *Cache) Clear() {
	clear(cache.byName)
	clear(cache.byService)
}

func (ep Endpoints) backendAddrs() iter.Seq[loadbalancer.L3n4Addr] {
	return func(yield func(loadbalancer.L3n4Addr) bool) {
		for addr, be := range ep.Backends {
			for port := range be.Ports {
				if !yield(loadbalancer.NewL3n4Addr(port.Protocol, addr, port.Port, loadbalancer.ScopeExternal)) {
					return
				}
			}
		}
	}
}

// All returns the service name and backend addresses of each cached slice.
func (cache *Cache) All() iter.Seq2[loadbalancer.ServiceName, iter.Seq[loadbalancer.L3n4Addr]] {
	return func(yield func(loadbalancer.ServiceName, iter.Seq[loadbalancer.L3n4Addr]) bool) {
		for _, ep := range cache.byName {
			if !yield(ep.ServiceName, ep.backendAddrs()) {
				return
			}
		}
	}
}

func (cache *Cache) Update(ep Endpoints) {
	old, found := cache.byName[ep.Name]
	if found && (len(ep.Backends) == 0 || old.ServiceName != ep.ServiceName) {
		names := cache.byService[old.ServiceName]
		names.Delete(ep.Name)
		if len(names) == 0 {
			delete(cache.byService, old.ServiceName)
		}
	}
	if len(ep.Backends) == 0 {
		delete(cache.byName, ep.Name)
		return
	}

	if cache.byName == nil {
		cache.byName = make(map[EndpointsNamespacedName]Endpoints)
		cache.byService = make(map[loadbalancer.ServiceName]sets.Set[EndpointsNamespacedName])
	}
	if !found || old.ServiceName != ep.ServiceName {
		names := cache.byService[ep.ServiceName]
		if names == nil {
			names = sets.New[EndpointsNamespacedName]()
			cache.byService[ep.ServiceName] = names
		}
		names.Insert(ep.Name)
	}
	cache.byName[ep.Name] = ep
}

func (cache *Cache) UpdateMany(endpoints iter.Seq[Endpoints]) {
	for ep := range endpoints {
		cache.Update(ep)
	}
}

// Keep the state captured by the input iterator in a single allocation.
type orphanCheck struct {
	first   Endpoints
	cached  sets.Set[EndpointsNamespacedName]
	changed sets.Set[EndpointsNamespacedName]
	present sets.Set[loadbalancer.L3n4Addr]
}

func (c *orphanCheck) add(ep Endpoints) {
	if c.changed == nil {
		c.changed = sets.New[EndpointsNamespacedName]()
		c.present = sets.New[loadbalancer.L3n4Addr]()
	}
	c.changed.Insert(ep.Name)
	for addr := range ep.backendAddrs() {
		c.present.Insert(addr)
	}
}

// Orphans returns the backend addresses a service stops referencing.
// All slices in newEndpoints must belong to the same service.
//
// If a slice moves, callers must process its removal from the old service
// before caching it for the new one to avoid stale backend mappings.
func (cache *Cache) Orphans(newEndpoints iter.Seq[Endpoints]) iter.Seq[loadbalancer.L3n4Addr] {
	return func(yield func(loadbalancer.L3n4Addr) bool) {
		// Keep the first slice separate to avoid allocating temporary sets
		// on two fast paths:
		//   - The service has no cached slices.
		//   - The service has one cached slice and the batch contains one slice.
		var check orphanCheck
		newEndpoints(func(ep Endpoints) bool {
			if check.cached == nil {
				check.cached = cache.byService[ep.ServiceName]
				check.first = ep
				return len(check.cached) > 0
			}
			check.add(ep)
			return true
		})
		if len(check.cached) == 0 {
			return
		}

		// check.changed stays nil for a single-slice batch.
		// If the names differ, the sole cached slice is unchanged.
		if check.changed == nil && len(check.cached) == 1 {
			if check.cached.Has(check.first.Name) {
				yieldRemovedBackends(cache.byName[check.first.Name], check.first, yield)
			}
			return
		}
		check.add(check.first)

		// Unchanged slices may still reference backends removed elsewhere.
		for name := range check.cached {
			if check.changed.Has(name) {
				continue
			}
			for addr := range cache.byName[name].backendAddrs() {
				check.present.Insert(addr)
			}
		}

		for name := range check.changed {
			old, found := cache.byName[name]
			// A reassigned slice is new to this service.
			if !found || old.ServiceName != check.first.ServiceName {
				continue
			}
			for addr := range old.backendAddrs() {
				if check.present.Has(addr) {
					continue
				}
				check.present.Insert(addr)
				if !yield(addr) {
					return
				}
			}
		}
	}
}

// yieldRemovedBackends yields the backend addresses orphaned when current replaces old.
func yieldRemovedBackends(old, current Endpoints, yield func(loadbalancer.L3n4Addr) bool) {
	for addr, be := range old.Backends {
		next := current.Backends[addr]
		for port := range be.Ports {
			if next != nil {
				if _, found := next.Ports[port]; found {
					continue
				}
			}
			if !yield(loadbalancer.NewL3n4Addr(port.Protocol, addr, port.Port, loadbalancer.ScopeExternal)) {
				return
			}
		}
	}
}

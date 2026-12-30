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

// Orphans returns backend addresses no longer referenced after applying a batch
// of changes. All slices in newEndpoints must belong to the same service.
func (cache *Cache) Orphans(newEndpoints iter.Seq[Endpoints]) iter.Seq[loadbalancer.L3n4Addr] {
	return func(yield func(loadbalancer.L3n4Addr) bool) {
		var svc loadbalancer.ServiceName
		changed := sets.New[EndpointsNamespacedName]()
		present := sets.New[loadbalancer.L3n4Addr]()
		for ep := range newEndpoints {
			svc = ep.ServiceName
			changed.Insert(ep.Name)
			for addr := range ep.backendAddrs() {
				present.Insert(addr)
			}
		}

		// Unchanged slices are absent from the batch but may still share a backend.
		for name := range cache.byService[svc] {
			if changed.Has(name) {
				continue
			}
			for addr := range cache.byName[name].backendAddrs() {
				present.Insert(addr)
			}
		}

		// Only changed slices can lose backends. Report each address at most once.
		for name := range changed {
			old, found := cache.byName[name]
			if !found || old.ServiceName != svc {
				continue
			}
			for addr := range old.backendAddrs() {
				if present.Has(addr) {
					continue
				}
				present.Insert(addr)
				if !yield(addr) {
					return
				}
			}
		}
	}
}

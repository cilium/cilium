// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoints

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/k8s"
	"github.com/cilium/cilium/pkg/loadbalancer"
)

func TestCacheOrphans(t *testing.T) {
	svc := loadbalancer.NewServiceName("default", "echo")
	ip := cmtypes.MustParseAddrCluster("10.0.0.1")
	tcp80 := loadbalancer.NewL4Addr(loadbalancer.TCP, 80)
	tcp443 := loadbalancer.NewL4Addr(loadbalancer.TCP, 443)
	udp80 := loadbalancer.NewL4Addr(loadbalancer.UDP, 80)

	newSlice := func(name string, ports ...loadbalancer.L4Addr) Endpoints {
		ep := Endpoints{Name: "default/" + name, ServiceName: svc}
		if len(ports) > 0 {
			be := &k8s.Backend{Ports: make(map[loadbalancer.L4Addr][]string)}
			for _, port := range ports {
				be.Ports[port] = nil
			}
			ep.Backends = map[cmtypes.AddrCluster]*k8s.Backend{ip: be}
		}
		return ep
	}
	addr := func(port loadbalancer.L4Addr) loadbalancer.L3n4Addr {
		return loadbalancer.NewL3n4Addr(port.Protocol, ip, port.Port, loadbalancer.ScopeExternal)
	}
	applyBatch := func(cache *Cache, batch ...Endpoints) []loadbalancer.L3n4Addr {
		orphans := slices.Collect(cache.Orphans(slices.Values(batch)))
		cache.UpdateMany(slices.Values(batch))
		return orphans
	}

	t.Run("single slice releases only removed ports", func(t *testing.T) {
		cache := Cache{}
		require.Empty(t, applyBatch(&cache, newSlice("a", tcp80, udp80)))
		got := applyBatch(&cache, newSlice("a", tcp80, tcp443))
		require.Equal(t, []loadbalancer.L3n4Addr{addr(udp80)}, got)
	})

	t.Run("only cached slice moves a backend to a new slice in the same batch", func(t *testing.T) {
		cache := Cache{}
		cache.Update(newSlice("a", tcp80, tcp443))

		got := applyBatch(&cache, newSlice("a"), newSlice("b", tcp80))
		require.Equal(t, []loadbalancer.L3n4Addr{addr(tcp443)}, got)
	})

	t.Run("only the last slice releases a shared backend", func(t *testing.T) {
		cache := Cache{}
		cache.Update(newSlice("a", tcp80))
		cache.Update(newSlice("b", tcp80))

		// Slice b does not change, so it is absent from the first batch.
		require.Empty(t, applyBatch(&cache, newSlice("a")))
		require.Equal(t, []loadbalancer.L3n4Addr{addr(tcp80)}, applyBatch(&cache, newSlice("b")))
	})

	t.Run("sharing is specific to the port and protocol", func(t *testing.T) {
		cache := Cache{}
		cache.Update(newSlice("a", tcp80, tcp443, udp80))
		cache.Update(newSlice("b", tcp80))

		got := applyBatch(&cache, newSlice("a", loadbalancer.NewL4Addr(loadbalancer.TCP, 8080)))
		require.ElementsMatch(t, []loadbalancer.L3n4Addr{addr(tcp443), addr(udp80)}, got)
	})

	t.Run("one batch moves a backend and removes another from both slices", func(t *testing.T) {
		cache := Cache{}
		cache.Update(newSlice("a", tcp80, tcp443))
		cache.Update(newSlice("b", tcp443))

		got := applyBatch(&cache, newSlice("a"), newSlice("b", tcp80))
		require.Equal(t, []loadbalancer.L3n4Addr{addr(tcp443)}, got)
	})

	t.Run("another service cannot retain a backend", func(t *testing.T) {
		cache := Cache{}
		cache.Update(newSlice("a", tcp80))
		other := newSlice("b", tcp80)
		other.ServiceName = loadbalancer.NewServiceName("default", "other")
		cache.Update(other)

		got := applyBatch(&cache, newSlice("a"))
		require.Equal(t, []loadbalancer.L3n4Addr{addr(tcp80)}, got)
	})

	t.Run("reassigned slice belongs to its new service", func(t *testing.T) {
		cache := Cache{}
		cache.Update(newSlice("a", tcp443))
		cache.Update(newSlice("b", tcp80))

		moved := newSlice("b", tcp443)
		moved.ServiceName = loadbalancer.NewServiceName("default", "other")
		require.Empty(t, applyBatch(&cache, moved))
		require.Equal(t, []loadbalancer.L3n4Addr{addr(tcp443)}, applyBatch(&cache, newSlice("a")))
	})
}

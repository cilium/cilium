// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package namemanager

import (
	"fmt"
	"log/slog"
	"net/netip"
	"testing"

	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/fqdn"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/option"
	testipcache "github.com/cilium/cilium/pkg/testutils/ipcache"
	"github.com/cilium/cilium/pkg/time"
)

// BenchmarkDNSCacheRestoreFanout measures candidate removal with different
// numbers of names per IP. The endpoint caches share mappings but have different TTLs.
// Live zombie accumulation and endpoint cache setup are outside timing.
func BenchmarkDNSCacheRestoreFanout(b *testing.B) {
	const nameCount = 320_000

	for _, ipCount := range []int{1, 64, 20_000, nameCount} {
		for _, source := range []string{"zombies", "endpoint"} {
			b.Run(fmt.Sprintf("names=%d/ips=%d/source=%s", nameCount, ipCount, source), func(b *testing.B) {
				first, second := fqdn.NewDNSCache(0), fqdn.NewDNSCache(0)
				n := manager{cache: newNameCache(), updatedCaches: sets.New(first, second)}
				names := sets.New[string]()
				alive := newNameIPSet()
				now := time.Now()
				for i := range nameCount {
					name := fmt.Sprintf("name-%06d.example.test.", i)
					names.Insert(name)
					ipIndex := i % ipCount
					ip := netip.AddrFrom4([4]byte{10, byte(ipIndex >> 16), byte(ipIndex >> 8), byte(ipIndex)})
					if source == "zombies" {
						alive.add(name, ip)
					} else {
						first.Update(now, name, []netip.Addr{ip}, 3600)
						second.Update(now, name, []netip.Addr{ip}, 7200)
					}
					n.cache.add(name, ip)
				}

				var removed map[string]set.Set[netip.Addr]
				b.ReportAllocs()
				for b.Loop() {
					n.Lock()
					removed = n.removeStaleIPs(names, &alive)
					n.Unlock()
				}
				if len(removed) != 0 || len(n.cache.entries.byName) != nameCount {
					b.Fatal("restoration removed live mappings")
				}
				ips := sets.New[netip.Addr]()
				for _, addresses := range n.cache.entries.byName {
					if addresses.Len() != 1 {
						b.Fatal("restoration changed the number of IPs for a name")
					}
					for ip := range addresses.Members() {
						ips.Insert(ip)
					}
				}
				if len(ips) != ipCount {
					b.Fatal("restoration changed the number of IPs")
				}
			})
		}
	}
}

// BenchmarkDNSCacheGCFanout measures GC with mappings held exclusively in
// endpoint caches, zombies, or a 20% endpoint / 80% zombie mix. Each name starts
// in one source, evenly distributed over 2 or 100 endpoints. Steady state measures
// one doGC pass; expire-all measures two, including the transition through zombies.
// Setup, simulated conntrack GC and validation are outside timing. IPCache is
// mocked, logging output is disabled, and persistence triggers are not installed.
func BenchmarkDNSCacheGCFanout(b *testing.B) {
	const nameCount = 320_000

	for _, endpointCount := range []int{2, 100} {
		b.Run(fmt.Sprintf("endpoints=%d", endpointCount), func(b *testing.B) {
			for _, ipCount := range []int{1, 64, 20_000, nameCount} {
				for _, source := range []struct {
					name            string
					endpointPercent int
				}{
					{"zombies", 0},
					{"endpoint", 100},
					{"endpoint20-zombies80", 20},
				} {
					for _, mode := range []string{"steady", "expire-all"} {
						b.Run(fmt.Sprintf("names=%d/ips=%d/source=%s/mode=%s", nameCount, ipCount, source.name, mode), func(b *testing.B) {
							benchmarkDNSCacheGC(b, nameCount, ipCount, endpointCount, source.endpointPercent, mode == "expire-all")
						})
					}
				}
			}
		})
	}
}

func benchmarkDNSCacheGC(b *testing.B, nameCount, ipCount, endpointCount, endpointPercent int, expireAll bool) {
	logger := slog.New(slog.DiscardHandler)
	names := make([]string, nameCount)
	ips := make([]netip.Addr, ipCount)
	for i := range names {
		names[i] = fmt.Sprintf("name-%06d.example.test.", i)
	}
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	endpointNames := nameCount * endpointPercent / 100
	setup := func() (*manager, []*endpoint.Endpoint, *gcBenchmarkIPCache) {
		endpoints := make([]*endpoint.Endpoint, endpointCount)
		for i := range endpoints {
			endpoints[i] = &endpoint.Endpoint{
				ID:         uint16(i + 1),
				DNSHistory: fqdn.NewDNSCache(0),
				DNSZombies: fqdn.NewDNSZombieMappings(logger, ipCount, 0),
			}
		}
		ipc := &gcBenchmarkIPCache{}
		n := New(ManagerParams{
			Logger:  logger,
			EPMgr:   &mgrMock{eps: sets.New(endpoints...)},
			IPCache: ipc,
		})
		now := time.Now()
		lookupTime, ttl := now, 86400
		if expireAll {
			lookupTime, ttl = now.Add(-time.Minute), 1
		}
		for i, name := range names {
			ip := ips[i%ipCount]
			ep := endpoints[i%len(endpoints)]
			if i < endpointNames {
				ep.DNSHistory.Update(lookupTime, name, []netip.Addr{ip}, ttl)
			} else {
				ep.DNSZombies.Upsert(now.Add(-time.Hour), ip, name)
				if !expireAll {
					ep.DNSZombies.MarkAlive(now, ip)
				}
			}
			n.cache.add(name, ip)
		}
		if !expireAll {
			for _, ep := range endpoints {
				ep.DNSZombies.SetCTGCTime(now, now)
				ep.DNSZombies.SetCTGCTime(now, now)
			}
		}
		return n, endpoints, ipc
	}

	var n *manager
	var endpoints []*endpoint.Endpoint
	var ipc *gcBenchmarkIPCache
	if !expireAll {
		n, endpoints, ipc = setup()
	}
	b.ReportAllocs()
	for b.Loop() {
		if expireAll {
			b.StopTimer()
			n, endpoints, ipc = setup()
			b.StartTimer()
		}
		if err := n.doGC(b.Context()); err != nil {
			b.Fatal(err)
		}
		if expireAll {
			b.StopTimer()
			if len(n.cache.entries.byName) != nameCount || ipc.removed != 0 {
				b.Fatal("GC removed mappings before conntrack GC")
			}
			for _, ep := range endpoints {
				if count, _ := ep.DNSHistory.Count(); count != 0 {
					b.Fatal("GC did not expire endpoint mappings")
				}
				// Allow the grace period and two conntrack GC runs to pass
				// without marking any connections alive.
				ctTime := time.Now().Add(option.Config.ToFQDNsIdleConnectionGracePeriod + time.Second)
				ep.DNSZombies.SetCTGCTime(ctTime, ctTime)
				ep.DNSZombies.SetCTGCTime(ctTime, ctTime)
			}
			b.StartTimer()
			if err := n.doGC(b.Context()); err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			if len(n.cache.entries.byName) != 0 || ipc.removed != nameCount {
				b.Fatal("GC did not remove all mappings and metadata")
			}
			for _, ep := range endpoints {
				alive, dead := ep.DNSZombies.GC()
				if len(alive) != 0 || len(dead) != 0 {
					b.Fatal("GC did not remove all zombies")
				}
			}
			b.StartTimer()
		}
	}
	if expireAll {
		return
	}
	if len(n.cache.entries.byName) != nameCount || ipc.removed != 0 {
		b.Fatal("GC removed live mappings or metadata")
	}
	for i, name := range names {
		addresses := n.cache.entries.byName[name]
		if addresses.Len() != 1 || !addresses.Has(ips[i%ipCount]) {
			b.Fatal("GC changed a live mapping")
		}
	}
	var cachedNames, zombieNames int
	for _, ep := range endpoints {
		count, _ := ep.DNSHistory.Count()
		cachedNames += int(count)
		alive, dead := ep.DNSZombies.GC()
		if len(dead) != 0 {
			b.Fatal("GC expired live zombies")
		}
		for _, zombie := range alive {
			zombieNames += len(zombie.Names)
		}
	}
	if cachedNames != endpointNames || zombieNames != nameCount-endpointNames {
		b.Fatal("GC changed the endpoint/zombie split")
	}
}

type gcBenchmarkIPCache struct {
	testipcache.MockIPCache
	removed int
}

func (ipc *gcBenchmarkIPCache) RemoveMetadataBatch(updates ...ipcache.MU) uint64 {
	ipc.removed += len(updates)
	return 0
}

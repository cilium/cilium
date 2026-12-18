// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package namemanager

import (
	"fmt"
	"net/netip"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/fqdn"
	"github.com/cilium/cilium/pkg/time"
)

// TestNameCacheHeap compares retained heap for DNSCache and nameCache,
// including name strings, with one lookup and one IP per name.
// DNSCache has cleanup tracking enabled here; the historical global cache
// disabled it, so this overestimates that cache's retained heap.
// HeapAlloc is process-wide, so run this test alone with -run TestNameCacheHeap -v.
func TestNameCacheHeap(t *testing.T) {
	if testing.Short() {
		t.Skip("populates large caches to measure retained heap")
	}
	const nameCount = 320_000
	for _, ipCount := range []int{1, 64, 20_000, nameCount} {
		measure := func(legacy bool) int64 {
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)

			var old *fqdn.DNSCache
			var current nameCache
			if legacy {
				old = fqdn.NewDNSCache(0)
			} else {
				current = newNameCache()
			}
			now := time.Now()
			for i := range nameCount {
				name := fmt.Sprintf("name-%06d.example.test.", i)
				index := i % ipCount
				ip := netip.AddrFrom4([4]byte{10, byte(index >> 16), byte(index >> 8), byte(index)})
				if legacy {
					old.Update(now, name, []netip.Addr{ip}, 86400)
				} else {
					current.add(name, ip)
				}
			}

			runtime.GC()
			runtime.ReadMemStats(&after)
			runtime.KeepAlive(old)
			runtime.KeepAlive(current)
			if legacy {
				names, _ := old.Count()
				require.EqualValues(t, nameCount, names)
			} else {
				require.Len(t, current.entries.byName, nameCount)
			}
			return int64(after.HeapAlloc) - int64(before.HeapAlloc)
		}
		old, current := measure(true), measure(false)
		t.Logf("names=%6d ips=%6d: DNSCache (cleanup enabled)=%7.2f MiB, current nameCache=%7.2f MiB (%5.1f%% less)",
			nameCount, ipCount, float64(old)/(1<<20), float64(current)/(1<<20), 100*(1-float64(current)/float64(old)))
	}
}

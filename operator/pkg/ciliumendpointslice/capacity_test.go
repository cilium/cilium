// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func fillMapping(m *CESToCEPMapping, ces CESName, ns string, count int) {
	for i := range count {
		m.insertCEP(NewCEPName(string(ces)+"-"+strconv.Itoa(i), ns), ces)
	}
}

func TestCESCapacityIndex(t *testing.T) {
	const maxCEPs = 4

	t.Run("empty CES is available and full CES is not", func(t *testing.T) {
		m := newCESToCEPMapping(maxCEPs)
		require.Empty(t, m.largestAvailableCES("ns"))
		m.insertCES("a", "ns")
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		fillMapping(m, "a", "ns", 1)
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		m.insertCEP(NewCEPName("x", "ns"), "a")
		m.insertCEP(NewCEPName("y", "ns"), "a")
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		m.insertCEP(NewCEPName("z", "ns"), "a")
		require.Empty(t, m.largestAvailableCES("ns"))
		m.deleteCEP(NewCEPName("z", "ns"))
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		m.deleteCES("a")
		require.Empty(t, m.largestAvailableCES("ns"))
	})

	t.Run("fullest available CES wins and breaks ties by smallest name", func(t *testing.T) {
		m := newCESToCEPMapping(maxCEPs)
		m.insertCES("c", "ns")
		m.insertCES("b", "ns")
		m.insertCES("a", "ns")
		// All three empty: smallest name wins.
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		fillMapping(m, "a", "ns", 1)
		fillMapping(m, "b", "ns", 3)
		fillMapping(m, "c", "ns", maxCEPs)
		require.Equal(t, CESName("b"), m.largestAvailableCES("ns"))
		m.deleteCEP(NewCEPName("c-0", "ns"))
		// b and c both have 3 CEPs: b < c.
		require.Equal(t, CESName("b"), m.largestAvailableCES("ns"))
		m.deleteCEP(NewCEPName("b-0", "ns"))
		m.deleteCEP(NewCEPName("b-1", "ns"))
		require.Equal(t, CESName("c"), m.largestAvailableCES("ns"))
	})

	t.Run("namespaces are independent", func(t *testing.T) {
		m := newCESToCEPMapping(maxCEPs)
		m.insertCES("a", "ns1")
		m.insertCES("b", "ns2")
		fillMapping(m, "a", "ns1", 3)
		fillMapping(m, "b", "ns2", 1)
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns1"))
		require.Equal(t, CESName("b"), m.largestAvailableCES("ns2"))
		require.Empty(t, m.largestAvailableCES("ns3"))
	})

	t.Run("namespace entry survives full CESs and goes with the last CES", func(t *testing.T) {
		m := newCESToCEPMapping(maxCEPs)
		m.insertCES("a", "ns")
		fillMapping(m, "a", "ns", maxCEPs)
		nc := m.capacity.namespaces["ns"]
		require.NotNil(t, nc)
		for range 3 {
			m.deleteCEP(NewCEPName("a-0", "ns"))
			m.insertCEP(NewCEPName("a-0", "ns"), "a")
			require.Same(t, nc, m.capacity.namespaces["ns"])
		}
		for i := range maxCEPs {
			m.deleteCEP(NewCEPName("a-"+strconv.Itoa(i), "ns"))
		}
		require.Same(t, nc, m.capacity.namespaces["ns"])
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		m.deleteCES("a")
		require.Empty(t, m.capacity.namespaces)
	})

	t.Run("CES above the maximum is not available", func(t *testing.T) {
		m := newCESToCEPMapping(maxCEPs)
		m.insertCES("a", "ns")
		fillMapping(m, "a", "ns", maxCEPs+2)
		require.Empty(t, m.largestAvailableCES("ns"))
		m.deleteCEP(NewCEPName("a-0", "ns"))
		require.Empty(t, m.largestAvailableCES("ns"))
		m.deleteCEP(NewCEPName("a-1", "ns"))
		m.deleteCEP(NewCEPName("a-2", "ns"))
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
	})

	t.Run("inserting a known CES again resets it", func(t *testing.T) {
		m := newCESToCEPMapping(maxCEPs)
		m.insertCES("a", "ns1")
		fillMapping(m, "a", "ns1", 2)
		m.insertCES("a", "ns2")
		require.Empty(t, m.largestAvailableCES("ns1"))
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns2"))
		require.NotContains(t, m.capacity.namespaces, "ns1")
		require.Equal(t, 1, m.capacity.namespaces["ns2"].cesCount)
		m.insertCEP(NewCEPName("x", "ns2"), "a")
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns2"))
	})

	t.Run("re-inserting a CEP into the same CES keeps the index valid", func(t *testing.T) {
		// Verify a no-op re-insert does not corrupt the CES slot in its bucket.
		m := newCESToCEPMapping(maxCEPs)
		m.insertCES("a", "ns")
		m.insertCES("b", "ns")
		cep := NewCEPName("cep-1", "ns")
		m.insertCEP(cep, "a")
		m.insertCEP(cep, "a")
		m.insertCEP(NewCEPName("cep-2", "ns"), "b")
		fillMapping(m, "a", "ns", maxCEPs-1)
		require.Equal(t, CESName("b"), m.largestAvailableCES("ns"))
		checkCapacityIndex(t, m, []string{"ns"})
	})

	t.Run("dropping another empty CES keeps smallest empty CES selected", func(t *testing.T) {
		m := newCESToCEPMapping(maxCEPs)
		m.insertCES("c", "ns")
		m.insertCES("a", "ns")
		m.insertCES("b", "ns")
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		m.deleteCES("c")
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		m.deleteCES("b")
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		checkCapacityIndex(t, m, []string{"ns"})
	})

	t.Run("lazy heapify above threshold and hysteresis reset", func(t *testing.T) {
		const total = heapThreshold + 10
		m := newCESToCEPMapping(maxCEPs)
		for i := range total {
			m.insertCES(CESName(fmt.Sprintf("ces-%03d", total-1-i)), "ns")
		}
		// Pure inserts without lookup stay in slice mode.
		require.False(t, m.capacity.namespaces["ns"].buckets[0].isHeap)

		// First lookup lazily heapifies the bucket and returns the smallest name.
		require.Equal(t, CESName("ces-000"), m.largestAvailableCES("ns"))
		require.True(t, m.capacity.namespaces["ns"].buckets[0].isHeap)
		checkCapacityIndex(t, m, []string{"ns"})

		// Removing down to heapThreshold keeps heap mode (no thrashing around heapThreshold).
		for i := range 10 {
			m.deleteCES(CESName(fmt.Sprintf("ces-%03d", i)))
			require.True(t, m.capacity.namespaces["ns"].buckets[0].isHeap)
			require.Equal(t, CESName(fmt.Sprintf("ces-%03d", i+1)), m.largestAvailableCES("ns"))
			checkCapacityIndex(t, m, []string{"ns"})
		}

		// Removing from middle and tail while in heap mode preserves invariants.
		m.deleteCES(CESName(fmt.Sprintf("ces-%03d", total-1)))
		m.deleteCES(CESName(fmt.Sprintf("ces-%03d", total/2)))
		checkCapacityIndex(t, m, []string{"ns"})

		// Draining down to 1 CES resets back to slice mode.
		for i := 10; i < total; i++ {
			name := CESName(fmt.Sprintf("ces-%03d", i))
			if m.hasCESName(name) && len(m.capacity.namespaces["ns"].buckets[0].items) > 1 {
				m.deleteCES(name)
			}
		}
		require.Len(t, m.capacity.namespaces["ns"].buckets[0].items, 1)
		require.False(t, m.capacity.namespaces["ns"].buckets[0].isHeap)
		checkCapacityIndex(t, m, []string{"ns"})
	})

	t.Run("pure delete wave without lookups never heapifies", func(t *testing.T) {
		const total = heapThreshold * 2
		m := newCESToCEPMapping(maxCEPs)
		for i := range total {
			name := CESName(fmt.Sprintf("ces-%03d", i))
			m.insertCES(name, "ns")
			fillMapping(m, name, "ns", maxCEPs)
		}
		for i := range total {
			name := CESName(fmt.Sprintf("ces-%03d", i))
			m.deleteCEP(NewCEPName(string(name)+"-0", "ns"))
		}
		b := &m.capacity.namespaces["ns"].buckets[maxCEPs-1]
		require.Len(t, b.items, total)
		require.False(t, b.isHeap)
		require.Equal(t, CESName("ces-000"), m.largestAvailableCES("ns"))
		require.True(t, b.isHeap)
		checkCapacityIndex(t, m, []string{"ns"})
	})
}

// checkCapacityIndex compares the index of m with a full scan of its CESs.
func checkCapacityIndex(t *testing.T, m *CESToCEPMapping, namespaces []string) {
	t.Helper()
	maxCEPs := m.capacity.maxCEPsInCES
	cesPerNS := make(map[string]int, len(namespaces))
	bestCount := make(map[string]int, len(namespaces))
	bestCES := make(map[string]CESName, len(namespaces))
	for _, ns := range namespaces {
		bestCount[ns] = -1
	}
	tracked := make(map[string]int, len(namespaces))
	for _, d := range m.cesNameToData {
		cesPerNS[d.ns]++
		if n := d.ceps.Len(); n >= 0 && n < maxCEPs {
			tracked[d.ns]++
			if n > bestCount[d.ns] || (n == bestCount[d.ns] && d.name < bestCES[d.ns]) {
				bestCount[d.ns] = n
				bestCES[d.ns] = d.name
			}
		}
	}
	for _, ns := range namespaces {
		got := m.largestAvailableCES(ns)
		if bestCount[ns] < 0 {
			require.Empty(t, got, "namespace %s", ns)
		} else {
			require.Equal(t, bestCES[ns], got, "namespace %s", ns)
		}
	}
	require.Len(t, m.capacity.namespaces, len(cesPerNS))
	for ns, nc := range m.capacity.namespaces {
		require.Equal(t, cesPerNS[ns], nc.cesCount, "namespace %s", ns)
		inBuckets, top := 0, -1
		for n, bucket := range nc.buckets {
			for i, d := range bucket.items {
				require.Equal(t, i, d.pos)
				require.Equal(t, n, d.ceps.Len())
				require.Equal(t, ns, d.ns)
				require.Same(t, m.cesNameToData[d.name], d)
				if bucket.isHeap && i > 0 {
					require.LessOrEqual(t, bucket.items[(i-1)/2].name, d.name)
				}
			}
			if len(bucket.items) > 0 {
				top = n
			}
			inBuckets += len(bucket.items)
		}
		require.Equal(t, tracked[ns], inBuckets, "namespace %s", ns)
		require.Equal(t, top, nc.top, "namespace %s", ns)
	}
}

func TestCESCapacityIndexRandomized(t *testing.T) {
	for _, tc := range []struct {
		name       string
		maxCEPs    int
		steps      int
		namespaces []string
		numCES     int
		numCEP     int
	}{
		{
			name:       "small_slice_buckets",
			maxCEPs:    5,
			steps:      3000,
			namespaces: []string{"ns1", "ns2", "ns3"},
			numCES:     8,
			numCEP:     40,
		},
		{
			name:       "large_heap_buckets",
			maxCEPs:    3,
			steps:      3000,
			namespaces: []string{"ns1", "ns2"},
			numCES:     heapThreshold*2 + 8,
			numCEP:     120,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cesNames := make([]CESName, 0, tc.numCES)
			for i := range tc.numCES {
				cesNames = append(cesNames, CESName(fmt.Sprintf("ces-%03d", i)))
			}
			cepNames := make([]string, 0, tc.numCEP)
			for i := range tc.numCEP {
				cepNames = append(cepNames, "cep-"+strconv.Itoa(i))
			}

			for seed := range uint64(20) {
				t.Run("seed="+strconv.FormatUint(seed, 10), func(t *testing.T) {
					rng := rand.New(rand.NewPCG(seed, seed))
					m := newCESToCEPMapping(tc.maxCEPs)
					for range tc.steps {
						ces := cesNames[rng.IntN(len(cesNames))]
						switch op := rng.IntN(10); {
						case op == 0:
							// Insert a CES, or insert a known CES again, possibly in
							// another namespace.
							m.insertCES(ces, tc.namespaces[rng.IntN(len(tc.namespaces))])
						case op == 1:
							// Delete a CES after its CEPs, as the manager does.
							if !m.hasCESName(ces) {
								continue
							}
							for _, cep := range m.getCEPsInCES(ces) {
								m.deleteCEP(cep)
							}
							m.deleteCES(ces)
						case op < 6:
							if !m.hasCESName(ces) {
								continue
							}
							cep := NewCEPName(cepNames[rng.IntN(len(cepNames))], m.getCESNamespace(ces))
							if m.hasCEP(cep) {
								continue
							}
							m.insertCEP(cep, ces)
						default:
							ceps := m.getCEPsInCES(ces)
							if len(ceps) == 0 {
								continue
							}
							m.deleteCEP(ceps[rng.IntN(len(ceps))])
						}
						checkCapacityIndex(t, m, tc.namespaces)
					}
				})
			}
		})
	}
}

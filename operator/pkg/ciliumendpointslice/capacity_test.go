// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice

import (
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

	t.Run("empty and full CESs are not available", func(t *testing.T) {
		m := newCESToCEPMapping(maxCEPs)
		m.insertCES("a", "ns")
		require.Empty(t, m.largestAvailableCES("ns"))
		fillMapping(m, "a", "ns", 1)
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		m.insertCEP(NewCEPName("x", "ns"), "a")
		m.insertCEP(NewCEPName("y", "ns"), "a")
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
		m.insertCEP(NewCEPName("z", "ns"), "a")
		require.Empty(t, m.largestAvailableCES("ns"))
		m.deleteCEP(NewCEPName("z", "ns"))
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns"))
	})

	t.Run("fullest available CES wins", func(t *testing.T) {
		m := newCESToCEPMapping(maxCEPs)
		m.insertCES("a", "ns")
		m.insertCES("b", "ns")
		m.insertCES("c", "ns")
		fillMapping(m, "a", "ns", 1)
		fillMapping(m, "b", "ns", 3)
		fillMapping(m, "c", "ns", maxCEPs)
		require.Equal(t, CESName("b"), m.largestAvailableCES("ns"))
		m.deleteCEP(NewCEPName("c-0", "ns"))
		require.Contains(t, []CESName{"b", "c"}, m.largestAvailableCES("ns"))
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
		require.Empty(t, m.largestAvailableCES("ns2"))
		require.NotContains(t, m.capacity.namespaces, "ns1")
		require.Equal(t, 1, m.capacity.namespaces["ns2"].cesCount)
		m.insertCEP(NewCEPName("x", "ns2"), "a")
		require.Equal(t, CESName("a"), m.largestAvailableCES("ns2"))
	})
}

// checkCapacityIndex compares the index of m with a full scan of its CESs.
func checkCapacityIndex(t *testing.T, m *CESToCEPMapping, namespaces []string) {
	t.Helper()
	maxCEPs := m.capacity.maxCEPsInCES
	cesPerNS := make(map[string]int, len(namespaces))
	best := make(map[string]int, len(namespaces))
	tracked := make(map[string]int, len(namespaces))
	for _, d := range m.cesNameToData {
		cesPerNS[d.ns]++
		if n := d.ceps.Len(); n > 0 && n < maxCEPs {
			tracked[d.ns]++
			best[d.ns] = max(best[d.ns], n)
		}
	}
	for _, ns := range namespaces {
		got := m.largestAvailableCES(ns)
		if best[ns] == 0 {
			require.Empty(t, got, "namespace %s", ns)
		} else {
			require.NotEmpty(t, got, "namespace %s", ns)
			require.Equal(t, best[ns], m.countCEPsInCES(got), "namespace %s", ns)
			require.Equal(t, ns, m.getCESNamespace(got))
		}
	}
	require.Len(t, m.capacity.namespaces, len(cesPerNS))
	for ns, nc := range m.capacity.namespaces {
		require.Equal(t, cesPerNS[ns], nc.cesCount, "namespace %s", ns)
		inBuckets, top := 0, 0
		for n, bucket := range nc.buckets {
			for i, d := range bucket {
				require.Equal(t, i, d.pos)
				require.Equal(t, n, d.ceps.Len())
				require.Equal(t, ns, d.ns)
				require.Same(t, m.cesNameToData[d.name], d)
			}
			if len(bucket) > 0 {
				top = n
			}
			inBuckets += len(bucket)
		}
		require.Equal(t, tracked[ns], inBuckets, "namespace %s", ns)
		require.Equal(t, top, nc.top, "namespace %s", ns)
	}
}

func TestCESCapacityIndexRandomized(t *testing.T) {
	const (
		maxCEPs = 5
		steps   = 3000
	)
	namespaces := []string{"ns1", "ns2", "ns3"}
	cesNames := make([]CESName, 0, 8)
	for i := range 8 {
		cesNames = append(cesNames, CESName("ces-"+strconv.Itoa(i)))
	}
	cepNames := make([]string, 0, 40)
	for i := range 40 {
		cepNames = append(cepNames, "cep-"+strconv.Itoa(i))
	}

	for seed := range uint64(20) {
		t.Run("seed="+strconv.FormatUint(seed, 10), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, seed))
			m := newCESToCEPMapping(maxCEPs)
			for range steps {
				ces := cesNames[rng.IntN(len(cesNames))]
				switch op := rng.IntN(10); {
				case op == 0:
					// Insert a CES, or insert a known CES again, possibly in
					// another namespace.
					m.insertCES(ces, namespaces[rng.IntN(len(namespaces))])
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
				checkCapacityIndex(t, m, namespaces)
			}
		})
	}
}

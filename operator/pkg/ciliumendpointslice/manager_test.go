// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice

import (
	"fmt"
	"log/slog"
	"runtime"
	"strconv"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cidtest "github.com/cilium/cilium/operator/pkg/ciliumidentity/testutils"
	capi_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	capi_v2a1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	wgtypes "github.com/cilium/cilium/pkg/wireguard/types"
)

func getCEP(name string, id int64) *capi_v2a1.CoreCiliumEndpoint {
	return &capi_v2a1.CoreCiliumEndpoint{
		Name:       name,
		IdentityID: id,
	}
}

func newNode(name string, key int) *capi_v2.CiliumNode {
	return &capi_v2.CiliumNode{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
		},
		Spec: capi_v2.NodeSpec{
			Encryption: capi_v2.EncryptionSpec{
				Key: key,
			},
		},
	}
}

func TestFCFSManagerDefault(t *testing.T) {
	log := hivetest.Logger(t)
	t.Run("Test adding new CEP to map", func(*testing.T) {
		m := newDefaultManager(2, log)
		m.UpdateCEPMapping(getCEP("c1", 0), "ns")
		assert.Equal(t, 1, m.mapping.getCESCount(), "Total number of CESs allocated is 1")
		assert.Equal(t, 1, m.mapping.countCEPs(), "Total number of CEPs inserted is 1")
	})
	t.Run("Test creating enough CESs", func(*testing.T) {
		m := newDefaultManager(2, log)
		m.UpdateCEPMapping(getCEP("c1", 0), "ns")
		m.UpdateCEPMapping(getCEP("c2", 0), "ns")
		m.UpdateCEPMapping(getCEP("c3", 0), "ns")
		m.UpdateCEPMapping(getCEP("c4", 0), "ns")
		m.UpdateCEPMapping(getCEP("c5", 0), "ns")
		assert.Equal(t, 3, m.mapping.getCESCount(), "Total number of CESs allocated is 3")
		assert.Equal(t, 5, m.mapping.countCEPs(), "Total number of CEPs inserted is 5")
	})
	t.Run("Test keeping the CEPs from different namespaces in different CESs", func(*testing.T) {
		m := newDefaultManager(5, log)
		m.UpdateCEPMapping(getCEP("c1", 0), "ns1")
		m.UpdateCEPMapping(getCEP("c2", 0), "ns2")
		m.UpdateCEPMapping(getCEP("c3", 0), "ns3")
		m.UpdateCEPMapping(getCEP("c4", 0), "ns4")
		m.UpdateCEPMapping(getCEP("c5", 0), "ns5")
		assert.Equal(t, 5, m.mapping.getCESCount(), "Total number of CESs allocated is 1")
		assert.Equal(t, 5, m.mapping.countCEPs(), "Total number of CEPs inserted is 1")
	})
	t.Run("Test keeping the same mapping", func(*testing.T) {
		m := newDefaultManager(2, log)
		m.UpdateCEPMapping(getCEP("c1", 0), "ns")
		m.UpdateCEPMapping(getCEP("c1", 5), "ns")
		assert.Equal(t, 1, m.mapping.getCESCount(), "Total number of CESs allocated is 1")
		assert.Equal(t, 1, m.mapping.countCEPs(), "Total number of CEPs inserted is 1")
	})
	t.Run("Test reusing CES", func(*testing.T) {
		m := newDefaultManager(2, log)
		m.UpdateCEPMapping(getCEP("c1", 0), "ns")
		m.UpdateCEPMapping(getCEP("c2", 0), "ns")
		m.RemoveCEPMapping(getCEP("c1", 0), "ns")
		m.UpdateCEPMapping(getCEP("c3", 0), "ns")
		m.RemoveCEPMapping(getCEP("c2", 0), "ns")
		m.UpdateCEPMapping(getCEP("c4", 0), "ns")
		m.RemoveCEPMapping(getCEP("c3", 0), "ns")
		m.UpdateCEPMapping(getCEP("c5", 0), "ns")
		assert.Equal(t, 1, m.mapping.getCESCount(), "Total number of CESs allocated is 1")
		assert.Equal(t, 2, m.mapping.countCEPs(), "Total number of CEPs inserted is 2")
	})
	t.Run("Test reusing an emptied CES", func(*testing.T) {
		m := newDefaultManager(2, log)
		key := m.UpdateCEPMapping(getCEP("c1", 0), "ns")
		m.RemoveCEPMapping(getCEP("c1", 0), "ns")
		assert.Equal(t, key, m.UpdateCEPMapping(getCEP("c2", 0), "ns"))
	})
	t.Run("Test reusing the same CES when several have room", func(*testing.T) {
		// Leave two CESes empty, then leave them with one spot left each.
		for _, removed := range [][]int{{0, 1, 2, 3}, {0, 2}} {
			m := newDefaultManager(2, log)
			for i := range 4 {
				m.UpdateCEPMapping(getCEP(fmt.Sprintf("c%d", i), 0), "ns")
			}
			for _, i := range removed {
				m.RemoveCEPMapping(getCEP(fmt.Sprintf("c%d", i), 0), "ns")
			}
			key := m.UpdateCEPMapping(getCEP("c4", 0), "ns")
			for range 10 {
				m.RemoveCEPMapping(getCEP("c4", 0), "ns")
				assert.Equal(t, key, m.UpdateCEPMapping(getCEP("c4", 0), "ns"))
			}
		}
	})
}

func TestSlimManagerReusesEmptiedCES(t *testing.T) {
	m := newSlimManager(2, hivetest.Logger(t))
	pod := func(i int) *slim_corev1.Pod {
		return cidtest.NewPod(fmt.Sprintf("p%d", i), "ns", nil, "node1")
	}
	key := m.AddPodMapping(pod(1), "node1", nil)
	m.RemovePodMapping(pod(1))
	assert.Equal(t, key, m.AddPodMapping(pod(2), "node1", nil))
}

func TestSlimManagerNodes(t *testing.T) {
	log := hivetest.Logger(t)
	t.Run("Test adding new node, no encryption", func(*testing.T) {
		m := newSlimManager(2, log)
		m.UpdateNodeMapping(newNode("n1", 0), false, false)
		assert.Len(t, m.mapping.nodeData, 1, "Total number of nodes in cache is 1")
		key, _ := m.mapping.getEncryptionKey("n1")
		assert.EqualValues(t, 0, key, "Encryption key for node n1 is 0")
	})
	t.Run("Test adding new node, IPSec encryption", func(*testing.T) {
		m := newSlimManager(2, log)
		m.UpdateNodeMapping(newNode("n1", 5), true, false)
		assert.Len(t, m.mapping.nodeData, 1, "Total number of nodes in cache is 1")
		key, _ := m.mapping.getEncryptionKey("n1")
		assert.EqualValues(t, 5, key, "Encryption key for node n1 is 5")
	})
	t.Run("Test adding new node, Wireguard encryption", func(*testing.T) {
		m := newSlimManager(2, log)
		m.UpdateNodeMapping(newNode("n1", 5), false, true)
		assert.Len(t, m.mapping.nodeData, 1, "Total number of nodes in cache is 1")
		key, _ := m.mapping.getEncryptionKey("n1")
		assert.EqualValues(t, wgtypes.StaticEncryptKey, key, "Encryption key for node n1 is Wireguard StaticEncryptKey")
	})
	t.Run("Test adding and deleting nodes", func(*testing.T) {
		m := newSlimManager(2, log)
		m.UpdateNodeMapping(newNode("n1", 5), true, false)
		assert.Len(t, m.mapping.nodeData, 1, "Total number of nodes in cache is 1")
		m.UpdateNodeMapping(newNode("n2", 0), true, false)
		assert.Len(t, m.mapping.nodeData, 2, "Total number of nodes in cache is 2")
		m.RemoveNodeMapping(newNode("n1", 5))
		assert.Len(t, m.mapping.nodeData, 1, "Total number of nodes in cache is 1")
		m.RemoveNodeMapping(newNode("n2", 0))
		assert.Empty(t, m.mapping.nodeData, "Total number of nodes in cache is 0")
	})
}

func benchLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// heapProbe splits the memory allocated by a benchmark into the part that is
// still live after a GC (retained) and the part the GC had to collect
// (garbage). Start it after setup and report it after the b.Loop loop, passing
// everything that setup allocated and the loop uses. Fixtures left out are
// freed before the final measurement and show up as negative retained bytes.
type heapProbe struct {
	start runtime.MemStats
}

func startHeapProbe() *heapProbe {
	p := &heapProbe{}
	runtime.GC()
	runtime.ReadMemStats(&p.start)
	return p
}

func (p *heapProbe) report(b *testing.B, fixtures ...any) {
	var end runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&end)
	runtime.KeepAlive(fixtures)
	n := float64(b.N)
	total := float64(end.TotalAlloc-p.start.TotalAlloc) / n
	retained := (float64(end.HeapAlloc) - float64(p.start.HeapAlloc)) / n
	b.ReportMetric(retained, "retained-B/op")
	b.ReportMetric(total-retained, "garbage-B/op")
}

func benchNamespace(i int) string {
	return "ns-" + strconv.Itoa(i)
}

// fillCES creates a CES in ns and maps count new CEPs to it.
func fillCES(m *defaultManager, ns string, count int, nextCEP *int) CESName {
	ces := m.createCES("", ns)
	for range count {
		m.initializeMappingCEPtoCES(getCEP("cep-"+strconv.Itoa(*nextCEP), 0), ns, ces)
		*nextCEP++
	}
	return ces
}

// BenchmarkUpdateCEPMapping_ClusterScale measures placing one new CEP in a
// cluster with many CESs spread over many namespaces. Each operation places a
// CEP and removes it again, so the fixture does not change between operations.
// No CES is one endpoint away from full.
func BenchmarkUpdateCEPMapping_ClusterScale(b *testing.B) {
	const (
		maxCEPs    = 100
		namespaces = 100
		cepsPerCES = 10
	)
	for _, totalCES := range []int{1000, 10000, 20000} {
		b.Run("CESs="+strconv.Itoa(totalCES), func(b *testing.B) {
			m := newDefaultManager(maxCEPs, benchLogger())
			next := 0
			for i := range totalCES {
				fillCES(m, benchNamespace(i%namespaces), cepsPerCES, &next)
			}
			cep := getCEP("bench-cep", 0)
			b.ReportAllocs()
			probe := startHeapProbe()
			i := 0
			for b.Loop() {
				ns := benchNamespace(i % namespaces)
				m.UpdateCEPMapping(cep, ns)
				m.RemoveCEPMapping(cep, ns)
				i++
			}
			probe.report(b, m, cep)
		})
	}
}

// BenchmarkUpdateCEPMapping_FragmentedNamespace measures placing one new CEP in
// a namespace that holds many partially filled CESs, none of which is one
// endpoint away from full.
func BenchmarkUpdateCEPMapping_FragmentedNamespace(b *testing.B) {
	const (
		maxCEPs = 100
		ns      = "fragmented"
	)
	for _, available := range []int{1, 10, 100, 500} {
		b.Run("Available="+strconv.Itoa(available), func(b *testing.B) {
			m := newDefaultManager(maxCEPs, benchLogger())
			next := 0
			for i := range available {
				// Counts cycle through 1..maxCEPs-3, so placing one more CEP
				// never fills a CES.
				fillCES(m, ns, 1+i%(maxCEPs-3), &next)
			}
			cep := getCEP("bench-cep", 0)
			b.ReportAllocs()
			probe := startHeapProbe()
			for b.Loop() {
				m.UpdateCEPMapping(cep, ns)
				m.RemoveCEPMapping(cep, ns)
			}
			probe.report(b, m, cep)
		})
	}
}

// BenchmarkRemoveCEPMapping measures draining endpoints from 100 full CESs in
// one namespace, either one endpoint or half of the endpoints per CES. The
// removed endpoints are mapped back to their CES outside the timed region;
// garbage-B/op also counts that refill.
func BenchmarkRemoveCEPMapping(b *testing.B) {
	const (
		ns       = "drain"
		cesCount = 100
	)
	for _, maxCEPs := range []int{10, 100, 250} {
		for _, mode := range []struct {
			name   string
			remove int
		}{
			{"OnePerCES", 1},
			{"HalfPerCES", maxCEPs / 2},
		} {
			b.Run("MaxCEPs="+strconv.Itoa(maxCEPs)+"/"+mode.name, func(b *testing.B) {
				m := newDefaultManager(maxCEPs, benchLogger())
				type member struct {
					cep *capi_v2a1.CoreCiliumEndpoint
					ces CESName
				}
				drained := make([]member, 0, cesCount*mode.remove)
				next := 0
				for range cesCount {
					ces := m.createCES("", ns)
					for j := range maxCEPs {
						cep := getCEP("cep-"+strconv.Itoa(next), 0)
						next++
						m.initializeMappingCEPtoCES(cep, ns, ces)
						if j < mode.remove {
							drained = append(drained, member{cep, ces})
						}
					}
				}
				// Remove round-robin across CESs, the order in which a
				// scale-down spread over many CESs arrives.
				order := make([]member, 0, len(drained))
				for j := range mode.remove {
					for c := range cesCount {
						order = append(order, drained[c*mode.remove+j])
					}
				}
				b.ReportAllocs()
				probe := startHeapProbe()
				for b.Loop() {
					for _, d := range order {
						m.RemoveCEPMapping(d.cep, ns)
					}
					b.StopTimer()
					for _, d := range order {
						m.initializeMappingCEPtoCES(d.cep, ns, d.ces)
					}
					b.StartTimer()
				}
				probe.report(b, m, order)
			})
		}
	}
}

// BenchmarkCEPChurnFullNamespace measures removing one CEP from a namespace
// whose CESs are all full and adding it back, so every operation moves one CES
// between full and one-below-full.
func BenchmarkCEPChurnFullNamespace(b *testing.B) {
	const (
		maxCEPs = 100
		ns      = "full"
	)
	for _, population := range []int{1000, 10000} {
		b.Run("Population="+strconv.Itoa(population), func(b *testing.B) {
			m := newDefaultManager(maxCEPs, benchLogger())
			ceps := make([]*capi_v2a1.CoreCiliumEndpoint, 0, population)
			for i := range population {
				cep := getCEP("cep-"+strconv.Itoa(i), 0)
				ceps = append(ceps, cep)
				m.UpdateCEPMapping(cep, ns)
			}
			b.ReportAllocs()
			probe := startHeapProbe()
			i := 0
			for b.Loop() {
				cep := ceps[i%population]
				m.RemoveCEPMapping(cep, ns)
				m.UpdateCEPMapping(cep, ns)
				i++
			}
			probe.report(b, m, ceps)
		})
	}
}

// BenchmarkNamespaceLifecycle measures a short-lived namespace: its CEPs are
// created and then all removed, so its CESs are created and deleted. 1000 CESs
// in other namespaces stay in place for the whole run.
func BenchmarkNamespaceLifecycle(b *testing.B) {
	const (
		maxCEPs    = 100
		background = 1000
		namespaces = 100
	)
	for _, cepsPerCycle := range []int{1, 4} {
		b.Run("CEPsPerCycle="+strconv.Itoa(cepsPerCycle), func(b *testing.B) {
			m := newDefaultManager(maxCEPs, benchLogger())
			next := 0
			for i := range background {
				fillCES(m, benchNamespace(i%namespaces), 10, &next)
			}
			ceps := make([]*capi_v2a1.CoreCiliumEndpoint, 0, cepsPerCycle)
			for i := range cepsPerCycle {
				ceps = append(ceps, getCEP("cep-"+strconv.Itoa(i), 0))
			}
			b.ReportAllocs()
			probe := startHeapProbe()
			for b.Loop() {
				for _, cep := range ceps {
					m.UpdateCEPMapping(cep, "short-lived")
				}
				var last CESKey
				for _, cep := range ceps {
					last = m.RemoveCEPMapping(cep, "short-lived")
				}
				m.dropCESIfEmpty(CESName(last.Name))
			}
			probe.report(b, m, ceps)
		})
	}
}

// BenchmarkNamespaceFootprint reports the heap retained per namespace by the
// CEP to CES mapping, for namespaces with 1, 10 or 100 CESs whose endpoint
// counts are spread over 1..maxCEPs-1. The timed loop builds the fixture.
func BenchmarkNamespaceFootprint(b *testing.B) {
	const (
		maxCEPs    = 100
		namespaces = 100
	)
	build := func(cesPerNS int) *defaultManager {
		m := newDefaultManager(maxCEPs, benchLogger())
		next := 0
		for n := range namespaces {
			ns := benchNamespace(n)
			for i := range cesPerNS {
				count := 1
				if cesPerNS > 1 {
					count = 1 + i*(maxCEPs-2)/(cesPerNS-1)
				}
				fillCES(m, ns, count, &next)
			}
		}
		return m
	}
	for _, cesPerNS := range []int{1, 10, 100} {
		b.Run("CESsPerNamespace="+strconv.Itoa(cesPerNS), func(b *testing.B) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			m := build(cesPerNS)
			runtime.GC()
			runtime.ReadMemStats(&after)
			runtime.KeepAlive(m)
			b.ReportAllocs()
			for b.Loop() {
				build(cesPerNS)
			}
			// b.Loop resets user metrics when it starts, so report afterwards.
			b.ReportMetric((float64(after.HeapAlloc)-float64(before.HeapAlloc))/namespaces, "retained-B/ns")
		})
	}
}

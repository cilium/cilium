// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"

	"github.com/cilium/cilium/operator/k8s"
	tu "github.com/cilium/cilium/operator/pkg/ciliumendpointslice/testutils"
	cidtest "github.com/cilium/cilium/operator/pkg/ciliumidentity/testutils"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/linux/ipsec"
	"github.com/cilium/cilium/pkg/hive"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	cilium_v2a1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/testutils"
	wgAgent "github.com/cilium/cilium/pkg/wireguard/agent"
)

func TestFCFSModeSyncCESsInLocalCacheDefault(t *testing.T) {
	log := hivetest.Logger(t)
	var r *defaultReconciler
	var fakeClient *k8sClient.FakeClientset
	m := newDefaultManager(2, log)
	var ciliumEndpoint resource.Resource[*cilium_v2.CiliumEndpoint]
	var ciliumEndpointSlice resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	var cesMetrics *Metrics
	hive := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		metrics.Metric(NewMetrics),
		cell.Invoke(func(
			c *k8sClient.FakeClientset,
			cep resource.Resource[*cilium_v2.CiliumEndpoint],
			ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
			metrics *Metrics,
		) error {
			fakeClient = c
			ciliumEndpoint = cep
			ciliumEndpointSlice = ces
			cesMetrics = metrics
			return nil
		}),
	)
	hive.Start(log, t.Context())
	cesStore, _ := ciliumEndpointSlice.Store(t.Context())
	cepStore, _ := ciliumEndpoint.Store(t.Context())
	r = newDefaultReconciler(fakeClient.CiliumFakeClientset.CiliumV2alpha1(), m, log, cepStore, cesStore, cesMetrics)
	rateLimitConfig, err := getRateLimitConfig(params{Cfg: defaultConfig})
	assert.NoError(t, err)
	cesController := &DefaultController{
		Controller: &Controller{
			logger:              log,
			clientset:           fakeClient,
			ciliumEndpointSlice: ciliumEndpointSlice,
			rateLimit:           rateLimitConfig,
			doReconciler:        r,
		},
		manager:        m,
		reconciler:     r,
		ciliumEndpoint: ciliumEndpoint,
	}
	cesController.initializeQueue()

	cep1 := tu.CreateManagerEndpoint("cep1", 1, "node1")
	cep2 := tu.CreateManagerEndpoint("cep2", 1, "node2")
	cep3 := tu.CreateManagerEndpoint("cep3", 2, "node3")
	cep4 := tu.CreateManagerEndpoint("cep4", 2, "node2")
	cepStore.CacheStore().Add(tu.CreateStoreEndpoint("cep1", "ns", 1))
	cepStore.CacheStore().Add(tu.CreateStoreEndpoint("cep2", "ns", 1))
	cepStore.CacheStore().Add(tu.CreateStoreEndpoint("cep3", "ns", 2))
	cepStore.CacheStore().Add(tu.CreateStoreEndpoint("cep4", "ns", 2))
	ces1 := tu.CreateStoreEndpointSlice("ces1", "ns", []cilium_v2a1.CoreCiliumEndpoint{cep1, cep2, cep3, cep4})
	cesStore.CacheStore().Add(ces1)

	cep5 := tu.CreateManagerEndpoint("cep5", 1, "node1")
	cep6 := tu.CreateManagerEndpoint("cep6", 1, "node2")
	cep7 := tu.CreateManagerEndpoint("cep7", 2, "node3")
	cepStore.CacheStore().Add(tu.CreateStoreEndpoint("cep5", "ns", 1))
	cepStore.CacheStore().Add(tu.CreateStoreEndpoint("cep6", "ns", 1))
	// cep7 is intentionally NOT added to the CEP store, simulating a pod that
	// was deleted while the operator was down. The bootstrap must drop it from
	// the mapping.
	ces2 := tu.CreateStoreEndpointSlice("ces2", "ns", []cilium_v2a1.CoreCiliumEndpoint{cep5, cep6, cep7})
	cesStore.CacheStore().Add(ces2)

	// cep8 was recreated with a new UID while ces3 still records the old one.
	cep8 := tu.CreateManagerEndpoint("cep8", 1, "node1")
	ces3 := tu.CreateStoreEndpointSlice("ces3", "ns", []cilium_v2a1.CoreCiliumEndpoint{cep8})
	cesStore.CacheStore().Add(ces3)
	recreatedCEP8 := tu.CreateStoreEndpoint("cep8", "ns", 1)
	recreatedCEP8.OwnerReferences[0].UID = "cep8-new-uid"
	cepStore.CacheStore().Add(recreatedCEP8)

	// ces4 has no CEPs, e.g. it was emptied before the Operator went down.
	cesStore.CacheStore().Add(tu.CreateStoreEndpointSlice("ces4", "ns", nil))

	// Subscribe after seeding so the replay picks up the objects we injected.
	cepEvents := ciliumEndpoint.Events(t.Context())
	cesEvents := ciliumEndpointSlice.Events(t.Context())
	cesController.syncCESsInLocalCache(cepEvents, cesEvents)

	mapping := m.mapping

	// ces2 (stale cep7), ces3 (stale cep8) and the empty ces4 must be enqueued
	// for pruning.
	assertEnqueued(t, cesController.Controller, NewCESKey("ces2", "ns"), NewCESKey("ces3", "ns"), NewCESKey("ces4", "ns"))

	for _, ces := range []*cilium_v2a1.CiliumEndpointSlice{ces1, ces2} {
		for _, cep := range ces.Endpoints {
			cesN, _ := mapping.getCESName(NewCEPName(cep.Name, "ns"))
			if cep.Name == "cep7" {
				assert.Empty(t, cesN, "stale cep7 should not have a CES mapping")
				continue
			}

			// ensure that the CEP is mapped to the correct CES
			assert.Equal(t, cesN, CESName(ces.Name))
		}
	}

	cesController.queue.ShutDown()
	hive.Stop(log, t.Context())
}

// assertEnqueued waits until all the given keys are queued.
// Note: keys are drained from the queue, as nothing else consumes it in tests.
func assertEnqueued(t *testing.T, c *Controller, want ...CESKey) {
	t.Helper()

	var got []CESKey
	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		for c.queue.Len() > 0 {
			key, _, _ := c.queue.GetWithPriority()
			c.queue.Done(key)
			got = append(got, key)
		}
		assert.Subset(ct, got, want)
	}, time.Second, 10*time.Millisecond)
}

func queueLengths(t *testing.T, c *Controller) (standardQueueLen, fastQueueLen int) {
	t.Helper()

	keys := make([]CESKey, 0, c.queue.Len())
	priorities := make([]int, 0, c.queue.Len())
	for c.queue.Len() > 0 {
		key, priority, shutdown := c.queue.GetWithPriority()
		assert.False(t, shutdown)
		keys = append(keys, key)
		priorities = append(priorities, priority)
		c.queue.Done(key)

		if _, isPriority := parseQueuePriority(priority); isPriority {
			fastQueueLen++
		} else {
			standardQueueLen++
		}
	}

	for i, key := range keys {
		c.queue.AddWithOpts(priorityqueue.AddOpts{Priority: &priorities[i]}, key)
	}

	return standardQueueLen, fastQueueLen
}

func TestDifferentSpeedQueuesDefault(t *testing.T) {
	log := hivetest.Logger(t)
	var r *defaultReconciler
	var fakeClient *k8sClient.FakeClientset
	m := newDefaultManager(2, log)
	var ciliumEndpoint resource.Resource[*cilium_v2.CiliumEndpoint]
	var ciliumEndpointSlice resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	var cesMetrics *Metrics
	hive := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		metrics.Metric(NewMetrics),
		cell.Invoke(func(
			c *k8sClient.FakeClientset,
			cep resource.Resource[*cilium_v2.CiliumEndpoint],
			ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
			metrics *Metrics,
		) error {
			fakeClient = c
			ciliumEndpoint = cep
			ciliumEndpointSlice = ces
			cesMetrics = metrics
			return nil
		}),
	)
	hive.Start(log, t.Context())

	cepStore, _ := ciliumEndpoint.Store(t.Context())
	cesStore, _ := ciliumEndpointSlice.Store(t.Context())
	r = newDefaultReconciler(fakeClient.CiliumFakeClientset.CiliumV2alpha1(), m, log, cepStore, cesStore, cesMetrics)

	rateLimitConfig, err := getRateLimitConfig(params{Cfg: defaultConfig})
	assert.NoError(t, err)
	cesController := &DefaultController{
		Controller: &Controller{
			logger:              log,
			clientset:           fakeClient,
			ciliumEndpointSlice: ciliumEndpointSlice,
			rateLimit:           rateLimitConfig,
			metrics:             cesMetrics,
			priorityNamespaces:  make(map[string]struct{}),
			syncDelay:           0,
			doReconciler:        r,
		},
		manager:        m,
		reconciler:     r,
		ciliumEndpoint: ciliumEndpoint,
	}
	cesController.priorityNamespaces["FastNamespace"] = struct{}{}
	cesController.initializeQueue()
	var ns = "NotSoImportant"
	var standardQueueLen int
	var fastQueueLen int

	for i := range 10 {
		if i == 6 {
			ns = "FastNamespace"
		}
		cep1 := tu.CreateManagerEndpoint("cep1", int64(2*i+1), "node1")
		cep2 := tu.CreateManagerEndpoint("cep2", int64(2*i), "node1")

		ces := tu.CreateStoreEndpointSlice(fmt.Sprintf("ces-%d", i), ns, []cilium_v2a1.CoreCiliumEndpoint{cep1, cep2})

		cesController.onSliceUpdate(ces)
		if i < 6 {
			standardQueueLen = i + 1
			fastQueueLen = 0
		} else {
			standardQueueLen = 6
			fastQueueLen = i - 5
		}
		// Ensure that the lengths of the queues after adding an element are correct
		assert.EventuallyWithT(t, func(ct *assert.CollectT) {
			standardLen, fastLen := queueLengths(t, cesController.Controller)
			assert.Equal(ct, standardQueueLen, standardLen)
			assert.Equal(ct, fastQueueLen, fastLen)
		}, time.Second, 10*time.Millisecond)
	}

	for i := range 10 {
		cesController.processNextWorkItem(t.Context())
		if i < 4 {
			standardQueueLen = 6
			fastQueueLen = 3 - i
		} else {
			standardQueueLen = 6 - (i - 3)
			fastQueueLen = 0
		}
		// Ensure that the lengths of the queues after removing an element are correct
		assert.EventuallyWithT(t, func(ct *assert.CollectT) {
			standardLen, fastLen := queueLengths(t, cesController.Controller)
			assert.Equal(ct, standardQueueLen, standardLen)
			assert.Equal(ct, fastQueueLen, fastLen)
		}, time.Second, 10*time.Millisecond)
	}

	waitQueueLengths := func(standardQueueLen, fastQueueLen int) {
		t.Helper()
		assert.EventuallyWithT(t, func(ct *assert.CollectT) {
			standardLen, fastLen := queueLengths(t, cesController.Controller)
			assert.Equal(ct, standardQueueLen, standardLen)
			assert.Equal(ct, fastQueueLen, fastLen)
		}, time.Second, 10*time.Millisecond)
	}

	// FastNamespace was idle while the standard CESs above were processed. Its
	// new CESs must not use that idle time to get ahead of a new standard CES,
	// so the standard CES is processed within priorityShare+1 items.
	for i := range priorityShare + 2 {
		ns := "FastNamespace"
		if i == 0 {
			ns = "NotSoImportant"
		}
		cep := tu.CreateManagerEndpoint("cep1", int64(i), "node1")
		ces := tu.CreateStoreEndpointSlice(fmt.Sprintf("ces-idle-%d", i), ns, []cilium_v2a1.CoreCiliumEndpoint{cep})
		cesController.onSliceUpdate(ces)
	}
	waitQueueLengths(1, priorityShare+1)
	for range priorityShare + 1 {
		cesController.processNextWorkItem(t.Context())
	}
	waitQueueLengths(0, 1)

	cesController.queue.ShutDown()
	hive.Stop(log, t.Context())
}

// TestPendingCESKeepsPriority checks that CESs already in the queue when their
// namespace becomes priority keep their tags. Re-adding them as priority
// without advancing the tag would let all of them run ahead of a standard CES.
func TestPendingCESKeepsPriority(t *testing.T) {
	r := &failingReconciler{}
	c := newQueueTestController(t, r, time.Second)
	setPriority := func(ns string, isPriority bool) {
		var value string
		if isPriority {
			value = "priority"
		}
		c.updateNamespaceAnnotations(&slim_corev1.Namespace{ObjectMeta: slim_metav1.ObjectMeta{
			Name:        ns,
			Annotations: map[string]string{priorityNamespaceAnnotation: value},
		}})
	}

	standard := NewCESKey("standard", "NotSoImportant")
	c.addToQueue(standard)
	flipped := make([]CESKey, 0, 10)
	for i := range cap(flipped) {
		flipped = append(flipped, NewCESKey(fmt.Sprintf("flipped-%d", i), "Flipped"))
		c.addToQueue(flipped[i])
	}
	for _, isPriority := range []bool{true, false, true} {
		setPriority("Flipped", isPriority)
		for _, key := range flipped {
			c.addToQueue(key)
		}
	}

	setPriority("FastNamespace", true)
	for i := range priorityShare + 1 {
		c.addToQueue(NewCESKey(fmt.Sprintf("fast-%d", i), "FastNamespace"))
		c.processNextWorkItem(t.Context())
	}
	require.Equal(t, priorityShare, slices.Index(r.reconciled, CESName(standard.Name)),
		"order: %v", r.reconciled)
}

// failingReconciler records the order of reconciled CESs and fails the next
// fail[name] reconciles of a CES.
type failingReconciler struct {
	fail       map[CESName]int
	reconciled []CESName
}

func (r *failingReconciler) reconcileCES(_ context.Context, cesName CESName) error {
	r.reconciled = append(r.reconciled, cesName)
	if r.fail[cesName] > 0 {
		r.fail[cesName]--
		return errors.New("injected failure")
	}
	return nil
}

func (r *failingReconciler) cesUpToDate(*cilium_v2a1.CiliumEndpointSlice) bool { return false }
func (r *failingReconciler) cesHasEndpoints(CESName) bool                      { return true }

// newQueueTestController returns a Controller that reconciles CESs with r and
// retries them after backoff, with no rate limit.
func newQueueTestController(t *testing.T, r *failingReconciler, backoff time.Duration) *Controller {
	c := &Controller{
		logger:             hivetest.Logger(t),
		priorityNamespaces: make(map[string]struct{}),
		rateLimit:          rateLimitConfig{rateLimiter: rate.NewLimiter(rate.Inf, 0)},
		rateLimiter:        workqueue.NewTypedItemExponentialFailureRateLimiter[CESKey](backoff, backoff),
		metrics:            NewMetrics(),
		doReconciler:       r,
	}
	c.queue = priorityqueue.New("test", func(opts *priorityqueue.Opts[CESKey]) {
		opts.RateLimiter = c.rateLimiter
	})
	t.Cleanup(c.queue.ShutDown)
	return c
}

// TestRetryKeepsFairShare checks that a CES retried after a failure gets its
// tag when its backoff ends. A tag from the time of the failure falls behind
// virtualTime while priority CESs are processed, and would let the retry run
// ahead of all of them.
func TestRetryKeepsFairShare(t *testing.T) {
	const backoff = 200 * time.Millisecond
	standard := NewCESKey("standard", "NotSoImportant")
	r := &failingReconciler{fail: map[CESName]int{CESName(standard.Name): 1}}
	c := newQueueTestController(t, r, backoff)
	c.priorityNamespaces["FastNamespace"] = struct{}{}
	addPriority := func(prefix string) {
		for i := range 2 * priorityShare {
			c.addToQueue(NewCESKey(fmt.Sprintf("%s-%d", prefix, i), "FastNamespace"))
		}
	}

	c.addToQueue(standard)
	c.processNextWorkItem(t.Context())
	require.Equal(t, []CESName{CESName(standard.Name)}, r.reconciled)

	// Move virtualTime past the tag the standard CES had when it failed.
	addPriority("before")
	for range 2 * priorityShare {
		c.processNextWorkItem(t.Context())
	}
	require.NotContains(t, r.reconciled[1:], CESName(standard.Name), "backoff ended too early")

	addPriority("ready")
	require.Eventually(t, func() bool {
		return c.queue.Len() == 2*priorityShare+1
	}, 5*time.Second, 10*time.Millisecond)
	start := len(r.reconciled)
	for range 2*priorityShare + 1 {
		c.processNextWorkItem(t.Context())
	}
	require.Equal(t, priorityShare, slices.Index(r.reconciled[start:], CESName(standard.Name)),
		"retry order: %v", r.reconciled[start:])

	// An event that reconciles the CES during its backoff replaces the retry.
	r.fail[CESName(standard.Name)] = 1
	c.addToQueue(standard)
	c.processNextWorkItem(t.Context())
	c.addToQueue(standard)
	c.processNextWorkItem(t.Context())
	require.Never(t, func() bool { return c.queue.Len() > 0 }, 2*backoff, 10*time.Millisecond)
}

func TestCESManagementDefault(t *testing.T) {
	log := hivetest.Logger(t)
	var r *defaultReconciler
	var fakeClient *k8sClient.FakeClientset
	m := newDefaultManager(2, log)
	var ciliumEndpoint resource.Resource[*cilium_v2.CiliumEndpoint]
	var ciliumEndpointSlice resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	var cesMetrics *Metrics
	hive := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		metrics.Metric(NewMetrics),
		cell.Invoke(func(
			c *k8sClient.FakeClientset,
			cep resource.Resource[*cilium_v2.CiliumEndpoint],
			ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
			metrics *Metrics,
		) error {
			fakeClient = c
			ciliumEndpoint = cep
			ciliumEndpointSlice = ces
			cesMetrics = metrics
			return nil
		}),
	)
	hive.Start(log, t.Context())

	cepStore, _ := ciliumEndpoint.Store(t.Context())
	cesStore, _ := ciliumEndpointSlice.Store(t.Context())
	r = newDefaultReconciler(fakeClient.CiliumFakeClientset.CiliumV2alpha1(), m, log, cepStore, cesStore, cesMetrics)

	rateLimitConfig, err := getRateLimitConfig(params{Cfg: defaultConfig})
	assert.NoError(t, err)
	cesController := &DefaultController{
		Controller: &Controller{
			logger:              log,
			clientset:           fakeClient,
			ciliumEndpointSlice: ciliumEndpointSlice,
			rateLimit:           rateLimitConfig,
			metrics:             cesMetrics,
			priorityNamespaces:  make(map[string]struct{}),
			syncDelay:           0,
			doReconciler:        r,
		},
		manager:        m,
		reconciler:     r,
		ciliumEndpoint: ciliumEndpoint,
	}
	cesController.initializeQueue()
	var ns = "ns"

	cep1 := tu.CreateStoreEndpoint(fmt.Sprintf("cep-%d", 0), ns, 0)
	cesController.onEndpointUpdate(cep1)
	if err := testutils.WaitUntil(func() bool {
		return cesController.queue.Len() == 1
	}, time.Second); err != nil {
		assert.Equal(t, 1, cesController.queue.Len())
	}
	cesController.processNextWorkItem(t.Context())
	// CES names are random, so a processed key must not stay in the queue state.
	assert.Empty(t, cesController.queueState.pending)
	//A CEP is enqueued and processed. Then, the same CEP (and CES) is enqueued
	//to test if the CESStore works properly and if the associated CES can be found in the store
	cesController.onEndpointUpdate(cep1)

	key, _, _ := cesController.queue.GetWithPriority()
	if err := testutils.WaitUntil(func() bool {
		_, exists, _ := r.cesStore.GetByKey(NewCESKey(key.Name, "").key())
		return exists == true
	}, time.Second); err != nil {
		_, exists, _ := r.cesStore.GetByKey(NewCESKey(key.Name, "").key())
		assert.True(t, exists)
	}

	cesController.queue.ShutDown()
	hive.Stop(log, t.Context())
}

func TestFCFSModeSyncCESsInLocalCache(t *testing.T) {
	log := hivetest.Logger(t)
	var r *slimReconciler
	var fakeClient *k8sClient.FakeClientset
	m := newSlimManager(2, log)
	var pods resource.Resource[*slim_corev1.Pod]
	var ciliumEndpointSlice resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	var ciliumNode resource.Resource[*cilium_v2.CiliumNode]
	var namespace resource.Resource[*slim_corev1.Namespace]
	var ciliumIdentity resource.Resource[*cilium_v2.CiliumIdentity]
	var cesMetrics *Metrics
	hive := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		metrics.Metric(NewMetrics),
		ipsec.OperatorCell,
		wgAgent.OperatorCell,
		cell.Invoke(func(
			c *k8sClient.FakeClientset,
			p resource.Resource[*slim_corev1.Pod],
			ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
			node resource.Resource[*cilium_v2.CiliumNode],
			ns resource.Resource[*slim_corev1.Namespace],
			identity resource.Resource[*cilium_v2.CiliumIdentity],
			metrics *Metrics,
		) error {
			fakeClient = c
			pods = p
			ciliumEndpointSlice = ces
			ciliumNode = node
			namespace = ns
			ciliumIdentity = identity
			cesMetrics = metrics
			return nil
		}),
	)
	tlog := hivetest.Logger(t)
	hive.Start(tlog, t.Context())
	labelsfilter.ParseLabelPrefixCfg(tlog, nil, nil, "")
	cesStore, _ := ciliumEndpointSlice.Store(t.Context())
	nodeStore, _ := ciliumNode.Store(t.Context())
	cidStore, _ := ciliumIdentity.Store(t.Context())
	podStore, _ := pods.Store(t.Context())
	nsStore, _ := namespace.Store(t.Context())
	r = newSlimReconciler(fakeClient.CiliumFakeClientset.CiliumV2alpha1(), m, log, cmtypes.DefaultClusterInfo, cesStore, podStore, cidStore, nodeStore, nsStore, cesMetrics, false, false)
	rateLimitConfig, err := getRateLimitConfig(params{Cfg: defaultConfig})
	assert.NoError(t, err)
	cesController := &SlimController{
		Controller: &Controller{
			logger:              log,
			clientset:           fakeClient,
			ciliumEndpointSlice: ciliumEndpointSlice,
			ciliumNodes:         ciliumNode,
			namespace:           namespace,
			rateLimit:           rateLimitConfig,
			doReconciler:        r,
			metrics:             cesMetrics,
			priorityNamespaces:  make(map[string]struct{}),
		},
		ipsecEnabled:   false,
		wgEnabled:      false,
		manager:        m,
		reconciler:     r,
		pods:           pods,
		ciliumIdentity: ciliumIdentity,
	}
	cesController.initializeQueue()

	node1 := tu.CreateStoreNode("node1")
	node2 := tu.CreateStoreNode("node2")
	nodeStore.CacheStore().Add(node1)
	nodeStore.CacheStore().Add(node2)

	ns := cidtest.NewNamespace("ns", nil)
	nsStore.CacheStore().Add(ns)

	pod1 := cidtest.NewPod("pod1", "ns", tu.TestLbsA, "node1")
	pod2 := cidtest.NewPod("pod2", "ns", tu.TestLbsA, "node2")
	pod3 := cidtest.NewPod("pod3", "ns", tu.TestLbsB, "node2")
	pod4 := cidtest.NewPod("pod4", "ns", tu.TestLbsB, "node2")
	pod5 := cidtest.NewPod("pod5", "ns", tu.TestLbsA, "node1")
	pod6 := cidtest.NewPod("pod6", "ns", tu.TestLbsA, "node1")
	pod7 := cidtest.NewPod("pod7", "ns", tu.TestLbsB, "node1")
	podStore.CacheStore().Add(pod1)
	podStore.CacheStore().Add(pod2)
	podStore.CacheStore().Add(pod3)
	podStore.CacheStore().Add(pod4)
	podStore.CacheStore().Add(pod5)
	podStore.CacheStore().Add(pod6)
	podStore.CacheStore().Add(pod7)

	cid1 := cidtest.NewCIDWithNamespace("1", pod1, ns)
	cid2 := cidtest.NewCIDWithNamespace("2", pod3, ns)
	cidStore.CacheStore().Add(cid1)
	cidStore.CacheStore().Add(cid2)

	cep1 := tu.CreateManagerEndpoint("pod1", 1, "node1")
	cep2 := tu.CreateManagerEndpoint("pod2", 1, "node2")
	cep3 := tu.CreateManagerEndpoint("pod3", 2, "node2")
	cep4 := tu.CreateManagerEndpoint("pod4", 2, "node2")
	ces1 := tu.CreateStoreEndpointSlice("ces1", "ns", []cilium_v2a1.CoreCiliumEndpoint{cep1, cep2, cep3, cep4})
	cesStore.CacheStore().Add(ces1)
	cep5 := tu.CreateManagerEndpoint("pod5", 1, "node1")
	cep6 := tu.CreateManagerEndpoint("pod6", 1, "node1")
	cep7 := tu.CreateManagerEndpoint("pod7", 2, "node1")
	ces2 := tu.CreateStoreEndpointSlice("ces2", "ns", []cilium_v2a1.CoreCiliumEndpoint{cep5, cep6, cep7})
	cesStore.CacheStore().Add(ces2)

	cesController.syncCESsInLocalCache(ciliumNode.Events(t.Context()), ciliumIdentity.Events(t.Context()), ciliumEndpointSlice.Events(t.Context()), pods.Events(t.Context()))

	cache := m.mapping

	for _, ces := range []*cilium_v2a1.CiliumEndpointSlice{ces1, ces2} {
		for _, cep := range ces.Endpoints {
			cesN, _ := cache.getCESName(NewCEPName(cep.Name, "ns"))
			// ensure that the CEP is mapped to the correct CES
			assert.Equal(t, cesN, CESName(ces.Name))
		}
	}

	cesController.queue.ShutDown()
	hive.Stop(tlog, t.Context())
}

func TestDifferentSpeedQueues(t *testing.T) {
	log := hivetest.Logger(t)
	var r *slimReconciler
	var fakeClient *k8sClient.FakeClientset
	m := newSlimManager(2, log)
	var pods resource.Resource[*slim_corev1.Pod]
	var ciliumEndpointSlice resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	var ciliumNode resource.Resource[*cilium_v2.CiliumNode]
	var namespace resource.Resource[*slim_corev1.Namespace]
	var ciliumIdentity resource.Resource[*cilium_v2.CiliumIdentity]
	var cesMetrics *Metrics
	hive := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		metrics.Metric(NewMetrics),
		ipsec.OperatorCell,
		wgAgent.OperatorCell,
		cell.Invoke(func(
			c *k8sClient.FakeClientset,
			p resource.Resource[*slim_corev1.Pod],
			ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
			node resource.Resource[*cilium_v2.CiliumNode],
			ns resource.Resource[*slim_corev1.Namespace],
			identity resource.Resource[*cilium_v2.CiliumIdentity],
			metrics *Metrics,
		) error {
			fakeClient = c
			pods = p
			ciliumEndpointSlice = ces
			ciliumNode = node
			namespace = ns
			ciliumIdentity = identity
			cesMetrics = metrics
			return nil
		}),
	)
	tlog := hivetest.Logger(t)
	hive.Start(tlog, t.Context())
	labelsfilter.ParseLabelPrefixCfg(tlog, nil, nil, "")

	cesStore, _ := ciliumEndpointSlice.Store(t.Context())
	nodeStore, _ := ciliumNode.Store(t.Context())
	cidStore, _ := ciliumIdentity.Store(t.Context())
	podStore, _ := pods.Store(t.Context())
	nsStore, _ := namespace.Store(t.Context())
	r = newSlimReconciler(fakeClient.CiliumFakeClientset.CiliumV2alpha1(), m, log, cmtypes.DefaultClusterInfo, cesStore, podStore, cidStore, nodeStore, nsStore, cesMetrics, false, false)

	rateLimitConfig, err := getRateLimitConfig(params{Cfg: defaultConfig})
	assert.NoError(t, err)
	cesController := &SlimController{
		Controller: &Controller{
			logger:              log,
			clientset:           fakeClient,
			ciliumEndpointSlice: ciliumEndpointSlice,
			ciliumNodes:         ciliumNode,
			namespace:           namespace,
			rateLimit:           rateLimitConfig,
			doReconciler:        r,
			metrics:             cesMetrics,
			priorityNamespaces:  make(map[string]struct{}),
		},
		ipsecEnabled:   false,
		wgEnabled:      false,
		manager:        m,
		reconciler:     r,
		pods:           pods,
		ciliumIdentity: ciliumIdentity,
	}
	cesController.priorityNamespaces["FastNamespace"] = struct{}{}
	cesController.initializeQueue()
	var ns = "NotSoImportant"
	var standardQueueLen int
	var fastQueueLen int

	for i := range 10 {
		if i == 6 {
			ns = "FastNamespace"
		}
		cep1 := tu.CreateManagerEndpoint("cep1", int64(2*i+1), "node1")
		cep2 := tu.CreateManagerEndpoint("cep2", int64(2*i), "node1")

		ces := tu.CreateStoreEndpointSlice(fmt.Sprintf("ces-%d", i), ns, []cilium_v2a1.CoreCiliumEndpoint{cep1, cep2})

		cesController.onSliceUpdate(ces)
		if i < 6 {
			standardQueueLen = i + 1
			fastQueueLen = 0
		} else {
			standardQueueLen = 6
			fastQueueLen = i - 5
		}
		// Ensure that the lengths of the queues after adding an element are correct
		assert.EventuallyWithT(t, func(ct *assert.CollectT) {
			standardLen, fastLen := queueLengths(t, cesController.Controller)
			assert.Equal(ct, standardQueueLen, standardLen)
			assert.Equal(ct, fastQueueLen, fastLen)
		}, time.Second, 10*time.Millisecond)
	}

	for i := range 10 {
		cesController.processNextWorkItem(t.Context())
		if i < 4 {
			standardQueueLen = 6
			fastQueueLen = 3 - i
		} else {
			standardQueueLen = 6 - (i - 3)
			fastQueueLen = 0
		}
		// Ensure that the lengths of the queues after removing an element are correct
		assert.EventuallyWithT(t, func(ct *assert.CollectT) {
			standardLen, fastLen := queueLengths(t, cesController.Controller)
			assert.Equal(ct, standardQueueLen, standardLen)
			assert.Equal(ct, fastQueueLen, fastLen)
		}, time.Second, 10*time.Millisecond)
	}

	cesController.queue.ShutDown()
	hive.Stop(tlog, t.Context())
}

func TestCESManagement(t *testing.T) {
	log := hivetest.Logger(t)
	var r *slimReconciler
	var fakeClient *k8sClient.FakeClientset
	m := newSlimManager(2, log)
	var pods resource.Resource[*slim_corev1.Pod]
	var ciliumEndpointSlice resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	var ciliumNode resource.Resource[*cilium_v2.CiliumNode]
	var namespace resource.Resource[*slim_corev1.Namespace]
	var ciliumIdentity resource.Resource[*cilium_v2.CiliumIdentity]
	var cesMetrics *Metrics
	hive := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		ipsec.OperatorCell,
		wgAgent.OperatorCell,
		metrics.Metric(NewMetrics),
		cell.Invoke(func(
			c *k8sClient.FakeClientset,
			p resource.Resource[*slim_corev1.Pod],
			ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
			node resource.Resource[*cilium_v2.CiliumNode],
			ns resource.Resource[*slim_corev1.Namespace],
			identity resource.Resource[*cilium_v2.CiliumIdentity],
			metrics *Metrics,
		) error {
			fakeClient = c
			pods = p
			ciliumEndpointSlice = ces
			ciliumNode = node
			namespace = ns
			ciliumIdentity = identity
			cesMetrics = metrics
			return nil
		}),
	)
	tlog := hivetest.Logger(t)
	hive.Start(tlog, t.Context())
	labelsfilter.ParseLabelPrefixCfg(tlog, nil, nil, "")

	cesStore, _ := ciliumEndpointSlice.Store(t.Context())
	podStore, _ := pods.Store(t.Context())
	nodeStore, _ := ciliumNode.Store(t.Context())
	cidStore, _ := ciliumIdentity.Store(t.Context())
	nsStore, _ := namespace.Store(t.Context())
	r = newSlimReconciler(fakeClient.CiliumFakeClientset.CiliumV2alpha1(), m, log, cmtypes.DefaultClusterInfo, cesStore, podStore, cidStore, nodeStore, nsStore, cesMetrics, false, false)

	rateLimitConfig, err := getRateLimitConfig(params{Cfg: defaultConfig})
	assert.NoError(t, err)
	cesController := &SlimController{
		Controller: &Controller{
			logger:              log,
			clientset:           fakeClient,
			ciliumEndpointSlice: ciliumEndpointSlice,
			ciliumNodes:         ciliumNode,
			namespace:           namespace,
			rateLimit:           rateLimitConfig,
			doReconciler:        r,
			metrics:             cesMetrics,
			priorityNamespaces:  make(map[string]struct{}),
		},
		ipsecEnabled:   false,
		wgEnabled:      false,
		manager:        m,
		reconciler:     r,
		pods:           pods,
		ciliumIdentity: ciliumIdentity,
	}
	cesController.initializeQueue()
	var ns = "ns"

	node1 := tu.CreateStoreNode("node1")
	nodeStore.CacheStore().Add(node1)
	cesController.onNodeUpdate(node1)

	nsObj := cidtest.NewNamespace(ns, nil)
	nsStore.CacheStore().Add(nsObj)
	cesController.onNamespaceUpsert(nsObj)

	pod1 := cidtest.NewPod("pod1", ns, tu.TestLbsA, "node1")

	cid := cidtest.NewCIDWithNamespace("cid1", pod1, nsObj)
	cidStore.CacheStore().Add(cid)
	cesController.onIdentityUpdate(cid)

	cesController.onPodUpdate(pod1)
	if err := testutils.WaitUntil(func() bool {
		return cesController.queue.Len() == 1
	}, time.Second); err != nil {
		assert.Equal(t, 1, cesController.queue.Len())
	}
	cesController.processNextWorkItem(t.Context())
	//A CEP is enqueued and processed. Then, the same CEP (and CES) is enqueued
	//to test if the CESStore works properly and if the associated CES can be found in the store
	cesController.onPodUpdate(pod1)

	key, _, _ := cesController.queue.GetWithPriority()
	if err := testutils.WaitUntil(func() bool {
		_, exists, _ := r.cesStore.GetByKey(NewCESKey(key.Name, "").key())
		return exists == true
	}, time.Second); err != nil {
		_, exists, _ := r.cesStore.GetByKey(NewCESKey(key.Name, "").key())
		assert.True(t, exists)
	}
	cesController.onNamespaceDelete(nsObj)

	cesController.queue.ShutDown()
	hive.Stop(tlog, t.Context())
}

// TestSyncCESsInLocalCacheOperatorDowntime covers three scenarios that can
// happen while the operator is down and must be handled correctly on the
// next bootstrap:
//   - a CID is deleted → pods that used it should still be tracked but
//     their entries in cepData have no resolvable identity yet (reconciler
//     filters those at write time).
//   - a pod is deleted → its entry in the CES on the API side is stale;
//     bootstrap must skip it and mark the CES dirty so the reconciler
//     rewrites it without the deleted pod.
//   - a pod is added → it exists in the Pod store but no CES lists it yet;
//     bootstrap's phase 5 must place it into an existing CES (with room)
//     rather than creating a phantom one.
func TestSyncCESsInLocalCacheOperatorDowntime(t *testing.T) {
	log := hivetest.Logger(t)
	var r *slimReconciler
	var fakeClient *k8sClient.FakeClientset
	m := newSlimManager(2, log)
	var pods resource.Resource[*slim_corev1.Pod]
	var ciliumEndpointSlice resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	var ciliumNode resource.Resource[*cilium_v2.CiliumNode]
	var namespace resource.Resource[*slim_corev1.Namespace]
	var ciliumIdentity resource.Resource[*cilium_v2.CiliumIdentity]
	var cesMetrics *Metrics
	hive := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		metrics.Metric(NewMetrics),
		ipsec.OperatorCell,
		wgAgent.OperatorCell,
		cell.Invoke(func(
			c *k8sClient.FakeClientset,
			p resource.Resource[*slim_corev1.Pod],
			ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
			node resource.Resource[*cilium_v2.CiliumNode],
			ns resource.Resource[*slim_corev1.Namespace],
			identity resource.Resource[*cilium_v2.CiliumIdentity],
			metrics *Metrics,
		) error {
			fakeClient = c
			pods = p
			ciliumEndpointSlice = ces
			ciliumNode = node
			namespace = ns
			ciliumIdentity = identity
			cesMetrics = metrics
			return nil
		}),
	)
	tlog := hivetest.Logger(t)
	hive.Start(tlog, t.Context())
	labelsfilter.ParseLabelPrefixCfg(tlog, nil, nil, "")
	cesStore, _ := ciliumEndpointSlice.Store(t.Context())
	nodeStore, _ := ciliumNode.Store(t.Context())
	cidStore, _ := ciliumIdentity.Store(t.Context())
	podStore, _ := pods.Store(t.Context())
	nsStore, _ := namespace.Store(t.Context())
	r = newSlimReconciler(fakeClient.CiliumFakeClientset.CiliumV2alpha1(), m, log, cmtypes.DefaultClusterInfo, cesStore, podStore, cidStore, nodeStore, nsStore, cesMetrics, false, false)
	rateLimitConfig, err := getRateLimitConfig(params{Cfg: defaultConfig})
	assert.NoError(t, err)
	cesController := &SlimController{
		Controller: &Controller{
			logger:              log,
			clientset:           fakeClient,
			ciliumEndpointSlice: ciliumEndpointSlice,
			ciliumNodes:         ciliumNode,
			namespace:           namespace,
			rateLimit:           rateLimitConfig,
			doReconciler:        r,
			metrics:             cesMetrics,
			priorityNamespaces:  make(map[string]struct{}),
			syncDelay:           0,
		},
		ipsecEnabled:   false,
		wgEnabled:      false,
		manager:        m,
		reconciler:     r,
		pods:           pods,
		ciliumIdentity: ciliumIdentity,
	}
	cesController.initializeQueue()

	node1 := tu.CreateStoreNode("node1")
	node2 := tu.CreateStoreNode("node2")
	nodeStore.CacheStore().Add(node1)
	nodeStore.CacheStore().Add(node2)

	ns := cidtest.NewNamespace("ns", nil)
	nsStore.CacheStore().Add(ns)

	pod1 := cidtest.NewPod("pod1", "ns", tu.TestLbsA, "node1")
	pod2 := cidtest.NewPod("pod2", "ns", tu.TestLbsA, "node2")
	pod3 := cidtest.NewPod("pod3", "ns", tu.TestLbsB, "node2")
	pod4 := cidtest.NewPod("pod4", "ns", tu.TestLbsB, "node2")
	pod5 := cidtest.NewPod("pod5", "ns", tu.TestLbsA, "node1")
	pod6 := cidtest.NewPod("pod6", "ns", tu.TestLbsA, "node1")
	// pod7 (declared inline as the CES entry below) is intentionally NOT
	// added to the Pod store, simulating a pod deleted while operator was
	// down. The CES still lists it.
	// pod8 exists in the Pod store but no CES lists it yet — simulating a
	// pod that was created while the operator was down.
	pod8 := cidtest.NewPod("pod8", "ns", tu.TestLbsB, "node1")
	// pod9 was recreated with a new UID while ces3 still records the old one.
	pod9 := cidtest.NewPod("pod9", "ns", tu.TestLbsB, "node1")
	pod9.UID = "pod9-new-uid"
	podStore.CacheStore().Add(pod1)
	podStore.CacheStore().Add(pod2)
	podStore.CacheStore().Add(pod3)
	podStore.CacheStore().Add(pod4)
	podStore.CacheStore().Add(pod5)
	podStore.CacheStore().Add(pod6)
	// pod7 is intentionally NOT added to the Pod store.
	podStore.CacheStore().Add(pod8)
	podStore.CacheStore().Add(pod9)

	cid1 := cidtest.NewCIDWithNamespace("1", pod1, ns)
	cid2 := cidtest.NewCIDWithNamespace("2", pod3, ns)
	cidStore.CacheStore().Add(cid1)
	cidStore.CacheStore().Add(cid2)

	cep1 := tu.CreateManagerEndpoint("pod1", 1, "node1")
	cep2 := tu.CreateManagerEndpoint("pod2", 1, "node2")
	cep3 := tu.CreateManagerEndpoint("pod3", 2, "node2")
	cep4 := tu.CreateManagerEndpoint("pod4", 2, "node2")
	ces1 := tu.CreateStoreEndpointSlice("ces1", "ns", []cilium_v2a1.CoreCiliumEndpoint{cep1, cep2, cep3, cep4})
	cesStore.CacheStore().Add(ces1)
	cep5 := tu.CreateManagerEndpoint("pod5", 1, "node1")
	cep6 := tu.CreateManagerEndpoint("pod6", 1, "node1")
	cep7 := tu.CreateManagerEndpoint("pod7", 2, "node1")
	ces2 := tu.CreateStoreEndpointSlice("ces2", "ns", []cilium_v2a1.CoreCiliumEndpoint{cep5, cep6, cep7})
	cesStore.CacheStore().Add(ces2)
	cep9 := tu.CreateManagerEndpoint("pod9", 2, "node1")
	ces3 := tu.CreateStoreEndpointSlice("ces3", "ns", []cilium_v2a1.CoreCiliumEndpoint{cep9})
	cesStore.CacheStore().Add(ces3)
	// ces4 has no CEPs, e.g. it was emptied before the operator went down.
	cesStore.CacheStore().Add(tu.CreateStoreEndpointSlice("ces4", "ns", nil))

	// Delete CID1 to simulate the scenario where a CID was deleted while
	// the operator was down.
	cidStore.CacheStore().Delete(cid1)

	cesController.syncCESsInLocalCache(ciliumNode.Events(t.Context()), ciliumIdentity.Events(t.Context()), ciliumEndpointSlice.Events(t.Context()), pods.Events(t.Context()))

	// CID1 is gone from the identity mapping.
	assert.NotContains(t, m.mapping.cidToGidLabels, cid1)

	// Pods that still exist are in cepData; pod7 (deleted while down) is not.
	for _, pod := range podStore.List() {
		assert.Contains(t, m.mapping.cepData, NewCEPName(pod.Name, "ns"))
	}
	assert.NotContains(t, m.mapping.cepData, NewCEPName("pod7", "ns"))

	// pod8 (added while down) was placed in some CES via phase 5's
	// onPodUpdate — either into an existing CES with capacity or a fresh
	// one if none had room.
	cesName8, ok := m.mapping.getCESName(NewCEPName("pod8", "ns"))
	assert.True(t, ok, "pod8 should be placed in a CES")

	// Some CES(es) should have been enqueued for reconciliation:
	// - ces2 because pod7 was skipped as stale.
	// - the CES that received pod8 (via onPodUpdate's enqueue).
	// - ces3 because pod9 was recreated with a new UID.
	// - ces4 because it is empty.
	assertEnqueued(t, cesController.Controller,
		NewCESKey("ces2", "ns"), NewCESKey(string(cesName8), "ns"), NewCESKey("ces3", "ns"), NewCESKey("ces4", "ns"))

	// Calling onPodUpdate again is idempotent for already-placed pods.
	cesController.onPodUpdate(pod1)
	cesController.onPodUpdate(pod2)
	cesController.onPodUpdate(pod5)
	cesController.onPodUpdate(pod6)
	for _, pod := range podStore.List() {
		assert.Contains(t, m.mapping.cepData, NewCEPName(pod.Name, "ns"))
	}

	cesController.queue.ShutDown()
	hive.Stop(tlog, t.Context())
}

// TestSliceEventsDefault verifies that CES watch events matching the desired
// state (e.g. the informer echoing the reconciler's own writes) don't schedule a
// reconciliation, while any divergence still does.
func TestSliceEventsDefault(t *testing.T) {
	log := hivetest.Logger(t)
	var r *defaultReconciler
	var fakeClient *k8sClient.FakeClientset
	m := newDefaultManager(10, log)
	var ciliumEndpoint resource.Resource[*cilium_v2.CiliumEndpoint]
	var ciliumEndpointSlice resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	var cesMetrics *Metrics
	h := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		metrics.Metric(NewMetrics),
		cell.Invoke(func(
			c *k8sClient.FakeClientset,
			cep resource.Resource[*cilium_v2.CiliumEndpoint],
			ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
			metrics *Metrics,
		) error {
			fakeClient = c
			ciliumEndpoint = cep
			ciliumEndpointSlice = ces
			cesMetrics = metrics
			return nil
		}),
	)
	h.Start(log, t.Context())
	defer h.Stop(log, t.Context())

	cepStore, _ := ciliumEndpoint.Store(t.Context())
	cesStore, _ := ciliumEndpointSlice.Store(t.Context())
	r = newDefaultReconciler(fakeClient.CiliumFakeClientset.CiliumV2alpha1(), m, log, cepStore, cesStore, cesMetrics)

	rateLimitConfig, err := getRateLimitConfig(params{Cfg: defaultConfig})
	require.NoError(t, err)
	cesController := &DefaultController{
		Controller: &Controller{
			logger:              log,
			clientset:           fakeClient,
			ciliumEndpointSlice: ciliumEndpointSlice,
			rateLimit:           rateLimitConfig,
			metrics:             cesMetrics,
			priorityNamespaces:  make(map[string]struct{}),
			syncDelay:           0,
			doReconciler:        r,
		},
		manager:        m,
		reconciler:     r,
		ciliumEndpoint: ciliumEndpoint,
	}
	cesController.initializeQueue()
	defer cesController.queue.ShutDown()

	drainOne := func(t *testing.T) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			require.Equal(c, 1, cesController.queue.Len())
		}, time.Second, 10*time.Millisecond)
		key, priority, _ := cesController.queue.GetWithPriority()
		cesController.queue.Done(key)
		cesController.queue.Forget(key)
		cesController.queueState.dequeue(key, priority)
	}

	cepStore.CacheStore().Add(tu.CreateStoreEndpoint("cep-0", "ns", 1))
	cepStore.CacheStore().Add(tu.CreateStoreEndpoint("cep-1", "ns", 2))
	m.mapping.insertCES(CESName("ces-1"), "ns")
	m.mapping.insertCEP(NewCEPName("cep-0", "ns"), CESName("ces-1"))
	m.mapping.insertCEP(NewCEPName("cep-1", "ns"), CESName("ces-1"))
	key := NewCESKey("ces-1", "ns")

	// The reconciler creates the CES, which the informer then echoes back.
	require.NoError(t, r.reconcileCES(t.Context(), CESName("ces-1")))
	storeKey := NewCESKey("ces-1", "").key()
	var echo *cilium_v2a1.CiliumEndpointSlice
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		obj, exists, _ := cesStore.GetByKey(storeKey)
		require.True(c, exists)
		echo = obj
	}, time.Second, 10*time.Millisecond)

	// The echo doesn't schedule a sync, as there's nothing to reconcile.
	cesController.onSliceUpdate(echo)
	assert.NotContains(t, cesController.queueState.pending, key)
	require.Equal(t, 0, cesController.queue.Len())

	// The same CES with its endpoints in a different order doesn't schedule a
	// sync either.
	reordered := echo.DeepCopy()
	reordered.Endpoints[0], reordered.Endpoints[1] = reordered.Endpoints[1], reordered.Endpoints[0]
	cesController.onSliceUpdate(reordered)
	require.Equal(t, 0, cesController.queue.Len())

	// Any CES that diverged from its desired state is reconciled.
	divergedCases := []struct {
		name   string
		mutate func(*cilium_v2a1.CiliumEndpointSlice)
	}{
		{
			name:   "endpoint missing",
			mutate: func(ces *cilium_v2a1.CiliumEndpointSlice) { ces.Endpoints = ces.Endpoints[:1] },
		},
		{
			name:   "endpoints missing",
			mutate: func(ces *cilium_v2a1.CiliumEndpointSlice) { ces.Endpoints = nil },
		},
		{
			name: "endpoint superfluous",
			mutate: func(ces *cilium_v2a1.CiliumEndpointSlice) {
				ces.Endpoints = append(ces.Endpoints, tu.CreateManagerEndpoint("cep-unmapped", 3, "node1"))
			},
		},
		{
			name: "endpoint replaced by an unmapped one",
			mutate: func(ces *cilium_v2a1.CiliumEndpointSlice) {
				ces.Endpoints[0].Name = "cep-unmapped"
			},
		},
		{
			name:   "endpoint changed",
			mutate: func(ces *cilium_v2a1.CiliumEndpointSlice) { ces.Endpoints[0].IdentityID = 999 },
		},
		{
			name:   "namespace changed",
			mutate: func(ces *cilium_v2a1.CiliumEndpointSlice) { ces.Namespace = "other-ns" },
		},
		{
			name: "no endpoints desired",
			mutate: func(ces *cilium_v2a1.CiliumEndpointSlice) {
				ces.Name = "ces-unmapped"
				ces.Endpoints = nil
			},
		},
	}
	for _, tc := range divergedCases {
		t.Run(tc.name, func(t *testing.T) {
			diverged := echo.DeepCopy()
			tc.mutate(diverged)
			cesController.onSliceUpdate(diverged)
			drainOne(t)
		})
	}

	// A deleted CES is reconciled (i.e. recreated) only if CEPs are still
	// mapped to it.
	cesController.onSliceDelete(tu.CreateStoreEndpointSlice("ces-unmapped", "ns", nil))
	require.Equal(t, 0, cesController.queue.Len())

	cesController.onSliceDelete(echo)
	drainOne(t)
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"context"
	"errors"
	"iter"
	"log/slog"
	"net/netip"
	"sync"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/sets"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/endpointstate"
	"github.com/cilium/cilium/pkg/hive"
	lb "github.com/cilium/cilium/pkg/loadbalancer"
	lbmaps "github.com/cilium/cilium/pkg/loadbalancer/maps"
	"github.com/cilium/cilium/pkg/loadbalancer/reflectors"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/time"
)

type fakeSkipLBEM struct {
	endpointmanager.EndpointManager

	mu   lock.Mutex
	subs map[endpointmanager.Subscriber]struct{}
}

func (f *fakeSkipLBEM) Subscribe(s endpointmanager.Subscriber) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs[s] = struct{}{}
}

func (f *fakeSkipLBEM) Unsubscribe(s endpointmanager.Subscriber) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.subs, s)
}

func (f *fakeSkipLBEM) snapshotSubs() []endpointmanager.Subscriber {
	f.mu.Lock()
	defer f.mu.Unlock()
	subs := make([]endpointmanager.Subscriber, 0, len(f.subs))
	for s := range f.subs {
		subs = append(subs, s)
	}
	return subs
}

func (f *fakeSkipLBEM) subscriberCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.subs)
}

func (f *fakeSkipLBEM) notifyCreated(ns, pod string, cookie uint64) {
	ep := &endpoint.Endpoint{K8sNamespace: ns, K8sPodName: pod, NetNsCookie: cookie}
	for _, s := range f.snapshotSubs() {
		s.EndpointCreated(ep)
	}
}

func (f *fakeSkipLBEM) notifyRestored(ns, pod string, cookie uint64) {
	ep := &endpoint.Endpoint{K8sNamespace: ns, K8sPodName: pod, NetNsCookie: cookie}
	for _, s := range f.snapshotSubs() {
		s.EndpointRestored(ep)
	}
}

func (f *fakeSkipLBEM) notifyDeleted(ns, pod string, cookie uint64) {
	ep := &endpoint.Endpoint{K8sNamespace: ns, K8sPodName: pod, NetNsCookie: cookie}
	for _, s := range f.snapshotSubs() {
		s.EndpointDeleted(ep, endpoint.DeleteConfig{})
	}
}

type observingRestorerPromise struct {
	inner  promise.Promise[endpointstate.Restorer]
	doneCh chan struct{}
	once   sync.Once
	err    error
}

func (p *observingRestorerPromise) Await(ctx context.Context) (endpointstate.Restorer, error) {
	r, err := p.inner.Await(ctx)
	p.once.Do(func() {
		p.err = err
		close(p.doneCh)
	})
	return r, err
}

type fakeEndpointRestorer struct {
	endpointstate.Restorer
	unblockCh <-chan struct{}
	err       error
	doneCh    chan struct{}
}

func (f *fakeEndpointRestorer) WaitForEndpointRestoreWithoutRegeneration(ctx context.Context) error {
	if f.doneCh != nil {
		defer close(f.doneCh)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-f.unblockCh:
		return f.err
	}
}

type memSkipLBMap struct {
	entries lock.Map[lbmaps.SkipLB4Key, struct{}]

	mu        lock.Mutex
	deletes   map[uint64]int
	deleteErr map[uint64]error
}

func (f *memSkipLBMap) AddLB4(cookie uint64, ip netip.Addr, port uint16) error {
	f.entries.Store(lbmaps.SkipLB4Key{NetnsCookie: cookie, Address: ip.As4(), Port: port}, struct{}{})
	return nil
}

func (f *memSkipLBMap) AddLB6(uint64, netip.Addr, uint16) error { return nil }

func (f *memSkipLBMap) DeleteLB4(k *lbmaps.SkipLB4Key) error {
	f.mu.Lock()
	if err := f.deleteErr[k.NetnsCookie]; err != nil {
		f.mu.Unlock()
		return err
	}
	if f.deletes == nil {
		f.deletes = map[uint64]int{}
	}
	f.deletes[k.NetnsCookie]++
	f.mu.Unlock()
	f.entries.Delete(*k)
	return nil
}

func (f *memSkipLBMap) DeleteLB6(*lbmaps.SkipLB6Key) error { return nil }

func (f *memSkipLBMap) AllLB4() iter.Seq2[*lbmaps.SkipLB4Key, *lbmaps.SkipLB4Value] {
	return func(yield func(*lbmaps.SkipLB4Key, *lbmaps.SkipLB4Value) bool) {
		f.entries.Range(func(k lbmaps.SkipLB4Key, _ struct{}) bool {
			return yield(&k, &lbmaps.SkipLB4Value{})
		})
	}
}

func (f *memSkipLBMap) AllLB6() iter.Seq2[*lbmaps.SkipLB6Key, *lbmaps.SkipLB6Value] {
	return func(func(*lbmaps.SkipLB6Key, *lbmaps.SkipLB6Value) bool) {}
}

func (f *memSkipLBMap) hasLB4Cookie(cookie uint64) bool {
	for k := range f.AllLB4() {
		if k.NetnsCookie == cookie {
			return true
		}
	}
	return false
}

func (f *memSkipLBMap) deleteCount(cookie uint64) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deletes[cookie]
}

type testSkipLBConfig struct {
	netnsCookieSupport bool
	restoreErr         error
	rejectPromiseErr   error
}

type testSkipLBHarness struct {
	hive           *hive.Hive
	log            *slog.Logger
	db             *statedb.DB
	tbl            statedb.RWTable[*desiredSkipLB]
	em             *fakeSkipLBEM
	skipMap        *memSkipLBMap
	restoreUnblock chan struct{}
	restoreDone    chan struct{}
	promiseObs     *observingRestorerPromise
}

func newTestSkipLBHarness(t *testing.T, cfg testSkipLBConfig) *testSkipLBHarness {
	t.Helper()
	log := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
	h := &testSkipLBHarness{
		log:            log,
		em:             &fakeSkipLBEM{subs: map[endpointmanager.Subscriber]struct{}{}},
		skipMap:        &memSkipLBMap{},
		restoreUnblock: make(chan struct{}),
		restoreDone:    make(chan struct{}),
	}
	resolver, restorerPromise := promise.New[endpointstate.Restorer]()
	if cfg.rejectPromiseErr != nil {
		resolver.Reject(cfg.rejectPromiseErr)
		h.promiseObs = &observingRestorerPromise{inner: restorerPromise, doneCh: h.restoreDone}
		restorerPromise = h.promiseObs
	} else {
		resolver.Resolve(&fakeEndpointRestorer{
			unblockCh: h.restoreUnblock,
			err:       cfg.restoreErr,
			doneCh:    h.restoreDone,
		})
	}

	h.hive = hive.New(cell.Module("test-skiplb", "Test SkipLB",
		cell.Provide(
			func() Config { return lrpAgentConfig{enableLocalRedirectPolicy: true} },
			func() lbmaps.SkipLBMap { return h.skipMap },
			func() endpointmanager.EndpointManager { return h.em },
			func() promise.Promise[endpointstate.Restorer] { return restorerPromise },
			func() reflectors.HaveNetNSCookieSupport { return func() bool { return cfg.netnsCookieSupport } },
			newDesiredSkipLBTable,
		),
		cell.Invoke(
			registerSkipLBReconciler,
			func(db *statedb.DB, tbl statedb.RWTable[*desiredSkipLB]) { h.db, h.tbl = db, tbl },
		),
	))
	require.NoError(t, h.hive.Populate(log))
	return h
}

func (h *testSkipLBHarness) start(t *testing.T) {
	t.Helper()
	require.NoError(t, h.hive.Start(h.log, t.Context()))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		assert.NoError(t, h.hive.Stop(h.log, stopCtx))
	})
}

func (h *testSkipLBHarness) insertDesired(lrpID lb.ServiceName, pod string, fe lb.L3n4Addr) {
	wtxn := h.db.WriteTxn(h.tbl)
	dsl := newDesiredSkipLB(lrpID, pod)
	dsl.SkipRedirectForFrontends[lrpID] = []lb.L3n4Addr{fe}
	h.tbl.Insert(wtxn, dsl)
	wtxn.Commit()
}

func (h *testSkipLBHarness) awaitReconciled(t *testing.T, pod string, fe lb.L3n4Addr, activeCookie, staleCookie uint64) {
	t.Helper()
	wantEntry := reconciledSkipLBEntry{cookie: activeCookie, addr: fe}
	require.Eventually(t, func() bool {
		rtxn := h.db.ReadTxn()
		initDone, _ := h.tbl.Initialized(rtxn)
		obj, _, found := h.tbl.Get(rtxn, desiredSkipLBPodIndex.Query(pod))
		return initDone && found && obj.NetnsCookie != nil && *obj.NetnsCookie == activeCookie &&
			obj.Status.Kind == reconciler.StatusKindDone && obj.reconciledEntries.Has(wantEntry) &&
			(staleCookie == 0 || !h.skipMap.hasLB4Cookie(staleCookie))
	}, 5*time.Second, 10*time.Millisecond)
	require.True(t, h.skipMap.hasLB4Cookie(activeCookie))
	assert.Zero(t, h.skipMap.deleteCount(activeCookie))
	if staleCookie != 0 {
		assert.Equal(t, 1, h.skipMap.deleteCount(staleCookie))
	}
}

func (h *testSkipLBHarness) stopAndAssertUnreleased(t *testing.T, cookies ...uint64) {
	t.Helper()
	stopCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, h.hive.Stop(h.log, stopCtx))

	assert.Zero(t, h.em.subscriberCount())
	rtxn := h.db.ReadTxn()
	initialized, _ := h.tbl.Initialized(rtxn)
	assert.False(t, initialized)
	assert.Equal(t, []string{"skiplb-endpoint-restore"}, h.tbl.PendingInitializers(rtxn))
	for _, cookie := range cookies {
		assert.True(t, h.skipMap.hasLB4Cookie(cookie))
		assert.Zero(t, h.skipMap.deleteCount(cookie))
	}
}

func TestSkipLBReconcilerEndpointRestore(t *testing.T) {
	const (
		pod          = "kube-system/nld"
		activeCookie = uint64(4242)
		staleCookie  = uint64(9999)
	)
	feIP := netip.MustParseAddr("169.254.20.10")
	feAddr := lb.NewL3n4Addr(lb.UDP, cmtypes.AddrClusterFrom(feIP, 0), 53, lb.ScopeExternal)
	lrpID := lb.NewServiceName("kube-system", "nld-lrp")

	t.Run("waits for restore before pruning", func(t *testing.T) {
		h := newTestSkipLBHarness(t, testSkipLBConfig{netnsCookieSupport: true})
		require.NoError(t, h.skipMap.AddLB4(activeCookie, feIP, 53))
		require.NoError(t, h.skipMap.AddLB4(staleCookie, feIP, 53))
		h.start(t)
		h.insertDesired(lrpID, pod, feAddr)

		rtxn := h.db.ReadTxn()
		initialized, _ := h.tbl.Initialized(rtxn)
		require.False(t, initialized)
		require.Equal(t, []string{"skiplb-endpoint-restore"}, h.tbl.PendingInitializers(rtxn))
		require.True(t, h.skipMap.hasLB4Cookie(activeCookie))
		require.True(t, h.skipMap.hasLB4Cookie(staleCookie))
		assert.Zero(t, h.skipMap.deleteCount(activeCookie))

		h.em.notifyRestored("kube-system", "nld", activeCookie)
		close(h.restoreUnblock)
		h.awaitReconciled(t, pod, feAddr, activeCookie, staleCookie)
	})

	t.Run("captures restore callback delivered before Start", func(t *testing.T) {
		h := newTestSkipLBHarness(t, testSkipLBConfig{netnsCookieSupport: true})
		require.NoError(t, h.skipMap.AddLB4(activeCookie, feIP, 53))
		require.NoError(t, h.skipMap.AddLB4(staleCookie, feIP, 53))
		h.insertDesired(lrpID, pod, feAddr)

		h.em.notifyRestored("kube-system", "nld", activeCookie)
		close(h.restoreUnblock)
		h.start(t)
		h.awaitReconciled(t, pod, feAddr, activeCookie, staleCookie)
	})

	t.Run("preserves restored pod when stale endpoint is deleted during restore", func(t *testing.T) {
		h := newTestSkipLBHarness(t, testSkipLBConfig{netnsCookieSupport: true})
		require.NoError(t, h.skipMap.AddLB4(activeCookie, feIP, 53))
		require.NoError(t, h.skipMap.AddLB4(staleCookie, feIP, 53))
		h.start(t)
		h.insertDesired(lrpID, pod, feAddr)

		h.em.notifyRestored("kube-system", "nld", activeCookie)
		h.em.notifyDeleted("kube-system", "nld", staleCookie)
		h.em.notifyDeleted("kube-system", "nld", 0)
		close(h.restoreUnblock)
		h.awaitReconciled(t, pod, feAddr, activeCookie, staleCookie)
	})

	t.Run("reconciles fresh pod on late EndpointCreated", func(t *testing.T) {
		const newCookie = uint64(5151)
		h := newTestSkipLBHarness(t, testSkipLBConfig{netnsCookieSupport: true})
		close(h.restoreUnblock)
		h.start(t)

		require.Eventually(t, func() bool {
			initialized, _ := h.tbl.Initialized(h.db.ReadTxn())
			return initialized
		}, 5*time.Second, 10*time.Millisecond)

		h.insertDesired(lrpID, "kube-system/nld-new", feAddr)
		h.em.notifyCreated("kube-system", "nld-new", newCookie)
		h.awaitReconciled(t, "kube-system/nld-new", feAddr, newCookie, 0)
	})

	t.Run("cleans up old cookie on cookie replacement", func(t *testing.T) {
		const (
			oldCookie   = uint64(777)
			newCookie   = uint64(888)
			thirdCookie = uint64(999)
		)
		h := newTestSkipLBHarness(t, testSkipLBConfig{netnsCookieSupport: true})
		close(h.restoreUnblock)
		h.start(t)

		h.insertDesired(lrpID, pod, feAddr)
		h.em.notifyCreated("kube-system", "nld", oldCookie)
		h.awaitReconciled(t, pod, feAddr, oldCookie, 0)

		// Replace cookie while redirects are still active: oldCookie must be
		// deleted from BPF and newCookie inserted.
		h.em.notifyCreated("kube-system", "nld", newCookie)
		h.awaitReconciled(t, pod, feAddr, newCookie, oldCookie)

		// Clear redirects without running Update first, then replace cookie:
		// Update must delete newCookie (the reconciled cookie), not thirdCookie.
		wtxn := h.db.WriteTxn(h.tbl)
		old, _, found := h.tbl.Get(wtxn, desiredSkipLBPodIndex.Query(pod))
		require.True(t, found)
		cleared := old.clone()
		cleared.SkipRedirectForFrontends = nil
		cleared.Status = reconciler.Status{}
		h.tbl.Insert(wtxn, cleared)
		wtxn.Commit()

		h.em.notifyCreated("kube-system", "nld", thirdCookie)
		require.Eventually(t, func() bool {
			obj, _, found := h.tbl.Get(h.db.ReadTxn(), desiredSkipLBPodIndex.Query(pod))
			return found && obj.NetnsCookie != nil && *obj.NetnsCookie == thirdCookie &&
				obj.Status.Kind == reconciler.StatusKindDone && len(obj.reconciledEntries) == 0 &&
				!h.skipMap.hasLB4Cookie(newCookie)
		}, 5*time.Second, 10*time.Millisecond)
		assert.False(t, h.skipMap.hasLB4Cookie(thirdCookie))
		assert.Equal(t, 1, h.skipMap.deleteCount(newCookie))
		assert.Zero(t, h.skipMap.deleteCount(thirdCookie))
	})

	t.Run("keeps initializer unreleased on early stop", func(t *testing.T) {
		h := newTestSkipLBHarness(t, testSkipLBConfig{netnsCookieSupport: true})
		require.NoError(t, h.skipMap.AddLB4(activeCookie, feIP, 53))
		require.Equal(t, 1, h.em.subscriberCount())
		require.NoError(t, h.hive.Start(h.log, t.Context()))

		h.stopAndAssertUnreleased(t, activeCookie)
	})

	t.Run("keeps initializer unreleased on restore error", func(t *testing.T) {
		h := newTestSkipLBHarness(t, testSkipLBConfig{
			netnsCookieSupport: true,
			restoreErr:         errors.New("restore failed"),
		})
		require.NoError(t, h.skipMap.AddLB4(activeCookie, feIP, 53))
		require.NoError(t, h.skipMap.AddLB4(staleCookie, feIP, 53))
		require.NoError(t, h.hive.Start(h.log, t.Context()))

		close(h.restoreUnblock)
		select {
		case <-h.restoreDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for restore error")
		}

		h.stopAndAssertUnreleased(t, activeCookie, staleCookie)
	})

	t.Run("keeps initializer unreleased on restorer promise rejection", func(t *testing.T) {
		rejectErr := errors.New("restorer rejected")
		h := newTestSkipLBHarness(t, testSkipLBConfig{
			netnsCookieSupport: true,
			rejectPromiseErr:   rejectErr,
		})
		require.NoError(t, h.skipMap.AddLB4(activeCookie, feIP, 53))
		require.NoError(t, h.skipMap.AddLB4(staleCookie, feIP, 53))
		require.NoError(t, h.hive.Start(h.log, t.Context()))

		select {
		case <-h.restoreDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for restorer promise rejection")
		}
		require.ErrorIs(t, h.promiseObs.err, rejectErr)

		h.stopAndAssertUnreleased(t, activeCookie, staleCookie)
	})

	t.Run("releases immediately without netns cookie support", func(t *testing.T) {
		h := newTestSkipLBHarness(t, testSkipLBConfig{netnsCookieSupport: false})
		h.start(t)

		require.Eventually(t, func() bool {
			initialized, _ := h.tbl.Initialized(h.db.ReadTxn())
			return initialized
		}, 5*time.Second, 10*time.Millisecond)

		h.em.notifyRestored("kube-system", "nld", activeCookie)
		assert.Zero(t, h.tbl.NumObjects(h.db.ReadTxn()))
	})
}

func TestSkipLBOpsUpdateRetainsFailedDelete(t *testing.T) {
	const (
		oldCookie = uint64(777)
		newCookie = uint64(888)
	)
	feIP := netip.MustParseAddr("169.254.20.10")
	feAddr := lb.NewL3n4Addr(lb.UDP, cmtypes.AddrClusterFrom(feIP, 0), 53, lb.ScopeExternal)
	lrpID := lb.NewServiceName("kube-system", "nld-lrp")

	m := &memSkipLBMap{deleteErr: map[uint64]error{oldCookie: errors.New("bpf delete failed")}}
	require.NoError(t, m.AddLB4(oldCookie, feIP, 53))
	ops := &skiplbOps{m: m}

	c := newCookie
	dsl := &desiredSkipLB{
		PodNamespacedName:        "kube-system/nld",
		LRPID:                    lrpID,
		SkipRedirectForFrontends: map[lb.ServiceName][]lb.L3n4Addr{lrpID: {feAddr}},
		reconciledEntries:        sets.New(reconciledSkipLBEntry{cookie: oldCookie, addr: feAddr}),
		NetnsCookie:              &c,
	}

	err := ops.Update(t.Context(), nil, 0, dsl)
	require.Error(t, err)
	assert.True(t, m.hasLB4Cookie(newCookie))
	assert.True(t, m.hasLB4Cookie(oldCookie))
	assert.True(t, dsl.reconciledEntries.Has(reconciledSkipLBEntry{cookie: oldCookie, addr: feAddr}))
	assert.True(t, dsl.reconciledEntries.Has(reconciledSkipLBEntry{cookie: newCookie, addr: feAddr}))

	// Clear the injected delete error and retry: oldCookie must now be removed.
	delete(m.deleteErr, oldCookie)
	require.NoError(t, ops.Update(t.Context(), nil, 0, dsl))
	assert.False(t, m.hasLB4Cookie(oldCookie))
	assert.True(t, m.hasLB4Cookie(newCookie))
	assert.Equal(t, sets.New(reconciledSkipLBEntry{cookie: newCookie, addr: feAddr}), dsl.reconciledEntries)

	// Delete must remove the reconciled entry using its recorded cookie.
	require.NoError(t, ops.Delete(t.Context(), nil, 0, dsl))
	assert.False(t, m.hasLB4Cookie(newCookie))
}

func TestSkipLBEndpointCreated(t *testing.T) {
	const pod = "kube-system/nld"
	feAddr := lb.NewL3n4Addr(lb.UDP, cmtypes.AddrClusterFrom(netip.MustParseAddr("169.254.20.10"), 0), 53, lb.ScopeExternal)
	lrpID := lb.NewServiceName("kube-system", "nld-lrp")
	withFE := map[lb.ServiceName][]lb.L3n4Addr{lrpID: {feAddr}}
	emptyFE := map[lb.ServiceName][]lb.L3n4Addr{lrpID: {}}
	reconciled777 := sets.New(reconciledSkipLBEntry{cookie: 777, addr: feAddr})

	makeRow := func(redirects map[lb.ServiceName][]lb.L3n4Addr, reconciled sets.Set[reconciledSkipLBEntry], cookie uint64, status reconciler.Status) *desiredSkipLB {
		dsl := &desiredSkipLB{
			PodNamespacedName:        pod,
			LRPID:                    lrpID,
			SkipRedirectForFrontends: redirects,
			reconciledEntries:        reconciled,
			Status:                   status,
		}
		if cookie != 0 {
			dsl.NetnsCookie = &cookie
		}
		return dsl
	}

	tests := []struct {
		name         string
		cookieSupp   bool
		initial      *desiredSkipLB
		cookie       uint64
		wantFound    bool
		wantCookie   uint64
		wantStatus   reconciler.StatusKind
		unchangedRev bool
	}{
		{
			name:       "marks pending when redirects exist",
			cookieSupp: true,
			initial:    makeRow(withFE, nil, 0, reconciler.Status{}),
			cookie:     777,
			wantFound:  true,
			wantCookie: 777,
			wantStatus: reconciler.StatusKindPending,
		},
		{
			name:       "marks pending when same cookie has unset status",
			cookieSupp: true,
			initial:    makeRow(withFE, nil, 777, reconciler.Status{}),
			cookie:     777,
			wantFound:  true,
			wantCookie: 777,
			wantStatus: reconciler.StatusKindPending,
		},
		{
			name:         "no-op duplicate when Pending",
			cookieSupp:   true,
			initial:      makeRow(withFE, nil, 777, reconciler.StatusPending()),
			cookie:       777,
			wantFound:    true,
			wantCookie:   777,
			wantStatus:   reconciler.StatusKindPending,
			unchangedRev: true,
		},
		{
			name:         "no-op duplicate when Done",
			cookieSupp:   true,
			initial:      makeRow(withFE, nil, 777, reconciler.StatusDone()),
			cookie:       777,
			wantFound:    true,
			wantCookie:   777,
			wantStatus:   reconciler.StatusKindDone,
			unchangedRev: true,
		},
		{
			name:         "no-op duplicate when Error",
			cookieSupp:   true,
			initial:      makeRow(withFE, nil, 777, reconciler.StatusError(errors.New("bpf"))),
			cookie:       777,
			wantFound:    true,
			wantCookie:   777,
			wantStatus:   reconciler.StatusKindError,
			unchangedRev: true,
		},
		{
			name:       "marks pending when cookie changes",
			cookieSupp: true,
			initial:    makeRow(withFE, nil, 777, reconciler.StatusDone()),
			cookie:     888,
			wantFound:  true,
			wantCookie: 888,
			wantStatus: reconciler.StatusKindPending,
		},
		{
			name:       "clears stale Done status on cookie change with empty redirects",
			cookieSupp: true,
			initial:    makeRow(emptyFE, nil, 777, reconciler.StatusDone()),
			cookie:     888,
			wantFound:  true,
			wantCookie: 888,
			wantStatus: reconciler.StatusKindUnset,
		},
		{
			name:       "marks pending when reconciled entries exist on cookie change",
			cookieSupp: true,
			initial:    makeRow(emptyFE, reconciled777, 777, reconciler.StatusDone()),
			cookie:     888,
			wantFound:  true,
			wantCookie: 888,
			wantStatus: reconciler.StatusKindPending,
		},
		{
			name:       "marks pending when reconciled entries exist with unset status",
			cookieSupp: true,
			initial:    makeRow(emptyFE, reconciled777, 777, reconciler.Status{}),
			cookie:     777,
			wantFound:  true,
			wantCookie: 777,
			wantStatus: reconciler.StatusKindPending,
		},
		{
			name:       "stays unset with empty redirect slice",
			cookieSupp: true,
			initial:    makeRow(emptyFE, nil, 0, reconciler.Status{}),
			cookie:     777,
			wantFound:  true,
			wantCookie: 777,
			wantStatus: reconciler.StatusKindUnset,
		},
		{
			name:       "creates unset row for new pod",
			cookieSupp: true,
			cookie:     777,
			wantFound:  true,
			wantCookie: 777,
			wantStatus: reconciler.StatusKindUnset,
		},
		{
			name:       "ignores zero cookie",
			cookieSupp: true,
			cookie:     0,
			wantFound:  false,
		},
		{
			name:       "ignores callback without cookie support",
			cookieSupp: false,
			cookie:     777,
			wantFound:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := statedb.New()
			tbl, err := newDesiredSkipLBTable(db)
			require.NoError(t, err)

			var revBefore statedb.Revision
			if tc.initial != nil {
				wtxn := db.WriteTxn(tbl)
				tbl.Insert(wtxn, tc.initial.clone())
				wtxn.Commit()
				_, revBefore, _ = tbl.Get(db.ReadTxn(), desiredSkipLBPodIndex.Query(pod))
			}

			sub := &skiplbEndpointSubscriber{db: db, desiredSkipLB: tbl, netnsCookieSupport: func() bool { return tc.cookieSupp }}
			sub.EndpointCreated(&endpoint.Endpoint{K8sNamespace: "kube-system", K8sPodName: "nld", NetNsCookie: tc.cookie})

			obj, revAfter, found := tbl.Get(db.ReadTxn(), desiredSkipLBPodIndex.Query(pod))
			require.Equal(t, tc.wantFound, found)
			if !tc.wantFound {
				return
			}
			require.NotNil(t, obj.NetnsCookie)
			assert.Equal(t, tc.wantCookie, *obj.NetnsCookie)
			assert.Equal(t, tc.wantStatus, obj.Status.Kind)
			if tc.unchangedRev {
				assert.Equal(t, revBefore, revAfter)
			}
		})
	}
}

func TestSkipLBEndpointDeleted(t *testing.T) {
	const pod = "kube-system/nld"

	tests := []struct {
		name         string
		cookieSupp   bool
		storedCookie uint64
		deleteCookie uint64
		wantFound    bool
	}{
		{
			name:         "deletes row on matching cookie",
			cookieSupp:   true,
			storedCookie: 777,
			deleteCookie: 777,
			wantFound:    false,
		},
		{
			name:         "keeps row on mismatched stale cookie",
			cookieSupp:   true,
			storedCookie: 888,
			deleteCookie: 777,
			wantFound:    true,
		},
		{
			name:         "keeps row on zero stale cookie when cookie populated",
			cookieSupp:   true,
			storedCookie: 888,
			deleteCookie: 0,
			wantFound:    true,
		},
		{
			name:         "deletes row when stored cookie is unset",
			cookieSupp:   true,
			storedCookie: 0,
			deleteCookie: 777,
			wantFound:    false,
		},
		{
			name:         "deletes cookie-less row on zero cookie",
			cookieSupp:   true,
			storedCookie: 0,
			deleteCookie: 0,
			wantFound:    false,
		},
		{
			name:         "ignores callback without cookie support",
			cookieSupp:   false,
			storedCookie: 777,
			deleteCookie: 777,
			wantFound:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := statedb.New()
			tbl, err := newDesiredSkipLBTable(db)
			require.NoError(t, err)

			dsl := newDesiredSkipLB(lb.NewServiceName("kube-system", "nld-lrp"), pod)
			if tc.storedCookie != 0 {
				cookie := tc.storedCookie
				dsl.NetnsCookie = &cookie
			}
			wtxn := db.WriteTxn(tbl)
			tbl.Insert(wtxn, dsl)
			wtxn.Commit()
			_, revBefore, _ := tbl.Get(db.ReadTxn(), desiredSkipLBPodIndex.Query(pod))

			sub := &skiplbEndpointSubscriber{db: db, desiredSkipLB: tbl, netnsCookieSupport: func() bool { return tc.cookieSupp }}
			sub.EndpointDeleted(&endpoint.Endpoint{K8sNamespace: "kube-system", K8sPodName: "nld", NetNsCookie: tc.deleteCookie}, endpoint.DeleteConfig{})

			_, revAfter, found := tbl.Get(db.ReadTxn(), desiredSkipLBPodIndex.Query(pod))
			require.Equal(t, tc.wantFound, found)
			if tc.wantFound {
				assert.Equal(t, revBefore, revAfter)
			}
		})
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package identitygc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/google/go-cmp/cmp"
	prometheustestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sTesting "k8s.io/client-go/testing"

	"github.com/cilium/cilium/operator/k8s"
	tu "github.com/cilium/cilium/operator/pkg/ciliumendpointslice/testutils"
	"github.com/cilium/cilium/pkg/hive"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	cilium_v2a1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/k8s/identitybackend"
	"github.com/cilium/cilium/pkg/k8s/resource"
	"github.com/cilium/cilium/pkg/rate"
	"github.com/cilium/cilium/pkg/testutils"
)

func TestUsedIdentitiesInCESs(t *testing.T) {
	var fakeClient *k8sClient.FakeClientset
	var ciliumEndpointSlice resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	hive := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		cell.Invoke(func(c *k8sClient.FakeClientset, ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice]) error {
			fakeClient = c
			ciliumEndpointSlice = ces
			return nil
		}),
	)
	tlog := hivetest.Logger(t)
	err := hive.Start(tlog, t.Context())
	if err != nil {
		t.Fatalf("unable to start hive for the test: %s", err)
	}

	cesStore, _ := ciliumEndpointSlice.Store(t.Context())

	// Empty store.
	gotIdentities := usedIdentitiesInCESs(cesStore)
	wantIdentities := make(map[string]bool)
	assertEqualIDs(t, wantIdentities, gotIdentities)

	// 5 IDs in the store.
	cesA := tu.CreateCESWithIDs("cesA", []int64{1, 2, 3, 4, 5})
	fakeClient.CiliumV2alpha1().CiliumEndpointSlices().Create(t.Context(), cesA, meta_v1.CreateOptions{})
	err = testutils.WaitUntil(isCESPresent("cesA", cesStore), time.Second)
	if err != nil {
		t.Fatalf("cesA not present in the store after timeout: %s", err)
	}
	wantIdentities["1"] = true
	wantIdentities["2"] = true
	wantIdentities["3"] = true
	wantIdentities["4"] = true
	wantIdentities["5"] = true
	gotIdentities = usedIdentitiesInCESs(cesStore)
	assertEqualIDs(t, wantIdentities, gotIdentities)

	// 10 IDs in the store.
	cesB := tu.CreateCESWithIDs("cesB", []int64{10, 20, 30, 40, 50})
	fakeClient.CiliumV2alpha1().CiliumEndpointSlices().Create(t.Context(), cesB, meta_v1.CreateOptions{})
	err = testutils.WaitUntil(isCESPresent("cesB", cesStore), time.Second)
	if err != nil {
		t.Fatalf("cesB not present in the store after timeout: %s", err)
	}
	wantIdentities["10"] = true
	wantIdentities["20"] = true
	wantIdentities["30"] = true
	wantIdentities["40"] = true
	wantIdentities["50"] = true
	gotIdentities = usedIdentitiesInCESs(cesStore)
	assertEqualIDs(t, wantIdentities, gotIdentities)

	err = hive.Stop(tlog, t.Context())
	if err != nil {
		t.Fatalf("unable to stop hive for the test: %s", err)
	}
}

func isCESPresent(cesName string, cesStore resource.Store[*cilium_v2a1.CiliumEndpointSlice]) testutils.ConditionFunc {
	return func() bool {
		_, exists, _ := cesStore.GetByKey(resource.Key{Name: cesName})
		return exists
	}
}

func assertEqualIDs(t *testing.T, wantIdentities, gotIdentities map[string]bool) {
	t.Helper()
	if diff := cmp.Diff(wantIdentities, gotIdentities); diff != "" {
		t.Errorf("Unexpected Identites in the CES store (-want +got): \n%s", diff)
	}
}

// TestHeartbeatUpdater verifies that an unused identity is marked and then
// deleted by consecutive GC passes, without unnecessarily deferring the
// deletion by another heartbeat period. An identity with an endpoint must
// survive.
func TestHeartbeatUpdater(t *testing.T) {
	const (
		unused = "88888"
		inUse  = "99999"
	)

	var (
		fakeClient  *k8sClient.FakeClientset
		identityRes resource.Resource[*cilium_v2.CiliumIdentity]
		cepRes      resource.Resource[*cilium_v2.CiliumEndpoint]
	)
	h := hive.New(
		k8sClient.FakeClientCell(),
		k8s.ResourcesCell,
		cell.Invoke(func(c *k8sClient.FakeClientset, id resource.Resource[*cilium_v2.CiliumIdentity], cep resource.Resource[*cilium_v2.CiliumEndpoint]) error {
			fakeClient, identityRes, cepRes = c, id, cep
			if err := setupCiliumIdentities(t, c); err != nil {
				return err
			}
			return setupCiliumEndpoint(t, c)
		}),
	)

	ctx := t.Context()
	tlog := hivetest.Logger(t)
	if err := h.Start(tlog, ctx); err != nil {
		t.Fatalf("failed to start: %s", err)
	}
	t.Cleanup(func() {
		// t.Context() is cancelled before cleanup runs, so use a fresh
		// context to stop the hive.
		if err := h.Stop(tlog, context.Background()); err != nil {
			t.Fatalf("failed to stop: %s", err)
		}
	})

	// Store waits for the initial listing, so both identities are present.
	idStore, err := identityRes.Store(ctx)
	require.NoError(t, err)

	identity := &identityEvents{
		Resource: identityRes,
		events:   make(chan resource.Event[*cilium_v2.CiliumIdentity]),
	}
	igc := &GC{
		logger:         tlog,
		clientset:      fakeClient.CiliumV2().CiliumIdentities(),
		identity:       identity,
		ciliumEndpoint: cepRes,
		heartbeatStore: newHeartbeatStore(time.Hour, tlog),
		rateLimiter:    rate.NewLimiter(time.Minute, 100),
		metrics:        NewMetrics(),
	}
	t.Cleanup(igc.rateLimiter.Stop)
	// Pretend the operator has been running longer than the heartbeat timeout
	// so the startup grace period does not keep identities alive.
	igc.heartbeatStore.firstRun = time.Now().Add(-2 * time.Hour)

	updaterDone := make(chan struct{})
	go func() {
		defer close(updaterDone)
		_ = igc.runHeartbeatUpdater(ctx)
	}()

	getIdentity := func(name string) (*cilium_v2.CiliumIdentity, error) {
		return fakeClient.CiliumV2().CiliumIdentities().Get(ctx, name, meta_v1.GetOptions{})
	}

	// First pass marks the unused identity for deletion and leaves the in-use
	// one alone.
	require.NoError(t, igc.gc(ctx))
	marked, err := getIdentity(unused)
	require.NoError(t, err)
	require.Contains(t, marked.Annotations, identitybackend.HeartBeatAnnotation)
	_, err = getIdentity(inUse)
	require.NoError(t, err)

	// The mark-for-deletion write comes back through the informer as an
	// Upsert. It must not keep the identity alive.
	identity.feed(t, resource.Upsert, marked)

	// Wait for the store to observe the annotation so the next pass evaluates
	// the identity for deletion.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		obj, exists, err := idStore.GetByKey(resource.Key{Name: unused})
		if assert.NoError(c, err) && assert.True(c, exists) {
			assert.Contains(c, obj.Annotations, identitybackend.HeartBeatAnnotation)
		}
	}, time.Second, 10*time.Millisecond)

	// Second pass deletes the unused identity and the in-use one survives.
	require.NoError(t, igc.gc(ctx))
	_, err = getIdentity(unused)
	require.True(t, k8serrors.IsNotFound(err), "unused identity should be deleted, got %v", err)
	_, err = getIdentity(inUse)
	require.NoError(t, err)

	close(identity.events)
	select {
	case <-updaterDone:
	case <-time.After(10 * time.Second):
		t.Fatal("runHeartbeatUpdater did not exit")
	}
}

type identityEvents struct {
	resource.Resource[*cilium_v2.CiliumIdentity]
	events chan resource.Event[*cilium_v2.CiliumIdentity]
}

func (r *identityEvents) Events(context.Context, ...resource.EventsOpt) <-chan resource.Event[*cilium_v2.CiliumIdentity] {
	return r.events
}

// feed delivers an event to runHeartbeatUpdater and blocks until it has been
// processed.
func (r *identityEvents) feed(t *testing.T, kind resource.EventKind, obj *cilium_v2.CiliumIdentity) {
	t.Helper()
	done := make(chan error)
	r.events <- resource.Event[*cilium_v2.CiliumIdentity]{
		Kind:   kind,
		Object: obj,
		Done:   func(err error) { done <- err },
	}
	require.NoError(t, <-done)
}

// TestCRDGCMetrics verifies that GC.gc records run count and latency metrics
// with the expected outcome on successful sweeps, early error returns, and
// context cancellation.
func TestCRDGCMetrics(t *testing.T) {
	errStore := errors.New("cep store unavailable")
	errUpdate := errors.New("update failed")
	errDelete := errors.New("delete failed")

	tests := []struct {
		name              string
		cepStoreErr       error
		updateIdentityErr error
		deleteIdentityErr error
		cancelCtxMidSweep bool
		wantErr           error
		wantOutcome       string
	}{
		{
			name:        "successful sweep records success outcome",
			wantOutcome: LabelValueOutcomeSuccess,
		},
		{
			name:        "CEP store error records fail outcome",
			cepStoreErr: errStore,
			wantErr:     errStore,
			wantOutcome: LabelValueOutcomeFail,
		},
		{
			name:              "update identity error records fail outcome",
			updateIdentityErr: errUpdate,
			wantErr:           errUpdate,
			wantOutcome:       LabelValueOutcomeFail,
		},
		{
			name:              "delete identity error records fail outcome",
			deleteIdentityErr: errDelete,
			wantErr:           errDelete,
			wantOutcome:       LabelValueOutcomeFail,
		},
		{
			name:              "canceled context records fail outcome",
			cancelCtxMidSweep: true,
			wantOutcome:       LabelValueOutcomeFail,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var (
				fakeClient  *k8sClient.FakeClientset
				identityRes resource.Resource[*cilium_v2.CiliumIdentity]
				cepRes      resource.Resource[*cilium_v2.CiliumEndpoint]
			)
			h := hive.New(
				k8sClient.FakeClientCell(),
				k8s.ResourcesCell,
				cell.Invoke(func(c *k8sClient.FakeClientset, id resource.Resource[*cilium_v2.CiliumIdentity], cep resource.Resource[*cilium_v2.CiliumEndpoint]) error {
					fakeClient, identityRes, cepRes = c, id, cep
					identities := []*cilium_v2.CiliumIdentity{
						// Unmarked identity exercises the updateIdentity path.
						{ObjectMeta: meta_v1.ObjectMeta{Name: "88888"}},
						// Pre-marked identity exercises the deleteIdentity path.
						{ObjectMeta: meta_v1.ObjectMeta{
							Name:        "77777",
							Annotations: map[string]string{identitybackend.HeartBeatAnnotation: time.Now().Add(-time.Hour).Format(time.RFC3339Nano)},
						}},
					}
					for _, obj := range identities {
						if _, err := c.CiliumV2().CiliumIdentities().Create(t.Context(), obj, meta_v1.CreateOptions{}); err != nil {
							return err
						}
					}
					return nil
				}),
			)

			tlog := hivetest.Logger(t)
			require.NoError(t, h.Start(tlog, t.Context()))
			t.Cleanup(func() {
				// t.Context() is cancelled before cleanup runs, so use a fresh
				// context to stop the hive.
				require.NoError(t, h.Stop(tlog, context.Background()))
			})

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			if tc.updateIdentityErr != nil {
				fakeClient.CiliumFakeClientset.PrependReactor("update", "ciliumidentities", func(k8sTesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.updateIdentityErr
				})
			}
			if tc.deleteIdentityErr != nil {
				fakeClient.CiliumFakeClientset.PrependReactor("delete", "ciliumidentities", func(k8sTesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.deleteIdentityErr
				})
			}
			if tc.cancelCtxMidSweep {
				fakeClient.CiliumFakeClientset.PrependReactor("delete", "ciliumidentities", func(k8sTesting.Action) (bool, runtime.Object, error) {
					cancel()
					return false, nil, nil
				})
			}

			cep := cepRes
			if tc.cepStoreErr != nil {
				cep = &failingCEPResource{err: tc.cepStoreErr}
			}
			m := NewMetrics()
			igc := &GC{
				logger:         tlog,
				clientset:      fakeClient.CiliumV2().CiliumIdentities(),
				identity:       identityRes,
				ciliumEndpoint: cep,
				heartbeatStore: newHeartbeatStore(time.Hour, tlog),
				rateLimiter:    rate.NewLimiter(time.Minute, 100),
				metrics:        m,
			}
			t.Cleanup(igc.rateLimiter.Stop)
			// Pretend the operator has been running longer than the heartbeat timeout
			// so the startup grace period does not keep identities alive.
			igc.heartbeatStore.firstRun = time.Now().Add(-2 * time.Hour)

			before := time.Now()
			err := igc.gc(ctx)
			elapsed := time.Since(before).Seconds()
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, 1, prometheustestutil.CollectAndCount(m.IdentityGCRuns), "IdentityGCRuns series count")
			assert.Equalf(t, float64(1), m.IdentityGCRuns.WithLabelValues(tc.wantOutcome, LabelIdentityTypeCRD).Get(), "IdentityGCRuns for outcome %q", tc.wantOutcome)

			// WithLabelValues lazily creates a zero-valued series if absent, so check
			// the series count before and after to verify only wantOutcome was recorded.
			require.Equal(t, 1, prometheustestutil.CollectAndCount(m.IdentityGCLatency), "IdentityGCLatency series count")
			latency := m.IdentityGCLatency.WithLabelValues(tc.wantOutcome, LabelIdentityTypeCRD).Get()
			assert.GreaterOrEqualf(t, latency, float64(0), "IdentityGCLatency for outcome %q", tc.wantOutcome)
			assert.LessOrEqualf(t, latency, elapsed, "IdentityGCLatency for outcome %q", tc.wantOutcome)
			assert.Equalf(t, 1, prometheustestutil.CollectAndCount(m.IdentityGCLatency), "expected latency only for outcome %q", tc.wantOutcome)
		})
	}
}

type failingCEPResource struct {
	resource.Resource[*cilium_v2.CiliumEndpoint]
	err error
}

func (r *failingCEPResource) Store(context.Context) (resource.Store[*cilium_v2.CiliumEndpoint], error) {
	return nil, r.err
}

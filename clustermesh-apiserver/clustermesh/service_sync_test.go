// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package clustermesh

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/annotation"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_discovery_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/discovery/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
)

type serviceSyncFixture struct {
	svcs    *fakeResource[*slim_corev1.Service]
	epss    *fakeResource[*slim_discovery_v1.EndpointSlice]
	nss     *fakeResource[*slim_corev1.Namespace]
	kvstore *fakeSyncStore

	svc *slim_corev1.Service
	eps *slim_discovery_v1.EndpointSlice
}

// newServiceSyncFixture starts the synchronization loop, with a global service
// and one of its endpoint slices in the stores, but not yet emitted.
func newServiceSyncFixture(t *testing.T) *serviceSyncFixture {
	logger := hivetest.Logger(t)
	f := &serviceSyncFixture{
		svcs:    newFakeResource[*slim_corev1.Service](nil),
		epss:    newFakeResource[*slim_discovery_v1.EndpointSlice](nil),
		nss:     newFakeResource[*slim_corev1.Namespace](nil),
		kvstore: newFakeSyncStore(),

		svc: &slim_corev1.Service{ObjectMeta: slim_metav1.ObjectMeta{
			Namespace: "quixote", Name: "svc",
			Annotations: map[string]string{annotation.GlobalService: "true"},
		}},
		eps: &slim_discovery_v1.EndpointSlice{ObjectMeta: slim_metav1.ObjectMeta{
			Namespace: "quixote", Name: "svc-abcde",
			Labels: map[string]string{slim_discovery_v1.LabelServiceName: "svc"},
		}},
	}
	f.svcs.store.add(f.svc)
	f.epss.store.add(f.eps)

	sync := &serviceSync{
		ServiceSyncParams: ServiceSyncParams{
			Log:                     logger,
			Services:                f.svcs,
			EndpointSlices:          f.epss,
			Namespaces:              f.nss,
			ClusterServiceConverter: newClusterServiceConverter(logger, cmtypes.ClusterInfo{Name: "cluster1"}, &fakeNamespaceManager{}),
		},
		store: f.kvstore,
	}

	go sync.loop(t.Context(), nil)
	t.Cleanup(func() {
		close(f.svcs.events)
		close(f.epss.events)
		close(f.nss.events)
	})
	return f
}

// TestServiceSyncEndpointSliceEventLostDelete covers the case in which an
// endpoint slice event propagates a service not yet emitted by the subscriber,
// which is then deleted. The subscriber does not emit the delete event, as it
// never emitted the upsert event either.
func TestServiceSyncEndpointSliceEventLostDelete(t *testing.T) {
	f := newServiceSyncFixture(t)

	f.epss.emit(resource.Upsert, f.eps)
	f.svcs.store.remove(f.svc)

	require.Empty(t, f.kvstore.kvs, "No service should be leaked")
}

// TestServiceSyncNamespaceEventLostDelete is the same as above, but with the
// service being propagated by a namespace event.
func TestServiceSyncNamespaceEventLostDelete(t *testing.T) {
	f := newServiceSyncFixture(t)

	f.nss.emit(resource.Upsert, &slim_corev1.Namespace{ObjectMeta: slim_metav1.ObjectMeta{Name: "quixote"}})
	f.svcs.store.remove(f.svc)

	require.Empty(t, f.kvstore.kvs, "No service should be leaked")
}

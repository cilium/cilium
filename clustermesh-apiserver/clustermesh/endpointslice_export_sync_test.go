// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package clustermesh

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	operatorK8s "github.com/cilium/cilium/operator/k8s"
	"github.com/cilium/cilium/pkg/annotation"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_discovery_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/discovery/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
)

type endpointSliceSyncFixture struct {
	svcs    *fakeResource[*slim_corev1.Service]
	epss    *fakeResource[*slim_discovery_v1.EndpointSlice]
	kvstore *fakeSyncStore

	svc *slim_corev1.Service
	eps *slim_discovery_v1.EndpointSlice
}

// newEndpointSliceSyncFixture starts the synchronization loop, with a global
// service and one of its endpoint slices in the stores, but not yet emitted.
func newEndpointSliceSyncFixture(t *testing.T) *endpointSliceSyncFixture {
	f := &endpointSliceSyncFixture{
		svcs: newFakeResource[*slim_corev1.Service](nil),
		epss: newFakeResource(map[string]func(*slim_discovery_v1.EndpointSlice) []string{
			operatorK8s.ServiceIndex: func(eps *slim_discovery_v1.EndpointSlice) []string {
				return []string{eps.Namespace + "/" + eps.Labels[slim_discovery_v1.LabelServiceName]}
			},
		}),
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

	nss := newFakeResource[*slim_corev1.Namespace](nil)
	sync := &endpointSliceSync{
		EndpointSliceSyncParams: EndpointSliceSyncParams{
			Log:                           hivetest.Logger(t),
			Services:                      f.svcs,
			EndpointSlices:                f.epss,
			Namespaces:                    nss,
			ClusterEndpointSliceConverter: newClusterEndpointSliceConverter(cmtypes.ClusterInfo{Name: "cluster1"}, &fakeNamespaceManager{}),
		},
		store: f.kvstore,
	}

	go sync.loop(t.Context(), nil)
	t.Cleanup(func() {
		close(f.svcs.events)
		close(f.epss.events)
		close(nss.events)
	})
	return f
}

// TestEndpointSliceSyncServiceEventLostDelete covers the case in which a service
// event propagates an endpoint slice not yet emitted by the subscriber, which is
// then deleted. The subscriber does not emit the delete event, as it never
// emitted the upsert event either.
func TestEndpointSliceSyncServiceEventLostDelete(t *testing.T) {
	f := newEndpointSliceSyncFixture(t)

	f.svcs.emit(resource.Upsert, f.svc)
	f.epss.store.remove(f.eps)
	f.svcs.store.remove(f.svc)
	f.svcs.emit(resource.Delete, f.svc)

	require.Empty(t, f.kvstore.kvs, "No endpoint slice should be leaked")
}

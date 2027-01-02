// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package watchhandlers

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers/testhelpers"
	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
)

func TestEnqueueGatewaysMirroringBackend(t *testing.T) {
	frontend := func(name, backend, ownerKind, ownerName string) *discoveryv1.EndpointSlice {
		return &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "frontend-ns",
			Labels:      map[string]string{gwModel.EndpointSliceManagedByLabel: gwModel.EndpointSliceManagedByValue},
			Annotations: map[string]string{gwModel.BackendServiceAnnotation: backend},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "gateway.networking.k8s.io/v1", Kind: ownerKind,
				Name: ownerName, Controller: new(true),
			}},
		}}
	}
	c := fake.NewClientBuilder().
		WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
		WithIndex(&discoveryv1.EndpointSlice{}, FrontendEndpointSliceBackendIndex, IndexFrontendEndpointSliceByBackend).
		WithObjects(
			frontend("frontend-v4", "backend-ns/backend", "Gateway", "frontend-gateway"),
			frontend("frontend-v6", "backend-ns/backend", "Gateway", "frontend-gateway"),
			frontend("other-namespace", "frontend-ns/backend", "Gateway", "unrelated-gateway"),
			frontend("other-owner", "backend-ns/backend", "HTTPRoute", "unrelated-route"),
		).Build()
	source := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{
		Name: "backend-slice", Namespace: "backend-ns",
		Labels: map[string]string{gwModel.EndpointSliceServiceNameLabel: "backend"},
	}}
	service := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: "backend-ns"}}
	logger := hivetest.Logger(t)
	for _, tt := range []struct {
		name    string
		handler handler.EventHandler
		obj     client.Object
	}{
		{"EndpointSlice", EnqueueGatewaysForBackendEndpointSlice(c, logger), source},
		{"Service", EnqueueGatewaysForMirroredService(c, logger), service},
	} {
		t.Run(tt.name, func(t *testing.T) {
			queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
			defer queue.ShutDown()
			tt.handler.Delete(t.Context(), event.DeleteEvent{Object: tt.obj}, queue)
			require.Equal(t, 1, queue.Len())
			item, shutdown := queue.Get()
			defer queue.Done(item)
			require.False(t, shutdown)
			require.Equal(t, types.NamespacedName{Namespace: "frontend-ns", Name: "frontend-gateway"}, item.NamespacedName)
		})
	}
}

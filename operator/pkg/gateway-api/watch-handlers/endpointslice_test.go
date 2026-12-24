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

	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
)

func TestEnqueueFrontendsForBackend(t *testing.T) {
	frontend := func(namespace, name, backend string) *discoveryv1.EndpointSlice {
		return &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   namespace,
			Labels:      map[string]string{gwModel.EndpointSliceManagedByLabel: gwModel.EndpointSliceManagedByValue},
			Annotations: map[string]string{gwModel.BackendServiceAnnotation: backend},
		}}
	}
	first := frontend("gateway-a", "frontend", "backends/echo")
	second := frontend("gateway-b", "frontend", "backends/echo")
	unmanaged := frontend("gateway-a", "unmanaged", "backends/echo")
	unmanaged.Labels = nil
	withoutBackend := frontend("gateway-a", "no-backend", "")
	withoutBackend.Annotations = nil
	c := fake.NewClientBuilder().
		WithIndex(&discoveryv1.EndpointSlice{}, indexers.FrontendEndpointSliceBackendIndex, indexers.IndexFrontendEndpointSliceByBackend).
		WithObjects(first, second, unmanaged, withoutBackend, frontend("gateway-a", "other", "other-ns/echo")).
		Build()
	logger := hivetest.Logger(t)
	for _, tt := range []struct {
		name    string
		handler handler.EventHandler
		obj     client.Object
	}{
		{"EndpointSlice", EnqueueFrontendsForBackendEndpointSlice(c, logger), &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "echo-slice",
				Namespace: "backends",
				Labels:    map[string]string{gwModel.EndpointSliceServiceNameLabel: "echo"},
			},
		}},
		{"Service", EnqueueFrontendsForBackendService(c, logger), &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "echo", Namespace: "backends"},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
			defer queue.ShutDown()
			tt.handler.Delete(t.Context(), event.DeleteEvent{Object: tt.obj}, queue)
			require.Equal(t, 2, queue.Len())
			var got []types.NamespacedName
			for queue.Len() > 0 {
				item, shutdown := queue.Get()
				require.False(t, shutdown)
				got = append(got, item.NamespacedName)
				queue.Done(item)
			}
			require.ElementsMatch(t, []types.NamespacedName{client.ObjectKeyFromObject(first), client.ObjectKeyFromObject(second)}, got)
		})
	}
}

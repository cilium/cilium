// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package predicates

import (
	"testing"

	"github.com/stretchr/testify/require"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/event"

	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
)

func TestEndpointSlicePredicates(t *testing.T) {
	seed := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name: "seed",
			Labels: map[string]string{
				gwModel.EndpointSliceManagedByLabel: gwModel.EndpointSliceManagedByValue,
			},
			OwnerReferences: []metav1.OwnerReference{{
				Kind:       "Gateway",
				Name:       "my-gw",
				Controller: ptr.To(true),
			}},
		},
	}
	perPort := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name: "seed-9090",
			Labels: map[string]string{
				gwModel.EndpointSliceManagedByLabel: gwModel.EndpointSliceManagedByValue,
			},
			OwnerReferences: []metav1.OwnerReference{{
				Kind:       "EndpointSlice",
				Name:       "seed",
				Controller: ptr.To(true),
			}},
		},
	}
	backend := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name: "backend-abc",
			Labels: map[string]string{
				gwModel.EndpointSliceManagedByLabel: "endpointslice-controller.k8s.io",
			},
		},
	}

	managedPred := ManagedFrontendEndpointSlice()
	nonManagedPred := NonManagedEndpointSlice()

	require.True(t, IsManagedFrontendEndpointSlice(seed))
	require.True(t, IsManagedFrontendEndpointSlice(perPort))
	require.False(t, IsManagedFrontendEndpointSlice(backend))
	require.False(t, IsManagedFrontendEndpointSlice(nil))

	require.False(t, IsPerPortFrontendEndpointSlice(seed))
	require.True(t, IsPerPortFrontendEndpointSlice(perPort))
	require.False(t, IsPerPortFrontendEndpointSlice(backend))
	require.False(t, IsPerPortFrontendEndpointSlice(nil))

	require.True(t, managedPred.Create(event.CreateEvent{Object: seed}))
	require.False(t, managedPred.Create(event.CreateEvent{Object: perPort}))
	require.False(t, managedPred.Create(event.CreateEvent{Object: backend}))

	require.False(t, nonManagedPred.Create(event.CreateEvent{Object: seed}))
	require.False(t, nonManagedPred.Create(event.CreateEvent{Object: perPort}))
	require.True(t, nonManagedPred.Create(event.CreateEvent{Object: backend}))
}

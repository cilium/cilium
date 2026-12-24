// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package predicates

import (
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
)

func TestFrontendEndpointSliceConfigurationChanged(t *testing.T) {
	p := FrontendEndpointSliceConfigurationChanged()
	old := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			ResourceVersion: "1",
			Labels:          map[string]string{gwModel.EndpointSliceManagedByLabel: gwModel.EndpointSliceManagedByValue},
			Annotations:     map[string]string{gwModel.BackendServiceAnnotation: "default/backend"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports: []discoveryv1.EndpointPort{{
			Name: new("port-80"), Protocol: new(corev1.ProtocolTCP), Port: new(int32(8080)),
		}},
		Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"192.0.2.1"}}},
	}
	require.True(t, p.Create(event.CreateEvent{Object: old}))
	require.True(t, p.Delete(event.DeleteEvent{Object: old}))

	updated := old.DeepCopy()
	updated.ResourceVersion = "2"
	updated.Generation++
	updated.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "endpoint-reconciler"}}
	updated.Endpoints[0].Addresses[0] = "192.0.2.2"
	updated.Ports[0].Port = new(int32(8081))
	require.False(t, p.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: updated}))

	for name, change := range map[string]func(*discoveryv1.EndpointSlice){
		"backend binding": func(s *discoveryv1.EndpointSlice) {
			s.Annotations[gwModel.BackendServiceAnnotation] = "default/other"
		},
		"listener port name": func(s *discoveryv1.EndpointSlice) {
			s.Ports[0].Name = new("port-81")
		},
		"listener protocol": func(s *discoveryv1.EndpointSlice) {
			s.Ports[0].Protocol = new(corev1.ProtocolUDP)
		},
		"address family": func(s *discoveryv1.EndpointSlice) {
			s.AddressType = discoveryv1.AddressTypeIPv6
		},
		"deletion requested": func(s *discoveryv1.EndpointSlice) {
			s.DeletionTimestamp = new(metav1.Now())
		},
		"ownership label removed": func(s *discoveryv1.EndpointSlice) {
			delete(s.Labels, gwModel.EndpointSliceManagedByLabel)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := updated.DeepCopy()
			change(changed)
			require.True(t, p.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: changed}))
		})
	}

	unmanagedOld, unmanagedNew := old.DeepCopy(), updated.DeepCopy()
	unmanagedOld.Labels, unmanagedNew.Labels = nil, nil
	require.True(t, p.Update(event.UpdateEvent{ObjectOld: unmanagedOld, ObjectNew: unmanagedNew}))
}

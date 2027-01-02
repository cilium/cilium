// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package predicates

import (
	"slices"

	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
)

// IsManagedFrontendEndpointSlice returns true when the EndpointSlice is a
// frontend slice managed by the cilium-operator (created by the Gateway
// translator for an L4 listener). The check is based on the standard
// EndpointSlice managed-by label.
func IsManagedFrontendEndpointSlice(obj client.Object) bool {
	if obj == nil {
		return false
	}
	return obj.GetLabels()[gwModel.EndpointSliceManagedByLabel] == gwModel.EndpointSliceManagedByValue
}

// ManagedFrontendEndpointSlice is a predicate that only admits managed frontend
// EndpointSlices.
func ManagedFrontendEndpointSlice() predicate.Predicate {
	return predicate.NewPredicateFuncs(IsManagedFrontendEndpointSlice)
}

// FrontendEndpointSliceConfigurationChanged ignores endpoint data updates on
// managed L4 slices. Creation, deletion, and other slices are unaffected.
func FrontendEndpointSliceConfigurationChanged() predicate.Predicate {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		oldSlice, oldOK := e.ObjectOld.(*discoveryv1.EndpointSlice)
		newSlice, newOK := e.ObjectNew.(*discoveryv1.EndpointSlice)
		if !oldOK || !newOK || oldSlice == nil || newSlice == nil ||
			!IsManagedFrontendEndpointSlice(oldSlice) || !IsManagedFrontendEndpointSlice(newSlice) {
			return true
		}

		// API bookkeeping can also change on an endpoint-only write.
		oldMeta, newMeta := oldSlice.ObjectMeta, newSlice.ObjectMeta
		oldMeta.ResourceVersion, newMeta.ResourceVersion = "", ""
		oldMeta.Generation, newMeta.Generation = 0, 0
		oldMeta.ManagedFields, newMeta.ManagedFields = nil, nil
		return oldSlice.AddressType != newSlice.AddressType ||
			!equality.Semantic.DeepEqual(oldMeta, newMeta) ||
			!slices.EqualFunc(oldSlice.Ports, newSlice.Ports, func(oldPort, newPort discoveryv1.EndpointPort) bool {
				// The endpoint reconciler owns the resolved target port.
				oldPort.Port, newPort.Port = nil, nil
				return equality.Semantic.DeepEqual(oldPort, newPort)
			})
	}}
}

// NonManagedEndpointSlice is a predicate that admits any EndpointSlice that is
// not a managed frontend slice (i.e. a backend slice produced by upstream
// kube-controller-manager or another controller).
func NonManagedEndpointSlice() predicate.Predicate {
	return predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return !IsManagedFrontendEndpointSlice(obj)
	})
}

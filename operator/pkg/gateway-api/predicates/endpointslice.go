// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package predicates

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
)

// IsManagedFrontendEndpointSlice returns true when the EndpointSlice is a
// frontend slice managed by the cilium-operator (created by the Gateway
// translator for an L4 listener, or a per-port slice derived from it). The
// check is based on the standard EndpointSlice managed-by label.
func IsManagedFrontendEndpointSlice(obj client.Object) bool {
	if obj == nil {
		return false
	}
	return obj.GetLabels()[gwModel.EndpointSliceManagedByLabel] == gwModel.EndpointSliceManagedByValue
}

// IsPerPortFrontendEndpointSlice returns true when the EndpointSlice is a
// per-port child slice controlled by a seed frontend EndpointSlice.
func IsPerPortFrontendEndpointSlice(obj client.Object) bool {
	if obj == nil {
		return false
	}
	owner := metav1.GetControllerOf(obj)
	return owner != nil && owner.Kind == "EndpointSlice"
}

// ManagedFrontendEndpointSlice is a predicate that only admits seed managed
// frontend EndpointSlices (excluding per-port child slices, which are
// reconciled via their owning seed slice).
func ManagedFrontendEndpointSlice() predicate.Predicate {
	return predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return IsManagedFrontendEndpointSlice(obj) && !IsPerPortFrontendEndpointSlice(obj)
	})
}

// NonManagedEndpointSlice is a predicate that admits any EndpointSlice that is
// not a managed frontend slice (i.e. a backend slice produced by upstream
// kube-controller-manager or another controller).
func NonManagedEndpointSlice() predicate.Predicate {
	return predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return !IsManagedFrontendEndpointSlice(obj)
	})
}

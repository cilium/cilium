// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

// FindExtProcFilter returns the CiliumEnvoyExtProcFilter matching the given
// namespace and name from filters, or nil if no match exists.
func FindExtProcFilter(filters []v2alpha1.CiliumEnvoyExtProcFilter, namespace, name string) *v2alpha1.CiliumEnvoyExtProcFilter {
	for i := range filters {
		if filters[i].Namespace == namespace && filters[i].Name == name {
			return &filters[i]
		}
	}
	return nil
}

// IsExtProcExtensionRef reports whether ref identifies a Cilium ext_proc filter.
func IsExtProcExtensionRef(ref *gatewayv1.LocalObjectReference) bool {
	return ref != nil && ref.Group == v2alpha1.CustomResourceDefinitionGroup && ref.Kind == v2alpha1.CEEPFKindDefinition
}

// HTTPRouteUsesExtProc reports whether an HTTPRoute rule or one of its backends
// declares a CiliumEnvoyExtProcFilter reference. It does not resolve the reference.
func HTTPRouteUsesExtProc(route *gatewayv1.HTTPRoute) bool {
	for _, rule := range route.Spec.Rules {
		if HasHTTPBackendExtProcFilter(rule.BackendRefs) {
			return true
		}
		for _, filter := range rule.Filters {
			if IsExtProcExtensionRef(filter.ExtensionRef) {
				return true
			}
		}
	}
	return false
}

// GRPCRouteUsesExtProc reports whether a GRPCRoute rule or one of its backends
// declares a CiliumEnvoyExtProcFilter reference. It does not resolve the reference.
func GRPCRouteUsesExtProc(route *gatewayv1.GRPCRoute) bool {
	for _, rule := range route.Spec.Rules {
		if HasGRPCBackendExtProcFilter(rule.BackendRefs) {
			return true
		}
		for _, filter := range rule.Filters {
			if IsExtProcExtensionRef(filter.ExtensionRef) {
				return true
			}
		}
	}
	return false
}

// HTTPRouteExtProcFilterKeys returns the local filters referenced by HTTPRoute rules.
func HTTPRouteExtProcFilterKeys(route *gatewayv1.HTTPRoute) []types.NamespacedName {
	var keys []types.NamespacedName
	for _, rule := range route.Spec.Rules {
		for _, filter := range rule.Filters {
			if filter.Type == gatewayv1.HTTPRouteFilterExtensionRef && IsExtProcExtensionRef(filter.ExtensionRef) {
				keys = append(keys, types.NamespacedName{Namespace: route.Namespace, Name: string(filter.ExtensionRef.Name)})
			}
		}
	}
	return keys
}

// GRPCRouteExtProcFilterKeys returns the local filters referenced by GRPCRoute rules.
func GRPCRouteExtProcFilterKeys(route *gatewayv1.GRPCRoute) []types.NamespacedName {
	var keys []types.NamespacedName
	for _, rule := range route.Spec.Rules {
		for _, filter := range rule.Filters {
			if filter.Type == gatewayv1.GRPCRouteFilterExtensionRef && IsExtProcExtensionRef(filter.ExtensionRef) {
				keys = append(keys, types.NamespacedName{Namespace: route.Namespace, Name: string(filter.ExtensionRef.Name)})
			}
		}
	}
	return keys
}

// HasHTTPBackendExtProcFilter reports whether any HTTP backend declares an ext_proc filter.
func HasHTTPBackendExtProcFilter(backends []gatewayv1.HTTPBackendRef) bool {
	for _, backend := range backends {
		for _, filter := range backend.Filters {
			if filter.Type == gatewayv1.HTTPRouteFilterExtensionRef && IsExtProcExtensionRef(filter.ExtensionRef) {
				return true
			}
		}
	}
	return false
}

// HasGRPCBackendExtProcFilter reports whether any gRPC backend declares an ext_proc filter.
func HasGRPCBackendExtProcFilter(backends []gatewayv1.GRPCBackendRef) bool {
	for _, backend := range backends {
		for _, filter := range backend.Filters {
			if filter.Type == gatewayv1.GRPCRouteFilterExtensionRef && IsExtProcExtensionRef(filter.ExtensionRef) {
				return true
			}
		}
	}
	return false
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"fmt"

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

const (
	extProcBackendPlacementError = "declares ext_proc in backendRefs[].filters; use rules[].filters instead"
	extProcMultiplicityError     = "references more than one ext_proc filter; at most one is supported per rule"
)

// HTTPRouteRuleExtProcError returns the first static ext_proc declaration error, if any.
func HTTPRouteRuleExtProcError(rule gatewayv1.HTTPRouteRule) string {
	if HasHTTPBackendExtProcFilter(rule.BackendRefs) {
		return extProcBackendPlacementError
	}
	var seenExtProc, seenExternalAuth bool
	for _, filter := range rule.Filters {
		switch filter.Type {
		case gatewayv1.HTTPRouteFilterExternalAuth:
			seenExternalAuth = true
		case gatewayv1.HTTPRouteFilterExtensionRef:
			if !IsExtProcExtensionRef(filter.ExtensionRef) {
				continue
			}
			if seenExtProc {
				return extProcMultiplicityError
			}
			if seenExternalAuth {
				return fmt.Sprintf("declares ext_proc filter %q after ExternalAuth; ext_proc must be declared before ExternalAuth", filter.ExtensionRef.Name)
			}
			seenExtProc = true
		}
	}
	return ""
}

// GRPCRouteRuleExtProcError returns the first static ext_proc declaration error, if any.
func GRPCRouteRuleExtProcError(rule gatewayv1.GRPCRouteRule) string {
	if HasGRPCBackendExtProcFilter(rule.BackendRefs) {
		return extProcBackendPlacementError
	}
	seenExtProc := false
	for _, filter := range rule.Filters {
		if filter.Type == gatewayv1.GRPCRouteFilterExtensionRef && IsExtProcExtensionRef(filter.ExtensionRef) {
			if seenExtProc {
				return extProcMultiplicityError
			}
			seenExtProc = true
		}
	}
	return ""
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

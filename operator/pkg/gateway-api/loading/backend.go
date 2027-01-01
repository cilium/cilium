// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"sort"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
)

type backendReferenceSet struct {
	serviceKeys       map[types.NamespacedName]struct{}
	serviceImportKeys map[types.NamespacedName]struct{}
}

func (state *LoadState) backendReferences() *backendReferenceSet {
	if state.backendRefs == nil {
		refs := backendReferenceSet{
			serviceKeys:       make(map[types.NamespacedName]struct{}),
			serviceImportKeys: make(map[types.NamespacedName]struct{}),
		}
		collectBackendReferencesFromHTTPRoutes(refs, state.Inputs.HTTPRoutes)
		collectBackendReferencesFromGRPCRoutes(refs, state.Inputs.GRPCRoutes)
		collectBackendReferencesFromTLSRoutes(refs, state.Inputs.TLSRoutes)
		collectBackendReferencesFromTCPRoutes(refs, state.Inputs.TCPRoutes)
		collectBackendReferencesFromUDPRoutes(refs, state.Inputs.UDPRoutes)
		state.backendRefs = &refs
	}

	return state.backendRefs
}

func appendBackendRef(refs backendReferenceSet, routeNamespace string, backendRef gatewayv1.BackendObjectReference) {
	backendKey := types.NamespacedName{
		Namespace: helpers.NamespaceDerefOr(backendRef.Namespace, routeNamespace),
		Name:      string(backendRef.Name),
	}

	switch {
	case helpers.IsService(backendRef):
		refs.serviceKeys[backendKey] = struct{}{}
	case helpers.IsServiceImport(backendRef):
		refs.serviceImportKeys[backendKey] = struct{}{}
	case helpers.IsInferencePool(backendRef):
		// A pool backendRef resolves to its shadow Service during ingestion,
		// so load that Service (not the pool name) into the input set.
		refs.serviceKeys[types.NamespacedName{
			Namespace: backendKey.Namespace,
			Name:      helpers.ShadowServiceName(string(backendRef.Name)),
		}] = struct{}{}
	}
}

func collectBackendReferencesFromHTTPRoutes(refs backendReferenceSet, routes []gatewayv1.HTTPRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
			for _, filter := range rule.Filters {
				var backendRef gatewayv1.BackendObjectReference
				switch {
				case filter.Type == gatewayv1.HTTPRouteFilterRequestMirror && filter.RequestMirror != nil:
					backendRef = filter.RequestMirror.BackendRef
				case filter.Type == gatewayv1.HTTPRouteFilterExternalAuth && filter.ExternalAuth != nil:
					backendRef = filter.ExternalAuth.BackendRef
				default:
					continue
				}

				appendBackendRef(refs, route.Namespace, backendRef)
			}
		}
	}
}

func collectBackendReferencesFromGRPCRoutes(refs backendReferenceSet, routes []gatewayv1.GRPCRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
			for _, filter := range rule.Filters {
				if filter.Type != gatewayv1.GRPCRouteFilterRequestMirror || filter.RequestMirror == nil {
					continue
				}

				appendBackendRef(refs, route.Namespace, filter.RequestMirror.BackendRef)
			}
		}
	}
}

func collectBackendReferencesFromTLSRoutes(refs backendReferenceSet, routes []gatewayv1.TLSRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
		}
	}
}

func collectBackendReferencesFromTCPRoutes(refs backendReferenceSet, routes []gatewayv1.TCPRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
		}
	}
}

func collectBackendReferencesFromUDPRoutes(refs backendReferenceSet, routes []gatewayv1.UDPRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
		}
	}
}

func sortedBackendRefKeys(keys map[types.NamespacedName]struct{}) []types.NamespacedName {
	names := make([]types.NamespacedName, 0, len(keys))
	for key := range keys {
		names = append(names, key)
	}
	sort.Slice(names, func(i, j int) bool {
		return names[i].String() < names[j].String()
	})

	return names
}

func loadReferencedBackends(keys []client.ObjectKey, load func(client.ObjectKey) error) error {
	for _, key := range keys {
		if err := load(key); err != nil && !k8serrors.IsNotFound(err) {
			return err
		}
	}

	return nil
}

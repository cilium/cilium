// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"context"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1alpha2 "sigs.k8s.io/gateway-api/apis/v1alpha2"

	"github.com/cilium/cilium/pkg/container/set"
)

const (
	KindHTTPRoute gatewayv1.Kind = "HTTPRoute"
	KindGRPCRoute gatewayv1.Kind = "GRPCRoute"
	KindTLSRoute  gatewayv1.Kind = "TLSRoute"
	KindTCPRoute  gatewayv1.Kind = "TCPRoute"
	KindUDPRoute  gatewayv1.Kind = "UDPRoute"
)

func IsParentAttachable(_ context.Context, reconcileParent metav1.Object, route metav1.Object, parents []gatewayv1.RouteParentStatus) bool {
	for _, rps := range parents {
		if NamespaceDerefOr(rps.ParentRef.Namespace, route.GetNamespace()) != reconcileParent.GetNamespace() ||
			string(rps.ParentRef.Name) != reconcileParent.GetName() {
			continue
		}

		acceptedValid := false
		for _, cond := range rps.Conditions {
			if cond.Type == string(gatewayv1.RouteConditionAccepted) && cond.Status == metav1.ConditionTrue {
				acceptedValid = true
			}
		}
		if acceptedValid {
			return true
		}
	}
	return false
}

// GetRouteGroupKind returns the gatewayv1.RouteGroupKind for the given route. It returns a zero
// value for unsupported objects.
func GetRouteGroupKind(route metav1.Object) (kind gatewayv1.RouteGroupKind) {
	switch route.(type) {
	case *gatewayv1.HTTPRoute:
		kind = GatewayRouteGroupKind(KindHTTPRoute)
	case *gatewayv1.GRPCRoute:
		kind = GatewayRouteGroupKind(KindGRPCRoute)
	case *gatewayv1alpha2.TLSRoute:
		kind = GatewayRouteGroupKind(KindTLSRoute)
	case *gatewayv1alpha2.TCPRoute:
		kind = GatewayRouteGroupKind(KindTCPRoute)
	case *gatewayv1alpha2.UDPRoute:
		kind = GatewayRouteGroupKind(KindUDPRoute)
	}
	return
}

func GatewayRouteGroupKind(kind gatewayv1.Kind) gatewayv1.RouteGroupKind {
	return gatewayv1.RouteGroupKind{Kind: kind, Group: ptr.To(gatewayv1.Group(gatewayv1.GroupName))}
}

func GatewayRouteGroupKinds(kinds ...gatewayv1.Kind) []gatewayv1.RouteGroupKind {
	res := make([]gatewayv1.RouteGroupKind, 0, len(kinds))
	for _, kind := range kinds {
		res = append(res, GatewayRouteGroupKind(kind))
	}
	return res
}

// supportedRouteKinds returns the kinds supported by the given protocol.
func supportedRouteKinds(protocol gatewayv1.ProtocolType) []gatewayv1.Kind {
	switch protocol {
	case gatewayv1.HTTPProtocolType, gatewayv1.HTTPSProtocolType:
		return []gatewayv1.Kind{KindHTTPRoute, KindGRPCRoute}
	case gatewayv1.TLSProtocolType:
		return []gatewayv1.Kind{KindTLSRoute}
	case gatewayv1.TCPProtocolType:
		return []gatewayv1.Kind{KindTCPRoute}
	case gatewayv1.UDPProtocolType:
		return []gatewayv1.Kind{KindUDPRoute}
	default:
		return nil
	}
}

// GetSupportedRouteKindsForProtocol returns a set of the supported kinds for the given protocol.
func GetSupportedRouteKindsForProtocol(protocol gatewayv1.ProtocolType) set.Set[gatewayv1.Kind] {
	return set.NewSet(supportedRouteKinds(protocol)...)
}

func GetSupportedRouteGroupKindsForProtocol(protocol gatewayv1.ProtocolType) []gatewayv1.RouteGroupKind {
	return GatewayRouteGroupKinds(supportedRouteKinds(protocol)...)
}

// NormalizeAllowedGroupKinds normalizes the given list of allowed Gateway GroupKinds to default
// the group to gatewayv1.GroupName and filter unsupported kinds for the protocol.
func NormalizeAllowedGroupKinds(protocol gatewayv1.ProtocolType, allowed []gatewayv1.RouteGroupKind) []gatewayv1.RouteGroupKind {
	supported := GetSupportedRouteKindsForProtocol(protocol)
	result := make([]gatewayv1.RouteGroupKind, 0, len(allowed))

	for _, allowedGroupKind := range allowed {
		if allowedGroupKind.Group == nil {
			allowedGroupKind.Group = ptr.To(gatewayv1.Group(gatewayv1.GroupName))
		}

		if *allowedGroupKind.Group != gatewayv1.GroupName {
			// unsupported group
			continue
		}

		if !supported.Has(allowedGroupKind.Kind) {
			// specified kind is not supported for the listener's protocol so it will be ignored
			continue
		}

		result = append(result, allowedGroupKind)
	}

	return result
}

// IsRouteKindAllowedForListener determines whether the given route should be allowed for the
// listener based on whether it's supported by the listener's protocol and if it's explicitly
// allowed.
func IsRouteKindAllowedForListener(listener gatewayv1.Listener, route metav1.Object) bool {
	routeKind := GetRouteGroupKind(route)
	supported := GetSupportedRouteKindsForProtocol(listener.Protocol)

	if listener.AllowedRoutes == nil || len(listener.AllowedRoutes.Kinds) == 0 {
		// Per Gateway API spec, when AllowedRoutes.Kinds is unspecified the listener
		// accepts only the route kinds compatible with its protocol.
		return supported.Has(routeKind.Kind)
	}

	// normalize allowed kinds
	for _, kind := range NormalizeAllowedGroupKinds(listener.Protocol, listener.AllowedRoutes.Kinds) {
		if kind.Kind == routeKind.Kind {
			return true
		}
	}

	return false
}

// IsRouteAllowedByListener returns whether route may attach to listener.
func IsRouteAllowedByListener(listenerNamespace string, listener *gatewayv1.Listener, route metav1.Object, namespaceLabels NamespaceLabelIndex) bool {
	return IsRouteKindAllowedForListener(*listener, route) &&
		IsListenerNamespaceAllowed(*listener, route.GetNamespace(), listenerNamespace, namespaceLabels)
}

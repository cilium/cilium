// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package indexers

import (
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/pkg/slices"
)

// IndexHTTPRouteByExtProcFilter is a client.IndexerFunc that takes a single HTTPRoute
// and returns the full names (`namespace/name`) of all CiliumEnvoyExtProcFilters
// referenced via ExtensionRef filters on that HTTPRoute.
//
// ExtensionRef filters are same-namespace only (gatewayv1.LocalObjectReference has
// no Namespace field), so the referenced filter always lives in the route's own
// namespace.
func IndexHTTPRouteByExtProcFilter(rawObj client.Object) []string {
	hr, ok := rawObj.(*gatewayv1.HTTPRoute)
	if !ok {
		return nil
	}
	return slices.Map(helpers.HTTPRouteExtProcFilterKeys(hr), types.NamespacedName.String)
}

// IndexGRPCRouteByExtProcFilter is the GRPCRoute equivalent of
// IndexHTTPRouteByExtProcFilter.
func IndexGRPCRouteByExtProcFilter(rawObj client.Object) []string {
	gr, ok := rawObj.(*gatewayv1.GRPCRoute)
	if !ok {
		return nil
	}
	return slices.Map(helpers.GRPCRouteExtProcFilterKeys(gr), types.NamespacedName.String)
}

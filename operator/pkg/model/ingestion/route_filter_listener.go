// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ingestion

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/routefilters"
	"github.com/cilium/cilium/operator/pkg/model"
)

func applyHTTPRouteFilters(
	routes []model.HTTPRoute, protocol gatewayv1.ProtocolType, filters map[int][]routefilters.ReferenceResult,
) {
	for i := range routes {
		if source := routes[i].SourceRule; source != nil {
			routefilters.Apply(filters[source.RuleIndex], protocol, &routes[i])
		}
	}
}

func (l *ListenerWithContext) SelectsRouteParent(
	route metav1.Object, parent gatewayv1.ParentReference, hostnames []gatewayv1.Hostname, listenerHostnames []string,
) bool {
	parents := []gatewayv1.ParentReference{parent}
	return l.routeAllowedByParent(route, parents) &&
		parentRefsMatchListener(parents, l.Listener) &&
		len(model.ComputeHosts(toStringSlice(hostnames), (*string)(l.Hostname), listenerHostnames)) != 0
}

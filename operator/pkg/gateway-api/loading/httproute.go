// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
)

func LoadHTTPRoutes(ctx context.Context, reader client.Reader, state *LoadState) error {
	routes, err := listRoutesForParents(state, func(parent client.Object) ([]gatewayv1.HTTPRoute, error) {
		var list gatewayv1.HTTPRouteList
		err := listRoutesForParent(ctx, reader, parent, &list, indexers.GatewayHTTPRouteIndex, indexers.HTTPRouteListenerSetIndex, "HTTPRoutes")
		return list.Items, err
	})
	if err != nil {
		return err
	}
	state.Inputs.HTTPRoutes = routes

	return nil
}

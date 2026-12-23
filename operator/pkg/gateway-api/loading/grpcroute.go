// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
)

func LoadGRPCRoutes(ctx context.Context, reader client.Reader, state *LoadState) error {
	routes, err := listRoutesForParents(state, func(parent client.Object) ([]gatewayv1.GRPCRoute, error) {
		var list gatewayv1.GRPCRouteList
		err := listRoutesForParent(ctx, reader, parent, &list, indexers.GatewayGRPCRouteIndex, indexers.GRPCRouteListenerSetIndex, "GRPCRoutes")
		return list.Items, err
	})
	if err != nil {
		return err
	}
	state.Inputs.GRPCRoutes = routes

	return nil
}

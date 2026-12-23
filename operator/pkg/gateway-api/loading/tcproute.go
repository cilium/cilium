// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
)

func LoadTCPRoutes(ctx context.Context, reader client.Reader, state *LoadState) error {
	routes, err := listRoutesForParents(state, func(parent client.Object) ([]gatewayv1.TCPRoute, error) {
		var list gatewayv1.TCPRouteList
		err := listRoutesForParent(ctx, reader, parent, &list, indexers.GatewayTCPRouteIndex, indexers.TCPRouteListenerSetIndex, "TCPRoutes")
		return list.Items, err
	})
	if err != nil {
		return err
	}
	state.Inputs.TCPRoutes = routes

	return nil
}

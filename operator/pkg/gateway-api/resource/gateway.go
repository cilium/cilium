// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
)

type GatewayResource struct{}

func (g *GatewayResource) Priority() int {
	return priorityGateway
}

func (g *GatewayResource) ShouldLoad(*loading.LoadState) bool {
	return true
}

func (g *GatewayResource) Load(ctx context.Context, reader client.Reader, state *loading.LoadState) error {
	return loading.LoadGateway(ctx, reader, state)
}

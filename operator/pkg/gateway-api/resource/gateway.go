// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
)

type gatewayLoader struct{}

func (gl gatewayLoader) Priority() int {
	return gatewayPriority
}

func (gl gatewayLoader) ShouldLoad(*loading.LoadState) bool {
	return true
}

func (gl gatewayLoader) Load(_ context.Context, _ client.Reader, state *loading.LoadState) error {
	loading.LoadGatewayListeners(state)

	return nil
}

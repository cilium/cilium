// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

type GatewayClassConfigResource struct{}

func (gcc *GatewayClassConfigResource) Priority() int {
	return priorityGatewayClassConfig
}

func (gcc *GatewayClassConfigResource) ShouldLoad(state *loading.LoadState) bool {
	ref := state.Inputs.GatewayClass.Spec.ParametersRef

	return ref != nil && ref.Group == ciliumv2alpha1.CustomResourceDefinitionGroup &&
		ref.Kind == ciliumv2alpha1.CGCCKindDefinition && ref.Namespace != nil
}

func (gcc *GatewayClassConfigResource) Load(ctx context.Context, reader client.Reader, state *loading.LoadState) error {
	return loading.LoadGatewayClassConfig(ctx, reader, state)
}

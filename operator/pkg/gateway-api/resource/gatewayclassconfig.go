// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

var GatewayClassConfigResult = NewResultKey[*ciliumv2alpha1.CiliumGatewayClassConfig]()

type gatewayClassConfigLoader struct{}

func (gatewayClassConfigLoader) ShouldLoad(req LoadRequest) bool {
	if req.Phase != LoadGatewayClassConfig || req.GatewayClass == nil {
		return false
	}
	ref := req.GatewayClass.Spec.ParametersRef
	return ref != nil && ref.Group == ciliumv2alpha1.CustomResourceDefinitionGroup &&
		ref.Kind == ciliumv2alpha1.CGCCKindDefinition && ref.Namespace != nil
}

func (gatewayClassConfigLoader) Load(ctx context.Context, reader client.Reader, req LoadRequest, out *LoadResults) error {
	ref := req.GatewayClass.Spec.ParametersRef
	config := &ciliumv2alpha1.CiliumGatewayClassConfig{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: string(*ref.Namespace), Name: ref.Name}, config); err != nil {
		// A failed lookup leaves the Gateway using the default configuration.
		return nil
	}
	GatewayClassConfigResult.Set(out, config)
	return nil
}

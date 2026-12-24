// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

// LoadGatewayClassConfig loads the parameters referenced by the GatewayClass.
func LoadGatewayClassConfig(ctx context.Context, reader client.Reader, state *LoadState) error {
	ref := state.Inputs.GatewayClass.Spec.ParametersRef
	config := &ciliumv2alpha1.CiliumGatewayClassConfig{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: string(*ref.Namespace), Name: ref.Name}, config); err != nil {
		// A failed lookup leaves the Gateway using the default configuration.
		return nil
	}
	state.Inputs.GatewayClassConfig = config

	return nil
}

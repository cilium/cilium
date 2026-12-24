// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gateway_inf_ext "sigs.k8s.io/gateway-api-inference-extension/api/v1"
)

func LoadInferencePools(ctx context.Context, reader client.Reader, state *LoadState) error {
	var list gateway_inf_ext.InferencePoolList
	if err := reader.List(ctx, &list); err != nil {
		return fmt.Errorf("failed to list Inference Pools: %w", err)
	}
	state.Inputs.InferencePools = list.Items

	return nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func LoadReferenceGrants(ctx context.Context, reader client.Reader, state *LoadState) error {
	var list gatewayv1.ReferenceGrantList
	if err := reader.List(ctx, &list); err != nil {
		return fmt.Errorf("failed to list ReferenceGrants: %w", err)
	}
	state.Inputs.ReferenceGrants = list.Items

	return nil
}

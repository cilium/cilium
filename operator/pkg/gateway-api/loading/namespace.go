// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
)

func LoadNamespaceLabels(ctx context.Context, reader client.Reader, state *LoadState) error {
	var list corev1.NamespaceList
	if err := reader.List(ctx, &list); err != nil {
		return fmt.Errorf("failed to list Namespaces: %w", err)
	}
	labels := helpers.NewNamespaceLabelIndex(list.Items)
	state.Inputs.NamespaceLabels = labels
	for i := range state.Inputs.MergedListeners {
		state.Inputs.MergedListeners[i].NamespaceLabels = labels
	}

	return nil
}

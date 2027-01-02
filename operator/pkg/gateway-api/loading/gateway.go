// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"
)

func LoadGateway(ctx context.Context, reader client.Reader, state *LoadState) error {
	gw := state.Gateway
	source := model.FullyQualifiedResource{
		Name:      gw.GetName(),
		Namespace: gw.GetNamespace(),
		Group:     gatewayv1.GroupVersion.Group,
		Version:   gatewayv1.GroupVersion.Version,
		Kind:      "Gateway",
		UID:       string(gw.GetUID()),
	}
	for _, listener := range gw.Spec.Listeners {
		state.Inputs.MergedListeners = append(state.Inputs.MergedListeners, ingestion.ListenerWithContext{
			Listener:         listener,
			Source:           source,
			SourceGeneration: gw.Generation,
			NamespaceLabels:  state.Inputs.NamespaceLabels,
		})
	}

	return nil
}

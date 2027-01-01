// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"
)

// LoadGatewayListeners prepares listeners from the Gateway being reconciled.
func LoadGatewayListeners(state *LoadState) {
	gw := state.Gateway
	source := model.FullyQualifiedResource{
		Name:      gw.GetName(),
		Namespace: gw.GetNamespace(),
		Group:     gatewayv1.SchemeGroupVersion.Group,
		Version:   gatewayv1.SchemeGroupVersion.Version,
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
}

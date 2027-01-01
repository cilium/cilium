// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"
	"log/slog"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
	watchhandlers "github.com/cilium/cilium/operator/pkg/gateway-api/watch-handlers"
)

type NamespaceResource struct {
	ResourceType   *corev1.Namespace
	registryConfig helpers.ResourceConfig
}

func NewNamespaceResource(r helpers.ResourceConfig) *NamespaceResource {
	return &NamespaceResource{
		ResourceType:   &corev1.Namespace{},
		registryConfig: r,
	}
}

// ShouldIndex - Namespaces should never be indexed.
func (ns *NamespaceResource) ShouldIndex() bool {
	return false
}

// GetIndexers Returns an empty map so the nil is typed correctly.
// Should never be called because ShouldIndex is false.
func (ns *NamespaceResource) GetIndexers(logger *slog.Logger) IndexerFuncMap {
	returnMap := make(IndexerFuncMap)
	return returnMap
}

func (ns *NamespaceResource) GetResource() client.Object {
	return ns.ResourceType
}

// ShouldWatch - Namespaces should always be watched.
func (ns *NamespaceResource) ShouldWatch() bool {
	return true
}

func (ns *NamespaceResource) GetWatchHandlers(c client.Client, logger *slog.Logger, scheme *runtime.Scheme, controllerName string) []handler.EventHandler {
	handlers := []handler.EventHandler{}

	handlers = append(handlers, watchhandlers.EnqueueRequestForAllowedNamespace(c, logger))
	return handlers
}

func (ns *NamespaceResource) HasStatusSubresource() bool {
	return false
}

var _ Loadable = (*NamespaceResource)(nil)

func (ns *NamespaceResource) Priority() int {
	return namespacePriority
}

func (ns *NamespaceResource) ShouldLoad(state *loading.LoadState) bool {
	for _, listener := range state.Inputs.MergedListeners {
		allowed := listener.Listener.AllowedRoutes
		if allowed == nil || allowed.Namespaces == nil {
			continue
		}
		namespaces := allowed.Namespaces
		if namespaces.From != nil && *namespaces.From == gatewayv1.NamespacesFromSelector {
			return true
		}
		if namespaces.From == nil && namespaces.Selector != nil {
			return true
		}
	}

	return false
}

func (ns *NamespaceResource) Load(ctx context.Context, reader client.Reader, state *loading.LoadState) error {
	return loading.LoadNamespaceLabels(ctx, reader, state)
}

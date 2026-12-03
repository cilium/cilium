// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"
	"log/slog"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	watchhandlers "github.com/cilium/cilium/operator/pkg/gateway-api/watch-handlers"
)

type ListenerSetResource struct {
	ResourceType   *gatewayv1.ListenerSet
	registryConfig helpers.ResourceConfig
}

func NewListenerSetResource(r helpers.ResourceConfig) *ListenerSetResource {
	return &ListenerSetResource{
		ResourceType:   &gatewayv1.ListenerSet{},
		registryConfig: r,
	}
}

// ShouldIndex - ListenerSets are optional.
func (lsr *ListenerSetResource) ShouldIndex() bool {
	return lsr.registryConfig.IncludeListenerSets
}

func (lsr *ListenerSetResource) GetIndexers(logger *slog.Logger) IndexerFuncMap {
	returnMap := make(IndexerFuncMap)

	if lsr.registryConfig.IncludeListenerSets {
		// First, set up the simple indexers
		returnMap[indexers.ListenerSetGatewayIndex] = indexers.IndexListenerSetByGateway
		returnMap[helpers.ListenerSetSecretIndex] = indexers.IndexListenerSetBySecret
	}

	return returnMap
}

func (lsr *ListenerSetResource) GetResource() client.Object {
	return lsr.ResourceType
}

// ShouldWatch - ListenerSets are optional.
func (lsr *ListenerSetResource) ShouldWatch() bool {
	return lsr.registryConfig.IncludeListenerSets
}

func (lsr *ListenerSetResource) GetWatchHandlers(c client.Client, logger *slog.Logger, scheme *runtime.Scheme, controllerName string) []handler.EventHandler {
	return []handler.EventHandler{watchhandlers.EnqueueRequestForListenerSetOwner(c, logger, controllerName)}
}

func (lsr *ListenerSetResource) HasStatusSubresource() bool {
	return true
}

// Ensure the Loadable interface is implemented.
var _ Loadable = (*ListenerSetResource)(nil)

func (lsr *ListenerSetResource) Get(ctx context.Context, reader client.Reader, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return reader.Get(ctx, key, obj, opts...)
}

func (lsr *ListenerSetResource) List(ctx context.Context, reader client.Reader, list client.ObjectList, opts ...client.ListOption) error {
	return reader.List(ctx, list, opts...)
}

// ShouldLoad - ListenerSets are optional.
func (lsr *ListenerSetResource) ShouldLoad() bool {
	return lsr.registryConfig.IncludeListenerSets
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"
	"fmt"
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

var ListenerSetsResult = NewResultKey[[]gatewayv1.ListenerSet]()

var _ Loadable = (*ListenerSetResource)(nil)

func (lsr *ListenerSetResource) ShouldLoad(req LoadRequest) bool {
	return req.Phase == LoadListenerSets && lsr.registryConfig.IncludeListenerSets
}

func (lsr *ListenerSetResource) Load(ctx context.Context, reader client.Reader, req LoadRequest, out *LoadResults) error {
	var list gatewayv1.ListenerSetList
	key := client.ObjectKeyFromObject(req.Parent)
	if err := reader.List(ctx, &list, client.MatchingFields{indexers.ListenerSetGatewayIndex: key.String()}); err != nil {
		return fmt.Errorf("failed to list ListenerSets: %w", err)
	}
	ListenerSetsResult.Set(out, list.Items)
	return nil
}

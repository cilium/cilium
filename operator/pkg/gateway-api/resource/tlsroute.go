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

type TLSRouteResource struct {
	ResourceType   *gatewayv1.TLSRoute
	registryConfig helpers.ResourceConfig
}

func NewTLSRouteResource(r helpers.ResourceConfig) *TLSRouteResource {
	return &TLSRouteResource{
		ResourceType:   &gatewayv1.TLSRoute{},
		registryConfig: r,
	}
}

// ShouldIndex - TLSRoutes should always be indexed.
func (tr *TLSRouteResource) ShouldIndex() bool {
	return true
}

func (tr *TLSRouteResource) GetIndexers(logger *slog.Logger) IndexerFuncMap {
	returnMap := make(IndexerFuncMap)

	// First, set up the simple indexers
	returnMap[indexers.GatewayTLSRouteIndex] = indexers.IndexTLSRouteByGateway

	// Next, the complex indexers
	returnMap[indexers.BackendServiceTLSRouteIndex] = indexers.GenerateIndexerTLSRoutebyBackendService(logger, tr.registryConfig)

	// Lastly, conditional indexers
	if tr.registryConfig.IncludeListenerSets {
		returnMap[indexers.TLSRouteListenerSetIndex] = indexers.IndexTLSRouteByListenerSet
	}
	if tr.registryConfig.IncludeServiceImports {
		returnMap[indexers.BackendServiceImportTLSRouteIndex] = indexers.IndexTLSRouteByBackendServiceImport
	}

	return returnMap
}

func (tr *TLSRouteResource) GetResource() client.Object {
	return tr.ResourceType
}

// ShouldWatch - TLSRoutes should always be watched.
func (tr *TLSRouteResource) ShouldWatch() bool {
	return true
}

func (tr *TLSRouteResource) GetWatchHandlers(c client.Client, logger *slog.Logger, scheme *runtime.Scheme, controllerName string) []handler.EventHandler {
	return []handler.EventHandler{watchhandlers.EnqueueRequestForOwningTLSRoute(c, logger, controllerName)}
}

func (tr *TLSRouteResource) HasStatusSubresource() bool {
	return true
}

var TLSRoutesResult = NewResultKey[[]gatewayv1.TLSRoute]()

var _ Loadable = (*TLSRouteResource)(nil)

func (r *TLSRouteResource) ShouldLoad(req LoadRequest) bool {
	return req.Phase == LoadParentRoutes
}

func (r *TLSRouteResource) Load(ctx context.Context, reader client.Reader, req LoadRequest, out *LoadResults) error {
	var list gatewayv1.TLSRouteList
	if err := listRoutesForParent(ctx, reader, req.Parent, &list, indexers.GatewayTLSRouteIndex, indexers.TLSRouteListenerSetIndex, "TLSRoutes"); err != nil {
		return err
	}
	TLSRoutesResult.Set(out, list.Items)
	return nil
}

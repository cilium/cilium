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

type GRPCRouteResource struct {
	ResourceType   *gatewayv1.GRPCRoute
	registryConfig helpers.ResourceConfig
}

func NewGRPCRouteResource(r helpers.ResourceConfig) *GRPCRouteResource {
	return &GRPCRouteResource{
		ResourceType:   &gatewayv1.GRPCRoute{},
		registryConfig: r,
	}
}

// ShouldIndex - GRPCRoutes should always be indexed.
func (grpcr *GRPCRouteResource) ShouldIndex() bool {
	return true
}

func (grpcr *GRPCRouteResource) GetIndexers(logger *slog.Logger) IndexerFuncMap {
	returnMap := make(IndexerFuncMap)

	// First, set up the simple indexers
	returnMap[indexers.GatewayGRPCRouteIndex] = indexers.IndexGRPCRouteByGateway

	// Next, the complex indexers
	returnMap[indexers.BackendServiceGRPCRouteIndex] = indexers.GenerateIndexerGRPCRoutebyBackendService(logger, grpcr.registryConfig)

	// Lastly, conditional indexers
	if grpcr.registryConfig.IncludeListenerSets {
		returnMap[indexers.GRPCRouteListenerSetIndex] = indexers.IndexGRPCRouteByListenerSet
	}
	if grpcr.registryConfig.IncludeServiceImports {
		returnMap[indexers.BackendServiceImportGRPCRouteIndex] = indexers.IndexGRPCRouteByBackendServiceImport
	}

	return returnMap
}

func (grpcr *GRPCRouteResource) GetResource() client.Object {
	return grpcr.ResourceType
}

// ShouldWatch - GRPCRoutes should always be watched.
func (grpcr *GRPCRouteResource) ShouldWatch() bool {
	return true
}

func (grpcr *GRPCRouteResource) GetWatchHandlers(c client.Client, logger *slog.Logger, scheme *runtime.Scheme, controllerName string) []handler.EventHandler {
	return []handler.EventHandler{watchhandlers.EnqueueRequestForOwningGRPCRoute(c, logger, controllerName)}
}

func (grpcr *GRPCRouteResource) HasStatusSubresource() bool {
	return true
}

var GRPCRoutesResult = NewResultKey[[]gatewayv1.GRPCRoute]()

var _ Loadable = (*GRPCRouteResource)(nil)

func (r *GRPCRouteResource) ShouldLoad(req LoadRequest) bool {
	return req.Phase == LoadParentRoutes
}

func (r *GRPCRouteResource) Load(ctx context.Context, reader client.Reader, req LoadRequest, out *LoadResults) error {
	var list gatewayv1.GRPCRouteList
	if err := listRoutesForParent(ctx, reader, req.Parent, &list, indexers.GatewayGRPCRouteIndex, indexers.GRPCRouteListenerSetIndex, "GRPCRoutes"); err != nil {
		return err
	}
	GRPCRoutesResult.Set(out, list.Items)
	return nil
}

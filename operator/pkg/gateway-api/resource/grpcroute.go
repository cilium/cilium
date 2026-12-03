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

// Ensure the Loadable interface is implemented.
var _ Loadable = (*GRPCRouteResource)(nil)

func (grpcr *GRPCRouteResource) Get(ctx context.Context, reader client.Reader, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return reader.Get(ctx, key, obj, opts...)
}

func (grpcr *GRPCRouteResource) List(ctx context.Context, reader client.Reader, list client.ObjectList, opts ...client.ListOption) error {
	return reader.List(ctx, list, opts...)
}

// ShouldLoad - GRPCRoutes should always be loaded.
func (grpcr *GRPCRouteResource) ShouldLoad() bool {
	return true
}

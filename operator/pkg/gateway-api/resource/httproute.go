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

type HTTPRouteResource struct {
	ResourceType   *gatewayv1.HTTPRoute
	registryConfig helpers.ResourceConfig
}

func NewHTTPRouteResource(r helpers.ResourceConfig) *HTTPRouteResource {
	return &HTTPRouteResource{
		ResourceType:   &gatewayv1.HTTPRoute{},
		registryConfig: r,
	}
}

// ShouldIndex - HTTPRoutes should always be indexed.
func (hr *HTTPRouteResource) ShouldIndex() bool {
	return true
}

func (hr *HTTPRouteResource) GetIndexers(logger *slog.Logger) IndexerFuncMap {
	returnMap := make(IndexerFuncMap)

	// First, set up the simple indexers
	returnMap[indexers.GatewayHTTPRouteIndex] = indexers.IndexHTTPRouteByGateway

	// Next, the complex indexers
	returnMap[indexers.BackendServiceHTTPRouteIndex] = indexers.GenerateIndexerHTTPRouteByBackendService(logger, hr.registryConfig)

	// Lastly, conditional indexers
	if hr.registryConfig.IncludeListenerSets {
		returnMap[indexers.HTTPRouteListenerSetIndex] = indexers.IndexHTTPRouteByListenerSet
	}
	if hr.registryConfig.IncludeServiceImports {
		returnMap[indexers.BackendServiceImportHTTPRouteIndex] = indexers.IndexHTTPRouteByBackendServiceImport
	}

	if hr.registryConfig.IncludeInferencePools {
		returnMap[indexers.InferencePoolHTTPRouteIndex] = indexers.GenerateIndexerHTTPRouteByInferencePool
	}
	return returnMap
}

func (hr *HTTPRouteResource) GetResource() client.Object {
	return hr.ResourceType
}

// ShouldWatch - HTTPRoutes should always be watched.
func (hr *HTTPRouteResource) ShouldWatch() bool {
	return true
}

func (hr *HTTPRouteResource) GetWatchHandlers(c client.Client, logger *slog.Logger, scheme *runtime.Scheme, controllerName string) []handler.EventHandler {
	return []handler.EventHandler{watchhandlers.EnqueueRequestForOwningHTTPRoute(c, logger, controllerName)}
}

func (hr *HTTPRouteResource) HasStatusSubresource() bool {
	return true
}

var HTTPRoutesResult = NewResultKey[[]gatewayv1.HTTPRoute]()

var _ Loadable = (*HTTPRouteResource)(nil)

func (r *HTTPRouteResource) ShouldLoad(req LoadRequest) bool {
	return req.Phase == LoadParentRoutes
}

func (r *HTTPRouteResource) Load(ctx context.Context, reader client.Reader, req LoadRequest, out *LoadResults) error {
	var list gatewayv1.HTTPRouteList
	if err := listRoutesForParent(ctx, reader, req.Parent, &list, indexers.GatewayHTTPRouteIndex, indexers.HTTPRouteListenerSetIndex, "HTTPRoutes"); err != nil {
		return err
	}
	HTTPRoutesResult.Set(out, list.Items)
	return nil
}

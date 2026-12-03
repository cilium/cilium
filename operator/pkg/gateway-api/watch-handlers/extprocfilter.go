// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package watchhandlers

import (
	"context"
	"log/slog"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

// EnqueueRequestForExtProcFilter returns an event handler that, when passed a
// CiliumEnvoyExtProcFilter, returns reconcile.Requests for all Cilium-relevant
// Gateways whose HTTPRoutes/GRPCRoutes reference that filter via an
// ExtensionRef filter.
func EnqueueRequestForExtProcFilter(c client.Client, logger *slog.Logger, controllerName string) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		filter, ok := o.(*v2alpha1.CiliumEnvoyExtProcFilter)
		if !ok {
			return nil
		}
		scopedLog := logger.With(logfields.LogSubsys, "queue-gw-from-ext-proc-filter")
		httpRoutes, grpcRoutes, err := getExtProcFilterUsers(ctx, c, client.ObjectKeyFromObject(filter), scopedLog)
		if err != nil {
			return nil
		}
		return gatewayRequestsForExtProcRoutes(ctx, c, httpRoutes, grpcRoutes, scopedLog, controllerName)
	})
}

func getExtProcFilterUsers(ctx context.Context, c client.Client, key client.ObjectKey, logger *slog.Logger) ([]gatewayv1.HTTPRoute, []gatewayv1.GRPCRoute, error) {
	var httpRoutes gatewayv1.HTTPRouteList
	if err := c.List(ctx, &httpRoutes, client.MatchingFields{indexers.ExtProcFilterHTTPRouteIndex: key.String()}); err != nil {
		logger.ErrorContext(ctx, "Failed to get HTTPRoutes for ext_proc filter",
			logfields.Resource, key,
			logfields.Error, err)
		return nil, nil, err
	}
	var grpcRoutes gatewayv1.GRPCRouteList
	if err := c.List(ctx, &grpcRoutes, client.MatchingFields{indexers.ExtProcFilterGRPCRouteIndex: key.String()}); err != nil {
		logger.ErrorContext(ctx, "Failed to get GRPCRoutes for ext_proc filter",
			logfields.Resource, key,
			logfields.Error, err)
		return nil, nil, err
	}
	return httpRoutes.Items, grpcRoutes.Items, nil
}

func gatewayRequestsForExtProcRoutes(ctx context.Context, c client.Client, httpRoutes []gatewayv1.HTTPRoute, grpcRoutes []gatewayv1.GRPCRoute, logger *slog.Logger, controllerName string) []reconcile.Request {
	var requests []reconcile.Request
	for i := range httpRoutes {
		route := &httpRoutes[i]
		requests = append(requests, getGatewayReconcileRequestsForRoute(ctx, c, route, route.Spec.CommonRouteSpec, logger, controllerName)...)
	}
	for i := range grpcRoutes {
		route := &grpcRoutes[i]
		requests = append(requests, getGatewayReconcileRequestsForRoute(ctx, c, route, route.Spec.CommonRouteSpec, logger, controllerName)...)
	}
	return requests
}

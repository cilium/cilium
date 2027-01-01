package gateway_api

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routepolicies"
	"github.com/cilium/cilium/operator/pkg/model/translation"
)

func ResolveRoutePolicies(
	ctx context.Context, resolvers routepolicies.ExtensionPolicyResolvers, c client.Client, gw *gatewayv1.Gateway,
	controllerName string, inputs loading.TranslationInputs, filters translation.HTTPFilterDefinitions,
) (routepolicies.ExtensionPolicyResults, error) {
	if len(resolvers) == 0 {
		return routepolicies.ExtensionPolicyResults{HTTPFilterDefinitions: filters}, nil
	}

	var routes []helpers.RouteKey
	add := func(kind gatewayv1.Kind, namespace, name string) {
		routes = append(routes, helpers.NewRouteKey(kind, namespace, name))
	}
	httpRoutes := inputs.AttachedHTTPRoutes(gw)
	grpcRoutes := inputs.AttachedGRPCRoutes(gw)
	for _, route := range httpRoutes {
		add("HTTPRoute", route.Namespace, route.Name)
	}
	for _, route := range grpcRoutes {
		add("GRPCRoute", route.Namespace, route.Name)
	}
	for _, route := range inputs.AttachedTLSRoutes(gw) {
		add("TLSRoute", route.Namespace, route.Name)
	}
	for _, route := range inputs.AttachedTCPRoutes(gw) {
		add("TCPRoute", route.Namespace, route.Name)
	}
	for _, route := range inputs.AttachedUDPRoutes(gw) {
		add("UDPRoute", route.Namespace, route.Name)
	}

	return resolvers.ResolveAndUpdateStatus(ctx, c, routepolicies.Input{
		Gateway: gw, Controller: gatewayv1.GatewayController(controllerName), Routes: routes,
		HTTPRoutes: httpRoutes, GRPCRoutes: grpcRoutes, Extensions: inputs.Extensions,
	}, filters)
}

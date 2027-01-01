// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"errors"
	"net/http"
	"testing"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	bufferv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/buffer/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/hive/hivetest"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers/testhelpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading/extensioninputs"
	"github.com/cilium/cilium/operator/pkg/gateway-api/resource"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routeeffects"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routefilters"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/translation"
	gatewaytranslation "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
	"github.com/cilium/cilium/pkg/envoy"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	k8stestutils "github.com/cilium/cilium/pkg/k8s/testutils"
)

var fixtureFilterKind = schema.GroupKind{Group: "fixture.example", Kind: "RequestBuffer"}

var fixtureFilterName = translation.HTTPFilterName(fixtureFilterKind, "envoy.filters.http.buffer/fixture")

var fixtureFilterPriority = translation.HTTPFilterPriority{Name: "RequestBuffer", Order: 1}

type fixturePriorityResource struct {
	resource.Resource
}

func (fixturePriorityResource) HTTPFilterPriorities() []translation.HTTPFilterPriority {
	return []translation.HTTPFilterPriority{{Name: "CompetingPolicy", Order: fixtureFilterPriority.Order}}
}

func TestGatewaySetupRejectsDuplicateFilterPriorities(t *testing.T) {
	registry := resource.NewGatewayRegistry(helpers.ResourceConfig{}, &fixtureFilterResource{}, fixturePriorityResource{})
	reconciler := gatewayReconciler{resourceRegistry: registry}
	require.ErrorContains(t, reconciler.SetupWithManager(nil),
		"HTTP filter registrations \"RequestBuffer\" and \"CompetingPolicy\" share priority 1")
}

type fixtureBufferSize uint32

func (size fixtureBufferSize) EnvoyConfig() (proto.Message, error) {
	return &bufferv3.Buffer{MaxRequestBytes: wrapperspb.UInt32(uint32(size))}, nil
}

type fixtureFilterResource struct {
	resource.Resource
	referencesByCall [][]routefilters.Reference
}

func (f *fixtureFilterResource) FilterKind() schema.GroupKind {
	return fixtureFilterKind
}

func (f *fixtureFilterResource) SupportsRouteKind(kind gatewayv1.Kind) bool {
	return kind == "HTTPRoute"
}

func (*fixtureFilterResource) HTTPFilterPriorities() []translation.HTTPFilterPriority {
	return []translation.HTTPFilterPriority{fixtureFilterPriority}
}

func (*fixtureFilterResource) Priority() int { return 2001 }

func (*fixtureFilterResource) ShouldLoad(*loading.LoadState) bool { return true }

func (f *fixtureFilterResource) Load(ctx context.Context, reader client.Reader, state *loading.LoadState) error {
	available := make(map[client.ObjectKey]bool)
	for _, ref := range routefilters.ReferencesFor(f, state.Inputs.HTTPRoutes, state.Inputs.GRPCRoutes) {
		key := ref.ObjectKey()
		if err := reader.Get(ctx, key, &corev1.ConfigMap{}); err != nil {
			if !k8serrors.IsNotFound(err) {
				return err
			}
			continue
		}
		available[key] = true
	}
	extensioninputs.Set(state.Inputs.Extensions, available)
	return nil
}

func (f *fixtureFilterResource) Resolve(
	_ context.Context, inputs extensioninputs.Inputs, refs []routefilters.Reference,
) (routefilters.ExtensionFilterResult, error) {
	f.referencesByCall = append(f.referencesByCall, refs)
	result := routefilters.ExtensionFilterResult{
		References: make([]routefilters.ReferenceResult, len(refs)),
		HTTPFilterDefinitions: translation.HTTPFilterDefinitions{
			fixtureFilterName: {Priority: fixtureFilterPriority, Config: fixtureBufferSize(8192)},
		},
	}
	available, _ := extensioninputs.Get[map[client.ObjectKey]bool](inputs)
	for index, ref := range refs {
		if !available[ref.ObjectKey()] {
			result.References[index].Rejection = &routefilters.RejectedReference{
				Reason: gatewayv1.RouteReasonBackendNotFound, Message: "Filter configuration is missing",
			}
		} else {
			activation := routeeffects.HTTPRuleEffect{Filter: &model.HTTPFilterActivation{Name: fixtureFilterName}}
			switch ref.Object.Name {
			case "invalid-definition":
				name := translation.HTTPFilterName(fixtureFilterKind, "invalid")
				result.HTTPFilterDefinitions[name] = translation.HTTPFilterDefinition{
					Priority: fixtureFilterPriority, Config: fixtureBufferSize(0),
				}
				activation.Filter.Name = name
			case "missing-config":
				activation.Filter.ConfigKey = "missing"
			case "required-config":
				name := translation.HTTPFilterName(fixtureFilterKind, "keyed")
				result.HTTPFilterDefinitions[name] = translation.HTTPFilterDefinition{
					Priority: fixtureFilterPriority, Config: fixtureBufferSize(8192), RequireConfigKey: true,
				}
				activation.Filter.Name = name
			}
			if ref.Object.Name == "restricted" {
				activation.Protocol = gatewayv1.HTTPSProtocolType
				result.References[index].Effects = append(result.References[index].Effects, routeeffects.HTTPRuleEffect{
					Protocol:       gatewayv1.HTTPProtocolType,
					DirectResponse: &model.DirectResponse{StatusCode: http.StatusForbidden},
				})
				result.References[index].ListenerMessages = []routefilters.ListenerMessage{{
					Protocol: gatewayv1.HTTPProtocolType, Message: "Filter requires HTTPS",
				}}
			}
			result.References[index].Effects = append(result.References[index].Effects, activation)
		}
	}
	return result, nil
}

type failingFilterResolver struct {
	fixtureFilterResource
	err error
}

func (f failingFilterResolver) Resolve(
	context.Context, extensioninputs.Inputs, []routefilters.Reference,
) (routefilters.ExtensionFilterResult, error) {
	return routefilters.ExtensionFilterResult{}, f.err
}

func fixtureFilterRef(name gatewayv1.ObjectName) *gatewayv1.LocalObjectReference {
	return &gatewayv1.LocalObjectReference{
		Group: gatewayv1.Group(fixtureFilterKind.Group), Kind: gatewayv1.Kind(fixtureFilterKind.Kind), Name: name,
	}
}

func extensionHTTPRule(
	backend gatewayv1.BackendObjectReference, filter *gatewayv1.LocalObjectReference, paths ...string,
) gatewayv1.HTTPRouteRule {
	rule := gatewayv1.HTTPRouteRule{
		BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: backend}}},
	}
	for _, path := range paths {
		rule.Matches = append(rule.Matches, gatewayv1.HTTPRouteMatch{
			Path: &gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchExact), Value: new(path)},
		})
	}
	if filter != nil {
		rule.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: filter}}
	}
	return rule
}

func extensionGRPCRoute(
	namespace, name string, parent gatewayv1.ParentReference, backend gatewayv1.BackendObjectReference,
) *gatewayv1.GRPCRoute {
	return &gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: gatewayv1.GRPCRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{parent}},
			Rules: []gatewayv1.GRPCRouteRule{{
				Matches: []gatewayv1.GRPCRouteMatch{{
					Method: &gatewayv1.GRPCMethodMatch{Service: new("fixture.API"), Method: new("Test")},
				}},
				BackendRefs: []gatewayv1.GRPCBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: backend}}},
			}},
		},
	}
}

func TestExtensionFilterResolverFailure(t *testing.T) {
	route := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "route"},
		Spec: gatewayv1.HTTPRouteSpec{Rules: []gatewayv1.HTTPRouteRule{{
			Filters: []gatewayv1.HTTPRouteFilter{{
				Type:         gatewayv1.HTTPRouteFilterExtensionRef,
				ExtensionRef: fixtureFilterRef("fixture"),
			}},
		}}},
	}
	resolvers := routefilters.ExtensionFilterResolvers{
		fixtureFilterKind: &failingFilterResolver{err: errors.New("invalid filter input")},
	}

	results, err := resolvers.Resolve(t.Context(), extensioninputs.Inputs{}, []gatewayv1.HTTPRoute{route}, nil)
	require.NoError(t, err)
	refs := results.ForRule(helpers.NewRouteKey("HTTPRoute", "apps", "route"), 0)
	require.Len(t, refs, 1)
	require.NotNil(t, refs[0].Rejection)
	require.Contains(t, refs[0].Rejection.Message, "Could not resolve ExtensionRefs")

	resolvers[fixtureFilterKind] = &failingFilterResolver{err: context.DeadlineExceeded}
	_, err = resolvers.Resolve(t.Context(), extensioninputs.Inputs{}, []gatewayv1.HTTPRoute{route}, nil)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestExtensionFilterReconcile(t *testing.T) {
	ctx := t.Context()
	logger := hivetest.Logger(t)
	scheme := testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)
	base := k8stestutils.ReadObjectsDir(t, "testdata/gateway/base", scheme)
	cfg := helpers.ResourceConfig{}
	extension := &fixtureFilterResource{Resource: resource.NewConfigMapResource(cfg)}
	registry := resource.NewGatewayRegistry(cfg, extension)
	resolvers, err := resource.ExtensionFilterResolvers(registry)
	require.NoError(t, err)

	const ns = "gateway-conformance-infra"
	key := client.ObjectKey{Namespace: ns, Name: "same-namespace"}
	parent := gatewayv1.ParentReference{Name: gatewayv1.ObjectName(key.Name)}
	backend := gatewayv1.BackendObjectReference{Name: "infra-backend-v1", Port: new(gatewayv1.PortNumber(8080))}
	rule := func(filter *gatewayv1.LocalObjectReference, paths ...string) gatewayv1.HTTPRouteRule {
		return extensionHTTPRule(backend, filter, paths...)
	}
	httpRoute := func(name string, rules ...gatewayv1.HTTPRouteRule) *gatewayv1.HTTPRoute {
		return &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{parent}},
				Rules:           rules,
			},
		}
	}
	hr := httpRoute("filter-http",
		rule(fixtureFilterRef("present"), "/filtered", "/second-match"),
		rule(fixtureFilterRef("missing"), "/rejected"),
		rule(nil, "/public"),
	)
	invalid := httpRoute("filter-invalid",
		rule(fixtureFilterRef("invalid-definition"), "/invalid-definition"),
		rule(fixtureFilterRef("missing-config"), "/missing-config"),
		rule(fixtureFilterRef("required-config"), "/required-config"),
	)
	restricted := httpRoute("filter-restricted", rule(fixtureFilterRef("restricted"), "/restricted"))
	deniedRedirect := &invalid.Spec.Rules[0]
	deniedRedirect.BackendRefs = nil
	deniedRedirect.Filters = append(deniedRedirect.Filters, gatewayv1.HTTPRouteFilter{
		Type:            gatewayv1.HTTPRouteFilterRequestRedirect,
		RequestRedirect: &gatewayv1.HTTPRequestRedirectFilter{Scheme: new("https")},
	})
	unknown := fixtureFilterRef("present")
	unknown.Kind = "UnknownFilter"
	unresolved := httpRoute("filter-unresolved", rule(unknown, "/unknown-filter"), rule(nil, "/backend-filter"))
	unresolved.Spec.Rules[1].BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{{
		Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: fixtureFilterRef("present"),
	}}
	grpc := extensionGRPCRoute(ns, "filter-grpc", parent, backend)
	grpc.Spec.Rules[0].Filters = []gatewayv1.GRPCRouteFilter{{
		Type: gatewayv1.GRPCRouteFilterExtensionRef, ExtensionRef: fixtureFilterRef("present"),
	}}
	objects := append(base, hr, invalid, restricted, unresolved, grpc)
	for _, name := range []string{"present", "restricted", "invalid-definition", "missing-config", "required-config"} {
		objects = append(objects, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}})
	}
	builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).
		WithStatusSubresource(&gatewayv1.Gateway{}, &corev1.Service{}).
		WithInterceptorFuncs(typeMetaInterceptor(scheme))
	addStatusAndIndexersToClient(logger, builder, registry)
	c := builder.Build()
	translationConfig := translation.Config{IPConfig: translation.IPConfig{IPv4Enabled: true}}
	r := &gatewayReconciler{
		client:                        c,
		scheme:                        scheme,
		logger:                        logger,
		controllerName:                defaultControllerName,
		resourceRegistry:              registry,
		filterResolvers:               resolvers,
		inputLoader:                   resource.NewTranslationInputLoader(c, registry.GetLoaders()),
		routeStatusManager:            NewRouteStatusManager(c, logger, defaultControllerName, cfg, nil),
		gatewayStatusManager:          NewGatewayStatusManager(c, logger, metav1.LabelSelector{}),
		listenerStatusManager:         NewListenerStatusManager(c, logger, defaultControllerName, cfg),
		backendTLSPolicyStatusManager: NewBackendTLSPolicyStatusManager(c, defaultControllerName),
		translator: gatewaytranslation.NewTranslator(
			translation.NewCECTranslator(translationConfig), translationConfig,
		),
	}
	_, err = r.Reconcile(ctx, ctrl.Request{NamespacedName: key})
	require.NoError(t, err)
	require.Len(t, extension.referencesByCall, 1)
	require.Len(t, extension.referencesByCall[0], 6)
	for _, ref := range extension.referencesByCall[0] {
		require.EqualValues(t, "HTTPRoute", ref.Route.Kind)
	}

	for _, route := range []client.Object{hr, invalid, grpc, restricted, unresolved} {
		require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(route), route))
	}
	require.Len(t, restricted.Status.Parents, 1)
	conditions := restricted.Status.Parents[0].Conditions
	require.True(t, apimeta.IsStatusConditionTrue(conditions, string(gatewayv1.RouteConditionResolvedRefs)))
	accepted := findRouteAcceptedCondition(conditions)
	require.NotNil(t, accepted)
	require.Equal(t, "Filter requires HTTPS", accepted.Message)
	for _, entry := range []struct {
		parents []gatewayv1.RouteParentStatus
		reason  gatewayv1.RouteConditionReason
	}{
		{hr.Status.Parents, gatewayv1.RouteReasonBackendNotFound},
		{grpc.Status.Parents, gatewayv1.RouteReasonUnsupportedValue},
		{unresolved.Status.Parents, gatewayv1.RouteReasonUnsupportedValue},
		{invalid.Status.Parents, gatewayv1.RouteReasonUnsupportedValue},
	} {
		require.Len(t, entry.parents, 1)
		resolved := apimeta.FindStatusCondition(entry.parents[0].Conditions, string(gatewayv1.RouteConditionResolvedRefs))
		require.NotNil(t, resolved)
		require.Equal(t, metav1.ConditionFalse, resolved.Status)
		require.EqualValues(t, entry.reason, resolved.Reason)
	}

	assertFixtureFilterXDS(t, extensionTestResources(t, c, ns))
}

func extensionTestResources(t *testing.T, c client.Client, namespace string) []ciliumv2.XDSResource {
	t.Helper()
	var cecs ciliumv2.CiliumEnvoyConfigList
	require.NoError(t, c.List(t.Context(), &cecs, client.InNamespace(namespace)))
	require.Len(t, cecs.Items, 1)
	return cecs.Items[0].Spec.Resources
}

func decodeExtensionTestRoutes(t *testing.T, resources []ciliumv2.XDSResource) (
	[]*routev3.VirtualHost, map[string]*routev3.Route,
) {
	t.Helper()
	var hosts []*routev3.VirtualHost
	routes := make(map[string]*routev3.Route)
	for _, resource := range resources {
		if resource.GetTypeUrl() != envoy.RouteTypeURL {
			continue
		}
		var config routev3.RouteConfiguration
		require.NoError(t, resource.UnmarshalTo(&config))
		hosts = append(hosts, config.VirtualHosts...)
		for _, host := range config.VirtualHosts {
			for _, route := range host.Routes {
				routes[route.GetMatch().GetPath()] = route
			}
		}
	}
	return hosts, routes
}

func assertFixtureFilterXDS(t *testing.T, resources []ciliumv2.XDSResource) {
	t.Helper()
	hosts, routes := decodeExtensionTestRoutes(t, resources)
	for _, host := range hosts {
		var disabled routev3.FilterConfig
		require.NoError(t, host.TypedPerFilterConfig[fixtureFilterName].UnmarshalTo(&disabled))
		require.True(t, disabled.Disabled)
	}
	installed := 0
	for _, resource := range resources {
		if resource.GetTypeUrl() != envoy.ListenerTypeURL {
			continue
		}
		var listener listenerv3.Listener
		require.NoError(t, resource.UnmarshalTo(&listener))
		for _, chain := range listener.FilterChains {
			for _, filter := range chain.Filters {
				if filter.GetTypedConfig().GetTypeUrl() != envoy.HttpConnectionManagerTypeURL {
					continue
				}
				var hcm hcmv3.HttpConnectionManager
				require.NoError(t, filter.GetTypedConfig().UnmarshalTo(&hcm))
				for index, httpFilter := range hcm.HttpFilters {
					if httpFilter.Name == fixtureFilterName {
						installed++
						require.Less(t, index+1, len(hcm.HttpFilters))
						require.Equal(t, "envoy.filters.http.router", hcm.HttpFilters[index+1].Name)
					}
				}
			}
		}
	}
	require.Equal(t, 1, installed)
	for _, path := range []string{"/filtered", "/second-match"} {
		require.Contains(t, routes, path)
		require.Contains(t, routes[path].TypedPerFilterConfig, fixtureFilterName, "route %s", path)
	}
	for _, path := range []string{
		"/rejected", "/fixture.API/Test", "/unknown-filter", "/backend-filter",
		"/invalid-definition", "/missing-config", "/required-config",
	} {
		require.Contains(t, routes, path)
		require.EqualValues(t, http.StatusInternalServerError, routes[path].GetDirectResponse().GetStatus(), "route %s", path)
		require.NotContains(t, routes[path].TypedPerFilterConfig, fixtureFilterName, "route %s", path)
	}
	require.Contains(t, routes, "/restricted")
	require.EqualValues(t, http.StatusForbidden, routes["/restricted"].GetDirectResponse().GetStatus())
	require.NotContains(t, routes["/restricted"].TypedPerFilterConfig, fixtureFilterName)
	require.Contains(t, routes, "/public")
	require.NotContains(t, routes["/public"].TypedPerFilterConfig, fixtureFilterName)
	require.NotNil(t, routes["/public"].GetRoute())
}

func TestGammaUnresolvedExtensionRef(t *testing.T) {
	logger := hivetest.Logger(t)
	scheme := testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)
	base := k8stestutils.ReadObjectsDir(t, "testdata/gamma/base", scheme)
	parent := gatewayv1.ParentReference{
		Group: new(gatewayv1.Group("")), Kind: new(gatewayv1.Kind("Service")),
		Name: gatewayv1.ObjectName(serviceKeyEcho.Name), Port: new(gatewayv1.PortNumber(80)),
	}
	backend := gatewayv1.BackendObjectReference{Name: "echo-v1", Port: new(gatewayv1.PortNumber(80))}
	filter := fixtureFilterRef("unavailable")
	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: serviceKeyEcho.Namespace, Name: "gamma-filter"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{parent}},
			Rules: []gatewayv1.HTTPRouteRule{
				extensionHTTPRule(backend, filter, "/protected"),
				extensionHTTPRule(backend, nil, "/public"),
			},
		},
	}
	parent.Port, backend.Port = new(gatewayv1.PortNumber(7070)), new(gatewayv1.PortNumber(7070))
	grpc := extensionGRPCRoute(serviceKeyEcho.Namespace, "gamma-grpc-filter", parent, backend)
	grpc.Spec.Rules[0].BackendRefs[0].Filters = []gatewayv1.GRPCRouteFilter{{
		Type: gatewayv1.GRPCRouteFilterExtensionRef, ExtensionRef: filter,
	}}
	c := newGammaTestClient(scheme, append(base, route, grpc)...)
	config := translation.Config{IPConfig: translation.IPConfig{IPv4Enabled: true}}
	r := &gammaReconciler{
		client: c, logger: logger, controllerName: defaultControllerName,
		translator: gatewaytranslation.NewTranslator(translation.NewCECTranslator(config), config),
	}
	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: serviceKeyEcho})
	require.NoError(t, err)
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(route), route))
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(grpc), grpc))
	for _, parents := range [][]gatewayv1.RouteParentStatus{route.Status.Parents, grpc.Status.Parents} {
		require.Len(t, parents, 1)
		conditions := parents[0].Conditions
		require.True(t, apimeta.IsStatusConditionTrue(conditions, string(gatewayv1.RouteConditionAccepted)))
		resolved := apimeta.FindStatusCondition(conditions, string(gatewayv1.RouteConditionResolvedRefs))
		require.NotNil(t, resolved)
		require.Equal(t, metav1.ConditionFalse, resolved.Status)
		require.EqualValues(t, gatewayv1.RouteReasonUnsupportedValue, resolved.Reason)
	}

	_, routes := decodeExtensionTestRoutes(t, extensionTestResources(t, c, route.Namespace))
	for _, path := range []string{"/protected", "/fixture.API/Test"} {
		require.Contains(t, routes, path)
		require.EqualValues(t, http.StatusInternalServerError, routes[path].GetDirectResponse().GetStatus())
	}
	require.NotNil(t, routes["/public"].GetRoute())
}

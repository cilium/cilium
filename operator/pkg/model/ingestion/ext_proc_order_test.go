// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ingestion

import (
	"log/slog"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/hive/hivetest"

	v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

func TestExtractRoutesRejectsExtProcAfterExternalAuth(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	filters := []v2alpha1.CiliumEnvoyExtProcFilter{
		extProcTestCRD("filter-a", "ext-proc", 9001),
		extProcTestCRD("filter-b", "ext-proc", 9001),
	}
	services := []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "auth", 9000),
		// testService intentionally has no EndpointSlices. Endpoint readiness is
		// not part of ExtensionRef reference resolution.
		testService("default", "ext-proc", 9001),
	}

	tests := map[string]struct {
		filters       []gatewayv1.HTTPRouteFilter
		backendFilter bool
		wantMessage   string
	}{
		"ext_proc sequence then ExternalAuth is accepted": {
			filters: []gatewayv1.HTTPRouteFilter{
				extProcHTTPFilter("filter-a"),
				extProcHTTPFilter("filter-b"),
				externalAuthHTTPFilter("auth"),
			},
		},
		"ExternalAuth then ext_proc is rejected": {
			filters: []gatewayv1.HTTPRouteFilter{
				externalAuthHTTPFilter("auth"),
				extProcHTTPFilter("filter-a"),
				extProcHTTPFilter("filter-b"),
			},
			wantMessage: `declares ext_proc filter "filter-a" after ExternalAuth; all ext_proc filters must be declared before ExternalAuth`,
		},
		"interleaved ext_proc and ExternalAuth is rejected": {
			filters: []gatewayv1.HTTPRouteFilter{
				extProcHTTPFilter("filter-a"),
				externalAuthHTTPFilter("auth"),
				extProcHTTPFilter("filter-b"),
			},
			wantMessage: `declares ext_proc filter "filter-b" after ExternalAuth; all ext_proc filters must be declared before ExternalAuth`,
		},
		"last duplicate overrides declaration order": {
			filters: []gatewayv1.HTTPRouteFilter{
				externalAuthHTTPFilter("auth"),
				extProcHTTPFilter("filter-a"), extProcHTTPFilter("filter-a"),
				extProcHTTPFilter("filter-b"), extProcHTTPFilter("filter-b"),
			},
			wantMessage: `references ext_proc filter "cilium.io/CiliumEnvoyExtProcFilter/filter-b" more than once`,
		},
		"backend placement overrides duplicate": {
			filters:       []gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-a"), extProcHTTPFilter("filter-a")},
			backendFilter: true,
			wantMessage:   extProcBackendPlacementMessage,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			route := testHTTPRoute(tc.filters)
			if tc.backendFilter {
				route.Spec.Rules[0].BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-b")}
			}
			routes := extractRoutes(logger, 80, []string{"*"}, route, services, nil, nil, nil, nil, true, filters)
			require.Len(t, routes, 1)

			if tc.wantMessage != "" {
				assert.Equal(t, string(gatewayv1.RouteReasonIncompatibleFilters), routes[0].ExtProcInvalidReason)
				assert.Equal(t, tc.wantMessage, routes[0].ExtProcInvalidMessage)
				require.NotNil(t, routes[0].DirectResponse)
				require.Equal(t, 500, routes[0].DirectResponse.StatusCode)
				assert.Nil(t, routes[0].Backends)
				assert.Empty(t, routes[0].ExtensionRefFilters)
				assert.NotNil(t, routes[0].SourceRule)
				return
			}

			assert.Nil(t, routes[0].DirectResponse)
			assert.Len(t, routes[0].ExtensionRefFilters, 2)
			assert.Equal(t, "default/filter-a", routes[0].ExtensionRefFilters[0].Name)
			assert.Equal(t, "default/filter-b", routes[0].ExtensionRefFilters[1].Name)
			require.NotNil(t, routes[0].ExternalAuth)
		})
	}
}

func TestGammaRoutesRejectExtProc(t *testing.T) {
	parentService := testService("default", "frontend", 80)
	parentRefs := []gatewayv1.ParentReference{{
		Name:  "frontend",
		Group: ptr.To(gatewayv1.Group("")),
		Kind:  ptr.To(gatewayv1.Kind("Service")),
		Port:  ptr.To(gatewayv1.PortNumber(80)),
	}}

	httpRoute := testHTTPRoute([]gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-a")})
	httpRoute.Spec.ParentRefs = parentRefs
	httpRoute.Spec.Rules[0].Matches = []gatewayv1.HTTPRouteMatch{{
		Path: &gatewayv1.HTTPPathMatch{Type: ptr.To(gatewayv1.PathMatchExact), Value: ptr.To("/filtered")},
	}}
	httpRoute.Spec.Rules = append(httpRoute.Spec.Rules, gatewayv1.HTTPRouteRule{
		BackendRefs: []gatewayv1.HTTPBackendRef{testHTTPBackendRef()},
	})

	grpcRoute := testGRPCRoute([]gatewayv1.GRPCRouteFilter{extProcGRPCFilter("filter-a")})
	grpcRoute.Spec.ParentRefs = parentRefs
	grpcRoute.Spec.Rules[0].Matches = []gatewayv1.GRPCRouteMatch{{
		Method: &gatewayv1.GRPCMethodMatch{Service: ptr.To("test.Echo"), Method: ptr.To("Filtered")},
	}}
	grpcRoute.Spec.Rules = append(grpcRoute.Spec.Rules, gatewayv1.GRPCRouteRule{
		Matches: []gatewayv1.GRPCRouteMatch{{
			Method: &gatewayv1.GRPCMethodMatch{Service: ptr.To("test.Echo"), Method: ptr.To("Unfiltered")},
		}},
		BackendRefs: []gatewayv1.GRPCBackendRef{testGRPCBackendRef()},
	})

	for name, input := range map[string]GammaInput{
		"HTTPRoute": {HTTPRoutes: []gatewayv1.HTTPRoute{httpRoute}},
		"GRPCRoute": {GRPCRoutes: []gatewayv1.GRPCRoute{grpcRoute}},
	} {
		t.Run(name, func(t *testing.T) {
			input.Services = []corev1.Service{parentService, testService("default", "backend", 8080)}
			input.SourceService = &parentService
			listeners := GammaHTTPRoutes(hivetest.Logger(t), input)

			require.Len(t, listeners, 1)
			routes := listeners[0].Routes
			require.Len(t, routes, 2)
			require.NotNil(t, routes[0].DirectResponse)
			assert.Equal(t, 500, routes[0].DirectResponse.StatusCode)
			assert.Empty(t, routes[0].Backends)
			assert.Empty(t, routes[0].ExtensionRefFilters)
			assert.Nil(t, routes[1].DirectResponse)
			assert.Empty(t, routes[1].ExtensionRefFilters)
			require.Len(t, routes[1].Backends, 1)
			assert.Equal(t, "backend", routes[1].Backends[0].Name)
		})
	}
}

func TestExtractRoutesRejectsSameRuleExtProcDuplicates(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	filters := []v2alpha1.CiliumEnvoyExtProcFilter{
		extProcTestCRD("filter-a", "ext-proc", 9001),
		extProcTestCRD("filter-b", "ext-proc", 9001),
	}
	services := []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "ext-proc", 9001),
	}

	tests := map[string][]gatewayv1.HTTPRouteFilter{
		"adjacent duplicate": {
			extProcHTTPFilter("filter-a"),
			extProcHTTPFilter("filter-a"),
		},
		"non-adjacent duplicate": {
			extProcHTTPFilter("filter-a"),
			extProcHTTPFilter("filter-b"),
			extProcHTTPFilter("filter-a"),
		},
		"duplicate unresolved filter": {
			extProcHTTPFilter("filter-a"),
			extProcHTTPFilter("filter-c"),
			extProcHTTPFilter("filter-c"),
		},
	}

	for name, ruleFilters := range tests {
		t.Run(name, func(t *testing.T) {
			routes := extractRoutes(logger, 80, []string{"*"}, testHTTPRoute(ruleFilters), services, nil, nil, nil, nil, true, filters)
			require.Len(t, routes, 1)
			require.NotNil(t, routes[0].DirectResponse)
			assert.Equal(t, 500, routes[0].DirectResponse.StatusCode)
			assert.Nil(t, routes[0].Backends)
			assert.Empty(t, routes[0].ExtensionRefFilters)
			assert.NotNil(t, routes[0].SourceRule)
			assert.Equal(t, string(gatewayv1.RouteReasonIncompatibleFilters), routes[0].ExtProcInvalidReason)
		})
	}
}

func TestExtractRoutesAllowsCrossRuleReuseAndSharedBackend(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	filters := []v2alpha1.CiliumEnvoyExtProcFilter{
		extProcTestCRD("filter-a", "ext-proc", 9001),
		extProcTestCRD("filter-b", "ext-proc", 9001),
	}
	services := []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "ext-proc", 9001),
	}

	route := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-route", Namespace: "default"},
		Spec: gatewayv1.HTTPRouteSpec{Rules: []gatewayv1.HTTPRouteRule{
			{
				BackendRefs: []gatewayv1.HTTPBackendRef{testHTTPBackendRef()},
				Filters:     []gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-a")},
			},
			{
				BackendRefs: []gatewayv1.HTTPBackendRef{testHTTPBackendRef()},
				Filters:     []gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-a")},
			},
			{
				BackendRefs: []gatewayv1.HTTPBackendRef{testHTTPBackendRef()},
				Filters: []gatewayv1.HTTPRouteFilter{
					extProcHTTPFilter("filter-a"),
					extProcHTTPFilter("filter-b"),
				},
			},
		}},
	}

	routes := extractRoutes(logger, 80, []string{"*"}, route, services, nil, nil, nil, nil, true, filters)
	require.Len(t, routes, 3)
	for index, route := range routes {
		assert.Nil(t, route.DirectResponse, "route %d should remain valid", index)
	}
	assert.NotNil(t, routes[0].SourceRule, "reused rule identity should be retained")
	assert.NotNil(t, routes[1].SourceRule, "reused rule identity should be retained")
	assert.Len(t, routes[0].ExtensionRefFilters, 1)
	assert.Len(t, routes[1].ExtensionRefFilters, 1)
	assert.Len(t, routes[2].ExtensionRefFilters, 2)
	assert.Equal(t, routes[0].ExtensionRefFilters[0].Backend, routes[2].ExtensionRefFilters[0].Backend)
}

func TestExtractGRPCRoutesRejectsSameRuleExtProcDuplicates(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	filters := []v2alpha1.CiliumEnvoyExtProcFilter{
		extProcTestCRD("filter-a", "ext-proc", 9001),
		extProcTestCRD("filter-b", "ext-proc", 9001),
	}
	services := []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "ext-proc", 9001),
	}

	tests := map[string][]gatewayv1.GRPCRouteFilter{
		"non-adjacent duplicate": {
			extProcGRPCFilter("filter-a"),
			extProcGRPCFilter("filter-b"),
			extProcGRPCFilter("filter-a"),
		},
		"duplicate unresolved filter": {
			extProcGRPCFilter("filter-a"),
			extProcGRPCFilter("filter-c"),
			extProcGRPCFilter("filter-c"),
		},
	}

	for name, ruleFilters := range tests {
		t.Run(name, func(t *testing.T) {
			routes := extractGRPCRoutes(logger, []string{"*"}, testGRPCRoute(ruleFilters), services, nil, nil, nil, true, filters)
			require.Len(t, routes, 1)
			require.NotNil(t, routes[0].DirectResponse)
			assert.Equal(t, 500, routes[0].DirectResponse.StatusCode)
			assert.Nil(t, routes[0].Backends)
			assert.Empty(t, routes[0].ExtensionRefFilters)
			require.NotNil(t, routes[0].SourceRule)
			assert.Equal(t, "GRPCRoute", routes[0].SourceRule.Source.Kind)
			assert.Equal(t, string(gatewayv1.RouteReasonIncompatibleFilters), routes[0].ExtProcInvalidReason)
		})
	}
}

func TestExtractRoutesRejectsMissingExtProcServiceOrPort(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	filter := extProcTestCRD("filter-a", "ext-proc", 9001)
	route := testHTTPRoute([]gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-a")})
	udpProcessor := testService("default", "ext-proc", 9001)
	udpProcessor.Spec.Ports[0].Protocol = corev1.ProtocolUDP

	tests := map[string][]corev1.Service{
		"missing Service": {
			testService("default", "backend", 8080),
		},
		"missing numeric Service port": {
			testService("default", "backend", 8080),
			testService("default", "ext-proc", 9002),
		},
		"UDP-only processor port": {
			testService("default", "backend", 8080),
			udpProcessor,
		},
	}

	for name, services := range tests {
		t.Run(name, func(t *testing.T) {
			routes := extractRoutes(logger, 80, []string{"*"}, route, services, nil, nil, nil, nil, true, []v2alpha1.CiliumEnvoyExtProcFilter{filter})
			require.Len(t, routes, 1)
			require.NotNil(t, routes[0].DirectResponse)
			assert.Equal(t, 500, routes[0].DirectResponse.StatusCode)
			assert.Empty(t, routes[0].Backends)
			assert.Empty(t, routes[0].ExtensionRefFilters)
			assert.Nil(t, routes[0].SourceRule)
		})
	}
}

func extProcTestCRD(name, service string, port int32) v2alpha1.CiliumEnvoyExtProcFilter {
	return v2alpha1.CiliumEnvoyExtProcFilter{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: v2alpha1.CiliumEnvoyExtProcFilterSpec{
			BackendRef: v2alpha1.ExtProcBackendRef{Name: service, Port: port},
		},
	}
}

func extProcHTTPFilter(name string) gatewayv1.HTTPRouteFilter {
	return gatewayv1.HTTPRouteFilter{
		Type:         gatewayv1.HTTPRouteFilterExtensionRef,
		ExtensionRef: &gatewayv1.LocalObjectReference{Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: gatewayv1.ObjectName(name)},
	}
}

func extProcGRPCFilter(name string) gatewayv1.GRPCRouteFilter {
	return gatewayv1.GRPCRouteFilter{
		Type:         gatewayv1.GRPCRouteFilterExtensionRef,
		ExtensionRef: ptr.To(gatewayv1.LocalObjectReference{Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: gatewayv1.ObjectName(name)}),
	}
}

func externalAuthHTTPFilter(name string) gatewayv1.HTTPRouteFilter {
	return gatewayv1.HTTPRouteFilter{
		Type: gatewayv1.HTTPRouteFilterExternalAuth,
		ExternalAuth: &gatewayv1.HTTPExternalAuthFilter{
			BackendRef: gatewayv1.BackendObjectReference{
				Name: gatewayv1.ObjectName(name),
				Port: ptr.To(gatewayv1.PortNumber(9000)),
			},
		},
	}
}

func testHTTPBackendRef() gatewayv1.HTTPBackendRef {
	return gatewayv1.HTTPBackendRef{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
		Name: "backend",
		Port: ptr.To(gatewayv1.PortNumber(8080)),
	}}}
}

func testGRPCBackendRef() gatewayv1.GRPCBackendRef {
	return gatewayv1.GRPCBackendRef{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
		Name: "backend",
		Port: ptr.To(gatewayv1.PortNumber(8080)),
	}}}
}

func testHTTPRoute(filters []gatewayv1.HTTPRouteFilter) gatewayv1.HTTPRoute {
	return gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "test-route", Namespace: "default"},
		Spec: gatewayv1.HTTPRouteSpec{Rules: []gatewayv1.HTTPRouteRule{{
			BackendRefs: []gatewayv1.HTTPBackendRef{testHTTPBackendRef()},
			Filters:     filters,
		}}},
	}
}

func testGRPCRoute(filters []gatewayv1.GRPCRouteFilter) gatewayv1.GRPCRoute {
	return gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "test-route", Namespace: "default"},
		Spec: gatewayv1.GRPCRouteSpec{Rules: []gatewayv1.GRPCRouteRule{{
			BackendRefs: []gatewayv1.GRPCBackendRef{testGRPCBackendRef()},
			Filters:     filters,
		}}},
	}
}

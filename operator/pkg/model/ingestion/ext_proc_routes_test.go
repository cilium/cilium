// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ingestion

import (
	"log/slog"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/hive/hivetest"

	"github.com/cilium/cilium/operator/pkg/model"
	v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

func TestExtractRoutesReturns500ForExtProcAfterExternalAuth(t *testing.T) {
	filters := []v2alpha1.CiliumEnvoyExtProcFilter{extProcTestCRD("filter-a", "ext-proc", 9001)}
	services := []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "auth", 9000),
		testService("default", "ext-proc", 9001),
	}
	route := testHTTPRoute([]gatewayv1.HTTPRouteFilter{
		externalAuthHTTPFilter("auth"),
		extProcHTTPFilter("filter-a"),
	})

	routes := extractRoutes(hivetest.Logger(t), 80, []string{"*"}, route, services, nil, nil, nil, nil, true, filters)
	require.Len(t, routes, 1)
	assert.Equal(t, model.HTTPRoute{
		SourceRule:     sourceHTTPRouteRule(route, 0, 0),
		Hostnames:      []string{"*"},
		DirectResponse: &model.DirectResponse{StatusCode: 500},
	}, routes[0])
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
			assert.Nil(t, routes[0].ExtensionRefFilter)
			assert.Nil(t, routes[1].DirectResponse)
			assert.Nil(t, routes[1].ExtensionRefFilter)
			require.Len(t, routes[1].Backends, 1)
			assert.Equal(t, "backend", routes[1].Backends[0].Name)
		})
	}
}

func TestExtractRoutesReturns500ForInvalidExtProcRules(t *testing.T) {
	filters := []v2alpha1.CiliumEnvoyExtProcFilter{
		extProcTestCRD("filter-a", "ext-proc", 9001),
		extProcTestCRD("filter-b", "ext-proc", 9001),
	}
	services := []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "ext-proc", 9001),
	}

	tests := map[string]struct {
		ruleRefs   []string
		backendRef string
	}{
		"same name":                   {ruleRefs: []string{"filter-a", "filter-a"}},
		"distinct names":              {ruleRefs: []string{"filter-a", "filter-b"}},
		"unresolved duplicate":        {ruleRefs: []string{"missing", "missing"}},
		"unresolved first reference":  {ruleRefs: []string{"missing", "filter-a"}},
		"unresolved second reference": {ruleRefs: []string{"filter-a", "missing"}},
		"backend-only reference":      {backendRef: "filter-a"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			assertValidSibling := func(t *testing.T, invalid, valid model.HTTPRoute) {
				t.Helper()
				assert.Equal(t, invalid.PathMatch, valid.PathMatch)
				assert.NotEqual(t, invalid.GetMatchKey(), valid.GetMatchKey())
				assert.NotEqual(t, invalid.GetBackendAggregationKey(), valid.GetBackendAggregationKey())
				assert.Nil(t, valid.DirectResponse)
				require.Len(t, valid.Backends, 1)
				assert.Equal(t, "backend", valid.Backends[0].Name)
				require.NotNil(t, valid.ExtensionRefFilter)
				assert.Equal(t, "default/filter-b", valid.ExtensionRefFilter.Name)
			}

			t.Run("HTTPRoute", func(t *testing.T) {
				match := func(path string) gatewayv1.HTTPRouteMatch {
					return gatewayv1.HTTPRouteMatch{
						Path:        &gatewayv1.HTTPPathMatch{Type: ptr.To(gatewayv1.PathMatchExact), Value: ptr.To(path)},
						Method:      ptr.To(gatewayv1.HTTPMethodPost),
						Headers:     []gatewayv1.HTTPHeaderMatch{{Name: "X-Test", Value: "test"}},
						QueryParams: []gatewayv1.HTTPQueryParamMatch{{Name: "action", Value: "write"}},
					}
				}
				route := testHTTPRoute([]gatewayv1.HTTPRouteFilter{
					{Type: gatewayv1.HTTPRouteFilterRequestRedirect, RequestRedirect: &gatewayv1.HTTPRequestRedirectFilter{Scheme: ptr.To("https")}},
					{Type: gatewayv1.HTTPRouteFilterRequestMirror, RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{BackendRef: testHTTPBackendRef().BackendObjectReference}},
				})
				invalid := &route.Spec.Rules[0]
				for _, name := range tc.ruleRefs {
					invalid.Filters = append(invalid.Filters, extProcHTTPFilter(name))
				}
				if tc.backendRef != "" {
					invalid.BackendRefs[0].Filters = []gatewayv1.HTTPRouteFilter{extProcHTTPFilter(tc.backendRef)}
				}
				invalid.Matches = []gatewayv1.HTTPRouteMatch{match("/one"), match("/two")}
				route.Spec.Rules = append(route.Spec.Rules, gatewayv1.HTTPRouteRule{
					Matches:     []gatewayv1.HTTPRouteMatch{match("/one")},
					BackendRefs: []gatewayv1.HTTPBackendRef{testHTTPBackendRef()},
					Filters:     []gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-b")},
				})
				routes := extractRoutes(hivetest.Logger(t), 80, []string{"*"}, route, services, nil, nil, nil, nil, true, filters)
				require.Len(t, routes, 3)
				for i, path := range []string{"/one", "/two"} {
					assert.Equal(t, model.HTTPRoute{
						SourceRule:       sourceHTTPRouteRule(route, 0, i),
						Hostnames:        []string{"*"},
						PathMatch:        model.StringMatch{Exact: path},
						Method:           ptr.To("POST"),
						HeadersMatch:     []model.KeyValueMatch{{Key: "X-Test", Match: model.StringMatch{Exact: "test"}}},
						QueryParamsMatch: []model.KeyValueMatch{{Key: "action", Match: model.StringMatch{Exact: "write"}}},
						DirectResponse:   &model.DirectResponse{StatusCode: 500},
					}, routes[i])
				}
				assertValidSibling(t, routes[0], routes[2])
				assert.Equal(t, sourceHTTPRouteRule(route, 1, 0), routes[2].SourceRule)
			})

			t.Run("GRPCRoute", func(t *testing.T) {
				match := func(method string) gatewayv1.GRPCRouteMatch {
					return gatewayv1.GRPCRouteMatch{
						Method:  &gatewayv1.GRPCMethodMatch{Service: ptr.To("test.Echo"), Method: ptr.To(method)},
						Headers: []gatewayv1.GRPCHeaderMatch{{Name: "X-Test", Value: "test"}},
					}
				}
				route := testGRPCRoute([]gatewayv1.GRPCRouteFilter{{
					Type:          gatewayv1.GRPCRouteFilterRequestMirror,
					RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{BackendRef: testGRPCBackendRef().BackendObjectReference},
				}})
				invalid := &route.Spec.Rules[0]
				for _, name := range tc.ruleRefs {
					invalid.Filters = append(invalid.Filters, extProcGRPCFilter(name))
				}
				if tc.backendRef != "" {
					invalid.BackendRefs[0].Filters = []gatewayv1.GRPCRouteFilter{extProcGRPCFilter(tc.backendRef)}
				}
				invalid.Matches = []gatewayv1.GRPCRouteMatch{match("One"), match("Two")}
				route.Spec.Rules = append(route.Spec.Rules, gatewayv1.GRPCRouteRule{
					Matches:     []gatewayv1.GRPCRouteMatch{match("One")},
					BackendRefs: []gatewayv1.GRPCBackendRef{testGRPCBackendRef()},
					Filters:     []gatewayv1.GRPCRouteFilter{extProcGRPCFilter("filter-b")},
				}, gatewayv1.GRPCRouteRule{
					Matches:     []gatewayv1.GRPCRouteMatch{match("One")},
					BackendRefs: []gatewayv1.GRPCBackendRef{testGRPCBackendRef()},
				})
				routes := extractGRPCRoutes(hivetest.Logger(t), []string{"*"}, route, services, nil, nil, nil, true, filters)
				require.Len(t, routes, 4)
				for i, method := range []string{"One", "Two"} {
					assert.Equal(t, model.HTTPRoute{
						SourceRule:     sourceGRPCRouteRule(route, 0, i),
						Hostnames:      []string{"*"},
						PathMatch:      model.StringMatch{Exact: "/test.Echo/" + method},
						HeadersMatch:   []model.KeyValueMatch{{Key: "X-Test", Match: model.StringMatch{Exact: "test"}}},
						IsGRPC:         true,
						DirectResponse: &model.DirectResponse{StatusCode: 500},
					}, routes[i])
				}
				assertValidSibling(t, routes[0], routes[2])
				assert.Nil(t, routes[2].SourceRule)
				plain := routes[3]
				assert.Nil(t, plain.DirectResponse)
				require.Len(t, plain.Backends, 1)
				assert.Nil(t, plain.SourceRule)
				assert.Equal(t, routes[0].GetMatchKey(), plain.GetMatchKey())
				assert.NotEqual(t, routes[0].GetBackendAggregationKey(), plain.GetBackendAggregationKey())
			})
		})
	}
}

func TestInvalidExtProcDefaultMatchKeepsRoutePrecedence(t *testing.T) {
	listener := gatewayv1.Listener{Port: 80}
	parentRefs := []gatewayv1.ParentReference{{Name: "gateway"}}
	hostnames := []gatewayv1.Hostname{"example.com"}
	services := []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "ext-proc", 9001),
	}
	filters := []v2alpha1.CiliumEnvoyExtProcFilter{
		extProcTestCRD("filter-a", "ext-proc", 9001),
		extProcTestCRD("filter-b", "ext-proc", 9001),
	}
	logger := hivetest.Logger(t)

	tests := map[string]func(bool) []model.HTTPRoute{
		"HTTPRoute": func(enabled bool) []model.HTTPRoute {
			invalid := testHTTPRoute([]gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-a"), extProcHTTPFilter("filter-b")})
			valid := testHTTPRoute(nil)
			invalid.Name = "z-invalid"
			valid.Name = "a-valid"
			invalid.CreationTimestamp = metav1.NewTime(time.Unix(1, 0))
			valid.CreationTimestamp = metav1.NewTime(time.Unix(2, 0))
			invalid.Spec.ParentRefs, valid.Spec.ParentRefs = parentRefs, parentRefs
			invalid.Spec.Hostnames, valid.Spec.Hostnames = hostnames, hostnames
			return toHTTPRoutes(logger, listener, nil, []gatewayv1.HTTPRoute{valid, invalid}, services, nil, nil, nil, nil, enabled, filters)
		},
		"GRPCRoute": func(enabled bool) []model.HTTPRoute {
			invalid := testGRPCRoute([]gatewayv1.GRPCRouteFilter{extProcGRPCFilter("filter-a"), extProcGRPCFilter("filter-b")})
			valid := testGRPCRoute(nil)
			invalid.Name = "z-invalid"
			valid.Name = "a-valid"
			invalid.CreationTimestamp = metav1.NewTime(time.Unix(1, 0))
			valid.CreationTimestamp = metav1.NewTime(time.Unix(2, 0))
			invalid.Spec.ParentRefs, valid.Spec.ParentRefs = parentRefs, parentRefs
			invalid.Spec.Hostnames, valid.Spec.Hostnames = hostnames, hostnames
			return toGRPCRoutes(logger, listener, nil, []gatewayv1.GRPCRoute{valid, invalid}, services, nil, nil, nil, enabled, filters)
		},
	}

	for kind, ingest := range tests {
		t.Run(kind, func(t *testing.T) {
			routes := ingest(true)
			require.Len(t, routes, 2)
			invalid, valid := routes[0], routes[1]
			assert.Equal(t, &model.DirectResponse{StatusCode: 500}, invalid.DirectResponse)
			assert.Empty(t, invalid.Backends)
			assert.Empty(t, invalid.PathMatch)
			assert.Equal(t, []string{"example.com"}, invalid.Hostnames)
			assert.Equal(t, []string{"example.com"}, invalid.SourceHostnames)
			require.NotNil(t, invalid.SourceRule)
			assert.Equal(t, "z-invalid", invalid.SourceRule.Source.Name)
			assert.Equal(t, kind, invalid.SourceRule.Source.Kind)
			assert.Equal(t, 0, invalid.SourceRule.RuleIndex)
			assert.Equal(t, 0, invalid.SourceRule.MatchIndex)
			assert.Nil(t, valid.DirectResponse)
			require.Len(t, valid.Backends, 1)
			assert.Equal(t, invalid.GetMatchKey(), valid.GetMatchKey())
			assert.NotEqual(t, invalid.GetBackendAggregationKey(), valid.GetBackendAggregationKey())
			assert.Equal(t, routes, ingest(false), "disabling ext_proc must not make an invalid match fall through")
		})
	}
}

func TestExtractGRPCRoutesUnresolvedExtProcPreservesMatchPrecedence(t *testing.T) {
	route := testGRPCRoute([]gatewayv1.GRPCRouteFilter{extProcGRPCFilter("missing")})
	match := gatewayv1.GRPCRouteMatch{
		Method: &gatewayv1.GRPCMethodMatch{Service: ptr.To("test.Echo"), Method: ptr.To("Echo")},
	}
	route.Spec.Rules[0].Matches = []gatewayv1.GRPCRouteMatch{match}
	route.Spec.Rules = append(route.Spec.Rules, gatewayv1.GRPCRouteRule{
		Matches:     []gatewayv1.GRPCRouteMatch{match},
		BackendRefs: []gatewayv1.GRPCBackendRef{testGRPCBackendRef()},
	})
	services := []corev1.Service{testService("default", "backend", 8080)}

	routes := extractGRPCRoutes(hivetest.Logger(t), nil, route, services, nil, nil, nil, true, nil)
	require.Len(t, routes, 2)
	for i, rule := range routes {
		assert.Equal(t, model.StringMatch{Exact: "/test.Echo/Echo"}, rule.PathMatch)
		require.NotNil(t, rule.SourceRule)
		assert.Equal(t, i, rule.SourceRule.RuleIndex)
		assert.Equal(t, 0, rule.SourceRule.MatchIndex)
	}
	assert.Equal(t, &model.DirectResponse{StatusCode: 500}, routes[0].DirectResponse)
	assert.Empty(t, routes[0].Backends)
	assert.Nil(t, routes[0].ExtensionRefFilter)
	assert.Nil(t, routes[1].DirectResponse)
	require.Len(t, routes[1].Backends, 1)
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
				Filters:     []gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-b")},
			},
		}},
	}

	routes := extractRoutes(logger, 80, []string{"*"}, route, services, nil, nil, nil, nil, true, filters)
	require.Len(t, routes, 3)
	for index, route := range routes {
		assert.Nil(t, route.DirectResponse, "route %d should remain valid", index)
		require.NotNil(t, route.SourceRule, "rule identity should be retained")
		assert.Equal(t, index, route.SourceRule.RuleIndex)
		require.NotNil(t, route.ExtensionRefFilter)
	}
	assert.Equal(t, "default/filter-a", routes[0].ExtensionRefFilter.Name)
	assert.Equal(t, "default/filter-a", routes[1].ExtensionRefFilter.Name)
	assert.Equal(t, "default/filter-b", routes[2].ExtensionRefFilter.Name)
	assert.Equal(t, routes[0].ExtensionRefFilter.Backend, routes[2].ExtensionRefFilter.Backend)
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
			assert.Nil(t, routes[0].ExtensionRefFilter)
			assert.Nil(t, routes[0].SourceRule)
		})
	}
}

func Test_extractRoutes_unresolvedExtensionRefPreservesValidExternalAuth(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	hr := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "invalid-ext-proc-with-auth",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: "backend",
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.HTTPRouteFilter{
						extProcHTTPFilter("missing-ext-proc"),
						externalAuthHTTPFilter("auth-backend"),
					},
				},
			},
		},
	}

	routes := extractRoutes(logger, 80, []string{"*"}, hr, []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "auth-backend", 9000),
	}, nil, nil, nil, nil, true, nil)

	require.Len(t, routes, 1)
	require.NotNil(t, routes[0].DirectResponse)
	assert.Equal(t, 500, routes[0].DirectResponse.StatusCode)
	assert.Nil(t, routes[0].Backends)
	assert.Nil(t, routes[0].ExtensionRefFilter)
	assert.Nil(t, routes[0].SourceRule)
	require.NotNil(t, routes[0].ExternalAuth)
	assert.Equal(t, "auth-backend", routes[0].ExternalAuth.Backend.Name)
	assert.Equal(t, "default", routes[0].ExternalAuth.Backend.Namespace)
	assert.Equal(t, uint32(9000), routes[0].ExternalAuth.Backend.Port.Port)
}

func TestExtractRoutesUnknownExtensionRefStillFailsClosed(t *testing.T) {
	unknownFilter := extProcHTTPFilter("filter-a")
	unknownFilter.ExtensionRef.Kind = "UnknownFilter"
	route := testHTTPRoute([]gatewayv1.HTTPRouteFilter{extProcHTTPFilter("filter-a"), unknownFilter})
	services := []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "ext-proc", 9001),
	}
	filters := []v2alpha1.CiliumEnvoyExtProcFilter{extProcTestCRD("filter-a", "ext-proc", 9001)}

	routes := extractRoutes(hivetest.Logger(t), 80, []string{"*"}, route, services, nil, nil, nil, nil, true, filters)
	require.Len(t, routes, 1)
	require.NotNil(t, routes[0].DirectResponse)
	assert.Equal(t, 500, routes[0].DirectResponse.StatusCode)
	assert.Empty(t, routes[0].Backends)
	assert.Nil(t, routes[0].ExtensionRefFilter)
	assert.Nil(t, routes[0].SourceRule)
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

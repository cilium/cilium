// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ingestion

import (
	"fmt"
	"log/slog"
	"slices"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	gateway_inf_ext "sigs.k8s.io/gateway-api-inference-extension/api/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

const (
	basedGatewayTestdataDir = "testdata/gateway"
)

func TestTLSRouteBackendTLSPolicy(t *testing.T) {
	service := corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "backend"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "tls", Port: 8443}}},
	}
	route := gatewayv1.TLSRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: service.Namespace},
		Spec: gatewayv1.TLSRouteSpec{
			Hostnames: []gatewayv1.Hostname{"route.example.com"},
			Rules: []gatewayv1.TLSRouteRule{{BackendRefs: []gatewayv1.BackendRef{{
				BackendObjectReference: gatewayv1.BackendObjectReference{
					Name: gatewayv1.ObjectName(service.Name),
					Port: ptr.To[gatewayv1.PortNumber](8443),
				},
			}}}},
		},
	}
	policy := &gatewayv1.BackendTLSPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: service.Namespace},
		Spec: gatewayv1.BackendTLSPolicySpec{Validation: gatewayv1.BackendTLSPolicyValidation{
			Hostname:          "backend.example.com",
			CACertificateRefs: []gatewayv1.LocalObjectReference{{Kind: "ConfigMap", Name: "backend-ca"}},
		}},
	}
	for _, tt := range []struct {
		name    string
		mode    gatewayv1.TLSModeType
		valid   bool
		wantTLS bool
		reject  bool
	}{
		{name: "terminate with valid policy", mode: gatewayv1.TLSModeTerminate, valid: true, wantTLS: true},
		{name: "terminate with invalid policy", mode: gatewayv1.TLSModeTerminate, reject: true},
		{name: "passthrough ignores valid policy", mode: gatewayv1.TLSModePassthrough, valid: true},
		{name: "passthrough ignores invalid policy", mode: gatewayv1.TLSModePassthrough},
	} {
		t.Run(tt.name, func(t *testing.T) {
			collection := &helpers.BackendTLSPolicyTargetServiceCollection{}
			if tt.valid {
				collection.Valid = map[gatewayv1.SectionName]*gatewayv1.BackendTLSPolicy{"tls": policy}
			} else {
				collection.Invalid = map[gatewayv1.SectionName]*gatewayv1.BackendTLSPolicy{"tls": policy}
			}
			policies := helpers.BackendTLSPolicyServiceMap{{Namespace: service.Namespace, Name: service.Name}: collection}
			listener := gatewayv1.Listener{Protocol: gatewayv1.TLSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{Mode: &tt.mode}}
			routes := toTLSRoutes(hivetest.Logger(t), listener, nil, []gatewayv1.TLSRoute{route}, []corev1.Service{service}, nil, nil, policies)
			require.Len(t, routes, 1)
			require.Equal(t, []string{"route.example.com"}, routes[0].Hostnames)
			if tt.reject {
				require.Empty(t, routes[0].Backends)
				return
			}
			require.Len(t, routes[0].Backends, 1)
			tls := routes[0].Backends[0].TLS
			if tt.wantTLS {
				require.NotNil(t, tls)
				require.Equal(t, "backend.example.com", tls.SNI)
				require.Equal(t, "backend-ca", tls.CACertRef.Name)
			} else {
				require.Nil(t, tls)
			}
		})
	}
}

func TestToTLSModeDefault(t *testing.T) {
	assert.Equal(t, model.TLSModeTerminate, toTLSMode(nil))
	assert.Equal(t, model.TLSModeTerminate, toTLSMode(&gatewayv1.ListenerTLSConfig{}))
	assert.Equal(t, model.TLSModePassthrough, toTLSMode(&gatewayv1.ListenerTLSConfig{
		Mode: ptr.To(gatewayv1.TLSModePassthrough),
	}))
}

func setTestMergedListeners(input *Input, namespaces []corev1.Namespace) {
	source := model.FullyQualifiedResource{
		Name:      input.Gateway.GetName(),
		Namespace: input.Gateway.GetNamespace(),
		Group:     gatewayv1.GroupVersion.Group,
		Version:   gatewayv1.GroupVersion.Version,
		Kind:      "Gateway",
		UID:       string(input.Gateway.GetUID()),
	}

	namespaceLabels := helpers.NewNamespaceLabelIndex(namespaces)

	for _, listener := range input.Gateway.Spec.Listeners {
		input.MergedListeners = append(input.MergedListeners, ListenerWithContext{
			Listener:        listener,
			Source:          source,
			NamespaceLabels: namespaceLabels,
		})
	}
}

func TestHTTPGatewayAPI(t *testing.T) {
	tests := map[string]struct {
		enableExtensionRefFilters bool
	}{
		"basic http":                                                      {},
		"basic http external traffic policy":                              {},
		"basic http load balancer":                                        {},
		"basic http nodeport service":                                     {},
		"basic inference pool":                                            {},
		"cert manager gateway":                                            {},
		"Conformance/HTTPExactPathMatching":                               {},
		"Conformance/HTTPRouteBackendRefsRequestHeaderModifier":           {},
		"Conformance/HTTPRouteBackendRefsResponseHeaderModifier":          {},
		"Conformance/HTTPRouteBackendTLSPolicy":                           {},
		"Conformance/HTTPRouteBackendTLSPolicyConflictResolution":         {},
		"Conformance/HTTPRouteBackendTLSPolicyInvalidCA":                  {},
		"Conformance/HTTPRouteBackendTLSPolicySystemCA":                   {},
		"Conformance/HTTPRouteCrossNamespace":                             {},
		"Conformance/HTTPRouteHeaderMatching":                             {},
		"Conformance/HTTPRouteHostnameIntersection":                       {},
		"Conformance/HTTPRouteListenerHostnameMatching":                   {},
		"Conformance/HTTPRouteMatching":                                   {},
		"Conformance/HTTPRouteMatchingAcrossRoutes":                       {},
		"Conformance/HTTPRouteMethodMatching":                             {},
		"Conformance/HTTPRouteQueryParamMatching":                         {},
		"Conformance/HTTPRouteRequestHeaderModifier":                      {},
		"Conformance/HTTPRouteRequestMirror":                              {},
		"Conformance/HTTPRouteRequestRedirect":                            {},
		"Conformance/HTTPRouteResponseHeaderModifier":                     {},
		"Conformance/HTTPRouteRewriteHost":                                {},
		"Conformance/HTTPRouteRewritePath":                                {},
		"Conformance/HTTPRouteSimpleSameNamespace":                        {},
		"frontend tls default validation with AllowInsecureFallback mode": {},
		"frontend tls default validation with AllowValidOnly mode":        {},
		"frontend tls multiple refs uses only first":                      {},
		"frontend tls no frontend config":                                 {},
		"frontend tls no tls config":                                      {},
		"frontend tls per_port override":                                  {},
		"frontend tls per_port override not matched use default":          {},
		"grpc cross namespace backend no grant":                           {},
		"grpc cross namespace backend with grant":                         {},
		"grpc request mirror cross namespace no grant":                    {},
		"grpc request mirror cross namespace with grant":                  {},
		"http cross namespace backend no grant":                           {},
		"http cross namespace backend with grant":                         {},
		"http external auth grpc":                                         {},
		"http external auth grpc tls":                                     {},
		"http external auth http":                                         {},
		"http external auth http tls":                                     {},
		"http external auth shared and no auth":                           {},
		"http request mirror cross namespace no grant":                    {},
		"http request mirror cross namespace with grant":                  {},
		"http route ordering":                                             {},
		"http skips backends missing port":                                {},
		"multiple parentRefs":                                             {},
		"request mirror backend tls":                                      {},
		"http extension ref cross namespace backend reference grant": {
			enableExtensionRefFilters: true,
		},
		"grpc extension ref cross namespace backend reference grant": {
			enableExtensionRefFilters: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

			input := readGatewayInput(t, name)
			input.EnableExtensionRefFilters = tc.enableExtensionRefFilters
			m := GatewayAPI(logger, input)

			expected := []model.HTTPListener{}
			readOutput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(name), "output-listeners.yaml"), &expected)

			assert.Equal(t, toYaml(t, expected), toYaml(t, m.HTTP), "Listeners did not match")
		})
	}
}

func TestHTTPGatewayAPIListenerHostnameIsolationByPort(t *testing.T) {
	const hostname = "app.example.com"
	input := Input{
		Gateway: gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "default"},
			Spec: gatewayv1.GatewaySpec{
				Listeners: []gatewayv1.Listener{
					{Name: "public", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: ptr.To[gatewayv1.Hostname]("*.example.com")},
					{Name: "alternate", Port: 8080, Protocol: gatewayv1.HTTPProtocolType, Hostname: ptr.To[gatewayv1.Hostname](hostname)},
				},
			},
		},
	}
	backends := []string{"backend-a", "backend-b"}
	for i, listener := range input.Gateway.Spec.Listeners {
		input.Services = append(input.Services, corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: backends[i], Namespace: "default"},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 80}}},
		})
		input.HTTPRoutes = append(input.HTTPRoutes, gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: string(listener.Name), Namespace: "default"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: ptr.To(listener.Name)}},
				},
				Hostnames: []gatewayv1.Hostname{hostname},
				Rules: []gatewayv1.HTTPRouteRule{{
					BackendRefs: []gatewayv1.HTTPBackendRef{{
						BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
							Name: gatewayv1.ObjectName(backends[i]),
							Port: ptr.To[gatewayv1.PortNumber](80),
						}},
					}},
				}},
			},
		})
	}
	setTestMergedListeners(&input, nil)
	listeners := GatewayAPI(hivetest.Logger(t), input).HTTP
	require.Len(t, listeners, 2)
	for i, listener := range listeners {
		require.Len(t, listener.Routes, 1, "listener on port %d", listener.Port)
		route := listener.Routes[0]
		assert.Equal(t, []string{hostname}, route.Hostnames)
		require.Len(t, route.Backends, 1)
		assert.Equal(t, backends[i], route.Backends[0].Name)
	}
}

func TestExtractRoutesSetsHTTPRouteRuleSource(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	pathType := gatewayv1.PathMatchExact
	path := "/same-path"
	hr := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "route",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					Matches: []gatewayv1.HTTPRouteMatch{
						{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &path}},
					},
				},
				{
					Matches: []gatewayv1.HTTPRouteMatch{
						{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: &path}},
					},
				},
			},
		},
	}

	routes := extractRoutes(logger, 80, nil, hr, nil, nil, nil, nil, nil, false, nil)

	require.Len(t, routes, 2)
	require.NotNil(t, routes[0].SourceRule)
	require.NotNil(t, routes[1].SourceRule)
	assert.Equal(t, "route", routes[0].SourceRule.Source.Name)
	assert.Equal(t, "default", routes[0].SourceRule.Source.Namespace)
	assert.Equal(t, "HTTPRoute", routes[0].SourceRule.Source.Kind)
	assert.Equal(t, 0, routes[0].SourceRule.RuleIndex)
	assert.Equal(t, 0, routes[0].SourceRule.MatchIndex)
	assert.Equal(t, 1, routes[1].SourceRule.RuleIndex)
	assert.Equal(t, 0, routes[1].SourceRule.MatchIndex)
}

func TestHTTPGatewayAPIFiltersSelectorNamespacesPerListener(t *testing.T) {
	selector := gatewayv1.NamespacesFromSelector
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	namespaces := []corev1.Namespace{
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "backend-a",
				Labels: map[string]string{"expose": "true"},
			},
		},
	}

	input := Input{
		Gateway: gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "selector-listener-conflict-gateway",
				Namespace: "gateway-system",
			},
			Spec: gatewayv1.GatewaySpec{
				Listeners: []gatewayv1.Listener{
					{
						Name:     "http-selected",
						Hostname: ptr.To[gatewayv1.Hostname]("selected.example.test"),
						Port:     80,
						Protocol: gatewayv1.HTTPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From:     &selector,
								Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"expose": "true"}},
							},
						},
					},
					{
						Name:     "http-unselected",
						Hostname: ptr.To[gatewayv1.Hostname]("unselected.example.test"),
						Port:     80,
						Protocol: gatewayv1.HTTPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From: &selector,
								Selector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
									{Key: "expose", Operator: metav1.LabelSelectorOpDoesNotExist},
								}},
							},
						},
					},
				},
			},
		},
		HTTPRoutes: []gatewayv1.HTTPRoute{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "selector-conflict-route",
					Namespace: "backend-a",
				},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:      "selector-listener-conflict-gateway",
								Namespace: ptr.To[gatewayv1.Namespace]("gateway-system"),
							},
						},
					},
					Hostnames: []gatewayv1.Hostname{
						"selected.example.test",
						"unselected.example.test",
					},
					Rules: []gatewayv1.HTTPRouteRule{
						{
							BackendRefs: []gatewayv1.HTTPBackendRef{
								{
									BackendRef: gatewayv1.BackendRef{
										BackendObjectReference: gatewayv1.BackendObjectReference{
											Name: "api",
											Port: ptr.To[gatewayv1.PortNumber](80),
										},
									},
								},
							},
						},
					},
				},
			},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "api",
					Namespace: "backend-a",
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{{Port: 80}},
				},
			},
		},
	}
	setTestMergedListeners(&input, namespaces)
	m := GatewayAPI(logger, input)

	require.Len(t, m.HTTP, 2)
	require.Equal(t, "http-selected", m.HTTP[0].Name)
	require.Len(t, m.HTTP[0].Routes, 1)
	assert.Equal(t, []string{"selected.example.test"}, m.HTTP[0].Routes[0].Hostnames)

	require.Equal(t, "http-unselected", m.HTTP[1].Name)
	assert.Empty(t, m.HTTP[1].Routes)
}

func TestHTTPAndGRPCGatewayAPIFiltersRoutesByListenerAllowedNamespaces(t *testing.T) {
	sameNamespace := gatewayv1.NamespacesFromSame
	allNamespaces := gatewayv1.NamespacesFromAll
	redirectStatusCode := 301
	redirectScheme := "https"
	grpcService := "grpc.Service"
	grpcMethod := "Get"
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	input := Input{
		Gateway: gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "platform",
				Namespace: "gateway-ns",
			},
			Spec: gatewayv1.GatewaySpec{
				Listeners: []gatewayv1.Listener{
					{
						Name:     "http",
						Port:     80,
						Protocol: gatewayv1.HTTPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From: &sameNamespace,
							},
						},
					},
					{
						Name:     "https",
						Hostname: ptr.To[gatewayv1.Hostname]("*.example.test"),
						Port:     443,
						Protocol: gatewayv1.HTTPSProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From: &allNamespaces,
							},
						},
					},
				},
			},
		},
		HTTPRoutes: []gatewayv1.HTTPRoute{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "http-to-https-redirect",
					Namespace: "gateway-ns",
				},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:        "platform",
								SectionName: ptr.To[gatewayv1.SectionName]("http"),
							},
						},
					},
					Rules: []gatewayv1.HTTPRouteRule{
						{
							Matches: []gatewayv1.HTTPRouteMatch{
								{
									Path: &gatewayv1.HTTPPathMatch{
										Type:  ptr.To(gatewayv1.PathMatchPathPrefix),
										Value: ptr.To("/"),
									},
								},
							},
							Filters: []gatewayv1.HTTPRouteFilter{
								{
									Type: gatewayv1.HTTPRouteFilterRequestRedirect,
									RequestRedirect: &gatewayv1.HTTPRequestRedirectFilter{
										Scheme:     &redirectScheme,
										StatusCode: &redirectStatusCode,
									},
								},
							},
						},
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "podinfo",
					Namespace: "app-ns",
				},
				Spec: gatewayv1.HTTPRouteSpec{
					Hostnames: []gatewayv1.Hostname{"podinfo.example.test"},
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:      "platform",
								Namespace: ptr.To[gatewayv1.Namespace]("gateway-ns"),
							},
						},
					},
					Rules: []gatewayv1.HTTPRouteRule{
						{
							BackendRefs: []gatewayv1.HTTPBackendRef{
								{
									BackendRef: gatewayv1.BackendRef{
										BackendObjectReference: gatewayv1.BackendObjectReference{
											Name: "podinfo",
											Port: ptr.To[gatewayv1.PortNumber](9898),
										},
									},
								},
							},
						},
					},
				},
			},
		},
		GRPCRoutes: []gatewayv1.GRPCRoute{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "grpc",
					Namespace: "app-ns",
				},
				Spec: gatewayv1.GRPCRouteSpec{
					Hostnames: []gatewayv1.Hostname{"grpc.example.test"},
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:      "platform",
								Namespace: ptr.To[gatewayv1.Namespace]("gateway-ns"),
							},
						},
					},
					Rules: []gatewayv1.GRPCRouteRule{
						{
							Matches: []gatewayv1.GRPCRouteMatch{
								{
									Method: &gatewayv1.GRPCMethodMatch{
										Type:    ptr.To(gatewayv1.GRPCMethodMatchExact),
										Service: &grpcService,
										Method:  &grpcMethod,
									},
								},
							},
							BackendRefs: []gatewayv1.GRPCBackendRef{
								{
									BackendRef: gatewayv1.BackendRef{
										BackendObjectReference: gatewayv1.BackendObjectReference{
											Name: "podinfo",
											Port: ptr.To[gatewayv1.PortNumber](9898),
										},
									},
								},
							},
						},
					},
				},
			},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "podinfo",
					Namespace: "app-ns",
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{
						{
							Port: 9898,
						},
					},
				},
			},
		},
	}
	setTestMergedListeners(&input, nil)
	m := GatewayAPI(logger, input)

	require.Len(t, m.HTTP, 2)
	require.Equal(t, "http", m.HTTP[0].Name)
	require.Len(t, m.HTTP[0].Routes, 1)
	assert.NotNil(t, m.HTTP[0].Routes[0].RequestRedirect)
	assert.Empty(t, m.HTTP[0].Routes[0].Backends)

	require.Equal(t, "https", m.HTTP[1].Name)
	require.Len(t, m.HTTP[1].Routes, 2)
	assert.Equal(t, []string{"podinfo.example.test"}, m.HTTP[1].Routes[0].Hostnames)
	require.Len(t, m.HTTP[1].Routes[0].Backends, 1)
	assert.Equal(t, "podinfo", m.HTTP[1].Routes[0].Backends[0].Name)
	assert.Equal(t, []string{"grpc.example.test"}, m.HTTP[1].Routes[1].Hostnames)
	assert.True(t, m.HTTP[1].Routes[1].IsGRPC)
	require.Len(t, m.HTTP[1].Routes[1].Backends, 1)
	assert.Equal(t, "podinfo", m.HTTP[1].Routes[1].Backends[0].Name)
}

func TestTLSGatewayAPIFiltersRoutesByListenerAllowedNamespaces(t *testing.T) {
	sameNamespace := gatewayv1.NamespacesFromSame
	allNamespaces := gatewayv1.NamespacesFromAll
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	input := Input{
		Gateway: gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "platform",
				Namespace: "gateway-ns",
			},
			Spec: gatewayv1.GatewaySpec{
				Listeners: []gatewayv1.Listener{
					{
						Name:     "tls-same",
						Hostname: ptr.To[gatewayv1.Hostname]("tls.example.test"),
						Port:     443,
						Protocol: gatewayv1.TLSProtocolType,
						TLS: &gatewayv1.ListenerTLSConfig{
							Mode: ptr.To(gatewayv1.TLSModePassthrough),
						},
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From: &sameNamespace,
							},
						},
					},
					{
						Name:     "tls-all",
						Hostname: ptr.To[gatewayv1.Hostname]("tls.example.test"),
						Port:     8443,
						Protocol: gatewayv1.TLSProtocolType,
						TLS: &gatewayv1.ListenerTLSConfig{
							Mode: ptr.To(gatewayv1.TLSModeTerminate),
							CertificateRefs: []gatewayv1.SecretObjectReference{
								{Name: "tls-certificate"},
							},
						},
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From: &allNamespaces,
							},
						},
					},
				},
			},
		},
		TLSRoutes: []gatewayv1.TLSRoute{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "tls",
					Namespace: "app-ns",
				},
				Spec: gatewayv1.TLSRouteSpec{
					Hostnames: []gatewayv1.Hostname{"tls.example.test"},
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:      "platform",
								Namespace: ptr.To[gatewayv1.Namespace]("gateway-ns"),
							},
						},
					},
					Rules: []gatewayv1.TLSRouteRule{
						{
							BackendRefs: []gatewayv1.BackendRef{
								{
									BackendObjectReference: gatewayv1.BackendObjectReference{
										Name: "podinfo",
										Port: ptr.To[gatewayv1.PortNumber](9898),
									},
								},
							},
						},
					},
				},
			},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "podinfo",
					Namespace: "app-ns",
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{
						{
							Port: 9898,
						},
					},
				},
			},
		},
	}
	setTestMergedListeners(&input, nil)
	m := GatewayAPI(logger, input)

	require.Empty(t, m.HTTP)
	require.Len(t, m.TLS, 2)
	require.Equal(t, "tls-same", m.TLS[0].Name)
	assert.Equal(t, model.TLSModePassthrough, m.TLS[0].Mode)
	assert.Empty(t, m.TLS[0].TLS)
	assert.Empty(t, m.TLS[0].Routes)

	require.Equal(t, "tls-all", m.TLS[1].Name)
	assert.Equal(t, model.TLSModeTerminate, m.TLS[1].Mode)
	assert.Equal(t, []model.TLSSecret{{Name: "tls-certificate", Namespace: "gateway-ns"}}, m.TLS[1].TLS)
	require.Len(t, m.TLS[1].Routes, 1)
	assert.Equal(t, []string{"tls.example.test"}, m.TLS[1].Routes[0].Hostnames)
	require.Len(t, m.TLS[1].Routes[0].Backends, 1)
	assert.Equal(t, "podinfo", m.TLS[1].Routes[0].Backends[0].Name)
}

func TestParentRefsMatchListener(t *testing.T) {
	listener := gatewayv1.Listener{
		Name: "http-listener",
		Port: 80,
	}

	tests := []struct {
		name       string
		parentRefs []gatewayv1.ParentReference
		want       bool
	}{
		{
			name: "both fields nil matches listener",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: nil, Port: nil},
			},
			want: true,
		},
		{
			name: "sectionName matches and port is nil",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: ptr.To[gatewayv1.SectionName]("http-listener"), Port: nil},
			},
			want: true,
		},
		{
			name: "sectionName mismatches and port is nil",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: ptr.To[gatewayv1.SectionName]("wrong-listener"), Port: nil},
			},
			want: false,
		},
		{
			name: "sectionName is nil and port matches",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: nil, Port: ptr.To[gatewayv1.PortNumber](80)},
			},
			want: true,
		},
		{
			name: "sectionName is nil and port mismatches",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: nil, Port: ptr.To[gatewayv1.PortNumber](443)},
			},
			want: false,
		},
		{
			name: "sectionName and port match",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: ptr.To[gatewayv1.SectionName]("http-listener"), Port: ptr.To[gatewayv1.PortNumber](80)},
			},
			want: true,
		},
		{
			name: "sectionName matches and port mismatches",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: ptr.To[gatewayv1.SectionName]("http-listener"), Port: ptr.To[gatewayv1.PortNumber](443)},
			},
			want: false,
		},
		{
			name: "sectionName mismatches and port matches",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: ptr.To[gatewayv1.SectionName]("wrong-listener"), Port: ptr.To[gatewayv1.PortNumber](80)},
			},
			want: false,
		},
		{
			name: "multiple parentRefs and second one matches",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: ptr.To[gatewayv1.SectionName]("wrong-listener"), Port: ptr.To[gatewayv1.PortNumber](443)},
				{SectionName: ptr.To[gatewayv1.SectionName]("http-listener"), Port: ptr.To[gatewayv1.PortNumber](80)},
			},
			want: true,
		},
		{
			name: "multiple parentRefs and later port-only ref matches",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: ptr.To[gatewayv1.SectionName]("http-listener"), Port: ptr.To[gatewayv1.PortNumber](443)},
				{SectionName: nil, Port: ptr.To[gatewayv1.PortNumber](80)},
			},
			want: true,
		},
		{
			name: "multiple parentRefs and none match",
			parentRefs: []gatewayv1.ParentReference{
				{SectionName: ptr.To[gatewayv1.SectionName]("wrong-listener"), Port: ptr.To[gatewayv1.PortNumber](80)},
				{SectionName: ptr.To[gatewayv1.SectionName]("http-listener"), Port: ptr.To[gatewayv1.PortNumber](443)},
			},
			want: false,
		},
		{
			name:       "empty parentRefs list",
			parentRefs: []gatewayv1.ParentReference{},
			want:       false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parentRefsMatchListener(tt.parentRefs, listener)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestTLSGatewayAPI(t *testing.T) {
	tests := map[string]struct{}{
		"basic tls http": {},
		"Conformance/TLSRouteSimpleSameNamespace":  {},
		"Conformance/TLSRouteHostnameIntersection": {},
		"mixed protocol listeners TLSRoute":        {},
		"tls weighted backends":                    {},
		"tls route parent ref filter":              {},
		"tls route filters by parent ref port":     {},
		"tls skips backends missing port":          {},
	}

	for name := range tests {
		t.Run(name, func(t *testing.T) {
			logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

			input := readGatewayInput(t, name)
			m := GatewayAPI(logger, input)

			expected := []model.TLSListener{}
			readOutput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(name), "output-listeners.yaml"), &expected)
			assert.Equal(t, toYaml(t, expected), toYaml(t, m.TLS), "Listeners did not match")
		})
	}
}

func TestGRPCGatewayAPI(t *testing.T) {
	tests := map[string]struct{}{
		"basic grpc":                            {},
		"grpc route ordering":                   {},
		"grpc route filters by parent ref port": {},
	}

	for name := range tests {
		t.Run(name, func(t *testing.T) {
			logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

			input := readGatewayInput(t, name)

			m := GatewayAPI(logger, input)

			expected := []model.HTTPListener{}
			readOutput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(name), "output-listeners.yaml"), &expected)
			assert.Equal(t, toYaml(t, expected), toYaml(t, m.HTTP), "Listeners did not match")

			slices.Reverse(input.GRPCRoutes)
			m = GatewayAPI(logger, input)
			assert.Equal(t, toYaml(t, expected), toYaml(t, m.HTTP), "Listeners changed after reversing routes")
		})
	}
}

func TestSortRoutesByCreationTimeThenNamespacedName(t *testing.T) {
	routes := []metav1.ObjectMeta{
		{Namespace: "app", Name: "route", CreationTimestamp: metav1.Unix(1, 0)},
		{Namespace: "app-prod", Name: "route-z", CreationTimestamp: metav1.Unix(1, 0)},
		{Namespace: "app-prod", Name: "route-a", CreationTimestamp: metav1.Unix(1, 0)},
		{Namespace: "aaa", Name: "route", CreationTimestamp: metav1.Unix(2, 0)},
		{Namespace: "zzz", Name: "route", CreationTimestamp: metav1.Unix(0, 0)},
	}
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%t", reverse), func(t *testing.T) {
			input := slices.Clone(routes)
			if reverse {
				slices.Reverse(input)
			}
			sortRoutesByCreationTimeThenNamespacedName(input, func(r metav1.ObjectMeta) metav1.ObjectMeta { return r })

			var names []string
			for _, route := range input {
				names = append(names, route.Namespace+"/"+route.Name)
			}
			assert.Equal(t, []string{
				"zzz/route",
				"app/route",
				"app-prod/route-a",
				"app-prod/route-z",
				"aaa/route",
			}, names)
		})
	}
}

func TestL4GatewayAPI(t *testing.T) {
	tests := map[string]struct{}{
		"basic l4":                       {},
		"l4 skips backends missing port": {},
	}

	for name := range tests {
		t.Run(name, func(t *testing.T) {
			logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

			input := readGatewayInput(t, name)
			m := GatewayAPI(logger, input)

			expected := []model.L4Listener{}
			readOutput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(name), "output-listeners.yaml"), &expected)

			assert.Equal(t, toYaml(t, expected), toYaml(t, m.L4), "Listeners did not match")
		})
	}
}

func TestL4GatewayAPIFiltersRoutesByListenerAllowedNamespaces(t *testing.T) {
	sameNamespace := gatewayv1.NamespacesFromSame
	allNamespaces := gatewayv1.NamespacesFromAll
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	input := Input{
		Gateway: gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "platform",
				Namespace: "gateway-ns",
			},
			Spec: gatewayv1.GatewaySpec{
				Listeners: []gatewayv1.Listener{
					{
						Name:     "tcp-same",
						Port:     9000,
						Protocol: gatewayv1.TCPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From: &sameNamespace,
							},
						},
					},
					{
						Name:     "tcp-all",
						Port:     9001,
						Protocol: gatewayv1.TCPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From: &allNamespaces,
							},
						},
					},
					{
						Name:     "udp-same",
						Port:     9002,
						Protocol: gatewayv1.UDPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From: &sameNamespace,
							},
						},
					},
					{
						Name:     "udp-all",
						Port:     9003,
						Protocol: gatewayv1.UDPProtocolType,
						AllowedRoutes: &gatewayv1.AllowedRoutes{
							Namespaces: &gatewayv1.RouteNamespaces{
								From: &allNamespaces,
							},
						},
					},
				},
			},
		},
		TCPRoutes: []gatewayv1.TCPRoute{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "tcp-same",
					Namespace: "app-ns",
				},
				Spec: gatewayv1.TCPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:        "platform",
								Namespace:   ptr.To[gatewayv1.Namespace]("gateway-ns"),
								SectionName: ptr.To[gatewayv1.SectionName]("tcp-same"),
							},
						},
					},
					Rules: []gatewayv1.TCPRouteRule{
						{
							BackendRefs: []gatewayv1.BackendRef{
								{
									BackendObjectReference: gatewayv1.BackendObjectReference{
										Name: "tcp-backend",
										Port: ptr.To[gatewayv1.PortNumber](9000),
									},
								},
							},
						},
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "tcp-all",
					Namespace: "app-ns",
				},
				Spec: gatewayv1.TCPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:        "platform",
								Namespace:   ptr.To[gatewayv1.Namespace]("gateway-ns"),
								SectionName: ptr.To[gatewayv1.SectionName]("tcp-all"),
							},
						},
					},
					Rules: []gatewayv1.TCPRouteRule{
						{
							BackendRefs: []gatewayv1.BackendRef{
								{
									BackendObjectReference: gatewayv1.BackendObjectReference{
										Name: "tcp-backend",
										Port: ptr.To[gatewayv1.PortNumber](9000),
									},
								},
							},
						},
					},
				},
			},
		},
		UDPRoutes: []gatewayv1.UDPRoute{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "udp-same",
					Namespace: "app-ns",
				},
				Spec: gatewayv1.UDPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:        "platform",
								Namespace:   ptr.To[gatewayv1.Namespace]("gateway-ns"),
								SectionName: ptr.To[gatewayv1.SectionName]("udp-same"),
							},
						},
					},
					Rules: []gatewayv1.UDPRouteRule{
						{
							BackendRefs: []gatewayv1.BackendRef{
								{
									BackendObjectReference: gatewayv1.BackendObjectReference{
										Name: "udp-backend",
										Port: ptr.To[gatewayv1.PortNumber](9002),
									},
								},
							},
						},
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "udp-all",
					Namespace: "app-ns",
				},
				Spec: gatewayv1.UDPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:        "platform",
								Namespace:   ptr.To[gatewayv1.Namespace]("gateway-ns"),
								SectionName: ptr.To[gatewayv1.SectionName]("udp-all"),
							},
						},
					},
					Rules: []gatewayv1.UDPRouteRule{
						{
							BackendRefs: []gatewayv1.BackendRef{
								{
									BackendObjectReference: gatewayv1.BackendObjectReference{
										Name: "udp-backend",
										Port: ptr.To[gatewayv1.PortNumber](9002),
									},
								},
							},
						},
					},
				},
			},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "tcp-backend",
					Namespace: "app-ns",
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{{Port: 9000}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "udp-backend",
					Namespace: "app-ns",
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{{Port: 9002}},
				},
			},
		},
	}
	setTestMergedListeners(&input, nil)
	m := GatewayAPI(logger, input)

	require.Len(t, m.L4, 4)
	require.Equal(t, "tcp-same", m.L4[0].Name)
	assert.Empty(t, m.L4[0].Routes)

	require.Equal(t, "tcp-all", m.L4[1].Name)
	require.Len(t, m.L4[1].Routes, 1)
	require.Len(t, m.L4[1].Routes[0].Backends, 1)
	assert.Equal(t, "tcp-backend", m.L4[1].Routes[0].Backends[0].Name)

	require.Equal(t, "udp-same", m.L4[2].Name)
	assert.Empty(t, m.L4[2].Routes)

	require.Equal(t, "udp-all", m.L4[3].Name)
	require.Len(t, m.L4[3].Routes, 1)
	require.Len(t, m.L4[3].Routes[0].Backends, 1)
	assert.Equal(t, "udp-backend", m.L4[3].Routes[0].Backends[0].Name)
}

func TestGPRCPathMatch(t *testing.T) {
	tests := map[string]struct {
		input gatewayv1.GRPCRouteMatch
		want  model.StringMatch
	}{
		"exact with service and method specified": {
			input: gatewayv1.GRPCRouteMatch{
				Method: &gatewayv1.GRPCMethodMatch{
					Type:    ptr.To(gatewayv1.GRPCMethodMatchExact),
					Service: ptr.To("service"),
					Method:  ptr.To("method"),
				},
			},
			want: model.StringMatch{
				Exact: "/service/method",
			},
		},
		"exact with only service specified": {
			input: gatewayv1.GRPCRouteMatch{
				Method: &gatewayv1.GRPCMethodMatch{
					Type:    ptr.To(gatewayv1.GRPCMethodMatchExact),
					Service: ptr.To("service"),
				},
			},
			want: model.StringMatch{
				Prefix: "/service/",
			},
		},
		"exact with only method specified": {
			input: gatewayv1.GRPCRouteMatch{
				Method: &gatewayv1.GRPCMethodMatch{
					Type:   ptr.To(gatewayv1.GRPCMethodMatchExact),
					Method: ptr.To("method"),
				},
			},
			want: model.StringMatch{
				Regex: "/.+/method",
			},
		},
		"regex with service and method specified": {
			input: gatewayv1.GRPCRouteMatch{
				Method: &gatewayv1.GRPCMethodMatch{
					Type:    ptr.To(gatewayv1.GRPCMethodMatchRegularExpression),
					Service: ptr.To("service"),
					Method:  ptr.To("method"),
				},
			},
			want: model.StringMatch{
				Regex: "/service/method",
			},
		},
		"regex with only service specified": {
			input: gatewayv1.GRPCRouteMatch{
				Method: &gatewayv1.GRPCMethodMatch{
					Type:    ptr.To(gatewayv1.GRPCMethodMatchRegularExpression),
					Service: ptr.To("service"),
				},
			},
			want: model.StringMatch{
				Regex: "/service/.+",
			},
		},
		"regex with only method specified": {
			input: gatewayv1.GRPCRouteMatch{
				Method: &gatewayv1.GRPCMethodMatch{
					Type:   ptr.To(gatewayv1.GRPCMethodMatchRegularExpression),
					Method: ptr.To("method"),
				},
			},
			want: model.StringMatch{
				Regex: "/.+/method",
			},
		},
		"regex with neither service nor method specified": {
			input: gatewayv1.GRPCRouteMatch{
				Method: &gatewayv1.GRPCMethodMatch{
					Type: ptr.To(gatewayv1.GRPCMethodMatchRegularExpression),
				},
			},
			want: model.StringMatch{
				Prefix: "/",
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			match := toGRPCPathMatch(tc.input)
			assert.Equal(t, tc.want, match, "GPRC path match was not equal")
		})
	}
}

func TestHTTPRequestMirrorNilFilterDoesNotPanic(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	routes := extractRoutes(logger, 80, nil, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nil-http-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterRequestMirror,
						},
					},
				},
			},
		},
	}, nil, nil, nil, nil, nil, false, nil)

	require.Len(t, routes, 1)
	assert.Nil(t, routes[0].RequestMirrors)
}

func TestHTTPRequestMirrorSameNamespaceIsKept(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	routes := extractRoutes(logger, 80, nil, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "same-namespace-http-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterRequestMirror,
							RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("mirror-backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "mirror-backend", 8080),
	}, nil, nil, nil, nil, false, nil)

	require.Len(t, routes, 1)
	require.Len(t, routes[0].RequestMirrors, 1)
	assert.Equal(t, "mirror-backend", routes[0].RequestMirrors[0].Backend.Name)
	assert.Equal(t, "default", routes[0].RequestMirrors[0].Backend.Namespace)
}

func TestHTTPRequestMirrorCrossNamespaceWithoutReferenceGrantIsDropped(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	routes := extractRoutes(logger, 80, nil, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cross-namespace-http-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterRequestMirror,
							RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Name:      gatewayv1.ObjectName("mirror-backend"),
									Namespace: ptr.To(gatewayv1.Namespace("other-ns")),
									Port:      ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("other-ns", "mirror-backend", 8080),
	}, nil, nil, nil, nil, false, nil)

	require.Len(t, routes, 1)
	assert.Len(t, routes[0].Backends, 1)
	assert.Nil(t, routes[0].RequestMirrors)
}

func TestHTTPRequestMirrorCrossNamespaceWithReferenceGrantIsKept(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	routes := extractRoutes(logger, 80, nil, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cross-namespace-http-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterRequestMirror,
							RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Name:      gatewayv1.ObjectName("mirror-backend"),
									Namespace: ptr.To(gatewayv1.Namespace("other-ns")),
									Port:      ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("other-ns", "mirror-backend", 8080),
	}, nil, []gatewayv1.ReferenceGrant{
		testReferenceGrant("other-ns", "default", "HTTPRoute"),
	}, nil, nil, false, nil)

	require.Len(t, routes, 1)
	require.Len(t, routes[0].RequestMirrors, 1)
	assert.Equal(t, "mirror-backend", routes[0].RequestMirrors[0].Backend.Name)
	assert.Equal(t, "other-ns", routes[0].RequestMirrors[0].Backend.Namespace)
}

func TestHTTPRequestMirrorServiceImportIsResolved(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	routes := extractRoutes(logger, 80, nil, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "serviceimport-http-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterRequestMirror,
							RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Group: ptr.To[gatewayv1.Group](mcsapiv1beta1.GroupName),
									Kind:  ptr.To[gatewayv1.Kind]("ServiceImport"),
									Name:  gatewayv1.ObjectName("mirror-import"),
									Port:  ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "mirror-service", 8080),
	}, []mcsapiv1beta1.ServiceImport{
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "mirror-import",
				Namespace: "default",
				Annotations: map[string]string{
					"multicluster.kubernetes.io/derived-service": "mirror-service",
				},
			},
		},
	}, nil, nil, nil, false, nil)

	require.Len(t, routes, 1)
	require.Len(t, routes[0].RequestMirrors, 1)
	assert.Equal(t, "mirror-service", routes[0].RequestMirrors[0].Backend.Name)
	assert.Equal(t, "default", routes[0].RequestMirrors[0].Backend.Namespace)
}

func TestHTTPRequestExternalAuthCrossNamespaceWithoutReferenceGrantFailsClosed(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	routes := extractRoutes(logger, 80, nil, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cross-namespace-external-auth",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterExternalAuth,
							ExternalAuth: &gatewayv1.HTTPExternalAuthFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Name:      gatewayv1.ObjectName("auth-backend"),
									Namespace: ptr.To(gatewayv1.Namespace("other-ns")),
									Port:      ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("other-ns", "auth-backend", 8080),
	}, nil, nil, nil, nil, false, nil)

	require.Len(t, routes, 1)
	require.NotNil(t, routes[0].DirectResponse)
	assert.Equal(t, 500, routes[0].DirectResponse.StatusCode)
	assert.Nil(t, routes[0].ExternalAuth)
}

func TestHTTPRequestExternalAuthCrossNamespaceWithReferenceGrantIsKept(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	routes := extractRoutes(logger, 80, nil, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cross-namespace-external-auth",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterExternalAuth,
							ExternalAuth: &gatewayv1.HTTPExternalAuthFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Name:      gatewayv1.ObjectName("auth-backend"),
									Namespace: ptr.To(gatewayv1.Namespace("other-ns")),
									Port:      ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("other-ns", "auth-backend", 8080),
	}, nil, []gatewayv1.ReferenceGrant{
		testReferenceGrant("other-ns", "default", "HTTPRoute"),
	}, nil, nil, false, nil)

	require.Len(t, routes, 1)
	assert.Nil(t, routes[0].DirectResponse)
	require.NotNil(t, routes[0].ExternalAuth)
	assert.Equal(t, "auth-backend", routes[0].ExternalAuth.Backend.Name)
	assert.Equal(t, "other-ns", routes[0].ExternalAuth.Backend.Namespace)
}

func TestHTTPRequestExternalAuthMissingBackendFailsClosed(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	routes := extractRoutes(logger, 80, nil, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "missing-external-auth",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterExternalAuth,
							ExternalAuth: &gatewayv1.HTTPExternalAuthFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("missing-auth"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
	}, nil, nil, nil, nil, false, nil)

	require.Len(t, routes, 1)
	require.NotNil(t, routes[0].DirectResponse)
	assert.Equal(t, 500, routes[0].DirectResponse.StatusCode)
	assert.Nil(t, routes[0].ExternalAuth)
}

func TestGRPCRequestMirrorNilFilterDoesNotPanic(t *testing.T) {
	routes := extractGRPCRoutes(slog.Default(), nil, gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nil-grpc-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.GRPCRouteSpec{
			Rules: []gatewayv1.GRPCRouteRule{
				{
					Filters: []gatewayv1.GRPCRouteFilter{
						{
							Type: gatewayv1.GRPCRouteFilterRequestMirror,
						},
					},
				},
			},
		},
	}, nil, nil, nil, nil, false, nil)

	require.Len(t, routes, 1)
	assert.Nil(t, routes[0].RequestMirrors)
}

func TestGRPCRequestMirrorSameNamespaceIsKept(t *testing.T) {
	routes := extractGRPCRoutes(slog.Default(), nil, gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "same-namespace-grpc-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.GRPCRouteSpec{
			Rules: []gatewayv1.GRPCRouteRule{
				{
					BackendRefs: []gatewayv1.GRPCBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.GRPCRouteFilter{
						{
							Type: gatewayv1.GRPCRouteFilterRequestMirror,
							RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("mirror-backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "mirror-backend", 8080),
	}, nil, nil, nil, false, nil)

	require.Len(t, routes, 1)
	require.Len(t, routes[0].RequestMirrors, 1)
	assert.Equal(t, "mirror-backend", routes[0].RequestMirrors[0].Backend.Name)
	assert.Equal(t, "default", routes[0].RequestMirrors[0].Backend.Namespace)
}

func TestGRPCRequestMirrorCrossNamespaceWithoutReferenceGrantIsDropped(t *testing.T) {
	routes := extractGRPCRoutes(slog.Default(), nil, gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cross-namespace-grpc-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.GRPCRouteSpec{
			Rules: []gatewayv1.GRPCRouteRule{
				{
					BackendRefs: []gatewayv1.GRPCBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.GRPCRouteFilter{
						{
							Type: gatewayv1.GRPCRouteFilterRequestMirror,
							RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Name:      gatewayv1.ObjectName("mirror-backend"),
									Namespace: ptr.To(gatewayv1.Namespace("other-ns")),
									Port:      ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("other-ns", "mirror-backend", 8080),
	}, nil, nil, nil, false, nil)

	require.Len(t, routes, 1)
	assert.Len(t, routes[0].Backends, 1)
	assert.Nil(t, routes[0].RequestMirrors)
}

func TestGRPCRequestMirrorCrossNamespaceWithReferenceGrantIsKept(t *testing.T) {
	routes := extractGRPCRoutes(slog.Default(), nil, gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cross-namespace-grpc-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.GRPCRouteSpec{
			Rules: []gatewayv1.GRPCRouteRule{
				{
					BackendRefs: []gatewayv1.GRPCBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.GRPCRouteFilter{
						{
							Type: gatewayv1.GRPCRouteFilterRequestMirror,
							RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Name:      gatewayv1.ObjectName("mirror-backend"),
									Namespace: ptr.To(gatewayv1.Namespace("other-ns")),
									Port:      ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("other-ns", "mirror-backend", 8080),
	}, nil, []gatewayv1.ReferenceGrant{
		testReferenceGrant("other-ns", "default", "GRPCRoute"),
	}, nil, false, nil)

	require.Len(t, routes, 1)
	require.Len(t, routes[0].RequestMirrors, 1)
	assert.Equal(t, "mirror-backend", routes[0].RequestMirrors[0].Backend.Name)
	assert.Equal(t, "other-ns", routes[0].RequestMirrors[0].Backend.Namespace)
}

func TestGRPCRequestMirrorServiceImportIsResolved(t *testing.T) {
	routes := extractGRPCRoutes(slog.Default(), nil, gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "serviceimport-grpc-mirror",
			Namespace: "default",
		},
		Spec: gatewayv1.GRPCRouteSpec{
			Rules: []gatewayv1.GRPCRouteRule{
				{
					BackendRefs: []gatewayv1.GRPCBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName("backend"),
									Port: ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
					Filters: []gatewayv1.GRPCRouteFilter{
						{
							Type: gatewayv1.GRPCRouteFilterRequestMirror,
							RequestMirror: &gatewayv1.HTTPRequestMirrorFilter{
								BackendRef: gatewayv1.BackendObjectReference{
									Group: ptr.To[gatewayv1.Group](mcsapiv1beta1.GroupName),
									Kind:  ptr.To[gatewayv1.Kind]("ServiceImport"),
									Name:  gatewayv1.ObjectName("mirror-import"),
									Port:  ptr.To(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", "backend", 8080),
		testService("default", "mirror-service", 8080),
	}, []mcsapiv1beta1.ServiceImport{
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "mirror-import",
				Namespace: "default",
				Annotations: map[string]string{
					"multicluster.kubernetes.io/derived-service": "mirror-service",
				},
			},
		},
	}, nil, nil, false, nil)

	require.Len(t, routes, 1)
	require.Len(t, routes[0].RequestMirrors, 1)
	assert.Equal(t, "mirror-service", routes[0].RequestMirrors[0].Backend.Name)
	assert.Equal(t, "default", routes[0].RequestMirrors[0].Backend.Namespace)
}

func TestGatewayAPIGRPCBackendTLSPolicy(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	policy := &gatewayv1.BackendTLSPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "backend-tls",
			Namespace: "default",
		},
		Spec: gatewayv1.BackendTLSPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
						Group: "",
						Kind:  "Service",
						Name:  "backend",
					},
					SectionName: ptr.To(gatewayv1.SectionName("grpc")),
				},
			},
			Validation: gatewayv1.BackendTLSPolicyValidation{
				Hostname: "backend.example.com",
				CACertificateRefs: []gatewayv1.LocalObjectReference{
					{
						Group: "",
						Kind:  "ConfigMap",
						Name:  "backend-ca",
					},
				},
			},
		},
	}
	input := Input{
		Gateway: gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "cilium",
				Namespace: "default",
			},
			Spec: gatewayv1.GatewaySpec{
				Listeners: []gatewayv1.Listener{
					{
						Name:     "grpc",
						Port:     80,
						Protocol: gatewayv1.HTTPProtocolType,
					},
				},
			},
		},
		GRPCRoutes: []gatewayv1.GRPCRoute{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "grpc",
					Namespace: "default",
				},
				Spec: gatewayv1.GRPCRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{Name: "cilium"},
						},
					},
					Rules: []gatewayv1.GRPCRouteRule{
						{
							BackendRefs: []gatewayv1.GRPCBackendRef{
								{
									BackendRef: gatewayv1.BackendRef{
										BackendObjectReference: gatewayv1.BackendObjectReference{
											Name: "backend",
											Port: ptr.To(gatewayv1.PortNumber(8443)),
										},
									},
								},
							},
						},
					},
				},
			},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "backend",
					Namespace: "default",
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{
						{Name: "grpc", Port: 8443},
					},
				},
			},
		},
		BackendTLSPolicyMap: helpers.BackendTLSPolicyServiceMap{
			{Namespace: "default", Name: "backend"}: {
				Valid: map[gatewayv1.SectionName]*gatewayv1.BackendTLSPolicy{
					"grpc": policy,
				},
			},
		},
	}
	setTestMergedListeners(&input, nil)

	got := GatewayAPI(logger, input)

	require.Len(t, got.HTTP, 1)
	require.Len(t, got.HTTP[0].Routes, 1)
	require.Len(t, got.HTTP[0].Routes[0].Backends, 1)
	assert.Equal(t, &model.BackendTLSOrigination{
		SNI: "backend.example.com",
		CACertRef: &model.FullyQualifiedResource{
			Group:     "",
			Kind:      "ConfigMap",
			Version:   "v1",
			Name:      "backend-ca",
			Namespace: "default",
		},
	}, got.HTTP[0].Routes[0].Backends[0].TLS)

	input.EnableExtensionRefFilters = true
	input.CiliumEnvoyExtProcFilters = []v2alpha1.CiliumEnvoyExtProcFilter{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "processor", Namespace: "default"},
			Spec: v2alpha1.CiliumEnvoyExtProcFilterSpec{
				BackendRef: v2alpha1.ExtProcBackendRef{Name: "processor", Port: 9001},
			},
		},
	}
	input.Services = append(input.Services, testService("default", "processor", 9001))
	input.GRPCRoutes[0].Spec.Rules[0].Filters = []gatewayv1.GRPCRouteFilter{
		{
			Type: gatewayv1.GRPCRouteFilterExtensionRef,
			ExtensionRef: &gatewayv1.LocalObjectReference{
				Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: "processor",
			},
		},
	}

	t.Run("valid backend TLS and ext_proc coexist", func(t *testing.T) {
		withExtProc := GatewayAPI(logger, input)
		require.Len(t, withExtProc.HTTP, 1)
		require.Len(t, withExtProc.HTTP[0].Routes, 1)
		route := withExtProc.HTTP[0].Routes[0]
		require.Len(t, route.Backends, 1)
		assert.Equal(t, got.HTTP[0].Routes[0].Backends[0].TLS, route.Backends[0].TLS)
		require.NotNil(t, route.ExtensionRefFilter)
		require.NotNil(t, route.ExtensionRefFilter.Backend)
		assert.Equal(t, "processor", route.ExtensionRefFilter.Backend.Name)
		assert.Nil(t, route.DirectResponse)
	})

	t.Run("invalid ext_proc fails closed with valid backend TLS", func(t *testing.T) {
		invalidInput := input
		invalidInput.CiliumEnvoyExtProcFilters = nil
		failed := GatewayAPI(logger, invalidInput)
		require.Len(t, failed.HTTP, 1)
		require.Len(t, failed.HTTP[0].Routes, 1)
		route := failed.HTTP[0].Routes[0]
		assert.Empty(t, route.Backends)
		assert.Nil(t, route.ExtensionRefFilter)
		require.NotNil(t, route.DirectResponse)
		assert.Equal(t, 500, route.DirectResponse.StatusCode)
	})

	input.BackendTLSPolicyMap = helpers.BackendTLSPolicyServiceMap{
		{Namespace: "default", Name: "backend"}: {
			Invalid: map[gatewayv1.SectionName]*gatewayv1.BackendTLSPolicy{
				"grpc": policy,
			},
		},
	}
	got = GatewayAPI(logger, input)

	require.Len(t, got.HTTP, 1)
	require.Len(t, got.HTTP[0].Routes, 1)
	assert.Empty(t, got.HTTP[0].Routes[0].Backends)
	assert.Nil(t, got.HTTP[0].Routes[0].ExtensionRefFilter)
	require.NotNil(t, got.HTTP[0].Routes[0].DirectResponse)
	assert.Equal(t, 500, got.HTTP[0].Routes[0].DirectResponse.StatusCode)
}

func TestGatewayAPI_GatewayClassConfig(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	t.Run("returns nil telemetry when GatewayClassConfig telemetry is nil", func(t *testing.T) {
		m := GatewayAPI(logger, Input{
			GatewayClassConfig: &v2alpha1.CiliumGatewayClassConfig{},
		})

		assert.Nil(t, m.Telemetry)
	})
	t.Run("returns model with telemetry when GatewayClassConfig has access log config", func(t *testing.T) {
		m := GatewayAPI(logger, Input{
			Gateway: gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "default",
					Name:      "cilium",
				},
			},
			GatewayClassConfig: &v2alpha1.CiliumGatewayClassConfig{
				Spec: v2alpha1.CiliumGatewayClassConfigSpec{
					Telemetry: &v2alpha1.Telemetry{
						AccessLogs: []v2alpha1.AccessLogs{
							{
								Format: v2alpha1.AccessLogsFormatText,
								Text:   "%REQ(:METHOD)% %RESPONSE_CODE%",
							},
						},
					},
				},
			},
		})

		assert.Equal(t, &model.Telemetry{
			NamespacedName: types.NamespacedName{
				Namespace: "default",
				Name:      "cilium",
			},
			AccessLogs: map[model.AccessLogsTarget][]model.AccessLogs{
				model.AccessLogsTargetHTTP: {
					{
						Format: model.AccessLogsFormatText,
						Text:   "%REQ(:METHOD)% %RESPONSE_CODE%",
					},
				},
			},
		}, m.Telemetry)
	})
	t.Run("sets server header transformation from GatewayClassConfig envoy config", func(t *testing.T) {
		input := Input{
			Gateway: gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "default",
					Name:      "cilium",
				},
				Spec: gatewayv1.GatewaySpec{
					Listeners: []gatewayv1.Listener{
						{
							Name:     "http",
							Port:     80,
							Protocol: gatewayv1.HTTPProtocolType,
						},
					},
				},
			},
			GatewayClassConfig: &v2alpha1.CiliumGatewayClassConfig{
				Spec: v2alpha1.CiliumGatewayClassConfigSpec{
					Envoy: &v2alpha1.EnvoyConfig{
						ServerHeaderTransformation: ptr.To(v2alpha1.ServerHeaderTransformationPassThrough),
					},
				},
			},
		}
		setTestMergedListeners(&input, nil)
		m := GatewayAPI(logger, input)

		require.Len(t, m.HTTP, 1)
		assert.Equal(t, model.ServerHeaderTransformationPassThrough, m.HTTP[0].ServerHeaderTransformation)
	})
}

func TestGatewayAPI_GatewayClassConfigTelemetry(t *testing.T) {
	nn := types.NamespacedName{
		Namespace: "default",
		Name:      "cilium",
	}
	tests := []struct {
		name string
		cfg  *v2alpha1.Telemetry
		want *model.Telemetry
	}{
		{
			name: "telemetry config without access logs",
			cfg:  &v2alpha1.Telemetry{},
			want: &model.Telemetry{
				NamespacedName: nn,
			},
		},
		{
			name: "text access logs",
			cfg: &v2alpha1.Telemetry{
				AccessLogs: []v2alpha1.AccessLogs{
					{
						Format: v2alpha1.AccessLogsFormatText,
						Text:   "%REQ(:METHOD)% %RESPONSE_CODE%",
					},
				},
			},
			want: &model.Telemetry{
				NamespacedName: nn,
				AccessLogs: map[model.AccessLogsTarget][]model.AccessLogs{
					model.AccessLogsTargetHTTP: {
						{
							Format: model.AccessLogsFormatText,
							Text:   "%REQ(:METHOD)% %RESPONSE_CODE%",
						},
					},
				},
			},
		},
		{
			name: "json access logs",
			cfg: &v2alpha1.Telemetry{
				AccessLogs: []v2alpha1.AccessLogs{
					{
						Format: v2alpha1.AccessLogsFormatJSON,
						JSON: map[string]string{
							"method": "%REQ(:METHOD)%",
						},
					},
				},
			},
			want: &model.Telemetry{
				NamespacedName: nn,
				AccessLogs: map[model.AccessLogsTarget][]model.AccessLogs{
					model.AccessLogsTargetHTTP: {
						{
							Format: model.AccessLogsFormatJSON,
							JSON: map[string]string{
								"method": "%REQ(:METHOD)%",
							},
						},
					},
				},
			},
		},
		{
			name: "text access logs with tcp target",
			cfg: &v2alpha1.Telemetry{
				AccessLogs: []v2alpha1.AccessLogs{
					{
						Format: v2alpha1.AccessLogsFormatText,
						Text:   "%REQ(:METHOD)% %RESPONSE_CODE%",
						Targets: []v2alpha1.AccessLogsTarget{
							v2alpha1.AccessLogsTargetTCP,
						},
					},
				},
			},
			want: &model.Telemetry{
				NamespacedName: nn,
				AccessLogs: map[model.AccessLogsTarget][]model.AccessLogs{
					model.AccessLogsTargetTCP: {
						{
							Format: model.AccessLogsFormatText,
							Text:   "%REQ(:METHOD)% %RESPONSE_CODE%",
						},
					},
				},
			},
		},
		{
			name: "target-specific access logs",
			cfg: &v2alpha1.Telemetry{
				AccessLogs: []v2alpha1.AccessLogs{
					{
						Format: v2alpha1.AccessLogsFormatText,
						Text:   "%REQ(:METHOD)% %RESPONSE_CODE%",
						Targets: []v2alpha1.AccessLogsTarget{
							v2alpha1.AccessLogsTargetHTTP,
						},
					},
					{
						Format: v2alpha1.AccessLogsFormatJSON,
						JSON: map[string]string{
							"response_code": "%RESPONSE_CODE%",
						},
						Targets: []v2alpha1.AccessLogsTarget{
							v2alpha1.AccessLogsTargetTCP,
						},
					},
				},
			},
			want: &model.Telemetry{
				NamespacedName: nn,
				AccessLogs: map[model.AccessLogsTarget][]model.AccessLogs{
					model.AccessLogsTargetHTTP: {
						{
							Format: model.AccessLogsFormatText,
							Text:   "%REQ(:METHOD)% %RESPONSE_CODE%",
						},
					},
					model.AccessLogsTargetTCP: {
						{
							Format: model.AccessLogsFormatJSON,
							JSON: map[string]string{
								"response_code": "%RESPONSE_CODE%",
							},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, toTelemetryConfig(nn, tt.cfg))
		})
	}
}

func TestHTTPInferencePoolBackendSetsEndpointPicker(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	routes := extractRoutes(logger, 80, nil, gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "inferencepool-http",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Group: ptr.To[gatewayv1.Group](gateway_inf_ext.GroupName),
									Kind:  ptr.To[gatewayv1.Kind]("InferencePool"),
									Name:  gatewayv1.ObjectName("llm-pool"),
								},
							},
						},
					},
				},
			},
		},
	}, []corev1.Service{
		testService("default", helpers.ShadowServiceName("llm-pool"), 8000),
	}, nil, nil, nil, map[types.NamespacedName]*gateway_inf_ext.InferencePool{
		{Namespace: "default", Name: "llm-pool"}: {
			ObjectMeta: metav1.ObjectMeta{
				Name:      "llm-pool",
				Namespace: "default",
			},
			Spec: gateway_inf_ext.InferencePoolSpec{
				EndpointPickerRef: &gateway_inf_ext.EndpointPickerRef{
					Name:        gateway_inf_ext.ObjectName("llm-pool-epp"),
					Port:        &gateway_inf_ext.Port{Number: 9002},
					FailureMode: gateway_inf_ext.EndpointPickerFailOpen,
				},
			},
		},
	}, false, nil)

	require.Len(t, routes, 1)
	require.Len(t, routes[0].Backends, 1)
	// The InferencePool backend resolves to the shadow Service and inherits its
	// port, since the backendRef had none.
	assert.Equal(t, helpers.ShadowServiceName("llm-pool"), routes[0].Backends[0].Name)
	assert.Equal(t, "default", routes[0].Backends[0].Namespace)
	require.NotNil(t, routes[0].Backends[0].Port)
	assert.Equal(t, uint32(8000), routes[0].Backends[0].Port.Port)
	require.NotNil(t, routes[0].Backends[0].EndpointPicker)
	assert.Equal(t, "llm-pool-epp", routes[0].Backends[0].EndpointPicker.Name)
	assert.Equal(t, "default", routes[0].Backends[0].EndpointPicker.Namespace)
	assert.Equal(t, uint32(9002), routes[0].Backends[0].EndpointPicker.Port)
	assert.Equal(t, string(gateway_inf_ext.EndpointPickerFailOpen), routes[0].Backends[0].EndpointPicker.FailureMode)
}

func TestToEndpointPicker(t *testing.T) {
	tests := []struct {
		name string
		pool *gateway_inf_ext.InferencePool
		want *model.EndpointPicker
	}{
		{
			name: "nil EndpointPickerRef returns nil",
			pool: &gateway_inf_ext.InferencePool{
				ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "default"},
			},
			want: nil,
		},
		{
			name: "all fields set",
			pool: &gateway_inf_ext.InferencePool{
				ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ns1"},
				Spec: gateway_inf_ext.InferencePoolSpec{
					EndpointPickerRef: &gateway_inf_ext.EndpointPickerRef{
						Name:        gateway_inf_ext.ObjectName("epp"),
						Port:        &gateway_inf_ext.Port{Number: 9002},
						FailureMode: gateway_inf_ext.EndpointPickerFailOpen,
					},
				},
			},
			want: &model.EndpointPicker{Name: "epp", Namespace: "ns1", Port: 9002, FailureMode: "FailOpen"},
		},
		{
			name: "empty FailureMode defaults to FailClose",
			pool: &gateway_inf_ext.InferencePool{
				ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ns1"},
				Spec: gateway_inf_ext.InferencePoolSpec{
					EndpointPickerRef: &gateway_inf_ext.EndpointPickerRef{
						Name: gateway_inf_ext.ObjectName("epp"),
						Port: &gateway_inf_ext.Port{Number: 9002},
					},
				},
			},
			want: &model.EndpointPicker{Name: "epp", Namespace: "ns1", Port: 9002, FailureMode: "FailClose"},
		},
		{
			name: "nil Port leaves Port zero",
			pool: &gateway_inf_ext.InferencePool{
				ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ns1"},
				Spec: gateway_inf_ext.InferencePoolSpec{
					EndpointPickerRef: &gateway_inf_ext.EndpointPickerRef{
						Name:        gateway_inf_ext.ObjectName("epp"),
						FailureMode: gateway_inf_ext.EndpointPickerFailClose,
					},
				},
			},
			want: &model.EndpointPicker{Name: "epp", Namespace: "ns1", Port: 0, FailureMode: "FailClose"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, toEndpointPicker(tt.pool))
		})
	}
}

func testService(namespace, name string, port int32) corev1.Service {
	return corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
		},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{
				{
					Port: port,
				},
			},
		},
	}
}

func testReferenceGrant(namespace, fromNamespace, kind string) gatewayv1.ReferenceGrant {
	return gatewayv1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
		},
		Spec: gatewayv1.ReferenceGrantSpec{
			From: []gatewayv1.ReferenceGrantFrom{
				{
					Group:     gatewayv1.Group(gatewayv1.GroupName),
					Kind:      gatewayv1.Kind(kind),
					Namespace: gatewayv1.Namespace(fromNamespace),
				},
			},
			To: []gatewayv1.ReferenceGrantTo{
				{
					Group: gatewayv1.Group(""),
					Kind:  gatewayv1.Kind("Service"),
				},
			},
		},
	}
}

func readGatewayInput(t *testing.T, testName string) Input {
	t.Helper()
	input := Input{}

	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-gatewayclass.yaml"), &input.GatewayClass)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-gatewayclassconfig.yaml"), &input.GatewayClassConfig)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-gateway.yaml"), &input.Gateway)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-httproute.yaml"), &input.HTTPRoutes)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-tlsroute.yaml"), &input.TLSRoutes)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-grpcroute.yaml"), &input.GRPCRoutes)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-referencegrant.yaml"), &input.ReferenceGrants)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-tcproute.yaml"), &input.TCPRoutes)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-udproute.yaml"), &input.UDPRoutes)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-service.yaml"), &input.Services)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-serviceimport.yaml"), &input.ServiceImports)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-inferencepool.yaml"), &input.InferencePools)
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-ciliumenvoyextprocfilter.yaml"), &input.CiliumEnvoyExtProcFilters)

	// namespaces are used to construct mergedListeners
	var namespaces []corev1.Namespace
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-namespace.yaml"), &namespaces)

	btlspMapFixture := &BackendTLSPolicyMapFixture{}
	readInput(t, fmt.Sprintf("%s/%s/%s", basedGatewayTestdataDir, rewriteTestName(testName), "input-backendtlspolicy.yaml"), btlspMapFixture)
	btlspMap, err := btlspMapFixture.ToBackendTLSPolicyMap()
	if err != nil {
		t.Fatal("Failed reading a BackendTLSPolicy fixture", err)
	}
	input.BackendTLSPolicyMap = btlspMap
	setTestMergedListeners(&input, namespaces)

	return input
}

func TestToHTTPSessionPersistence(t *testing.T) {
	wantPersistence := func(name, path string) *model.HTTPSessionPersistence {
		return &model.HTTPSessionPersistence{
			Cookie: &model.HTTPCookieSessionPersistence{
				Name:     name,
				Path:     path,
				Secure:   true,
				HTTPOnly: true,
				SameSite: "Strict",
			},
		}
	}

	ns := "default"
	name := "route"
	index := 0
	generatedName := defaultSessionName(helpers.HTTPRouteKind, ns, name, index)

	tests := []struct {
		name  string
		input *gatewayv1.SessionPersistence
		path  model.StringMatch
		want  *model.HTTPSessionPersistence
	}{
		{
			name:  "no persistence",
			input: nil,
			want:  nil,
		},
		{
			name: "explicit name and exact path",
			input: &gatewayv1.SessionPersistence{
				Cookie: &gatewayv1.CookieConfig{
					Name: ptr.To(gatewayv1.CookieName("custom-session")),
				},
			},
			path: model.StringMatch{Exact: "/exact"},
			want: wantPersistence("custom-session", "/exact"),
		},
		{
			name:  "generated name and prefix path",
			input: &gatewayv1.SessionPersistence{},
			path:  model.StringMatch{Prefix: "/prefix"},
			want:  wantPersistence(generatedName, "/prefix"),
		},
		{
			name:  "regex path falls back to root",
			input: &gatewayv1.SessionPersistence{},
			path:  model.StringMatch{Regex: "/items/[0-9]+"},
			want:  wantPersistence(generatedName, "/"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := toHTTPSessionPersistence(
				tt.input,
				helpers.HTTPRouteKind,
				ns,
				name,
				index,
				tt.path,
			)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGatewayAPIFrontendTLSValidationOnlyAppliesToHTTPS(t *testing.T) {
	gw := gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "default"},
		Spec: gatewayv1.GatewaySpec{
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
				{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType},
			},
			TLS: &gatewayv1.GatewayTLSConfig{
				Frontend: &gatewayv1.FrontendTLSConfig{
					Default: gatewayv1.TLSConfig{
						Validation: &gatewayv1.FrontendTLSValidation{
							CACertificateRefs: []gatewayv1.ObjectReference{{
								Group: "", Kind: "ConfigMap", Name: "client-ca",
							}},
							Mode: gatewayv1.AllowValidOnly,
						},
					},
				},
			},
		},
	}

	input := Input{Gateway: gw}
	setTestMergedListeners(&input, nil)
	m := GatewayAPI(hivetest.Logger(t), input)
	require.Len(t, m.HTTP, 2)
	for _, listener := range m.HTTP {
		switch listener.Name {
		case "http":
			assert.Nil(t, listener.FrontendTLSValidation)
		case "https":
			require.NotNil(t, listener.FrontendTLSValidation)
			assert.Equal(t, "client-ca", listener.FrontendTLSValidation.CACertRefs[0].Name)
		default:
			t.Fatalf("unexpected listener %q", listener.Name)
		}
	}
}

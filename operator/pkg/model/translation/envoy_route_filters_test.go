// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	bufferv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/buffer/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/pkg/envoy"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
)

type testBufferSize uint32

func (size testBufferSize) EnvoyConfig() (proto.Message, error) {
	return &bufferv3.Buffer{MaxRequestBytes: wrapperspb.UInt32(uint32(size))}, nil
}

type testRouteBufferSize uint32

func (size testRouteBufferSize) EnvoyConfig() (proto.Message, error) {
	return &bufferv3.BufferPerRoute{
		Override: &bufferv3.BufferPerRoute_Buffer{Buffer: &bufferv3.Buffer{
			MaxRequestBytes: wrapperspb.UInt32(uint32(size)),
		}},
	}, nil
}

func decodeHTTPFilterResources(t *testing.T, resources []ciliumv2.XDSResource) (
	[]*routev3.RouteConfiguration, []*hcmv3.HttpConnectionManager,
) {
	t.Helper()
	var routes []*routev3.RouteConfiguration
	var managers []*hcmv3.HttpConnectionManager
	for _, resource := range resources {
		switch resource.GetTypeUrl() {
		case envoy.RouteTypeURL:
			route := &routev3.RouteConfiguration{}
			require.NoError(t, resource.UnmarshalTo(route))
			routes = append(routes, route)
		case envoy.ListenerTypeURL:
			var listener listenerv3.Listener
			require.NoError(t, resource.UnmarshalTo(&listener))
			for _, chain := range listener.FilterChains {
				for _, filter := range chain.Filters {
					manager := &hcmv3.HttpConnectionManager{}
					require.NoError(t, filter.GetTypedConfig().UnmarshalTo(manager))
					managers = append(managers, manager)
				}
			}
		}
	}
	return routes, managers
}

func TestExtensionFilterRouteConfigurationName(t *testing.T) {
	const filterName = "envoy.filters.http.buffer"
	m := &model.Model{HTTP: []model.HTTPListener{{
		Port:     80,
		Hostname: "*",
		Routes: []model.HTTPRoute{{
			Backends: []model.Backend{{Name: "backend", Namespace: "default", Port: &model.BackendPort{Port: 8080}}},
			CORS:     &model.HTTPCORSFilter{AllowOrigins: []string{"*"}},
		}},
	}}}
	translator := NewCECTranslator(Config{})
	definitions := make(HTTPFilterDefinitions)
	var wantRouteBuffer uint32

	translate := func() string {
		t.Helper()
		cec, err := translator.TranslateWithDefinitions("default", "gateway", m, definitions)
		require.NoError(t, err)
		routes, managers := decodeHTTPFilterResources(t, cec.Spec.Resources)
		require.Len(t, routes, 1)
		require.Len(t, managers, 1)
		route, manager := routes[0], managers[0]
		name, err := routeConfigurationName("insecure", manager.HttpFilters)
		require.NoError(t, err)
		require.Equal(t, name, manager.GetRds().GetRouteConfigName())
		require.Equal(t, name, route.Name)
		if wantRouteBuffer != 0 {
			require.Len(t, route.VirtualHosts, 1)
			require.Len(t, route.VirtualHosts[0].Routes, 1)
			config := route.VirtualHosts[0].Routes[0].TypedPerFilterConfig[filterName]
			var overrides bufferv3.BufferPerRoute
			require.NoError(t, config.UnmarshalTo(&overrides))
			require.Equal(t, wantRouteBuffer, overrides.GetBuffer().GetMaxRequestBytes().GetValue())
		}
		return name
	}

	original := translate()
	m.HTTP[0].Routes[0].HTTPFilterActivations = []model.HTTPFilterActivation{{Name: filterName}}
	definitions[filterName] = HTTPFilterDefinition{
		Config:       testBufferSize(1024),
		RouteConfigs: map[string]HTTPFilterConfig{"smaller": testRouteBufferSize(512)},
	}
	enabled := translate()
	require.NotEqual(t, original, enabled)

	m.HTTP[0].Routes[0].HTTPFilterActivations[0].ConfigKey = "smaller"
	wantRouteBuffer = 512
	require.Equal(t, enabled, translate())

	definition := definitions[filterName]
	definition.RequireConfigKey = true
	definitions[filterName] = definition
	m.HTTP[0].Routes[0].HTTPFilterActivations[0].ConfigKey = ""
	_, err := translator.TranslateWithDefinitions("default", "gateway", m, definitions)
	require.ErrorContains(t, err, "requires a non-empty ConfigKey")

	m.HTTP[0].Routes[0].HTTPFilterActivations[0].ConfigKey = "missing"
	_, err = translator.TranslateWithDefinitions("default", "gateway", m, definitions)
	require.ErrorContains(t, err, "missing route configuration")

	definition.RouteConfigs["invalid"] = testRouteBufferSize(0)
	m.HTTP[0].Routes[0].HTTPFilterActivations[0].ConfigKey = "invalid"
	_, err = translator.TranslateWithDefinitions("default", "gateway", m, definitions)
	require.ErrorContains(t, err, "MaxRequestBytes")
	m.HTTP[0].Routes[0].HTTPFilterActivations[0].ConfigKey = "smaller"

	definition.Config = testBufferSize(2048)
	definitions[filterName] = definition
	updated := translate()
	require.NotEqual(t, enabled, updated)
	require.NotEqual(t, original, updated)
	require.Equal(t, updated, translate())

	m.HTTP[0].Routes[0].HTTPFilterActivations = nil
	wantRouteBuffer = 0
	require.Equal(t, original, translate())
}

func TestExtensionFilterOrder(t *testing.T) {
	const (
		auth      = "z-auth"
		inspect   = "a-inspect"
		otherAuth = "a-auth"
		router    = "envoy.filters.http.router"
	)
	definitions := HTTPFilterDefinitions{
		auth:      {Priority: HTTPFilterPriority{Name: "auth", Order: 1000}, Config: testBufferSize(1024)},
		inspect:   {Priority: HTTPFilterPriority{Name: "inspect", Order: 2000}, Config: testBufferSize(1024)},
		otherAuth: {Priority: HTTPFilterPriority{Name: "auth", Order: 1000}, Config: testBufferSize(1024)},
	}
	backend := model.Backend{Name: "backend", Namespace: "default", Port: &model.BackendPort{Port: 8080}}
	m := &model.Model{HTTP: []model.HTTPListener{{
		Port:     80,
		Hostname: "*",
		Routes: []model.HTTPRoute{
			{
				PathMatch:             model.StringMatch{Exact: "/protected"},
				Backends:              []model.Backend{backend},
				HTTPFilterActivations: []model.HTTPFilterActivation{{Name: inspect}, {Name: auth}},
			},
			{
				PathMatch:             model.StringMatch{Exact: "/sibling"},
				Backends:              []model.Backend{backend},
				HTTPFilterActivations: []model.HTTPFilterActivation{{Name: otherAuth}},
			},
		},
	}}}

	cec, err := NewCECTranslator(Config{}).TranslateWithDefinitions("default", "gateway", m, definitions)
	require.NoError(t, err)

	var filterChain []string
	activations := make(map[string][]string)
	routes, managers := decodeHTTPFilterResources(t, cec.Spec.Resources)
	for _, manager := range managers {
		for _, filter := range manager.HttpFilters {
			if _, exists := definitions[filter.Name]; exists || filter.Name == router {
				filterChain = append(filterChain, filter.Name)
			}
		}
	}
	for _, config := range routes {
		for _, host := range config.VirtualHosts {
			for name := range definitions {
				var filterConfig routev3.FilterConfig
				require.NoError(t, host.TypedPerFilterConfig[name].UnmarshalTo(&filterConfig))
				require.True(t, filterConfig.Disabled)
			}
			for _, route := range host.Routes {
				path := route.GetMatch().GetPath()
				for name := range route.TypedPerFilterConfig {
					if _, exists := definitions[name]; exists {
						activations[path] = append(activations[path], name)
					}
				}
			}
		}
	}
	require.Equal(t, []string{otherAuth, auth, inspect, router}, filterChain)
	require.ElementsMatch(t, []string{auth, inspect}, activations["/protected"])
	require.Equal(t, []string{otherAuth}, activations["/sibling"])
}

func TestExtensionFilterBuildsOnlyActiveConfigurations(t *testing.T) {
	const filterName = "envoy.filters.http.buffer"
	backend := model.Backend{Name: "backend", Namespace: "default", Port: &model.BackendPort{Port: 8080}}
	m := &model.Model{HTTP: []model.HTTPListener{
		{Port: 80, Hostname: "*", Routes: []model.HTTPRoute{{
			Backends: []model.Backend{backend}, HTTPFilterActivations: []model.HTTPFilterActivation{{
				Name: filterName, ConfigKey: "http",
			}},
		}}},
		{Port: 443, Hostname: "*", TLS: []model.TLSSecret{{Name: "tls", Namespace: "default"}},
			Routes: []model.HTTPRoute{{
				Backends: []model.Backend{backend}, HTTPFilterActivations: []model.HTTPFilterActivation{{
					Name: filterName, ConfigKey: "https",
				}},
			}}},
	}}
	var built []uint32
	definitions := HTTPFilterDefinitions{filterName: {
		RouteConfigs: map[string]HTTPFilterConfig{
			"http": testRouteBufferSize(1), "https": testRouteBufferSize(2), "unused": testRouteBufferSize(3),
		},
		Build: func(scope HTTPFilterContext, active []*anypb.Any) (HTTPFilterResources, error) {
			require.Len(t, active, 1)
			var config bufferv3.BufferPerRoute
			require.NoError(t, active[0].UnmarshalTo(&config))
			size := config.GetBuffer().GetMaxRequestBytes().GetValue()
			built = append(built, size)
			return HTTPFilterResources{
				Config:   &bufferv3.Buffer{MaxRequestBytes: wrapperspb.UInt32(size)},
				Clusters: []*clusterv3.Cluster{{Name: scope.QualifiedClusterName("shared")}},
			}, nil
		},
	}}
	cec, err := NewCECTranslator(Config{}).TranslateWithDefinitions("default", "gateway", m, definitions)
	require.NoError(t, err)
	require.ElementsMatch(t, []uint32{1, 2}, built)
	var dependencies []string
	routeConfigs := make(map[string]uint32)
	listenerConfigs := make(map[string]uint32)
	for _, resource := range cec.Spec.Resources {
		if resource.GetTypeUrl() != envoy.ClusterTypeURL {
			continue
		}
		var cluster clusterv3.Cluster
		require.NoError(t, resource.UnmarshalTo(&cluster))
		if cluster.Name == "default/gateway/shared" {
			dependencies = append(dependencies, cluster.Name)
		}
	}
	routes, managers := decodeHTTPFilterResources(t, cec.Spec.Resources)
	for _, route := range routes {
		require.Len(t, route.VirtualHosts, 1)
		require.Len(t, route.VirtualHosts[0].Routes, 1)
		var config bufferv3.BufferPerRoute
		wire := route.VirtualHosts[0].Routes[0].TypedPerFilterConfig[filterName]
		require.NoError(t, wire.UnmarshalTo(&config))
		routeConfigs[route.Name] = config.GetBuffer().GetMaxRequestBytes().GetValue()
	}
	for _, manager := range managers {
		for _, filter := range manager.HttpFilters {
			if filter.GetName() == filterName {
				var config bufferv3.Buffer
				require.NoError(t, filter.GetTypedConfig().UnmarshalTo(&config))
				listenerConfigs[manager.GetRds().GetRouteConfigName()] = config.GetMaxRequestBytes().GetValue()
			}
		}
	}
	require.Equal(t, []string{"default/gateway/shared"}, dependencies)
	require.Len(t, routeConfigs, 2)
	require.Equal(t, routeConfigs, listenerConfigs)

	again, err := NewCECTranslator(Config{}).TranslateWithDefinitions("default", "gateway", m, definitions)
	require.NoError(t, err)
	require.Len(t, again.Spec.Resources, len(cec.Spec.Resources))
	for i, resource := range cec.Spec.Resources {
		require.Equal(t, resource.GetTypeUrl(), again.Spec.Resources[i].GetTypeUrl())
		require.Equal(t, resource.GetValue(), again.Spec.Resources[i].GetValue())
	}

	definition := definitions[filterName]
	definition.Build = func(HTTPFilterContext, []*anypb.Any) (HTTPFilterResources, error) {
		return HTTPFilterResources{Config: &bufferv3.Buffer{}}, nil
	}
	definitions[filterName] = definition
	_, err = NewCECTranslator(Config{}).TranslateWithDefinitions("default", "gateway", m, definitions)
	require.ErrorContains(t, err, "MaxRequestBytes")
}

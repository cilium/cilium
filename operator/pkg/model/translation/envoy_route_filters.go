// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/cilium/cilium/operator/pkg/model"
)

type HTTPFilterConfig interface {
	EnvoyConfig() (proto.Message, error)
}

type HTTPFilterDefinition struct {
	Priority         HTTPFilterPriority
	Config           HTTPFilterConfig
	RouteConfigs     map[string]HTTPFilterConfig
	RequireConfigKey bool
	LocalResponse    *HTTPFilterLocalResponse
	Build            func(HTTPFilterContext, []*anypb.Any) (HTTPFilterResources, error)
}

type HTTPFilterContext struct {
	Namespace string
	Name      string
	IPConfig  IPConfig
}

type HTTPFilterResources struct {
	Config   proto.Message
	Clusters []*clusterv3.Cluster
}

type HTTPFilterLocalResponse struct {
	Path     string
	Response model.DirectResponse
}

type HTTPFilterDefinitions map[string]HTTPFilterDefinition

type httpRouteFilterConfigs map[model.HTTPFilterActivation]*anypb.Any

func prepareHTTPRouteFilters(m *model.Model, definitions HTTPFilterDefinitions) (httpRouteFilterConfigs, error) {
	var routeConfigs httpRouteFilterConfigs
	for _, listener := range m.HTTP {
		for _, route := range listener.Routes {
			if route.DirectResponse != nil || len(route.HTTPFilterActivations) == 0 {
				continue
			}
			configs := make(map[string]*anypb.Any)
			for _, activation := range route.HTTPFilterActivations {
				source, err := definitions.routeConfigForActivation(activation)
				if err != nil {
					return nil, err
				}
				config := routeConfigs[activation]
				if source != nil && config == nil {
					config, err = encodeHTTPFilterConfig(source)
					if err != nil {
						return nil, fmt.Errorf("configure HTTP route filter %q: %w", activation.Name, err)
					}
					if routeConfigs == nil {
						routeConfigs = make(httpRouteFilterConfigs)
					}
					routeConfigs[activation] = config
				}
				if previous, exists := configs[activation.Name]; exists && !proto.Equal(previous, config) {
					return nil, fmt.Errorf("conflicting route configurations for HTTP filter %q", activation.Name)
				}
				configs[activation.Name] = config
			}
		}
	}
	return routeConfigs, nil
}

func encodeHTTPFilterConfig(config HTTPFilterConfig) (*anypb.Any, error) {
	message, err := config.EnvoyConfig()
	if err != nil {
		return nil, err
	}
	return marshalHTTPFilterConfig(message)
}

func marshalHTTPFilterConfig(message proto.Message) (*anypb.Any, error) {
	if err := validateEnvoyFilterConfig(message); err != nil {
		return nil, err
	}
	value := &anypb.Any{}
	if err := anypb.MarshalFrom(value, message, proto.MarshalOptions{Deterministic: true}); err != nil {
		return nil, err
	}
	return value, nil
}

func activateHTTPRouteFilters(
	route *routev3.Route, activations []model.HTTPFilterActivation, configs httpRouteFilterConfigs,
) {
	for _, activation := range activations {
		if route.TypedPerFilterConfig == nil {
			route.TypedPerFilterConfig = make(map[string]*anypb.Any)
		}
		config := configs[activation]
		if config == nil {
			config = toAny(&routev3.FilterConfig{Config: &anypb.Any{}})
		}
		route.TypedPerFilterConfig[activation.Name] = config
	}
}

func buildRouteHTTPFilters(
	config *routev3.RouteConfiguration, definitions HTTPFilterDefinitions, scope HTTPFilterContext,
	filterConfigs map[string]*anypb.Any, clusters map[string]*clusterv3.Cluster,
) ([]*hcmv3.HttpFilter, error) {
	if len(definitions) == 0 {
		return nil, nil
	}

	names, active, err := configureRouteFilterDefaults(config, definitions)
	if err != nil {
		return nil, err
	}

	filters := make([]*hcmv3.HttpFilter, 0, len(names))
	for _, name := range names {
		definition := definitions[name]
		value := filterConfigs[name]
		if definition.Build != nil {
			value, err = buildHTTPFilter(definition, scope, active[name], clusters)
		} else if value == nil {
			value, err = encodeHTTPFilterConfig(definition.Config)
			filterConfigs[name] = value
		}
		if err != nil {
			return nil, fmt.Errorf("configure HTTP filter %q: %w", name, err)
		}
		filters = append(filters, &hcmv3.HttpFilter{
			Name:       name,
			ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: value},
		})
	}
	return filters, nil
}

func configureRouteFilterDefaults(
	config *routev3.RouteConfiguration, definitions HTTPFilterDefinitions,
) ([]string, map[string]map[httpFilterWireConfig]*anypb.Any, error) {
	used := make(map[string]struct{})
	priorities := make(map[int]string)
	active := make(map[string]map[httpFilterWireConfig]*anypb.Any)
	for _, host := range config.VirtualHosts {
		hostFilters := make(map[string]struct{})
		for _, route := range host.Routes {
			for name, config := range route.TypedPerFilterConfig {
				definition, found := definitions[name]
				if !found {
					continue
				}
				priority := definition.Priority
				if existing, exists := priorities[priority.Order]; exists && existing != priority.Name {
					return nil, nil, fmt.Errorf("HTTP filter registrations %q and %q share priority %d",
						existing, priority.Name, priority.Order)
				}
				priorities[priority.Order] = priority.Name
				used[name] = struct{}{}
				hostFilters[name] = struct{}{}
				if definition.Build != nil {
					if active[name] == nil {
						active[name] = make(map[httpFilterWireConfig]*anypb.Any)
					}
					key := httpFilterWireConfig{typeURL: config.GetTypeUrl(), value: string(config.GetValue())}
					active[name][key] = config
				}
			}
		}
		if err := addHTTPFilterLocalResponses(host, hostFilters, definitions); err != nil {
			return nil, nil, err
		}
	}
	if len(used) == 0 {
		return nil, nil, nil
	}

	names := slices.SortedFunc(maps.Keys(used), func(a, b string) int {
		return cmp.Or(cmp.Compare(definitions[a].Priority.Order, definitions[b].Priority.Order), strings.Compare(a, b))
	})
	disabled := toAny(&routev3.FilterConfig{Disabled: true})
	for _, host := range config.VirtualHosts {
		if host.TypedPerFilterConfig == nil {
			host.TypedPerFilterConfig = make(map[string]*anypb.Any, len(names))
		}
		for _, name := range names {
			if _, exists := host.TypedPerFilterConfig[name]; exists {
				return nil, nil, fmt.Errorf("route filter %q conflicts with an existing virtual host filter", name)
			}
			host.TypedPerFilterConfig[name] = disabled
		}
	}
	return names, active, nil
}

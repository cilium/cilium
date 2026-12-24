// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	mutation_rules_v3 "github.com/envoyproxy/go-control-plane/envoy/config/common/mutation_rules/v3"
	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	httpCorsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	extauthzv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	grpcStatsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/grpc_stats/v3"
	grpcWebv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/grpc_web/v3"
	httpRouterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	statefulsessionv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/stateful_session/v3"
	httpConnectionManagerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	envoy_type_matcher_v3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/pkg/envoy"
)

const (
	// ExtAuthzFilterNamePrefix is the prefix for ext_authz filter instance names.
	// Full name: "<prefix>/<clusterName>". Used as the TypedPerFilterConfig key on routes.
	ExtAuthzFilterNamePrefix = "envoy.filters.http.ext_authz"

	// ExtProcFilterNamePrefix is the prefix for ext_proc (EPP) filter instance names
	// Full name: "<prefix>/<eppClusterName>". Used as the TypedPerFilterConfig key on routes.
	ExtProcFilterNamePrefix = "envoy.filters.http.ext_proc"
)

var baseHTTPFilters = sets.New(
	"envoy.filters.http.grpc_web",
	"envoy.filters.http.grpc_stats",
	"envoy.filters.http.router",
)

// ExtAuthzFilterName returns the HCM filter instance name for a given ext_authz cluster.
func ExtAuthzFilterName(clusterName string) string {
	return fmt.Sprintf("%s/%s", ExtAuthzFilterNamePrefix, clusterName)
}

// ExtProcFilterName returns the HCM filter instance name for a given EPP cluster
func ExtProcFilterName(clusterName string) string {
	return fmt.Sprintf("%s/%s", ExtProcFilterNamePrefix, clusterName)
}

// extAuthzFilterKey returns the unique key for an ext_authz filter instance.
// The key encodes all filter-level config fields so that two routes pointing to
// the same backend but with different configs produce distinct HCM filter instances
// rather than collapsing non-deterministically to one shared instance.
func extAuthzFilterKey(af *model.HTTPExternalAuthFilter) string {
	clusterName := getClusterName(af.Backend.Namespace, af.Backend.Name, af.Backend.Port.GetPort())
	parts := []string{string(af.Protocol), clusterName}

	if af.PathPrefix != "" {
		parts = append(parts, "pp:"+af.PathPrefix)
	}
	if af.ForwardBody != nil && af.ForwardBody.MaxSize > 0 {
		parts = append(parts, "fb:"+strconv.FormatUint(uint64(af.ForwardBody.MaxSize), 10))
	}
	if len(af.AllowedRequestHeaders) > 0 {
		sorted := append([]string(nil), af.AllowedRequestHeaders...)
		sort.Strings(sorted)
		parts = append(parts, "arh:"+strings.Join(sorted, ","))
	}
	if len(af.AllowedResponseHeaders) > 0 {
		sorted := append([]string(nil), af.AllowedResponseHeaders...)
		sort.Strings(sorted)
		parts = append(parts, "esh:"+strings.Join(sorted, ","))
	}

	return strings.Join(parts, ":")
}

type HttpConnectionManagerMutator func(*httpConnectionManagerv3.HttpConnectionManager) *httpConnectionManagerv3.HttpConnectionManager

func WithInternalAddressConfig(enableIpv4, enableIpv6 bool) HttpConnectionManagerMutator {
	return func(hcm *httpConnectionManagerv3.HttpConnectionManager) *httpConnectionManagerv3.HttpConnectionManager {
		hcm.InternalAddressConfig = &httpConnectionManagerv3.HttpConnectionManager_InternalAddressConfig{
			UnixSockets: false,
			CidrRanges:  envoy.GetInternalListenerCIDRs(enableIpv4, enableIpv6),
		}
		return hcm
	}
}

// httpConnectionManagerMutators returns a list of mutator functions for customizing the HTTP connection manager.
func (i *cecTranslator) httpConnectionManagerMutators() []HttpConnectionManagerMutator {
	return []HttpConnectionManagerMutator{
		WithInternalAddressConfig(i.Config.IPConfig.IPv4Enabled, i.Config.IPConfig.IPv6Enabled),
	}
}

func (i *cecTranslator) getHTTPConnectionManagerHttpFilters(m *model.Model) []*httpConnectionManagerv3.HttpFilter {
	hf := []*httpConnectionManagerv3.HttpFilter{}
	if m.GRPCWebTranslationEnabled() {
		hf = append(hf, &httpConnectionManagerv3.HttpFilter{
			Name: "envoy.filters.http.grpc_web",
			ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
				TypedConfig: toAny(&grpcWebv3.GrpcWeb{}),
			},
		})
	}

	hf = append(hf, &httpConnectionManagerv3.HttpFilter{
		Name: "envoy.filters.http.grpc_stats",
		ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
			TypedConfig: toAny(&grpcStatsv3.FilterConfig{
				EmitFilterState:     true,
				EnableUpstreamStats: true,
			}),
		},
	})

	// HTTP filter order matters. When CORS is enabled, the CORS filter
	// must run before auth filters and envoy.filters.http.router This way,
	// requests and responses for OPTIONS requests are handled for
	// protected routes.
	if m.IsCORSFilterConfigured() {
		hf = append(hf, &httpConnectionManagerv3.HttpFilter{
			Name: "envoy.filters.http.cors",
			ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
				TypedConfig: toAny(&httpCorsv3.Cors{}),
			},
		})
	}

	for _, af := range i.getUniqueAuthFilters(m) {
		hf = append(hf, buildExtAuthzHTTPFilter(af))
	}

	if epps := getUniqueEPPs(m); len(epps) > 0 {
		for _, epp := range epps {
			hf = append(hf, buildExtProcHTTPFilter(epp))
		}
	}

	if m.IsSessionPersistenceConfigured() {
		hf = append(hf, &httpConnectionManagerv3.HttpFilter{
			Name: "envoy.filters.http.stateful_session",
			ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
				TypedConfig: toAny(&statefulsessionv3.StatefulSession{}),
			},
		})
	}

	hf = append(hf, &httpConnectionManagerv3.HttpFilter{
		Name: "envoy.filters.http.router",
		ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
			TypedConfig: toAny(&httpRouterv3.Router{}),
		},
	})

	return hf
}

// desiredHTTPConnectionManager returns a new HTTP connection manager filter with the given name and route.
func (i *cecTranslator) desiredHTTPConnectionManager(
	name string, m *model.Model, portKey string, extensions []*httpConnectionManagerv3.HttpFilter,
) (*httpConnectionManagerv3.HttpConnectionManager, error) {
	httpFilters := i.getHTTPConnectionManagerHttpFilters(m)
	for _, filter := range extensions {
		if slices.ContainsFunc(httpFilters, func(existing *httpConnectionManagerv3.HttpFilter) bool {
			return existing.GetName() == filter.GetName()
		}) {
			return nil, fmt.Errorf("route filter %q conflicts with an existing HTTP filter", filter.GetName())
		}
	}
	httpFilters = slices.Insert(httpFilters, len(httpFilters)-1, extensions...)
	connectionManager := &httpConnectionManagerv3.HttpConnectionManager{
		StatPrefix: name,
		AccessLog:  getHTTPAccessLogs(m),
		RouteSpecifier: &httpConnectionManagerv3.HttpConnectionManager_Rds{
			Rds: &httpConnectionManagerv3.Rds{},
		},
		UseRemoteAddress: &wrapperspb.BoolValue{Value: true},
		SkipXffAppend:    false,
		HttpFilters:      httpFilters,
		UpgradeConfigs: []*httpConnectionManagerv3.HttpConnectionManager_UpgradeConfig{
			{UpgradeType: "websocket"},
		},
		CommonHttpProtocolOptions: &envoy_config_core.HttpProtocolOptions{
			MaxStreamDuration: &durationpb.Duration{
				Seconds: 0,
			},
		},
	}

	// Apply mutation functions for customizing the connection manager.
	for _, fn := range i.httpConnectionManagerMutators() {
		connectionManager = fn(connectionManager)
	}

	routeName, err := routeConfigurationName(portKey, connectionManager.GetHttpFilters())
	if err != nil {
		return nil, err
	}
	connectionManager.GetRds().RouteConfigName = routeName
	return connectionManager, nil
}

type httpConnectionManagers map[string]*httpConnectionManagerv3.HttpConnectionManager

func (managers httpConnectionManagers) config(name, portKey string) (*anypb.Any, error) {
	manager := managers[portKey]
	if manager == nil {
		return nil, fmt.Errorf("no HTTP connection manager for route configuration %q", portKey)
	}
	manager = proto.CloneOf(manager)
	manager.StatPrefix = name
	resource, err := toXdsResource(manager, envoy.HttpConnectionManagerTypeURL)
	return resource.Any, err
}

// routeConfigurationName hashes the HCM's HTTP filter list, including the
// filters names and configs, when the list contains a filter outside
// baseHTTPFilters. It appends the hash to the route configuration name.
//
// Examples of non-base filters include: RBAC, BasicAuth, ExternalAuth,
// endpoint-picker, ext_proc, CORS, and session persistence.
//
// The input to the hash is exactly the serialized representation of all HTTP
// filters and their full configuration which appear on the HCM.
//
// Any filter which is added in the future and not added to the list of
// baseHTTPFilters will cause these hashes to change. For most filters, this
// will be expected, because route configuration can depend upon the filter
// configuration.
//
// Adding this hash keeps an HCM on a draining listener from picking up a route
// configuration built for a different filter chain. The bug that prompted this
// change caused unrelated routes to return 403 after an ExternalAuth filter
// was removed, because existing connections used the old HCM with a new route
// config that no longer disabled the filter on those routes.
func routeConfigurationName(portKey string, httpFilters []*httpConnectionManagerv3.HttpFilter) (string, error) {
	suffix, err := routeConfigurationFilterSuffix(httpFilters)
	if err != nil {
		return "", err
	}
	return "routeconfig-" + portKey + suffix, nil
}

func routeConfigurationFilterSuffix(httpFilters []*httpConnectionManagerv3.HttpFilter) (string, error) {
	dynamicFilters := false
	for _, filter := range httpFilters {
		if !baseHTTPFilters.Has(filter.Name) {
			dynamicFilters = true
			break
		}
	}
	if !dynamicFilters {
		return "", nil
	}

	config := &httpConnectionManagerv3.HttpConnectionManager{HttpFilters: httpFilters}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(config)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(data)
	return fmt.Sprintf("-%x", hash[:8]), nil
}

// buildExtAuthzHTTPFilter creates one named ext_authz HCM HttpFilter for a deduplicated
// external auth config. These filters are positioned before the terminal router filter so
// that per-route TypedPerFilterConfig can enable or disable each instance.
func buildExtAuthzHTTPFilter(af *model.HTTPExternalAuthFilter) *httpConnectionManagerv3.HttpFilter {
	var clusterName string
	if af.Protocol == model.ExternalAuthProtocolGRPC {
		clusterName = getGRPCExtAuthClusterName(af.Backend.Namespace, af.Backend.Name, af.Backend.Port.GetPort())
	} else {
		clusterName = getHTTPExtAuthClusterName(af.Backend.Namespace, af.Backend.Name, af.Backend.Port.GetPort())
	}
	filterName := ExtAuthzFilterName(extAuthzFilterKey(af))

	var config *extauthzv3.ExtAuthz
	if af.Protocol == model.ExternalAuthProtocolGRPC {
		config = &extauthzv3.ExtAuthz{
			Services: &extauthzv3.ExtAuthz_GrpcService{
				GrpcService: &envoy_config_core.GrpcService{
					TargetSpecifier: &envoy_config_core.GrpcService_EnvoyGrpc_{
						EnvoyGrpc: &envoy_config_core.GrpcService_EnvoyGrpc{
							ClusterName: clusterName,
							// Authority overrides the :authority pseudo-header sent to the
							// auth server. Without this, Envoy uses the cluster name, which
							// after CEC namespace-qualification contains slashes
							// ("ns/cec/cluster") that are illegal in an HTTP/2 authority
							// and cause strict gRPC clients to reset
							// the connection before the handler runs.
							Authority: fmt.Sprintf("%s:%s", af.Backend.Name, af.Backend.Port.GetPort()),
						},
					},
				},
			},
			DecoderHeaderMutationRules: &mutation_rules_v3.HeaderMutationRules{
				DisallowExpression: &envoy_type_matcher_v3.RegexMatcher{
					Regex: "^(:authority|host|content-length)$",
				},
			},
		}
		// Per spec: empty/nil means forward all headers. Leave AllowedHeaders unset
		// so Envoy uses its default (forward all). Only restrict when entries are given.
		if len(af.AllowedRequestHeaders) > 0 {
			config.AllowedHeaders = toListStringMatcher(af.AllowedRequestHeaders)
		}
	} else {
		scheme := "http"
		if af.Backend.TLS != nil {
			scheme = "https"
		}
		httpSvc := &extauthzv3.HttpService{
			ServerUri: &envoy_config_core.HttpUri{
				Uri: fmt.Sprintf("%s://%s:%s", scheme, af.Backend.Name, af.Backend.Port.GetPort()),
				HttpUpstreamType: &envoy_config_core.HttpUri_Cluster{
					Cluster: clusterName,
				},
				Timeout: &durationpb.Duration{Seconds: 10},
			},
			PathPrefix: af.PathPrefix,
		}
		httpSvc.AuthorizationResponse = &extauthzv3.AuthorizationResponse{}
		if len(af.AllowedResponseHeaders) > 0 {
			// Explicit list: forward only those headers (replace semantics).
			httpSvc.AuthorizationResponse.AllowedUpstreamHeaders = toListStringMatcher(af.AllowedResponseHeaders)
		} else {
			// Empty list means forward all per Gateway API spec. Use AllowedUpstreamHeaders
			// (replace, not append) so that a header the auth service returns which already
			// exists on the client request ends up with exactly one value rather than a
			// duplicate that would corrupt the request. Headers describing the message body
			// are excluded by DecoderHeaderMutationRules below.
			httpSvc.AuthorizationResponse.AllowedUpstreamHeaders = allHeadersMatcher()
		}
		config = &extauthzv3.ExtAuthz{
			Services: &extauthzv3.ExtAuthz_HttpService{
				HttpService: httpSvc,
			},
			// Prevent the auth service from overriding routing-critical or
			// message-framing headers regardless of what AllowedUpstreamHeaders
			// matches.
			DecoderHeaderMutationRules: &mutation_rules_v3.HeaderMutationRules{
				DisallowExpression: &envoy_type_matcher_v3.RegexMatcher{
					Regex: "^(:authority|host|content-length)$",
				},
			},
		}
		if len(af.AllowedRequestHeaders) > 0 {
			config.AllowedHeaders = toListStringMatcher(af.AllowedRequestHeaders)
		}
	}

	if af.ForwardBody != nil && af.ForwardBody.MaxSize > 0 {
		config.WithRequestBody = &extauthzv3.BufferSettings{
			MaxRequestBytes:     af.ForwardBody.MaxSize,
			AllowPartialMessage: true,
		}
	}

	return &httpConnectionManagerv3.HttpFilter{
		Name: filterName,
		ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
			TypedConfig: toAny(config),
		},
	}
}

// buildExtProcHTTPFilter creates one named ext_proc HCM HTTPFilter for an InferencePool's
// EPP. Similar to ext_authz, these filters are placed before the terminal router filter so
// that the per-route TypedPerFilterConfgi can enable or disable each instance.
func buildExtProcHTTPFilter(epp *model.EndpointPicker) *httpConnectionManagerv3.HttpFilter {
	port := strconv.Itoa(int(epp.Port))
	clusterName := getEPPClusterName(epp)

	config := &extprocv3.ExternalProcessor{
		GrpcService: &envoy_config_core.GrpcService{
			TargetSpecifier: &envoy_config_core.GrpcService_EnvoyGrpc_{
				EnvoyGrpc: &envoy_config_core.GrpcService_EnvoyGrpc{
					ClusterName: clusterName,
					// same workaround as the grpc ext_authz
					Authority: fmt.Sprintf("%s:%s", epp.Name, port),
				},
			},
		},
		ProcessingMode: &extprocv3.ProcessingMode{
			RequestHeaderMode:  extprocv3.ProcessingMode_SEND,
			ResponseHeaderMode: extprocv3.ProcessingMode_SKIP,
			RequestBodyMode:    extprocv3.ProcessingMode_FULL_DUPLEX_STREAMED,
			RequestTrailerMode: extprocv3.ProcessingMode_SEND,
		},
		// FailOpen allows the request through if the EPP is unreachable
		// FailClose drops the request
		FailureModeAllow: epp.FailureMode == "FailOpen",
		MessageTimeout:   &durationpb.Duration{Seconds: 5},
	}
	return &httpConnectionManagerv3.HttpFilter{
		Name: ExtProcFilterName(clusterName),
		ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
			TypedConfig: toAny(config),
		},
	}
}

// allHeadersMatcher returns a ListStringMatcher that matches every header name.
func allHeadersMatcher() *envoy_type_matcher_v3.ListStringMatcher {
	return &envoy_type_matcher_v3.ListStringMatcher{
		Patterns: []*envoy_type_matcher_v3.StringMatcher{
			{
				MatchPattern: &envoy_type_matcher_v3.StringMatcher_SafeRegex{
					SafeRegex: &envoy_type_matcher_v3.RegexMatcher{Regex: ".*"},
				},
			},
		},
	}
}

// toListStringMatcher converts a list of exact header names into an Envoy ListStringMatcher.
func toListStringMatcher(headers []string) *envoy_type_matcher_v3.ListStringMatcher {
	if headers == nil {
		return nil
	}
	patterns := make([]*envoy_type_matcher_v3.StringMatcher, 0, len(headers))
	for _, h := range headers {
		patterns = append(patterns, &envoy_type_matcher_v3.StringMatcher{
			MatchPattern: &envoy_type_matcher_v3.StringMatcher_Exact{
				Exact: h,
			},
			IgnoreCase: true,
		})
	}
	return &envoy_type_matcher_v3.ListStringMatcher{Patterns: patterns}
}

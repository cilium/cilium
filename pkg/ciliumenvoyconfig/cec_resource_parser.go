// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumenvoyconfig

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/cilium/hive/cell"
	cilium "github.com/cilium/proxy/go/cilium/api"
	"github.com/cilium/statedb"
	envoy_config_cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_endpoint "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_config_route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extauthzv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	envoy_config_healthcheck "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/health_check/v3"
	envoy_config_http "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	envoy_config_tcp "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	envoy_config_tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	envoy_config_upstream "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	envoy_config_types "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/envoy"
	envoyCfg "github.com/cilium/cilium/pkg/envoy/config"
	util "github.com/cilium/cilium/pkg/envoy/util"
	"github.com/cilium/cilium/pkg/envoy/xds"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/k8s"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maps/ipcache"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy/api"
)

const (
	ciliumBPFMetadataListenerFilterName = "cilium.bpf_metadata"
	ciliumNetworkFilterName             = "cilium.network"
	ciliumL7FilterName                  = "cilium.l7policy"
	envoyRouterFilterName               = "envoy.filters.http.router"

	httpProtocolOptionsType = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"

	upstreamCodecFilterTypeURL   = "type.googleapis.com/envoy.extensions.filters.http.upstream_codec.v3.UpstreamCodec"
	quicUpstreamTransportTypeURL = "type.googleapis.com/envoy.extensions.transport_sockets.quic.v3.QuicUpstreamTransport"
	upstreamTlsContextTypeURL    = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext"
	ciliumL7FilterTypeURL        = "type.googleapis.com/cilium.L7Policy"
)

type CECResourceParser struct {
	logger        *slog.Logger
	portAllocator PortAllocator

	ingressIPv4 iputil.Addr
	ingressIPv6 iputil.Addr

	defaultMaxConcurrentRetries uint32
	defaultMaxConnections       uint32
	defaultMaxRequests          uint32
	defaultMaxPendingRequests   uint32
	httpLingerConfig            int
	accessLogPath               string

	// enableBPFTProxy indicates whether BPF TProxy is enabled. When set,
	// SO_REUSEPORT is disabled on (non-internal) listeners as it is not
	// compatible with BPF TPROXY.
	enableBPFTProxy bool

	xdsMode envoyCfg.XDSMode
}

type parserParams struct {
	cell.In

	Logger    *slog.Logger
	Lifecycle cell.Lifecycle

	PortAllocator PortAllocator
	DB            *statedb.DB
	Nodes         statedb.Table[*node.LocalNode]

	DaemonConfig *option.DaemonConfig
	CecConfig    CECConfig
	EnvoyConfig  envoyCfg.ProxyConfig
}

func newCECResourceParser(params parserParams) *CECResourceParser {
	// Normalize xdsMode if left empty
	xdsMode := params.EnvoyConfig.EnvoyXDSMode
	if xdsMode == "" {
		xdsMode = envoyCfg.DefaultXDSMode
	}

	parser := &CECResourceParser{
		logger:                      params.Logger,
		portAllocator:               params.PortAllocator,
		defaultMaxConcurrentRetries: params.EnvoyConfig.ProxyMaxConcurrentRetries,
		defaultMaxConnections:       params.EnvoyConfig.ProxyClusterMaxConnections,
		defaultMaxRequests:          params.EnvoyConfig.ProxyClusterMaxRequests,
		defaultMaxPendingRequests:   params.EnvoyConfig.ProxyClusterMaxPendingRequests,
		httpLingerConfig:            params.EnvoyConfig.EnvoyHTTPUpstreamLingerTimeout,
		enableBPFTProxy:             params.DaemonConfig.EnableBPFTProxy,
		xdsMode:                     xdsMode,
	}
	if params.EnvoyConfig.EnvoyAccessLogEnabled {
		parser.accessLogPath = util.GetAccessLogSocketPath(util.GetSocketDir(option.Config.RunDir))
	}

	// Retrieve Ingress IPs from local Node.
	// It's assumed that these don't change.
	params.Lifecycle.Append(cell.Hook{
		OnStart: func(ctx cell.HookContext) error {
			localNode, _, found := params.Nodes.Get(params.DB.ReadTxn(), node.LocalNodeQuery)
			if !found {
				return fmt.Errorf("BUG: failed to get local node")
			}

			parser.ingressIPv4 = localNode.IPv4IngressIP
			parser.ingressIPv6 = localNode.IPv6IngressIP

			params.Logger.Debug("Retrieved Ingress IPs from Node",
				logfields.V4IngressIP, localNode.IPv4IngressIP,
				logfields.V6IngressIP, localNode.IPv6IngressIP,
			)

			return nil
		},
	})

	return parser
}

type PortAllocator interface {
	RestoreComplete() <-chan struct{}
	RestoreCRDProxyPort(name string, expectedPort uint16)
	GetRedirectPort(name string) (uint16, error)
	GetProxyPort(name string) (port uint16, isStatic bool, err error)
	AllocateCRDProxyPort(name string) (uint16, error)
	ReallocateCRDProxyPort(name string, expectedPort uint16) (uint16, error)
	AckCRDProxyPort(ctx context.Context, name string, expectedPort uint16) error
	ReleaseCRDProxyPort(name string) error
}

// ParseResources parses all supported Envoy resource types from CiliumEnvoyConfig CRD
// and returns the listeners whose primary ports were allocated by the parser.
//
// - Qualify names by prepending the namespace and name of the origin CEC to the Envoy resource names.
// - Remove trailing ":*" wildcard-port suffixes from Cluster and EDS names and supported Cluster references.
// - Validate resources
// - Inject Cilium specifics into the Listeners (BPF Metadata listener filter, Network filter & L7 filter)
// - Assign a random proxy port to Listeners that don't have an explicit address specified.
//
// Parameters:
//   - `cecNamespace` and `cecName` will be prepended to the Envoy resource names.
//   - `xdsResources` are the resources from the CiliumEnvoyConfig or CiliumClusterwideEnvoyConfig.
//   - `isL7LB` defines whether these resources are used for L7 loadbalancing. If `true`, the info gets passed to
//     the Envoy Cilium BPF Metadata listener filter on all Listeners.
//   - `injecCiliumEnvoyFilters` defines whether the Envoy Cilium Network- and L7 filters should always be added to all non-internal Listeners.
//   - `useOriginalSourceAddr` is passed to the Envoy Cilium BPF Metadata listener filter on all Listeners.
//   - `newResources` is passed as `true` when parsing resources that are being added or are the new version of the resources being updated,
//     and as `false` if the resources are being removed or are the old version of the resources being updated. Only 'new' resources are validated.
func (r *CECResourceParser) ParseResources(cecNamespace string, cecName string, xdsResources []cilium_v2.XDSResource, isL7LB bool, injectCiliumEnvoyFilters bool, useOriginalSourceAddr bool, newResources bool) (xds.Resources, set.Set[string], error) {
	// only validate new resources - old ones are already applied
	validate := newResources

	// upstream filters are injected if any non-internal listener is L7 LB
	// and downstream filters were injected.
	injectCiliumUpstreamFilters := false

	resources := xds.NewResources()
	var allocatedListeners set.Set[string]
	for _, res := range xdsResources {
		// Skip empty TypeURLs, which are left behind when Unmarshalling resource JSON fails
		if res.TypeUrl == "" {
			continue
		}
		message, err := res.UnmarshalNew()
		if err != nil {
			return xds.Resources{}, set.Set[string]{}, err
		}
		typeURL := res.GetTypeUrl()
		switch typeURL {
		case envoy.ListenerTypeURL:
			listener, ok := message.(*envoy_config_listener.Listener)
			if !ok {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("invalid type for Listener: %T", message)
			}
			// Check that a listener name is provided
			if listener.Name == "" {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("unspecified Listener name")
			}

			if r.enableBPFTProxy && listener.GetInternalListener() == nil {
				// Envoy since 1.20.0 uses SO_REUSEPORT on listeners by default.
				// BPF TPROXY is currently not compatible with SO_REUSEPORT, so
				// disable it.  Note that this may degrade Envoy performance.
				// Skip internal listeners as they don't bind to sockets and
				// don't support the EnableReusePort field (validation would fail).
				listener.EnableReusePort = &wrapperspb.BoolValue{Value: false}
			}

			// Only inject Cilium downstream filters if all of the following conditions are fulfilled
			// * Cilium allocates listener address or it's configured to do so
			// * It's not an internal listener
			injectCiliumDownstreamFilters := (listener.GetAddress() == nil || injectCiliumEnvoyFilters) && listener.GetInternalListener() == nil

			// Also inject upstream filters when injecting the downstream
			// HTTP enforcement filter for at least one listener.
			if injectCiliumDownstreamFilters && injectCiliumEnvoyFilters {
				injectCiliumUpstreamFilters = true
			}

			// Fill in SDS & RDS config source if unset
			for _, fc := range listener.FilterChains {
				fillInTransportSocketXDS(cecNamespace, cecName, fc.TransportSocket, r.xdsMode)
				foundCiliumNetworkFilter := false
				for i, filter := range fc.Filters {
					if filter.Name == ciliumNetworkFilterName {
						foundCiliumNetworkFilter = true
					}
					tc := filter.GetTypedConfig()
					if tc == nil {
						continue
					}
					switch tc.GetTypeUrl() {
					case envoy.HttpConnectionManagerTypeURL:
						any, err := tc.UnmarshalNew()
						if err != nil {
							continue
						}
						hcmConfig, ok := any.(*envoy_config_http.HttpConnectionManager)
						if !ok {
							continue
						}
						updated := false
						if rds := hcmConfig.GetRds(); rds != nil {
							// Since we are prepending CEC namespace and name to Routes name,
							// we must do the same here to point to the correct Route resource.
							if rds.RouteConfigName != "" {
								rds.RouteConfigName, updated = api.ResourceQualifiedName(cecNamespace, cecName, rds.RouteConfigName, api.ForceNamespace)
							}
							if rds.ConfigSource == nil {
								rds.ConfigSource = envoy.CiliumConfigSource(r.xdsMode)
								updated = true
							}
						}
						if routeConfig := hcmConfig.GetRouteConfig(); routeConfig != nil {
							if qualifyRouteConfigurationResourceNames(cecNamespace, cecName, routeConfig) {
								updated = true
							}
						}
						if injectCiliumDownstreamFilters {
							l7FilterUpdated := injectCiliumL7Filter(r.accessLogPath, hcmConfig)
							updated = updated || l7FilterUpdated
						}

						httpFiltersUpdated, err := qualifyHttpFilters(cecNamespace, cecName, hcmConfig)
						if err != nil {
							return xds.Resources{}, set.Set[string]{}, fmt.Errorf("Listener %q: %w", listener.Name, err)
						}
						updated = updated || httpFiltersUpdated

						if updated {
							filter.ConfigType = &envoy_config_listener.Filter_TypedConfig{
								TypedConfig: toAny(hcmConfig),
							}
						}
					case envoy.TCPProxyTypeURL:
						any, err := tc.UnmarshalNew()
						if err != nil {
							continue
						}
						tcpProxy, ok := any.(*envoy_config_tcp.TcpProxy)
						if !ok {
							continue
						}

						if qualifyTcpProxyResourceNames(cecNamespace, cecName, tcpProxy) {
							filter.ConfigType = &envoy_config_listener.Filter_TypedConfig{
								TypedConfig: toAny(tcpProxy),
							}
						}
					default:
						continue
					}
					if injectCiliumDownstreamFilters && !foundCiliumNetworkFilter {
						// Inject Cilium network filter just before the HTTP Connection Manager or TCPProxy filter
						fc.Filters = append(fc.Filters[:i+1], fc.Filters[i:]...)
						fc.Filters[i] = &envoy_config_listener.Filter{
							Name: ciliumNetworkFilterName,
							ConfigType: &envoy_config_listener.Filter_TypedConfig{
								TypedConfig: toAny(&cilium.NetworkFilter{}),
							},
						}
					}
					break // Done with this filter chain
				}
			}

			name := listener.Name
			listener.Name, _ = api.ResourceQualifiedName(cecNamespace, cecName, listener.Name, api.ForceNamespace)

			// Check for duplicate after the name has been qualified
			for i := range resources.Listeners {
				if listener.Name == resources.Listeners[i].Name {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("duplicate Listener name %q", listener.Name)
				}
			}

			if validate {
				if err := listener.Validate(); err != nil {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("failed to validate Listener (%w): %s", err, listener.String())
				}
			}
			resources.Listeners[listener.Name] = listener

			r.logger.Debug("ParseResources: Parsed listener",
				logfields.Name, name,
				logfields.Listener, listener)

		case envoy.RouteTypeURL:
			route, ok := message.(*envoy_config_route.RouteConfiguration)
			if !ok {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("invalid type for Route: %T", message)
			}
			// Check that a Route name is provided
			if route.Name == "" {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("unspecified RouteConfiguration name")
			}

			qualifyRouteConfigurationResourceNames(cecNamespace, cecName, route)

			name := route.Name
			route.Name, _ = api.ResourceQualifiedName(cecNamespace, cecName, name, api.ForceNamespace)

			// Check for duplicate after the name has been qualified
			for i := range resources.Routes {
				if route.Name == resources.Routes[i].Name {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("duplicate Route name %q", route.Name)
				}
			}

			if validate {
				if err := route.Validate(); err != nil {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("failed to validate RouteConfiguration (%w): %s", err, route.String())
				}
			}
			resources.Routes[route.Name] = route

			r.logger.Debug("ParseResources: Parsed route",
				logfields.Name, name,
				logfields.Route, route)

		case envoy.ClusterTypeURL:
			cluster, ok := message.(*envoy_config_cluster.Cluster)
			if !ok {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("invalid type for Cluster: %T", message)
			}
			name := cluster.Name
			cluster.Name, _ = qualifyClusterName(cecNamespace, cecName, name)

			// Check that a Cluster name is provided after normalization.
			if cluster.Name == "" {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("unspecified Cluster name")
			}

			fillInTransportSocketXDS(cecNamespace, cecName, cluster.TransportSocket, r.xdsMode)

			fillInCircuitBreakers(cluster, r.defaultMaxConcurrentRetries, r.defaultMaxConnections, r.defaultMaxRequests, r.defaultMaxPendingRequests)

			// Fill in EDS config source if unset
			if enum := cluster.GetType(); enum == envoy_config_cluster.Cluster_EDS {
				if cluster.EdsClusterConfig == nil {
					cluster.EdsClusterConfig = &envoy_config_cluster.Cluster_EdsClusterConfig{}
				}
				cluster.EdsClusterConfig.ServiceName = trimWildcardPort(cluster.EdsClusterConfig.ServiceName)
				if cluster.EdsClusterConfig.EdsConfig == nil || r.xdsMode.IsADS() {
					// In ADS mode all inline xDS references must use the aggregated
					// stream. Gateway-generated CEC clusters may already carry a split
					// xDS source, so normalize only ADS mode and preserve the existing
					// behavior for legacy split xDS mode.
					cluster.EdsClusterConfig.EdsConfig = envoy.CiliumConfigSource(r.xdsMode)
				}
			}

			if cluster.LoadAssignment != nil {
				qualifyEDSEndpoints(cecNamespace, cecName, cluster.LoadAssignment)
			}

			// Check for duplicate after the name has been qualified
			for i := range resources.Clusters {
				if cluster.Name == resources.Clusters[i].Name {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("duplicate Cluster name %q", cluster.Name)
				}
			}

			if validate {
				if err := cluster.Validate(); err != nil {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("failed to validate Cluster %q (%w): %s", cluster.Name, err, cluster.String())
				}
			}
			resources.Clusters[cluster.Name] = cluster

			r.logger.Debug("ParseResources: Parsed cluster",
				logfields.Name, name,
				logfields.ResourceClusters, cluster)

		case envoy.EndpointTypeURL:
			endpoints, ok := message.(*envoy_config_endpoint.ClusterLoadAssignment)
			if !ok {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("invalid type for Endpoint: %T", message)
			}
			// Check that normalization will not leave the EDS name empty.
			if trimWildcardPort(endpoints.ClusterName) == "" {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("unspecified ClusterLoadAssignment cluster_name")
			}

			name := endpoints.ClusterName
			qualifyEDSEndpoints(cecNamespace, cecName, endpoints)

			// Check for duplicate after the name has been qualified
			for i := range resources.Endpoints {
				if endpoints.ClusterName == resources.Endpoints[i].ClusterName {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("duplicate cluster_name %q", endpoints.ClusterName)
				}
			}

			if validate {
				if err := endpoints.Validate(); err != nil {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("failed to validate ClusterLoadAssignment for cluster %q (%w): %s", endpoints.ClusterName, err, endpoints.String())
				}
			}
			resources.Endpoints[endpoints.ClusterName] = endpoints

			r.logger.Debug("ParseResources: Parsed endpoints for cluster",
				logfields.Name, name,
				logfields.Endpoints, endpoints)

		case envoy.SecretTypeURL:
			secret, ok := message.(*envoy_config_tls.Secret)
			if !ok {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("invalid type for Secret: %T", message)
			}
			// Check that a Secret name is provided
			if secret.Name == "" {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("unspecified Secret name")
			}

			name := secret.Name
			secret.Name, _ = api.ResourceQualifiedName(cecNamespace, cecName, name)

			// Check for duplicate after the name has been qualified
			for i := range resources.Secrets {
				if secret.Name == resources.Secrets[i].Name {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("duplicate Secret name %q", secret.Name)
				}
			}

			if validate {
				if err := secret.Validate(); err != nil {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("failed to validate Secret for cluster %q: %w", secret.Name, err)
				}
			}
			resources.Secrets[secret.Name] = secret

			r.logger.Debug("ParseResources: Parsed secret",
				logfields.Name, name,
				logfields.Secret, secret)

		default:
			return xds.Resources{}, set.Set[string]{}, fmt.Errorf("unsupported type: %s", typeURL)
		}
	}

	// Allocate TPROXY ports for listeners without address.
	// Do this only after all other possible error cases.
	for _, listener := range resources.Listeners {
		// Figure out if this is an internal listener
		isInternalListener := listener.GetInternalListener() != nil

		if !isInternalListener {
			if listener.GetAddress() == nil {
				listenerName := listener.Name
				port, err := r.portAllocator.AllocateCRDProxyPort(listenerName)
				if err != nil || port == 0 {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("listener port allocation for %q failed: %w", listenerName, err)
				}
				allocatedListeners.Insert(listenerName)

				listener.Address, listener.AdditionalAddresses = envoy.GetLocalListenerAddresses(port, option.Config.IPv4Enabled(), option.Config.IPv6Enabled())
			}

			// Inject Cilium bpf metadata listener filter, if not already present.
			// This must be done after listener address/port is already set.
			found := false
			for _, lf := range listener.ListenerFilters {
				if lf.Name == ciliumBPFMetadataListenerFilterName {
					found = true
					break
				}
			}
			if !found {
				// Get the listener port from the listener's (main) address
				port := uint16(listener.GetAddress().GetSocketAddress().GetPortValue())
				// Only use zero linger for HTTP listener
				isHTTPListener := func() bool {
					for _, fc := range listener.FilterChains {
						for _, filter := range fc.Filters {
							tc := filter.GetTypedConfig()
							if tc == nil {
								continue
							}
							if tc.GetTypeUrl() == envoy.HttpConnectionManagerTypeURL {
								return true
							}
						}
					}
					return false
				}()

				listener.ListenerFilters = append(listener.ListenerFilters, r.getBPFMetadataListenerFilter(useOriginalSourceAddr, isL7LB, port, isHTTPListener))
			}
		}

		if validate {
			if err := listener.Validate(); err != nil {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("failed to validate Listener %q (%w): %s", listener.Name, err, listener.String())
			}
			if listenerHasDuplicateFilterChainMatch(listener) {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("Listener %q contains filter chains with duplicate matching rules", listener.Name)
			}
		}
	}

	// Validate that internal listeners exist
	for _, cluster := range resources.Clusters {
		if cluster.LoadAssignment != nil {
			if err := validateEDSEndpoints(cecNamespace, cecName, cluster.LoadAssignment, resources.Listeners); err != nil {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("ParseResources: Cluster refers to missing internal listener %q (%w): %s", cluster.Name, err, cluster.String())
			}
		}
	}
	for _, endpoints := range resources.Endpoints {
		if err := validateEDSEndpoints(cecNamespace, cecName, endpoints, resources.Listeners); err != nil {
			return xds.Resources{}, set.Set[string]{}, fmt.Errorf("ParseResources: Endpoint refers to missing internal listener %q (%w): %s", endpoints.ClusterName, err, endpoints.String())
		}
	}

	if injectCiliumUpstreamFilters {
		for _, cluster := range resources.Clusters {
			opts := &envoy_config_upstream.HttpProtocolOptions{}

			if cluster.TypedExtensionProtocolOptions == nil {
				cluster.TypedExtensionProtocolOptions = make(map[string]*anypb.Any)
			}

			a := cluster.TypedExtensionProtocolOptions[httpProtocolOptionsType]
			if a != nil {
				if err := a.UnmarshalTo(opts); err != nil {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("failed to unmarshal HttpProtocolOptions: %w", err)
				}
			}

			// Figure out if upstream supports ALPN so that we can add missing upstream
			// protocol config
			supportsALPN := false
			ts := cluster.GetTransportSocket()
			if ts != nil {
				tc := ts.GetTypedConfig()
				if tc == nil {
					return xds.Resources{}, set.Set[string]{}, fmt.Errorf("Transport socket has no type: %s", ts.String())
				}
				switch tc.GetTypeUrl() {
				case upstreamTlsContextTypeURL, quicUpstreamTransportTypeURL:
					supportsALPN = true
				}
			}
			injected, err := injectCiliumUpstreamL7Filter(r.accessLogPath, opts, supportsALPN)
			if err != nil {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("failed to inject upstream filters for cluster %q: %w", cluster.Name, err)
			}
			if injected {
				cluster.TypedExtensionProtocolOptions[httpProtocolOptionsType] = toAny(opts)
				if validate {
					if err := cluster.Validate(); err != nil {
						return xds.Resources{}, set.Set[string]{}, fmt.Errorf("failed to validate Cluster %q after injecting Cilium upstream filters (%s): %w", cluster.Name, cluster.String(), err)
					}
				}
			}
		}
	}

	return resources, allocatedListeners, nil
}

// listenerHasDuplicateFilterChainMatch reports whether the listener contains
// filter chains with identical matching rules. Rejection here is order
// sensitive, so some configs pass here and Envoy will later reject them.
func listenerHasDuplicateFilterChainMatch(listener *envoy_config_listener.Listener) bool {
	seenMatches := make([]*envoy_config_listener.FilterChainMatch, 0, len(listener.GetFilterChains()))
	for _, filterChain := range listener.GetFilterChains() {
		match := filterChain.GetFilterChainMatch()
		for _, seenMatch := range seenMatches {
			if proto.Equal(match, seenMatch) {
				return true
			}
		}
		seenMatches = append(seenMatches, match)
	}
	return false
}

// 'l7lb' triggers the upstream mark to embed source pod EndpointID instead of source security ID
func (r *CECResourceParser) getBPFMetadataListenerFilter(useOriginalSourceAddr bool, l7lb bool, proxyPort uint16, isHTTPListener bool) *envoy_config_listener.ListenerFilter {
	conf := &cilium.BpfMetadata{
		IsIngress:                false,
		UseOriginalSourceAddress: useOriginalSourceAddr,
		BpfRoot:                  bpf.BPFFSRoot(),
		IsL7Lb:                   l7lb,
		ProxyId:                  uint32(proxyPort),
		IpcacheName:              ipcache.Name,
	}

	if r.xdsMode != envoyCfg.EnvoyXDSModeSplit {
		conf.CiliumConfigSource = envoy.CiliumConfigSource(r.xdsMode)
	}

	if isHTTPListener && r.httpLingerConfig >= 0 {
		lingerTime := uint32(r.httpLingerConfig)
		conf.OriginalSourceSoLingerTime = &lingerTime
	}

	// Set Ingress source addresses if configuring for L7 LB.  One of these will be used when
	// useOriginalSourceAddr is false, or when the source is known to not be from the local node
	// (in such a case use of the original source address would lead to broken routing for the
	// return traffic, as it would not be sent to the this node where upstream connection
	// originates from).
	//
	// Note: This means that all non-local traffic will be identified by the destination to be
	// coming from/via "Ingress", even if the listener is not an Ingress listener.
	// We could refrain from using these ingress addresses in such cases, but then the upstream
	// traffic would come from an (other) host IP, which is even worse.
	//
	// One solution to this dilemma would be to never configure these addresses if
	// useOriginalSourceAddr is true and let such traffic fail.
	if l7lb {
		if r.ingressIPv4.IsValid() {
			conf.Ipv4SourceAddress = r.ingressIPv4.String()
			// Enforce ingress policy for Ingress
			conf.EnforcePolicyOnL7Lb = true
		}
		if r.ingressIPv6.IsValid() {
			conf.Ipv6SourceAddress = r.ingressIPv6.String()
			// Enforce ingress policy for Ingress
			conf.EnforcePolicyOnL7Lb = true
		}
		r.logger.Debug("Listener filter address details",
			logfields.Name, ciliumBPFMetadataListenerFilterName,
			logfields.IPv4, conf.GetIpv4SourceAddress(),
			logfields.IPv6, conf.GetIpv6SourceAddress())
	}

	return &envoy_config_listener.ListenerFilter{
		Name: ciliumBPFMetadataListenerFilterName,
		ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
			TypedConfig: toAny(conf),
		},
	}
}

// qualifyAddress finds if there is a ServerListenerName in the address and qualifies it
func qualifyAddress(namespace, name string, address *envoy_config_core.Address) {
	internalAddress := address.GetEnvoyInternalAddress()
	if internalAddress != nil {
		if x, ok := internalAddress.GetAddressNameSpecifier().(*envoy_config_core.EnvoyInternalAddress_ServerListenerName); ok && x.ServerListenerName != "" {
			x.ServerListenerName, _ = api.ResourceQualifiedName(namespace, name, x.ServerListenerName)
		}
	}
}

// trimWildcardPort maps the old all-ports alias to the service-named EDS
// assignment. The controller publishes only the name without the ":*" suffix.
func trimWildcardPort(name string) string {
	return strings.TrimSuffix(name, ":*")
}

// qualifyClusterName normalizes a Cluster or EDS name before qualification.
// Suffix-only changes must also report updated so callers re-encode Any configs.
func qualifyClusterName(namespace, cecName, clusterName string) (name string, updated bool) {
	trimmed := trimWildcardPort(clusterName)
	name, updated = api.ResourceQualifiedName(namespace, cecName, trimmed)
	return name, updated || trimmed != clusterName
}

// qualifyEDSEndpoints normalizes and qualifies resource names in a ClusterLoadAssignment (aka EDS endpoint).
func qualifyEDSEndpoints(namespace, name string, eds *envoy_config_endpoint.ClusterLoadAssignment) {
	eds.ClusterName, _ = qualifyClusterName(namespace, name, eds.ClusterName)

	for _, cla := range eds.Endpoints {
		for _, lbe := range cla.LbEndpoints {
			endpoint := lbe.GetEndpoint()
			if endpoint != nil {
				qualifyAddress(namespace, name, endpoint.Address)
			}
			for i := range endpoint.AdditionalAddresses {
				qualifyAddress(namespace, name, endpoint.AdditionalAddresses[i].Address)
			}
		}
	}
}

// validateAddress checks that the referred to internal listener is specified, if it is in the same CRD
func validateAddress(namespace, name string, address *envoy_config_core.Address,
	listeners map[string]*envoy_config_listener.Listener,
) error {
	internalAddress := address.GetEnvoyInternalAddress()
	if internalAddress != nil {
		if x, ok := internalAddress.GetAddressNameSpecifier().(*envoy_config_core.EnvoyInternalAddress_ServerListenerName); ok && x.ServerListenerName != "" {

			internalNamespace, internalName, listenerName := api.ParseQualifiedName(x.ServerListenerName)
			if internalNamespace == namespace && internalName == name {
				found := false
				// Check that the listener exists and is an internal listener
				for _, listener := range listeners {
					if x.ServerListenerName == listener.Name &&
						listener.GetInternalListener() != nil {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("missing internal listener: %s", listenerName)
				}
			}
		}
	}
	return nil
}

// validateEDSEndpoints checks internal listener references, if any
func validateEDSEndpoints(namespace, name string, eds *envoy_config_endpoint.ClusterLoadAssignment,
	listeners map[string]*envoy_config_listener.Listener,
) error {
	for _, cla := range eds.Endpoints {
		for _, lbe := range cla.LbEndpoints {
			endpoint := lbe.GetEndpoint()
			if endpoint != nil {
				err := validateAddress(namespace, name, endpoint.Address, listeners)
				if err != nil {
					return err
				}
			}
			for i := range endpoint.AdditionalAddresses {
				err := validateAddress(namespace, name, endpoint.AdditionalAddresses[i].Address, listeners)
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func qualifyTcpProxyResourceNames(namespace, name string, tcpProxy *envoy_config_tcp.TcpProxy) (updated bool) {
	switch c := tcpProxy.GetClusterSpecifier().(type) {
	case *envoy_config_tcp.TcpProxy_Cluster:
		if c != nil {
			c.Cluster, updated = qualifyClusterName(namespace, name, c.Cluster)
		}
	case *envoy_config_tcp.TcpProxy_WeightedClusters:
		if c != nil {
			for _, wc := range c.WeightedClusters.Clusters {
				var nameUpdated bool
				wc.Name, nameUpdated = qualifyClusterName(namespace, name, wc.Name)
				if nameUpdated {
					updated = true
				}
			}
		}
	}
	return updated
}

func qualifyRouteConfigurationResourceNames(namespace, name string, routeConfig *envoy_config_route.RouteConfiguration) (updated bool) {
	// Strictly not a reference, and may be an empty string
	routeConfig.Name, updated = api.ResourceQualifiedName(namespace, name, routeConfig.Name, api.ForceNamespace)

	for _, vhost := range routeConfig.VirtualHosts {
		var nameUpdated bool
		vhost.Name, nameUpdated = api.ResourceQualifiedName(namespace, name, vhost.Name, api.ForceNamespace)
		if nameUpdated {
			updated = true
		}
		for _, rt := range vhost.Routes {
			if action := rt.GetRoute(); action != nil {
				if clusterName := action.GetCluster(); clusterName != "" {
					action.GetClusterSpecifier().(*envoy_config_route.RouteAction_Cluster).Cluster, nameUpdated = qualifyClusterName(namespace, name, clusterName)
					if nameUpdated {
						updated = true
					}
				}
				for _, r := range action.GetRequestMirrorPolicies() {
					if clusterName := r.GetCluster(); clusterName != "" {
						r.Cluster, nameUpdated = qualifyClusterName(namespace, name, clusterName)
						if nameUpdated {
							updated = true
						}
					}
				}
				if weightedClusters := action.GetWeightedClusters(); weightedClusters != nil {
					for _, cluster := range weightedClusters.GetClusters() {
						cluster.Name, nameUpdated = qualifyClusterName(namespace, name, cluster.Name)
						if nameUpdated {
							updated = true
						}
					}
				}
			}
		}
	}
	return updated
}

// injectCiliumL7Filter injects the Cilium HTTP filter just before the HTTP Router filter
func injectCiliumL7Filter(accessLogPath string, hcmConfig *envoy_config_http.HttpConnectionManager) bool {
	foundCiliumL7Filter := false

	for j, httpFilter := range hcmConfig.HttpFilters {
		switch httpFilter.Name {
		case ciliumL7FilterName:
			foundCiliumL7Filter = true
		case envoyRouterFilterName:
			if !foundCiliumL7Filter {
				hcmConfig.HttpFilters = append(hcmConfig.HttpFilters[:j+1], hcmConfig.HttpFilters[j:]...)
				hcmConfig.HttpFilters[j] = envoy.GetCiliumHttpFilter(accessLogPath)
				return true
			}
		}
	}

	return false
}

func qualifyHttpFilters(cecNamespace string, cecName string, hcmConfig *envoy_config_http.HttpConnectionManager) (bool, error) {
	updated := false

	for _, httpFilter := range hcmConfig.HttpFilters {
		switch h := httpFilter.ConfigType.(type) {
		case *envoy_config_http.HttpFilter_TypedConfig:
			any, err := h.TypedConfig.UnmarshalNew()
			if err != nil {
				continue
			}

			switch httpFilterConfig := any.(type) {
			case *envoy_config_healthcheck.HealthCheck:
				clusters := make(map[string]*envoy_config_types.Percent, len(httpFilterConfig.ClusterMinHealthyPercentages))
				for c, p := range httpFilterConfig.ClusterMinHealthyPercentages {
					clusterName, nameUpdated := qualifyClusterName(cecNamespace, cecName, c)
					if _, exists := clusters[clusterName]; exists {
						// Do not let map iteration order select which threshold survives
						// when suffix removal or qualification merges two original keys.
						return false, fmt.Errorf("duplicate health-check Cluster name %q after normalization", clusterName)
					}
					updated = updated || nameUpdated
					clusters[clusterName] = p
				}

				if updated {
					httpFilterConfig.ClusterMinHealthyPercentages = clusters
					h.TypedConfig = toAny(httpFilterConfig)
				}
			case *extauthzv3.ExtAuthz:
				var nameUpdated bool
				switch svc := httpFilterConfig.Services.(type) {
				case *extauthzv3.ExtAuthz_GrpcService:
					if eg := svc.GrpcService.GetEnvoyGrpc(); eg != nil {
						eg.ClusterName, nameUpdated = qualifyClusterName(cecNamespace, cecName, eg.ClusterName)
						if nameUpdated {
							updated = true
							h.TypedConfig = toAny(httpFilterConfig)
						}
					}
				case *extauthzv3.ExtAuthz_HttpService:
					if uri := svc.HttpService.GetServerUri(); uri != nil {
						if cluster, ok := uri.HttpUpstreamType.(*envoy_config_core.HttpUri_Cluster); ok {
							cluster.Cluster, nameUpdated = qualifyClusterName(cecNamespace, cecName, cluster.Cluster)
							if nameUpdated {
								updated = true
								h.TypedConfig = toAny(httpFilterConfig)
							}
						}
					}
				}
			case *extprocv3.ExternalProcessor:
				if eg := httpFilterConfig.GetGrpcService().GetEnvoyGrpc(); eg != nil {
					var nameUpdated bool
					eg.ClusterName, nameUpdated = api.ResourceQualifiedName(cecNamespace, cecName, eg.ClusterName)
					if nameUpdated {
						updated = true
						h.TypedConfig = toAny(httpFilterConfig)
					}
				}
			}
		}
	}

	return updated, nil
}

// injectCiliumUpstreamL7Filter injects the Cilium HTTP filter just before the Upstream Codec filter
func injectCiliumUpstreamL7Filter(accessLogPath string, opts *envoy_config_upstream.HttpProtocolOptions, supportsALPN bool) (bool, error) {
	filters := opts.GetHttpFilters()
	if filters == nil {
		filters = make([]*envoy_config_http.HttpFilter, 0, 2)
	}

	foundCiliumL7Filter := false
	codecFilterIndex := -1
	for j, filter := range filters {
		// no filters allowed after upstream codec filter
		if codecFilterIndex >= 0 {
			return false, fmt.Errorf("filter after codec filter: %s", filter.String())
		}
		if len(filter.Name) == 0 {
			return false, fmt.Errorf("filter has no name: %s", filter.String())
		}
		tc := filter.GetTypedConfig()
		if tc == nil {
			return false, fmt.Errorf("filter has no type: %s", filter.String())
		}
		switch tc.GetTypeUrl() {
		case ciliumL7FilterTypeURL:
			foundCiliumL7Filter = true
		case upstreamCodecFilterTypeURL:
			codecFilterIndex = j
		}
	}
	changed := false
	if !foundCiliumL7Filter {
		j := codecFilterIndex
		if j >= 0 {
			filters = append(filters[:j+1], filters[j:]...)
			filters[j] = envoy.GetCiliumHttpFilter(accessLogPath)
		} else {
			filters = append(filters, envoy.GetCiliumHttpFilter(accessLogPath))
		}
		changed = true
	}

	// Add CodecFilter if missing
	if codecFilterIndex < 0 {
		filters = append(filters, envoy.GetUpstreamCodecFilter())
		changed = true
	}

	if changed {
		opts.HttpFilters = filters
	}

	// Add required HttpProtocolOptions fields
	if opts.GetUpstreamProtocolOptions() == nil {
		if supportsALPN {
			// Use auto config for upstream transports that support ALPN
			opts.UpstreamProtocolOptions = &envoy_config_upstream.HttpProtocolOptions_AutoConfig{
				AutoConfig: &envoy_config_upstream.HttpProtocolOptions_AutoHttpConfig{},
			}
		} else {
			// Use downstream protocol for upstream transports that do not support ALPN
			opts.UpstreamProtocolOptions = &envoy_config_upstream.HttpProtocolOptions_UseDownstreamProtocolConfig{
				UseDownstreamProtocolConfig: &envoy_config_upstream.HttpProtocolOptions_UseDownstreamHttpConfig{
					Http2ProtocolOptions: &envoy_config_core.Http2ProtocolOptions{},
				},
			}
		}
		changed = true
	}

	if err := opts.Validate(); err != nil {
		return false, fmt.Errorf("failed to validate HttpProtocolOptions after injecting Cilium upstream filters (%s): %w", opts.String(), err)
	}

	return changed, nil
}

func qualifySdsSecretConfig(sc *envoy_config_tls.SdsSecretConfig, cecNamespace string, cecName string, xdsMode envoyCfg.XDSMode) bool {
	updated := false

	if sc.SdsConfig == nil {
		sc.SdsConfig = envoy.CiliumConfigSource(xdsMode)
		updated = true
	}
	var nameUpdated bool
	sc.Name, nameUpdated = api.ResourceQualifiedName(cecNamespace, cecName, sc.Name)
	if nameUpdated {
		updated = true
	}

	return updated
}

func fillInTlsContextXDS(cecNamespace string, cecName string, tls *envoy_config_tls.CommonTlsContext, xdsMode envoyCfg.XDSMode) bool {
	updated := false

	if tls != nil {
		for _, sc := range tls.TlsCertificateSdsSecretConfigs {
			updated = qualifySdsSecretConfig(sc, cecNamespace, cecName, xdsMode) || updated
		}
		if sc := tls.GetValidationContextSdsSecretConfig(); sc != nil {
			updated = qualifySdsSecretConfig(sc, cecNamespace, cecName, xdsMode) || updated
		}
		if cvc := tls.GetCombinedValidationContext(); cvc != nil {
			if sc := cvc.GetValidationContextSdsSecretConfig(); sc != nil {
				updated = qualifySdsSecretConfig(sc, cecNamespace, cecName, xdsMode) || updated
			}
		}
	}

	return updated
}

func fillInTransportSocketXDS(cecNamespace string, cecName string, ts *envoy_config_core.TransportSocket, xdsMode envoyCfg.XDSMode) {
	if ts != nil {
		if tc := ts.GetTypedConfig(); tc != nil {
			any, err := tc.UnmarshalNew()
			if err != nil {
				return
			}
			var updated *anypb.Any
			switch tls := any.(type) {
			case *envoy_config_tls.DownstreamTlsContext:

				wasUpdated := fillInTlsContextXDS(cecNamespace, cecName, tls.CommonTlsContext, xdsMode)

				if tls.GetSessionTicketKeysSdsSecretConfig() != nil {
					wasUpdated = qualifySdsSecretConfig(tls.GetSessionTicketKeysSdsSecretConfig(), cecNamespace, cecName, xdsMode) || wasUpdated
				}

				if wasUpdated {
					updated = toAny(tls)
				}
			case *envoy_config_tls.UpstreamTlsContext:
				if fillInTlsContextXDS(cecNamespace, cecName, tls.CommonTlsContext, xdsMode) {
					updated = toAny(tls)
				}
			}
			if updated != nil {
				ts.ConfigType = &envoy_config_core.TransportSocket_TypedConfig{
					TypedConfig: updated,
				}
			}
		}
	}
}

func fillInCircuitBreakers(cluster *envoy_config_cluster.Cluster, defaultConcurrentRetries, defaultMaxConnections, defaultRequests, defaultPendingRequests uint32) {
	if cluster.CircuitBreakers == nil {
		cluster.CircuitBreakers = &envoy_config_cluster.CircuitBreakers{
			Thresholds: []*envoy_config_cluster.CircuitBreakers_Thresholds{{
				MaxRetries:         &wrapperspb.UInt32Value{Value: defaultConcurrentRetries},
				MaxConnections:     &wrapperspb.UInt32Value{Value: defaultMaxConnections},
				MaxRequests:        &wrapperspb.UInt32Value{Value: defaultRequests},
				MaxPendingRequests: &wrapperspb.UInt32Value{Value: defaultPendingRequests},
			}},
		}
	}
}

func toAny(message proto.Message) *anypb.Any {
	a, err := anypb.New(message)
	if err != nil {
		return nil
	}
	return a
}

// UseOriginalSourceAddress returns true if the given object metadata indicates that the owner needs the Envoy listener to assume the identity of Cilium Ingress.
// This can be an explicit annotation (or deprecated label) or the presence of an OwnerReference of Kind "Ingress" or "Gateway".
func UseOriginalSourceAddress(meta *metav1.ObjectMeta) bool {
	for _, owner := range meta.OwnerReferences {
		if owner.Kind == "Ingress" || owner.Kind == "Gateway" {
			return false
		}
	}

	if meta.GetAnnotations() != nil {
		if v, ok := meta.GetAnnotations()[annotation.CECUseOriginalSourceAddress]; ok {
			if boolValue, err := strconv.ParseBool(v); err == nil {
				return boolValue
			}
		}
	}

	// fallback to deprecated label
	if meta.GetLabels() != nil {
		if v, ok := meta.GetLabels()[k8s.UseOriginalSourceAddressLabel]; ok {
			if boolValue, err := strconv.ParseBool(v); err == nil {
				return boolValue
			}
		}
	}

	return true
}

// InjectCiliumEnvoyFilters returns true if the given object indicates that Cilium Envoy Network- and L7 filters
// should be added to all non-internal Listeners.
// This can be an explicit annotation or the implicit presence of a L7LB service via the Services property.
func InjectCiliumEnvoyFilters(meta *metav1.ObjectMeta, spec *cilium_v2.CiliumEnvoyConfigSpec) bool {
	if meta.GetAnnotations() != nil {
		if v, ok := meta.GetAnnotations()[annotation.CECInjectCiliumFilters]; ok {
			if boolValue, err := strconv.ParseBool(v); err == nil {
				return boolValue
			}
		}
	}

	return len(spec.Services) > 0
}

// isL7LB returns true if the given object indicates that CiliumEnvoyConfig handles L7 loadbalancing.
// This can be an explicit annotation or the implicit presence of a L7LB service via the Services property.
func isL7LB(meta *metav1.ObjectMeta, spec *cilium_v2.CiliumEnvoyConfigSpec) bool {
	if meta.GetAnnotations() != nil {
		if v, ok := meta.GetAnnotations()[annotation.CECIsL7LB]; ok {
			if boolValue, err := strconv.ParseBool(v); err == nil {
				return boolValue
			}
		}
	}

	return len(spec.Services) > 0
}

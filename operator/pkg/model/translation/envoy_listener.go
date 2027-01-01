// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"cmp"
	"fmt"
	"maps"
	goslices "slices"
	"strconv"
	"strings"
	"syscall"

	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_extensions_listener_proxy_protocol_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/proxy_protocol/v3"
	envoy_extensions_listener_tls_inspector_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	httpConnectionManagerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	envoy_extensions_filters_network_tcp_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	envoy_extensions_transport_sockets_tls_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/pkg/envoy"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	syncnames "github.com/cilium/cilium/pkg/secretsync/names"
	"github.com/cilium/cilium/pkg/slices"
)

const (
	defaultTCPKeepAlive                       = 1 // enabled
	defaultTCPKeepAliveIdleTimeInSeconds      = 10
	defaultTCPKeepAliveProbeIntervalInSeconds = 5
	defaultTCPKeepAliveMaxFailures            = 10
)

const (
	httpConnectionManagerType = "envoy.filters.network.http_connection_manager"
	tcpProxyType              = "envoy.filters.network.tcp_proxy"
	tlsInspectorType          = "envoy.filters.listener.tls_inspector"
	proxyProtocolType         = "envoy.filters.listener.proxy_protocol"
	tlsTransportSocketType    = "envoy.transport_sockets.tls"

	rawBufferTransportProtocol = "raw_buffer"
	tlsTransportProtocol       = "tls"

	listenerName = "listener"
)

func listenerNameForPort(port uint32) string {
	return fmt.Sprintf("%s-%d", listenerName, port)
}

type ListenerMutator func(*envoy_config_listener.Listener) *envoy_config_listener.Listener

func withProxyProtocol() ListenerMutator {
	return func(listener *envoy_config_listener.Listener) *envoy_config_listener.Listener {
		proxyListener := &envoy_config_listener.ListenerFilter{
			Name: proxyProtocolType,
			ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
				TypedConfig: toAny(&envoy_extensions_listener_proxy_protocol_v3.ProxyProtocol{}),
			},
		}
		listener.ListenerFilters = append([]*envoy_config_listener.ListenerFilter{proxyListener}, listener.ListenerFilters...)
		return listener
	}
}

func withAlpn() ListenerMutator {
	return func(listener *envoy_config_listener.Listener) *envoy_config_listener.Listener {
		for _, filterChain := range listener.FilterChains {
			transportSocket := filterChain.GetTransportSocket()
			if transportSocket == nil {
				continue
			}

			downstreamContext := &envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext{}
			err := proto.Unmarshal(transportSocket.ConfigType.(*envoy_config_core_v3.TransportSocket_TypedConfig).TypedConfig.Value, downstreamContext)
			if err != nil {
				continue
			}

			// Use `h2,http/1.1` to support both HTTP/2 and HTTP/1.1
			downstreamContext.CommonTlsContext.AlpnProtocols = []string{"h2,http/1.1"}

			transportSocket.ConfigType = &envoy_config_core_v3.TransportSocket_TypedConfig{
				TypedConfig: toAny(downstreamContext),
			}
		}
		return listener
	}
}

func withUseRemoteAddress(useRemoteAddress bool) ListenerMutator {
	return func(listener *envoy_config_listener.Listener) *envoy_config_listener.Listener {
		for _, filterChain := range listener.FilterChains {
			for _, filter := range filterChain.Filters {
				if filter.Name == httpConnectionManagerType {
					tc := filter.GetTypedConfig()
					switch tc.GetTypeUrl() {
					case envoy.HttpConnectionManagerTypeURL:
						hcm, err := tc.UnmarshalNew()
						if err != nil {
							continue
						}
						hcmConfig, ok := hcm.(*httpConnectionManagerv3.HttpConnectionManager)
						if !ok {
							continue
						}
						hcmConfig.UseRemoteAddress = wrapperspb.Bool(useRemoteAddress)
						filter.ConfigType = &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: toAny(hcmConfig),
						}
					}
				}
			}
		}
		return listener
	}
}

func withXffNumTrustedHops(xff uint32) ListenerMutator {
	return func(listener *envoy_config_listener.Listener) *envoy_config_listener.Listener {
		if xff == 0 {
			return listener
		}
		for _, filterChain := range listener.FilterChains {
			for _, filter := range filterChain.Filters {
				if filter.Name == httpConnectionManagerType {
					tc := filter.GetTypedConfig()
					switch tc.GetTypeUrl() {
					case envoy.HttpConnectionManagerTypeURL:
						hcm, err := tc.UnmarshalNew()
						if err != nil {
							continue
						}
						hcmConfig, ok := hcm.(*httpConnectionManagerv3.HttpConnectionManager)
						if !ok {
							continue
						}
						hcmConfig.XffNumTrustedHops = xff
						filter.ConfigType = &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: toAny(hcmConfig),
						}
					}
				}
			}
		}
		return listener
	}
}

func WithStreamIdleTimeout(streamIdleTimeoutSeconds int) ListenerMutator {
	return func(listener *envoy_config_listener.Listener) *envoy_config_listener.Listener {
		if streamIdleTimeoutSeconds == 0 {
			return listener
		}
		for _, filterChain := range listener.FilterChains {
			for _, filter := range filterChain.Filters {
				if filter.Name == httpConnectionManagerType {
					tc := filter.GetTypedConfig()
					switch tc.GetTypeUrl() {
					case envoy.HttpConnectionManagerTypeURL:
						hcm, err := tc.UnmarshalNew()
						if err != nil {
							continue
						}
						hcmConfig, ok := hcm.(*httpConnectionManagerv3.HttpConnectionManager)
						if !ok {
							continue
						}
						hcmConfig.StreamIdleTimeout = &durationpb.Duration{
							Seconds: int64(streamIdleTimeoutSeconds),
						}
						filter.ConfigType = &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: toAny(hcmConfig),
						}
					}
				}
			}
		}
		return listener
	}
}

func withServerHeaderTransformation(m *model.Model) ListenerMutator {
	return func(listener *envoy_config_listener.Listener) *envoy_config_listener.Listener {
		transformation := m.GetServerHeaderTransformation()
		// Skip if using Envoy's default (OVERWRITE, 0)
		if transformation == model.ServerHeaderTransformationOverwrite {
			return listener
		}
		for _, filterChain := range listener.FilterChains {
			for _, filter := range filterChain.Filters {
				if filter.Name != httpConnectionManagerType {
					continue
				}
				tc := filter.GetTypedConfig()
				if tc.GetTypeUrl() != envoy.HttpConnectionManagerTypeURL {
					continue
				}
				hcm, err := tc.UnmarshalNew()
				if err != nil {
					continue
				}
				hcmConfig, ok := hcm.(*httpConnectionManagerv3.HttpConnectionManager)
				if !ok {
					continue
				}
				var hcmTransform httpConnectionManagerv3.HttpConnectionManager_ServerHeaderTransformation
				switch transformation {
				case model.ServerHeaderTransformationAppendIfAbsent:
					hcmTransform = httpConnectionManagerv3.HttpConnectionManager_APPEND_IF_ABSENT
				case model.ServerHeaderTransformationPassThrough:
					hcmTransform = httpConnectionManagerv3.HttpConnectionManager_PASS_THROUGH
				default:
					continue
				}
				hcmConfig.ServerHeaderTransformation = hcmTransform
				filter.ConfigType = &envoy_config_listener.Filter_TypedConfig{TypedConfig: toAny(hcmConfig)}
			}
		}
		return listener
	}
}

func withHostNetworkPort(m *model.Model, ipv4Enabled bool, ipv6Enabled bool) ListenerMutator {
	return func(listener *envoy_config_listener.Listener) *envoy_config_listener.Listener {
		listener.Address, listener.AdditionalAddresses = getHostNetworkListenerAddresses(m.AllPorts(), ipv4Enabled, ipv6Enabled)
		return listener
	}
}

func withHostNetworkPortSubset(ports []uint32, ipv4Enabled bool, ipv6Enabled bool) ListenerMutator {
	return func(listener *envoy_config_listener.Listener) *envoy_config_listener.Listener {
		listener.Address, listener.AdditionalAddresses = getHostNetworkListenerAddresses(ports, ipv4Enabled, ipv6Enabled)
		return listener
	}
}

func withSocketOption(tcpKeepAlive, tcpKeepIdleInSeconds, tcpKeepAliveProbeIntervalInSeconds, tcpKeepAliveMaxFailures int64) ListenerMutator {
	return func(listener *envoy_config_listener.Listener) *envoy_config_listener.Listener {
		listener.SocketOptions = []*envoy_config_core_v3.SocketOption{
			{
				Description: "Enable TCP keep-alive (default to enabled)",
				Level:       syscall.SOL_SOCKET,
				Name:        syscall.SO_KEEPALIVE,
				Value: &envoy_config_core_v3.SocketOption_IntValue{
					IntValue: tcpKeepAlive,
				},
				State: envoy_config_core_v3.SocketOption_STATE_PREBIND,
			},
			{
				Description: "TCP keep-alive idle time (in seconds) (defaults to 10s)",
				Level:       syscall.IPPROTO_TCP,
				Name:        syscall.TCP_KEEPIDLE,
				Value: &envoy_config_core_v3.SocketOption_IntValue{
					IntValue: tcpKeepIdleInSeconds,
				},
				State: envoy_config_core_v3.SocketOption_STATE_PREBIND,
			},
			{
				Description: "TCP keep-alive probe intervals (in seconds) (defaults to 5s)",
				Level:       syscall.IPPROTO_TCP,
				Name:        syscall.TCP_KEEPINTVL,
				Value: &envoy_config_core_v3.SocketOption_IntValue{
					IntValue: tcpKeepAliveProbeIntervalInSeconds,
				},
				State: envoy_config_core_v3.SocketOption_STATE_PREBIND,
			},
			{
				Description: "TCP keep-alive probe max failures.",
				Level:       syscall.IPPROTO_TCP,
				Name:        syscall.TCP_KEEPCNT,
				Value: &envoy_config_core_v3.SocketOption_IntValue{
					IntValue: tcpKeepAliveMaxFailures,
				},
				State: envoy_config_core_v3.SocketOption_STATE_PREBIND,
			},
		}
		return listener
	}
}

// desiredEnvoyListener returns the desired Envoy listeners for the given model.
// Multiple plaintext HTTP ports require separate listeners and route configurations.
// HTTPS and TLS passthrough may also require splitting to preserve port boundaries.
func (i *cecTranslator) desiredEnvoyListener(
	m *model.Model, managers httpConnectionManagers,
) ([]ciliumv2.XDSResource, error) {
	if m.IsEmpty() {
		return nil, nil
	}

	for _, listener := range m.TLS {
		for _, route := range listener.Routes {
			if err := ValidateTLSNetworkFilters(route.NetworkFilters); err != nil {
				return nil, fmt.Errorf("TLS listener %q on port %d: %w", listener.Name, listener.Port, err)
			}
		}
	}
	if m.NeedsPerPortListeners() {
		return i.desiredEnvoyListenerPerPort(m, managers)
	}
	return i.desiredEnvoyListenerCombined(m, managers)
}

// desiredEnvoyListenerCombined returns a single Listener with all filter chains combined.
func (i *cecTranslator) desiredEnvoyListenerCombined(
	m *model.Model, managers httpConnectionManagers,
) ([]ciliumv2.XDSResource, error) {
	filterChains, err := i.filterChains(listenerName, m, managers)
	if err != nil {
		return nil, err
	}

	listener := &envoy_config_listener.Listener{
		Name:         listenerName,
		FilterChains: filterChains,
		ListenerFilters: []*envoy_config_listener.ListenerFilter{
			{
				Name: tlsInspectorType,
				ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
					TypedConfig: toAny(&envoy_extensions_listener_tls_inspector_v3.TlsInspector{}),
				},
			},
		},
	}

	for _, fn := range i.listenerMutators(m) {
		listener = fn(listener)
	}

	res, err := toXdsResource(listener, envoy.ListenerTypeURL)
	if err != nil {
		return nil, err
	}
	return []ciliumv2.XDSResource{res}, nil
}

// filterChains returns the filter chains for the given model.
func (i *cecTranslator) filterChains(
	name string, m *model.Model, managers httpConnectionManagers,
) ([]*envoy_config_listener.FilterChain, error) {
	var filterChains []*envoy_config_listener.FilterChain

	if m.IsHTTPListenerConfigured() {
		httpFilterChain, err := i.httpFilterChain(name, m, managers)
		if err != nil {
			return nil, err
		}
		filterChains = append(filterChains, httpFilterChain)
	}

	if m.IsHTTPSListenerConfigured() {
		httpsFC, err := i.httpsFilterChains(name, m, managers)
		if err != nil {
			return nil, err
		}
		filterChains = append(filterChains, httpsFC...)
	}

	if m.IsTLSListenerConfigured() {
		filterChains = append(filterChains, tlsFilterChains(m, i.Config.SecretsNamespace)...)
	}

	return filterChains, nil
}

type tlsFilterChainGroup struct {
	hosts      []string
	tlsOptions *model.TLSOptions
}

func addTLSFilterChainHost(groups []tlsFilterChainGroup, options *model.TLSOptions, hostname string) []tlsFilterChainGroup {
	tlsOptions := normalizeTLSOptions(options)
	for idx := range groups {
		if equalTLSOptions(groups[idx].tlsOptions, tlsOptions) {
			groups[idx].hosts = append(groups[idx].hosts, hostname)
			return groups
		}
	}

	return append(groups, tlsFilterChainGroup{
		hosts:      []string{hostname},
		tlsOptions: tlsOptions,
	})
}

func normalizeTLSOptions(options *model.TLSOptions) *model.TLSOptions {
	if options == nil || (options.MinVersion == "" &&
		options.MaxVersion == "" &&
		len(options.CipherSuites) == 0 &&
		len(options.ECDHCurves) == 0 &&
		len(options.SignatureAlgorithms) == 0) {
		return nil
	}
	optionsCopy := *options
	return &optionsCopy
}

func equalTLSOptions(a, b *model.TLSOptions) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.MinVersion == b.MinVersion &&
		a.MaxVersion == b.MaxVersion &&
		goslices.Equal(a.CipherSuites, b.CipherSuites) &&
		goslices.Equal(a.ECDHCurves, b.ECDHCurves) &&
		goslices.Equal(a.SignatureAlgorithms, b.SignatureAlgorithms)
}

func compareTLSOptions(a, b *model.TLSOptions) int {
	if a == nil {
		if b == nil {
			return 0
		}
		return -1
	}
	if b == nil {
		return 1
	}
	if c := cmp.Compare(a.MinVersion, b.MinVersion); c != 0 {
		return c
	}
	if c := cmp.Compare(a.MaxVersion, b.MaxVersion); c != 0 {
		return c
	}
	if c := goslices.Compare(a.CipherSuites, b.CipherSuites); c != 0 {
		return c
	}
	if c := goslices.Compare(a.ECDHCurves, b.ECDHCurves); c != 0 {
		return c
	}
	return goslices.Compare(a.SignatureAlgorithms, b.SignatureAlgorithms)
}

func sortTLSFilterChainGroups(groups []tlsFilterChainGroup) {
	goslices.SortStableFunc(groups, func(a, b tlsFilterChainGroup) int {
		return compareTLSOptions(a.tlsOptions, b.tlsOptions)
	})
}

// httpsFilterChains returns the HTTPS filter chains for the given model.
func (i *cecTranslator) httpsFilterChains(
	name string, m *model.Model, managers httpConnectionManagers,
) ([]*envoy_config_listener.FilterChain, error) {
	tlsData := m.TLSSecretsToHostnamesWithValidation()
	if len(tlsData) == 0 {
		return nil, nil
	}

	tlsListeners := m.TLSSecretsToListeners()
	var filterChains []*envoy_config_listener.FilterChain
	for _, data := range tlsData {
		var groups []tlsFilterChainGroup
		for _, ref := range tlsListeners[data.TLSSecret] {
			if !goslices.Contains(data.Hostnames, ref.Hostname) {
				continue
			}

			groups = addTLSFilterChainHost(groups, ref.TLSOptions, ref.Hostname)
		}

		sortTLSFilterChainGroups(groups)
		for _, group := range groups {
			secureHCMName := fmt.Sprintf("%s-%s", name, secureHost)
			secureHCM, err := managers.config(secureHCMName, secureHost)
			if err != nil {
				return nil, err
			}
			filterChains = append(filterChains, &envoy_config_listener.FilterChain{
				FilterChainMatch: toFilterChainMatch(slices.SortedUnique(group.hosts)),
				Filters: []*envoy_config_listener.Filter{
					{
						Name: httpConnectionManagerType,
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: secureHCM,
						},
					},
				},
				TransportSocket: toTransportSocket(i.Config.SecretsNamespace, []model.TLSSecret{data.TLSSecret}, data.FrontendTLSValidation, group.tlsOptions),
			})
		}
	}

	return filterChains, nil
}

// desiredEnvoyListenerPerPort preserves port boundaries when a combined
// listener cannot safely share configuration. It returns one Listener per
// distinct secure port, combining HTTPS and TLS filter chains when they share
// a port.
func (i *cecTranslator) desiredEnvoyListenerPerPort(
	m *model.Model, managers httpConnectionManagers,
) ([]ciliumv2.XDSResource, error) {
	if m.NeedsPerPortHTTPListeners() {
		return i.desiredEnvoyListenerHTTPPerPort(m, managers)
	}
	var allResources []ciliumv2.XDSResource

	// Secure ports are handled by their own per-port listeners.
	tlsPorts := map[uint32]bool{}
	for _, p := range m.TLSPorts() {
		tlsPorts[p] = true
	}

	hasInsecure := false
	for _, l := range m.HTTP {
		if len(l.TLS) == 0 && !tlsPorts[l.Port] {
			hasInsecure = true
			break
		}
	}

	if hasInsecure {
		var filterChains []*envoy_config_listener.FilterChain
		httpFC, err := i.httpFilterChain(listenerName, m, managers)
		if err != nil {
			return nil, err
		}
		filterChains = append(filterChains, httpFC)

		insecureListener := &envoy_config_listener.Listener{
			Name:         listenerName,
			FilterChains: filterChains,
			ListenerFilters: []*envoy_config_listener.ListenerFilter{
				{
					Name: tlsInspectorType,
					ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
						TypedConfig: toAny(&envoy_extensions_listener_tls_inspector_v3.TlsInspector{}),
					},
				},
			},
		}
		var basePorts []uint32
		for _, hl := range m.HTTP {
			if len(hl.TLS) == 0 && !tlsPorts[hl.Port] {
				basePorts = append(basePorts, hl.Port)
			}
		}
		goslices.Sort(basePorts)
		basePorts = goslices.Compact(basePorts)
		for _, fn := range i.listenerMutatorsForPorts(m, basePorts) {
			insecureListener = fn(insecureListener)
		}
		res, err := toXdsResource(insecureListener, envoy.ListenerTypeURL)
		if err != nil {
			return nil, err
		}
		allResources = append(allResources, res)
	}

	securePorts := append(m.HTTPSPortsSorted(), m.TLSPorts()...)
	goslices.Sort(securePorts)
	securePorts = goslices.Compact(securePorts)
	for _, port := range securePorts {
		lName := listenerNameForPort(port)

		httpsFC, err := i.httpsFilterChainsForPort(lName, port, m, managers)
		if err != nil {
			return nil, err
		}
		filterChains := append(httpsFC, tlsFilterChainsForPort(port, m, i.Config.SecretsNamespace)...)
		if len(filterChains) == 0 {
			continue
		}

		secureListener := &envoy_config_listener.Listener{
			Name:         lName,
			FilterChains: filterChains,
			ListenerFilters: []*envoy_config_listener.ListenerFilter{
				{
					Name: tlsInspectorType,
					ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
						TypedConfig: toAny(&envoy_extensions_listener_tls_inspector_v3.TlsInspector{}),
					},
				},
			},
		}
		for _, fn := range i.listenerMutatorsForPorts(m, []uint32{port}) {
			secureListener = fn(secureListener)
		}
		res, err := toXdsResource(secureListener, envoy.ListenerTypeURL)
		if err != nil {
			return nil, err
		}
		allResources = append(allResources, res)
	}

	return allResources, nil
}

// Multiple plaintext HTTP ports need separate route configurations. Keep all
// protocols sharing a port on one socket so HTTP, HTTPS and TLS passthrough can
// still coexist without duplicate binds.
func (i *cecTranslator) desiredEnvoyListenerHTTPPerPort(
	m *model.Model, managers httpConnectionManagers,
) ([]ciliumv2.XDSResource, error) {
	var resources []ciliumv2.XDSResource
	for _, port := range slices.SortedUnique(append(m.HTTPPorts(), m.TLSPorts()...)) {
		name := listenerNameForPort(port)
		var chains []*envoy_config_listener.FilterChain
		for _, l := range m.HTTP {
			if l.Port != port || len(l.TLS) > 0 {
				continue
			}
			fc, err := i.httpFilterChain(name, m, managers)
			if err != nil {
				return nil, err
			}
			chains = append(chains, fc)
			break
		}
		https, err := i.httpsFilterChainsForPort(name, port, m, managers)
		if err != nil {
			return nil, err
		}
		chains = append(chains, https...)
		chains = append(chains, tlsFilterChainsForPort(port, m, i.Config.SecretsNamespace)...)
		listener := &envoy_config_listener.Listener{
			Name:         name,
			FilterChains: chains,
			ListenerFilters: []*envoy_config_listener.ListenerFilter{
				{
					Name: tlsInspectorType,
					ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
						TypedConfig: toAny(&envoy_extensions_listener_tls_inspector_v3.TlsInspector{}),
					},
				},
			},
		}
		for _, mutate := range i.listenerMutatorsForPorts(m, []uint32{port}) {
			listener = mutate(listener)
		}
		resource, err := toXdsResource(listener, envoy.ListenerTypeURL)
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}
	return resources, nil
}

// listenerMutators returns a list of listener mutators to apply to the listener.
func (i *cecTranslator) listenerMutators(m *model.Model) []ListenerMutator {
	return i.listenerMutatorsForPorts(m, m.AllPorts())
}

// listenerMutatorsForPorts returns listener mutators for the given port subset.
func (i *cecTranslator) listenerMutatorsForPorts(m *model.Model, ports []uint32) []ListenerMutator {
	res := []ListenerMutator{
		withSocketOption(
			defaultTCPKeepAlive,
			defaultTCPKeepAliveIdleTimeInSeconds,
			defaultTCPKeepAliveProbeIntervalInSeconds,
			defaultTCPKeepAliveMaxFailures),
	}
	if i.Config.ListenerConfig.UseProxyProtocol && !m.IsGamma() {
		res = append(res, withProxyProtocol())
	}

	if i.Config.ListenerConfig.UseAlpn {
		res = append(res, withAlpn())
	}

	if i.Config.HostNetworkConfig.Enabled {
		res = append(res, withHostNetworkPortSubset(ports, i.Config.IPConfig.IPv4Enabled, i.Config.IPConfig.IPv6Enabled))
	}

	if i.Config.ListenerConfig.StreamIdleTimeoutSeconds > 0 {
		res = append(res, WithStreamIdleTimeout(i.Config.ListenerConfig.StreamIdleTimeoutSeconds))
	}

	res = append(res, withUseRemoteAddress(i.Config.OriginalIPDetectionConfig.UseRemoteAddress))

	if i.Config.OriginalIPDetectionConfig.XFFNumTrustedHops > 0 {
		res = append(res, withXffNumTrustedHops(i.Config.OriginalIPDetectionConfig.XFFNumTrustedHops))
	}

	res = append(res, withServerHeaderTransformation(m))
	return res
}

func (i *cecTranslator) httpFilterChain(
	name string, m *model.Model, managers httpConnectionManagers,
) (*envoy_config_listener.FilterChain, error) {
	insecureHttpConnectionManagerName := fmt.Sprintf("%s-insecure", name)
	portKey := insecureHost
	if m.NeedsPerPortHTTPListeners() {
		portKey = strings.TrimPrefix(insecureHttpConnectionManagerName, "listener-")
	}
	insecureHttpConnectionManager, err := managers.config(insecureHttpConnectionManagerName, portKey)
	if err != nil {
		return nil, err
	}

	return &envoy_config_listener.FilterChain{
		FilterChainMatch: &envoy_config_listener.FilterChainMatch{TransportProtocol: rawBufferTransportProtocol},
		Filters: []*envoy_config_listener.Filter{
			{
				Name: httpConnectionManagerType,
				ConfigType: &envoy_config_listener.Filter_TypedConfig{
					TypedConfig: insecureHttpConnectionManager,
				},
			},
		},
	}, nil
}

// httpsFilterChainsForPort returns the HTTPS filter chains for the given port.
func (i *cecTranslator) httpsFilterChainsForPort(
	name string, port uint32, m *model.Model, managers httpConnectionManagers,
) ([]*envoy_config_listener.FilterChain, error) {
	tlsData := m.TLSSecretsToListenerDataForPort(port)
	if len(tlsData) == 0 {
		return nil, nil
	}

	tlsListeners := m.TLSSecretsToListeners()
	var filterChains []*envoy_config_listener.FilterChain
	for _, data := range tlsData {
		var groups []tlsFilterChainGroup
		for _, ref := range tlsListeners[data.TLSSecret] {
			if ref.Port != port || !goslices.Contains(data.Hostnames, ref.Hostname) {
				continue
			}

			groups = addTLSFilterChainHost(groups, ref.TLSOptions, ref.Hostname)
		}

		sortTLSFilterChainGroups(groups)
		for _, group := range groups {
			hcm, err := managers.config(name, strconv.FormatUint(uint64(port), 10))
			if err != nil {
				return nil, err
			}
			filterChains = append(filterChains, &envoy_config_listener.FilterChain{
				FilterChainMatch: toFilterChainMatch(slices.SortedUnique(group.hosts)),
				Filters: []*envoy_config_listener.Filter{
					{
						Name: httpConnectionManagerType,
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: hcm,
						},
					},
				},
				TransportSocket: toTransportSocket(i.Config.SecretsNamespace, []model.TLSSecret{data.TLSSecret}, data.FrontendTLSValidation, group.tlsOptions),
			})
		}
	}

	return filterChains, nil
}

func getHostNetworkListenerAddresses(ports []uint32, ipv4Enabled, ipv6Enabled bool) (*envoy_config_core_v3.Address, []*envoy_config_listener.AdditionalAddress) {
	if len(ports) == 0 || (!ipv4Enabled && !ipv6Enabled) {
		return nil, nil
	}

	bindAddresses := []string{}
	if ipv4Enabled {
		bindAddresses = append(bindAddresses, "0.0.0.0")
	}
	if ipv6Enabled {
		bindAddresses = append(bindAddresses, "::")
	}

	addresses := []*envoy_config_core_v3.Address_SocketAddress{}

	for _, p := range ports {
		for _, a := range bindAddresses {
			addresses = append(addresses, &envoy_config_core_v3.Address_SocketAddress{
				SocketAddress: &envoy_config_core_v3.SocketAddress{
					Protocol:      envoy_config_core_v3.SocketAddress_TCP,
					Address:       a,
					PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{PortValue: p},
				},
			})
		}
	}

	var additionalAddress []*envoy_config_listener.AdditionalAddress

	if len(addresses) > 1 {
		for _, a := range addresses[1:] {
			additionalAddress = append(additionalAddress, &envoy_config_listener.AdditionalAddress{
				Address: &envoy_config_core_v3.Address{
					Address: a,
				},
			})
		}
	}

	return &envoy_config_core_v3.Address{
		Address: addresses[0],
	}, additionalAddress
}

// tlsFilterChains returns SNI-matched TLS filter chains for all listener ports.
func tlsFilterChains(m *model.Model, secretsNamespace string) []*envoy_config_listener.FilterChain {
	return tlsFilterChainsForPort(0, m, secretsNamespace)
}

// tlsFilterChainsForPort returns SNI-matched TLS filter chains for routes on
// the given listener port. Port zero includes all listeners.
func tlsFilterChainsForPort(port uint32, m *model.Model, secretsNamespace string) []*envoy_config_listener.FilterChain {
	var filterChains []*envoy_config_listener.FilterChain
	rejectedHostnames := map[string]struct{}{}
	rejectCatchAll := false

	for _, listener := range stableTLSListeners(m.TLS) {
		if port != 0 && listener.Port != port {
			continue
		}
		for _, route := range stableTLSRoutes(listener.Routes) {
			match := toFilterChainMatch(route.Hostnames)
			backends := stableTLSBackends(route.Backends)
			if len(backends) == 0 {
				rejectCatchAll = rejectCatchAll || len(match.ServerNames) == 0
				for _, hostname := range match.ServerNames {
					rejectedHostnames[hostname] = struct{}{}
				}
				continue
			}

			tcpProxy := tcpProxyForTLSRoute(listener.Mode, route, backends)
			tcpProxy.AccessLog = getTCPAccessLogs(m)
			filters := make([]*envoy_config_listener.Filter, 0, len(route.NetworkFilters)+1)
			for _, filter := range route.NetworkFilters {
				filters = append(filters, &envoy_config_listener.Filter{
					Name:       filter.Name,
					ConfigType: &envoy_config_listener.Filter_TypedConfig{TypedConfig: filter.Config},
				})
			}
			filters = append(filters, &envoy_config_listener.Filter{
				Name:       tcpProxyType,
				ConfigType: &envoy_config_listener.Filter_TypedConfig{TypedConfig: toAny(tcpProxy)},
			})
			filterChain := &envoy_config_listener.FilterChain{
				FilterChainMatch: match,
				Filters:          filters,
			}
			if listener.Mode == model.TLSModeTerminate {
				filterChain.TransportSocket = toTransportSocket(secretsNamespace, listener.TLS, nil, normalizeTLSOptions(listener.TLSOptions))
			}
			filterChains = append(filterChains, filterChain)
		}
	}
	if !rejectCatchAll && len(rejectedHostnames) == 0 {
		return filterChains
	}

	// Keep a single chain for each SNI match. A matching chain with no
	// network filters closes the connection without contacting a backend.
	for _, chain := range filterChains {
		names := chain.FilterChainMatch.ServerNames
		if len(names) == 0 {
			rejectCatchAll = false
		}
		for _, name := range names {
			delete(rejectedHostnames, name)
		}
	}
	if rejectCatchAll {
		filterChains = append(filterChains, &envoy_config_listener.FilterChain{
			FilterChainMatch: toFilterChainMatch(nil),
		})
	}
	if len(rejectedHostnames) > 0 {
		filterChains = append(filterChains, &envoy_config_listener.FilterChain{
			FilterChainMatch: toFilterChainMatch(goslices.Collect(maps.Keys(rejectedHostnames))),
		})
	}
	return filterChains
}

func stableTLSListeners(listeners []model.TLSListener) []model.TLSListener {
	if len(listeners) < 2 {
		return listeners
	}

	stable := append([]model.TLSListener(nil), listeners...)
	goslices.SortFunc(stable, func(a, b model.TLSListener) int {
		return cmp.Or(
			cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Address, b.Address),
			cmp.Compare(a.Hostname, b.Hostname),
			cmp.Compare(a.Name, b.Name),
		)
	})

	return stable
}

func stableTLSRoutes(routes []model.TLSRoute) []model.TLSRoute {
	if len(routes) < 2 {
		return routes
	}

	stable := append([]model.TLSRoute(nil), routes...)
	goslices.SortFunc(stable, func(a, b model.TLSRoute) int {
		return cmp.Or(
			cmp.Compare(tlsHostnamesKey(a.Hostnames), tlsHostnamesKey(b.Hostnames)),
			cmp.Compare(tlsBackendsKey(a.Backends), tlsBackendsKey(b.Backends)),
			cmp.Compare(a.Name, b.Name),
		)
	})

	return stable
}

func stableTLSBackends(backends []model.Backend) []model.Backend {
	if len(backends) < 2 {
		return backends
	}

	stable := append([]model.Backend(nil), backends...)
	goslices.SortFunc(stable, func(a, b model.Backend) int {
		return cmp.Or(
			cmp.Compare(a.Namespace, b.Namespace),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(tlsBackendPort(a), tlsBackendPort(b)),
			cmp.Compare(tlsBackendWeight(a), tlsBackendWeight(b)),
		)
	})

	return stable
}

func tcpProxyForTLSRoute(mode model.TLSMode, route model.TLSRoute, backends []model.Backend) *envoy_extensions_filters_network_tcp_v3.TcpProxy {
	tcpProxy := &envoy_extensions_filters_network_tcp_v3.TcpProxy{
		StatPrefix: tlsFilterChainStatPrefix(mode, route),
	}

	if len(backends) == 1 {
		tcpProxy.ClusterSpecifier = &envoy_extensions_filters_network_tcp_v3.TcpProxy_Cluster{
			Cluster: tlsClusterName(mode, backends[0]),
		}
		return tcpProxy
	}

	weightedClusters := make([]*envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight, 0, len(backends))
	for _, backend := range backends {
		weightedClusters = append(weightedClusters, &envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight{
			Name:   tlsClusterName(mode, backend),
			Weight: tlsBackendWeight(backend),
		})
	}

	tcpProxy.ClusterSpecifier = &envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedClusters{
		WeightedClusters: &envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster{
			Clusters: weightedClusters,
		},
	}

	return tcpProxy
}

func tlsClusterName(mode model.TLSMode, backend model.Backend) string {
	name := getTLSRouteClusterName(backend.Namespace, backend.Name, backend.Port.GetPort())
	if mode == model.TLSModeTerminate && backend.TLS != nil {
		// A passthrough route may use the same backend without origination.
		return name + ":tls"
	}
	return name
}

func tlsFilterChainStatPrefix(mode model.TLSMode, route model.TLSRoute) string {
	prefix := "tls-passthrough:"
	if mode == model.TLSModeTerminate {
		prefix = "tls-terminate:"
	}
	return prefix + tlsHostnamesKey(route.Hostnames)
}

func tlsHostnamesKey(hostnames []string) string {
	if len(hostnames) == 0 {
		return "*"
	}

	stable := append([]string(nil), hostnames...)
	goslices.Sort(stable)
	return strings.Join(stable, ",")
}

func tlsBackendsKey(backends []model.Backend) string {
	stable := stableTLSBackends(backends)
	keys := make([]string, 0, len(stable))
	for _, backend := range stable {
		keys = append(keys, fmt.Sprintf("%s/%s:%s:%d", backend.Namespace, backend.Name, tlsBackendPort(backend), tlsBackendWeight(backend)))
	}
	return strings.Join(keys, ",")
}

func tlsBackendPort(backend model.Backend) string {
	if backend.Port == nil {
		return ""
	}
	return backend.Port.GetPort()
}

func tlsBackendWeight(backend model.Backend) uint32 {
	if backend.Weight == nil {
		return 1
	}
	// Gateway API validates non-negative weights, but clamp defensively for
	// internal model callers.
	if *backend.Weight < 0 {
		return 0
	}
	return uint32(*backend.Weight)
}

func toTransportSocket(ciliumSecretNamespace string, tls []model.TLSSecret, frontendValidation *model.FrontendTLSValidation, tlsOptions *model.TLSOptions) *envoy_config_core_v3.TransportSocket {
	var tlsSdsConfig []*envoy_extensions_transport_sockets_tls_v3.SdsSecretConfig
	tlsMap := map[string]struct{}{}
	for _, t := range tls {
		tlsMap[syncnames.SyncedSDSSecretName(ciliumSecretNamespace, types.NamespacedName{Namespace: t.Namespace, Name: t.Name})] = struct{}{}
	}

	for _, k := range goslices.Sorted(maps.Keys(tlsMap)) {
		tlsSdsConfig = append(tlsSdsConfig, &envoy_extensions_transport_sockets_tls_v3.SdsSecretConfig{
			Name: k,
		})
	}

	commonTLSContext := &envoy_extensions_transport_sockets_tls_v3.CommonTlsContext{
		TlsCertificateSdsSecretConfigs: tlsSdsConfig,
	}
	if tlsOptions != nil {
		tlsParams := &envoy_extensions_transport_sockets_tls_v3.TlsParameters{}
		if v := tlsOptions.MinVersion; v != "" {
			tlsParams.TlsMinimumProtocolVersion = toEnvoyTLSVersion(v)
		}
		if v := tlsOptions.MaxVersion; v != "" {
			tlsParams.TlsMaximumProtocolVersion = toEnvoyTLSVersion(v)
		}
		if v := tlsOptions.CipherSuites; len(v) != 0 {
			tlsParams.CipherSuites = v
		}
		if v := tlsOptions.ECDHCurves; len(v) != 0 {
			tlsParams.EcdhCurves = v
		}
		if v := tlsOptions.SignatureAlgorithms; len(v) != 0 {
			tlsParams.SignatureAlgorithms = v
		}
		commonTLSContext.TlsParams = tlsParams
	}

	downStreamContext := envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext{
		CommonTlsContext: commonTLSContext,
	}

	// Configure client validation (mTLS) if frontend validation is specified
	if frontendValidation != nil && len(frontendValidation.CACertRefs) > 0 {
		caCertRef := frontendValidation.CACertRefs[0]
		downStreamContext.RequireClientCertificate = &wrapperspb.BoolValue{
			Value: frontendValidation.RequireClientCertificate,
		}
		validationContextSDS := &envoy_extensions_transport_sockets_tls_v3.SdsSecretConfig{
			Name: syncnames.SyncedConfigMapSDSSecretName(
				ciliumSecretNamespace,
				types.NamespacedName{Namespace: caCertRef.Namespace, Name: caCertRef.Name},
			),
		}
		if frontendValidation.RequireClientCertificate {
			downStreamContext.CommonTlsContext.ValidationContextType = &envoy_extensions_transport_sockets_tls_v3.CommonTlsContext_ValidationContextSdsSecretConfig{
				ValidationContextSdsSecretConfig: validationContextSDS,
			}
		} else {
			// AllowInsecureFallback permits both absent and untrusted client
			// certificates. Keep the CA bundle available through SDS while
			// overriding verification behavior for this filter chain only.
			downStreamContext.CommonTlsContext.ValidationContextType = &envoy_extensions_transport_sockets_tls_v3.CommonTlsContext_CombinedValidationContext{
				CombinedValidationContext: &envoy_extensions_transport_sockets_tls_v3.CommonTlsContext_CombinedCertificateValidationContext{
					DefaultValidationContext: &envoy_extensions_transport_sockets_tls_v3.CertificateValidationContext{
						TrustChainVerification: envoy_extensions_transport_sockets_tls_v3.CertificateValidationContext_ACCEPT_UNTRUSTED,
					},
					ValidationContextSdsSecretConfig: validationContextSDS,
				},
			}
		}
	}

	downstreamBytes, _ := proto.Marshal(&downStreamContext)

	return &envoy_config_core_v3.TransportSocket{
		Name: tlsTransportSocketType,
		ConfigType: &envoy_config_core_v3.TransportSocket_TypedConfig{
			TypedConfig: &anypb.Any{
				TypeUrl: envoy.DownstreamTlsContextURL,
				Value:   downstreamBytes,
			},
		},
	}
}

func toEnvoyTLSVersion(version string) envoy_extensions_transport_sockets_tls_v3.TlsParameters_TlsProtocol {
	switch version {
	case "1.2":
		return envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_2
	case "1.3":
		return envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_3
	default:
		return envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLS_AUTO
	}
}

func toFilterChainMatch(hostNames []string) *envoy_config_listener.FilterChainMatch {
	res := &envoy_config_listener.FilterChainMatch{
		TransportProtocol: tlsTransportProtocol,
	}
	// ServerNames must be sorted and unique, and Envoy does not support "*" as a server name.
	serverNames := slices.SortedUnique(hostNames)
	if goslices.Contains(serverNames, "*") {
		return res
	}
	res.ServerNames = serverNames
	return res
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission

package translation

import (
	"cmp"
	"fmt"
	"maps"
	goslices "slices"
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

func applyTLSConfig(listener *envoy_config_listener.Listener, useAlpn bool, secret *model.TLSSecret) error {
	for _, filterChain := range listener.FilterChains {
		transportSocket := filterChain.GetTransportSocket()
		if transportSocket == nil || transportSocket.Name != tlsTransportSocketType {
			continue
		}

		downstreamContext := &envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext{}
		if err := transportSocket.GetTypedConfig().UnmarshalTo(downstreamContext); err != nil {
			return fmt.Errorf("decode listener %q TLS context: %w", listener.Name, err)
		}
		if useAlpn {
			downstreamContext.CommonTlsContext.AlpnProtocols = []string{"h2,http/1.1"}
		}
		if secret != nil {
			downstreamContext.SessionTicketKeysType = &envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext_SessionTicketKeysSdsSecretConfig{
				SessionTicketKeysSdsSecretConfig: &envoy_extensions_transport_sockets_tls_v3.SdsSecretConfig{
					Name: syncnames.SourceSDSSecretName(types.NamespacedName{
						Namespace: secret.Namespace,
						Name:      secret.Name,
					}),
				},
			}
		}
		transportSocket.ConfigType = &envoy_config_core_v3.TransportSocket_TypedConfig{
			TypedConfig: toAny(downstreamContext),
		}
	}
	return nil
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
func (i *cecTranslator) desiredEnvoyListener(m *model.Model) ([]ciliumv2.XDSResource, error) {
	if m.IsEmpty() {
		return nil, nil
	}

	if m.NeedsPerPortListeners() {
		return i.desiredEnvoyListenerPerPort(m)
	}
	return i.desiredEnvoyListenerCombined(m)
}

// desiredEnvoyListenerCombined returns a single Listener with all filter chains combined.
func (i *cecTranslator) desiredEnvoyListenerCombined(m *model.Model) ([]ciliumv2.XDSResource, error) {
	filterChains, err := i.filterChains(listenerName, m)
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

	listener, err = i.applyListenerMutators(listener, m, m.AllPorts())
	if err != nil {
		return nil, err
	}

	res, err := toXdsResource(listener, envoy.ListenerTypeURL)
	if err != nil {
		return nil, err
	}
	return []ciliumv2.XDSResource{res}, nil
}

// filterChains returns the filter chains for the given model.
func (i *cecTranslator) filterChains(name string, m *model.Model) ([]*envoy_config_listener.FilterChain, error) {
	var filterChains []*envoy_config_listener.FilterChain

	if m.IsHTTPListenerConfigured() {
		httpFilterChain, err := i.httpFilterChain(name, m)
		if err != nil {
			return nil, err
		}
		filterChains = append(filterChains, httpFilterChain)
	}

	if m.IsHTTPSListenerConfigured() {
		httpsFC, err := i.httpsFilterChains(name, m)
		if err != nil {
			return nil, err
		}
		filterChains = append(filterChains, httpsFC...)
	}

	if m.IsTLSPassthroughListenerConfigured() {
		filterChains = append(filterChains, tlsPassthroughFilterChains(m)...)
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
func (i *cecTranslator) httpsFilterChains(name string, m *model.Model) ([]*envoy_config_listener.FilterChain, error) {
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
			secureHCM, err := i.desiredHTTPConnectionManager(secureHCMName, secureHCMName, m)
			if err != nil {
				return nil, err
			}
			filterChains = append(filterChains, &envoy_config_listener.FilterChain{
				FilterChainMatch: toFilterChainMatch(slices.SortedUnique(group.hosts)),
				Filters: []*envoy_config_listener.Filter{
					{
						Name: httpConnectionManagerType,
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: secureHCM.Any,
						},
					},
				},
				TransportSocket: toTransportSocket(i.Config.SecretsNamespace, []model.TLSSecret{data.TLSSecret}, data.FrontendTLSValidation, group.tlsOptions),
			})
		}
	}

	return filterChains, nil
}

// desiredEnvoyListenerPerPort preserves port boundaries for HTTP, HTTPS and
// TLS passthrough when a combined listener cannot safely share configuration.
func (i *cecTranslator) desiredEnvoyListenerPerPort(m *model.Model) ([]ciliumv2.XDSResource, error) {
	if m.NeedsPerPortHTTPListeners() {
		return i.desiredEnvoyListenerHTTPPerPort(m)
	}
	var allResources []ciliumv2.XDSResource

	needsPerPortTLS := m.NeedsPerPortTLSPassthroughListeners()

	// All TLS passthrough ports are excluded from the base insecure listener
	// port list, since they are handled by their own section (either per-port
	// listeners or a combined TLS passthrough block on the base listener).
	tlsPassthroughPorts := map[uint32]bool{}
	for _, p := range m.TLSPassthroughPorts() {
		tlsPassthroughPorts[p] = true
	}

	hasInsecure := false
	for _, l := range m.HTTP {
		if len(l.TLS) == 0 && !tlsPassthroughPorts[l.Port] {
			hasInsecure = true
			break
		}
	}

	hasTLSPassthroughForBase := !needsPerPortTLS && m.IsTLSPassthroughListenerConfigured()

	if hasInsecure || hasTLSPassthroughForBase {
		var filterChains []*envoy_config_listener.FilterChain

		if hasInsecure {
			httpFC, err := i.httpFilterChain(listenerName, m)
			if err != nil {
				return nil, err
			}
			filterChains = append(filterChains, httpFC)
		}

		if hasTLSPassthroughForBase {
			filterChains = append(filterChains, tlsPassthroughFilterChains(m)...)
		}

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
			if len(hl.TLS) == 0 && !tlsPassthroughPorts[hl.Port] {
				basePorts = append(basePorts, hl.Port)
			}
		}
		if hasTLSPassthroughForBase {
			basePorts = append(basePorts, m.TLSPassthroughPorts()...)
		}
		goslices.Sort(basePorts)
		basePorts = goslices.Compact(basePorts)
		insecureListener, err := i.applyListenerMutators(insecureListener, m, basePorts)
		if err != nil {
			return nil, err
		}
		res, err := toXdsResource(insecureListener, envoy.ListenerTypeURL)
		if err != nil {
			return nil, err
		}
		allResources = append(allResources, res)
	}

	// one Listener per HTTPS port
	for _, port := range m.HTTPSPortsSorted() {
		lName := listenerNameForPort(port)

		httpsFC, err := i.httpsFilterChainsForPort(lName, port, m)
		if err != nil {
			return nil, err
		}
		if len(httpsFC) == 0 {
			continue
		}

		httpsListener := &envoy_config_listener.Listener{
			Name:         lName,
			FilterChains: httpsFC,
			ListenerFilters: []*envoy_config_listener.ListenerFilter{
				{
					Name: tlsInspectorType,
					ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
						TypedConfig: toAny(&envoy_extensions_listener_tls_inspector_v3.TlsInspector{}),
					},
				},
			},
		}
		httpsListener, err = i.applyListenerMutators(httpsListener, m, []uint32{port})
		if err != nil {
			return nil, err
		}
		res, err := toXdsResource(httpsListener, envoy.ListenerTypeURL)
		if err != nil {
			return nil, err
		}
		allResources = append(allResources, res)
	}

	// One Listener per TLS passthrough port.
	if needsPerPortTLS {
		for _, port := range m.TLSPassthroughPorts() {
			lName := listenerNameForPort(port)

			tlsFC := tlsPassthroughFilterChainsForPort(port, m)
			if len(tlsFC) == 0 {
				continue
			}

			tlsListener := &envoy_config_listener.Listener{
				Name:         lName,
				FilterChains: tlsFC,
				ListenerFilters: []*envoy_config_listener.ListenerFilter{
					{
						Name: tlsInspectorType,
						ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
							TypedConfig: toAny(&envoy_extensions_listener_tls_inspector_v3.TlsInspector{}),
						},
					},
				},
			}
			tlsListener, err := i.applyListenerMutators(tlsListener, m, []uint32{port})
			if err != nil {
				return nil, err
			}
			res, err := toXdsResource(tlsListener, envoy.ListenerTypeURL)
			if err != nil {
				return nil, err
			}
			allResources = append(allResources, res)
		}
	}

	return allResources, nil
}

// Multiple plaintext HTTP ports need separate route configurations. Keep all
// protocols sharing a port on one socket so HTTP, HTTPS and TLS passthrough can
// still coexist without duplicate binds.
func (i *cecTranslator) desiredEnvoyListenerHTTPPerPort(m *model.Model) ([]ciliumv2.XDSResource, error) {
	var resources []ciliumv2.XDSResource
	for _, port := range slices.SortedUnique(append(m.HTTPPorts(), m.TLSPassthroughPorts()...)) {
		name := listenerNameForPort(port)
		var chains []*envoy_config_listener.FilterChain
		for _, l := range m.HTTP {
			if l.Port != port || len(l.TLS) > 0 {
				continue
			}
			fc, err := i.httpFilterChain(name, m)
			if err != nil {
				return nil, err
			}
			chains = append(chains, fc)
			break
		}
		https, err := i.httpsFilterChainsForPort(name, port, m)
		if err != nil {
			return nil, err
		}
		chains = append(chains, https...)
		chains = append(chains, tlsPassthroughFilterChainsForPort(port, m)...)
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
		listener, err = i.applyListenerMutators(listener, m, []uint32{port})
		if err != nil {
			return nil, err
		}
		resource, err := toXdsResource(listener, envoy.ListenerTypeURL)
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}
	return resources, nil
}

func (i *cecTranslator) applyListenerMutators(listener *envoy_config_listener.Listener, m *model.Model, ports []uint32) (*envoy_config_listener.Listener, error) {
	for _, mutate := range i.listenerMutatorsForPorts(m, ports) {
		listener = mutate(listener)
	}
	var secret *model.TLSSecret
	if namespace := i.Config.ListenerConfig.SessionTicketKeysNamespace; namespace != "" && !m.IsGamma() {
		for _, sourceListener := range m.GetListeners() {
			for _, source := range sourceListener.GetSources() {
				if source.Kind == "Gateway" {
					secret = &model.TLSSecret{
						Namespace: namespace,
						Name:      syncnames.GatewaySessionTicketSecretName(types.UID(source.UID)),
					}
					break
				}
			}
			if secret != nil {
				break
			}
		}
		if secret == nil {
			return nil, fmt.Errorf("Gateway source is required for managed session ticket keys")
		}
	}
	if i.Config.ListenerConfig.UseAlpn || secret != nil {
		if err := applyTLSConfig(listener, i.Config.ListenerConfig.UseAlpn, secret); err != nil {
			return nil, err
		}
	}
	return listener, nil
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

func (i *cecTranslator) httpFilterChain(name string, m *model.Model) (*envoy_config_listener.FilterChain, error) {
	insecureHttpConnectionManagerName := fmt.Sprintf("%s-insecure", name)
	insecureHttpConnectionManager, err := i.desiredHTTPConnectionManager(
		insecureHttpConnectionManagerName,
		insecureHttpConnectionManagerName,
		m,
	)
	if err != nil {
		return nil, err
	}

	return &envoy_config_listener.FilterChain{
		FilterChainMatch: &envoy_config_listener.FilterChainMatch{TransportProtocol: rawBufferTransportProtocol},
		Filters: []*envoy_config_listener.Filter{
			{
				Name: httpConnectionManagerType,
				ConfigType: &envoy_config_listener.Filter_TypedConfig{
					TypedConfig: insecureHttpConnectionManager.Any,
				},
			},
		},
	}, nil
}

// httpsFilterChainsForPort returns the HTTPS filter chains for the given port.
func (i *cecTranslator) httpsFilterChainsForPort(name string, port uint32, m *model.Model) ([]*envoy_config_listener.FilterChain, error) {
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
			hcm, err := i.desiredHTTPConnectionManager(name, name, m)
			if err != nil {
				return nil, err
			}
			filterChains = append(filterChains, &envoy_config_listener.FilterChain{
				FilterChainMatch: toFilterChainMatch(slices.SortedUnique(group.hosts)),
				Filters: []*envoy_config_listener.Filter{
					{
						Name: httpConnectionManagerType,
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: hcm.Any,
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

// tlsPassthroughFilterChains returns TLS passthrough filter chains for all listener ports.
func tlsPassthroughFilterChains(m *model.Model) []*envoy_config_listener.FilterChain {
	return tlsPassthroughFilterChainsForPort(0, m)
}

// tlsPassthroughFilterChainsForPort returns TLS passthrough filter chains for
// routes on the given listener port. Port zero includes all listeners.
func tlsPassthroughFilterChainsForPort(port uint32, m *model.Model) []*envoy_config_listener.FilterChain {
	var filterChains []*envoy_config_listener.FilterChain
	rejectedHostnames := map[string]struct{}{}
	rejectCatchAll := false

	for _, listener := range stableTLSPassthroughListeners(m.TLSPassthrough) {
		if port != 0 && listener.Port != port {
			continue
		}
		for _, route := range stableTLSPassthroughRoutes(listener.Routes) {
			match := toFilterChainMatch(route.Hostnames)
			backends := stableTLSPassthroughBackends(route.Backends)
			if len(backends) == 0 {
				rejectCatchAll = rejectCatchAll || len(match.ServerNames) == 0
				for _, hostname := range match.ServerNames {
					rejectedHostnames[hostname] = struct{}{}
				}
				continue
			}

			tcpProxy := tcpProxyForTLSPassthroughRoute(route, backends)
			tcpProxy.AccessLog = getTCPAccessLogs(m)
			filterChains = append(filterChains, &envoy_config_listener.FilterChain{
				FilterChainMatch: match,
				Filters: []*envoy_config_listener.Filter{
					{
						Name: tcpProxyType,
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: toAny(tcpProxy),
						},
					},
				},
			})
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

func stableTLSPassthroughListeners(listeners []model.TLSPassthroughListener) []model.TLSPassthroughListener {
	if len(listeners) < 2 {
		return listeners
	}

	stable := append([]model.TLSPassthroughListener(nil), listeners...)
	goslices.SortFunc(stable, func(a, b model.TLSPassthroughListener) int {
		return cmp.Or(
			cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Address, b.Address),
			cmp.Compare(a.Hostname, b.Hostname),
			cmp.Compare(a.Name, b.Name),
		)
	})

	return stable
}

func stableTLSPassthroughRoutes(routes []model.TLSPassthroughRoute) []model.TLSPassthroughRoute {
	if len(routes) < 2 {
		return routes
	}

	stable := append([]model.TLSPassthroughRoute(nil), routes...)
	goslices.SortFunc(stable, func(a, b model.TLSPassthroughRoute) int {
		return cmp.Or(
			cmp.Compare(tlsPassthroughHostnamesKey(a.Hostnames), tlsPassthroughHostnamesKey(b.Hostnames)),
			cmp.Compare(tlsPassthroughBackendsKey(a.Backends), tlsPassthroughBackendsKey(b.Backends)),
			cmp.Compare(a.Name, b.Name),
		)
	})

	return stable
}

func stableTLSPassthroughBackends(backends []model.Backend) []model.Backend {
	if len(backends) < 2 {
		return backends
	}

	stable := append([]model.Backend(nil), backends...)
	goslices.SortFunc(stable, func(a, b model.Backend) int {
		return cmp.Or(
			cmp.Compare(a.Namespace, b.Namespace),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(tlsPassthroughBackendPort(a), tlsPassthroughBackendPort(b)),
			cmp.Compare(tlsPassthroughBackendWeight(a), tlsPassthroughBackendWeight(b)),
		)
	})

	return stable
}

func tcpProxyForTLSPassthroughRoute(route model.TLSPassthroughRoute, backends []model.Backend) *envoy_extensions_filters_network_tcp_v3.TcpProxy {
	tcpProxy := &envoy_extensions_filters_network_tcp_v3.TcpProxy{
		StatPrefix: tlsPassthroughFilterChainStatPrefix(route),
	}

	if len(backends) == 1 {
		tcpProxy.ClusterSpecifier = &envoy_extensions_filters_network_tcp_v3.TcpProxy_Cluster{
			Cluster: tlsPassthroughClusterName(backends[0]),
		}
		return tcpProxy
	}

	weightedClusters := make([]*envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight, 0, len(backends))
	for _, backend := range backends {
		weightedClusters = append(weightedClusters, &envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight{
			Name:   tlsPassthroughClusterName(backend),
			Weight: tlsPassthroughBackendWeight(backend),
		})
	}

	tcpProxy.ClusterSpecifier = &envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedClusters{
		WeightedClusters: &envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster{
			Clusters: weightedClusters,
		},
	}

	return tcpProxy
}

func tlsPassthroughClusterName(backend model.Backend) string {
	return getClusterName(backend.Namespace, backend.Name, backend.Port.GetPort())
}

func tlsPassthroughFilterChainStatPrefix(route model.TLSPassthroughRoute) string {
	return "tls-passthrough:" + tlsPassthroughHostnamesKey(route.Hostnames)
}

func tlsPassthroughHostnamesKey(hostnames []string) string {
	if len(hostnames) == 0 {
		return "*"
	}

	stable := append([]string(nil), hostnames...)
	goslices.Sort(stable)
	return strings.Join(stable, ",")
}

func tlsPassthroughBackendsKey(backends []model.Backend) string {
	stable := stableTLSPassthroughBackends(backends)
	keys := make([]string, 0, len(stable))
	for _, backend := range stable {
		keys = append(keys, fmt.Sprintf("%s/%s:%s:%d", backend.Namespace, backend.Name, tlsPassthroughBackendPort(backend), tlsPassthroughBackendWeight(backend)))
	}
	return strings.Join(keys, ",")
}

func tlsPassthroughBackendPort(backend model.Backend) string {
	if backend.Port == nil {
		return ""
	}
	return backend.Port.GetPort()
}

func tlsPassthroughBackendWeight(backend model.Backend) uint32 {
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

	for k := range tlsMap {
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

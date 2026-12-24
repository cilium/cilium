// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"testing"

	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_extensions_filters_network_hcm_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	envoy_extensions_filters_network_tcp_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	envoy_extensions_transport_sockets_tls_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/operator/pkg/model"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	syncnames "github.com/cilium/cilium/pkg/secretsync/names"
)

func TestToTransportSocketTLSOptions(t *testing.T) {
	tests := []struct {
		name                    string
		options                 *model.TLSOptions
		wantParams              bool
		wantMin                 envoy_extensions_transport_sockets_tls_v3.TlsParameters_TlsProtocol
		wantMax                 envoy_extensions_transport_sockets_tls_v3.TlsParameters_TlsProtocol
		wantCipherSuites        []string
		wantECDHCurves          []string
		wantSignatureAlgorithms []string
	}{
		{
			name: "no options",
		},
		{
			name:       "minimum only",
			options:    &model.TLSOptions{MinVersion: "1.3"},
			wantParams: true,
			wantMin:    envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_3,
			wantMax:    envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLS_AUTO,
		},
		{
			name:       "maximum only",
			options:    &model.TLSOptions{MaxVersion: "1.2"},
			wantParams: true,
			wantMin:    envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLS_AUTO,
			wantMax:    envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_2,
		},
		{
			name:       "minimum and maximum",
			options:    &model.TLSOptions{MinVersion: "1.2", MaxVersion: "1.3"},
			wantParams: true,
			wantMin:    envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_2,
			wantMax:    envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_3,
		},
		{
			name:             "with cipher suites",
			options:          &model.TLSOptions{MinVersion: "1.2", CipherSuites: []string{"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"}},
			wantParams:       true,
			wantMin:          envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_2,
			wantCipherSuites: []string{"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"},
		},
		{
			name:           "with ECDH curves",
			options:        &model.TLSOptions{MinVersion: "1.2", ECDHCurves: []string{"P-256"}},
			wantParams:     true,
			wantMin:        envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_2,
			wantECDHCurves: []string{"P-256"},
		},
		{
			name:                    "with signature algorithms",
			options:                 &model.TLSOptions{MinVersion: "1.2", SignatureAlgorithms: []string{"ecdsa_secp256r1_sha256", "rsa_pkcs1_sha512"}},
			wantParams:              true,
			wantMin:                 envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_2,
			wantSignatureAlgorithms: []string{"ecdsa_secp256r1_sha256", "rsa_pkcs1_sha512"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			socket := toTransportSocket(
				"cilium-secrets",
				[]model.TLSSecret{{Name: "cert", Namespace: "default"}},
				nil,
				tt.options,
			)

			downstreamTLS := &envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext{}
			require.NoError(t, proto.Unmarshal(socket.GetTypedConfig().Value, downstreamTLS))
			require.NotNil(t, downstreamTLS.CommonTlsContext)
			if !tt.wantParams {
				require.Nil(t, downstreamTLS.CommonTlsContext.TlsParams)
				return
			}

			require.NotNil(t, downstreamTLS.CommonTlsContext.TlsParams)
			assert.Equal(t, tt.wantMin, downstreamTLS.CommonTlsContext.TlsParams.TlsMinimumProtocolVersion)
			assert.Equal(t, tt.wantMax, downstreamTLS.CommonTlsContext.TlsParams.TlsMaximumProtocolVersion)
			assert.Equal(t, tt.wantCipherSuites, downstreamTLS.CommonTlsContext.TlsParams.CipherSuites)
			assert.Equal(t, tt.wantECDHCurves, downstreamTLS.CommonTlsContext.TlsParams.EcdhCurves)
			assert.Equal(t, tt.wantSignatureAlgorithms, downstreamTLS.CommonTlsContext.TlsParams.SignatureAlgorithms)
		})
	}
}

func Test_getHostNetworkListenerAddresses(t *testing.T) {
	testCases := []struct {
		desc                       string
		ports                      []uint32
		ipv4Enabled                bool
		ipv6Enabled                bool
		expectedPrimaryAdress      *envoy_config_core_v3.Address
		expectedAdditionalAdresses []*envoy_config_listener.AdditionalAddress
	}{
		{
			desc:                       "No ports - no address",
			ipv4Enabled:                true,
			ipv6Enabled:                true,
			expectedPrimaryAdress:      nil,
			expectedAdditionalAdresses: nil,
		},
		{
			desc:                       "No IP family - no address",
			ports:                      []uint32{55555},
			expectedPrimaryAdress:      nil,
			expectedAdditionalAdresses: nil,
		},
		{
			desc:        "IPv4 only",
			ports:       []uint32{55555},
			ipv4Enabled: true,
			ipv6Enabled: false,
			expectedPrimaryAdress: &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Protocol: envoy_config_core_v3.SocketAddress_TCP,
						Address:  "0.0.0.0",
						PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
							PortValue: 55555,
						},
					},
				},
			},
			expectedAdditionalAdresses: nil,
		},
		{
			desc:        "IPv6 only",
			ports:       []uint32{55555},
			ipv4Enabled: false,
			ipv6Enabled: true,
			expectedPrimaryAdress: &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Protocol: envoy_config_core_v3.SocketAddress_TCP,
						Address:  "::",
						PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
							PortValue: 55555,
						},
					},
				},
			},
			expectedAdditionalAdresses: nil,
		},
		{
			desc:        "IPv4 & IPv6",
			ports:       []uint32{55555},
			ipv4Enabled: true,
			ipv6Enabled: true,
			expectedPrimaryAdress: &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Protocol: envoy_config_core_v3.SocketAddress_TCP,
						Address:  "0.0.0.0",
						PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
							PortValue: 55555,
						},
					},
				},
			},
			expectedAdditionalAdresses: []*envoy_config_listener.AdditionalAddress{
				{
					Address: &envoy_config_core_v3.Address{
						Address: &envoy_config_core_v3.Address_SocketAddress{
							SocketAddress: &envoy_config_core_v3.SocketAddress{
								Protocol: envoy_config_core_v3.SocketAddress_TCP,
								Address:  "::",
								PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
									PortValue: 55555,
								},
							},
						},
					},
				},
			},
		},
		{
			desc:        "IPv4 only with multiple ports",
			ports:       []uint32{44444, 55555},
			ipv4Enabled: true,
			ipv6Enabled: false,
			expectedPrimaryAdress: &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Protocol: envoy_config_core_v3.SocketAddress_TCP,
						Address:  "0.0.0.0",
						PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
							PortValue: 44444,
						},
					},
				},
			},
			expectedAdditionalAdresses: []*envoy_config_listener.AdditionalAddress{
				{
					Address: &envoy_config_core_v3.Address{
						Address: &envoy_config_core_v3.Address_SocketAddress{
							SocketAddress: &envoy_config_core_v3.SocketAddress{
								Protocol: envoy_config_core_v3.SocketAddress_TCP,
								Address:  "0.0.0.0",
								PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
									PortValue: 55555,
								},
							},
						},
					},
				},
			},
		},
		{
			desc:        "IPv6 only with multiple ports",
			ports:       []uint32{44444, 55555},
			ipv4Enabled: false,
			ipv6Enabled: true,
			expectedPrimaryAdress: &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Protocol: envoy_config_core_v3.SocketAddress_TCP,
						Address:  "::",
						PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
							PortValue: 44444,
						},
					},
				},
			},
			expectedAdditionalAdresses: []*envoy_config_listener.AdditionalAddress{
				{
					Address: &envoy_config_core_v3.Address{
						Address: &envoy_config_core_v3.Address_SocketAddress{
							SocketAddress: &envoy_config_core_v3.SocketAddress{
								Protocol: envoy_config_core_v3.SocketAddress_TCP,
								Address:  "::",
								PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
									PortValue: 55555,
								},
							},
						},
					},
				},
			},
		},
		{
			desc:        "IPv4 & IPv6 with multiple ports",
			ports:       []uint32{44444, 55555},
			ipv4Enabled: true,
			ipv6Enabled: true,
			expectedPrimaryAdress: &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Protocol: envoy_config_core_v3.SocketAddress_TCP,
						Address:  "0.0.0.0",
						PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
							PortValue: 44444,
						},
					},
				},
			},
			expectedAdditionalAdresses: []*envoy_config_listener.AdditionalAddress{
				{
					Address: &envoy_config_core_v3.Address{
						Address: &envoy_config_core_v3.Address_SocketAddress{
							SocketAddress: &envoy_config_core_v3.SocketAddress{
								Protocol: envoy_config_core_v3.SocketAddress_TCP,
								Address:  "::",
								PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
									PortValue: 44444,
								},
							},
						},
					},
				},
				{
					Address: &envoy_config_core_v3.Address{
						Address: &envoy_config_core_v3.Address_SocketAddress{
							SocketAddress: &envoy_config_core_v3.SocketAddress{
								Protocol: envoy_config_core_v3.SocketAddress_TCP,
								Address:  "0.0.0.0",
								PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
									PortValue: 55555,
								},
							},
						},
					},
				},
				{
					Address: &envoy_config_core_v3.Address{
						Address: &envoy_config_core_v3.Address_SocketAddress{
							SocketAddress: &envoy_config_core_v3.SocketAddress{
								Protocol: envoy_config_core_v3.SocketAddress_TCP,
								Address:  "::",
								PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
									PortValue: 55555,
								},
							},
						},
					},
				},
			},
		},
	}
	for _, tC := range testCases {
		t.Run(tC.desc, func(t *testing.T) {
			primaryAddress, additionalAddresses := getHostNetworkListenerAddresses(tC.ports, tC.ipv4Enabled, tC.ipv6Enabled)

			assert.Equal(t, tC.expectedPrimaryAdress, primaryAddress)
			assert.Equal(t, tC.expectedAdditionalAdresses, additionalAddresses)
		})
	}
}

func Test_tlsFilterChains_Backends(t *testing.T) {
	weight70 := int32(70)
	weight30 := int32(30)
	weight0 := int32(0)
	weight99 := int32(99)
	weightNegative := int32(-10)

	tests := []struct {
		name             string
		backends         []model.Backend
		wantFilterChains int
		wantStatPrefix   string
		wantCluster      string
		wantWeighted     []*envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight
	}{
		{
			name:             "no valid backends rejects TLS",
			wantFilterChains: 1,
		},
		{
			name: "single backend",
			backends: []model.Backend{
				tlsBackend("one", "backend-v1", 443, nil),
			},
			wantFilterChains: 1,
			wantStatPrefix:   "tls-passthrough:test.example.com",
			wantCluster:      "tcp:one:backend-v1:443",
		},
		{
			name: "weighted backends",
			backends: []model.Backend{
				tlsBackend("one", "backend-v1", 443, &weight70),
				tlsBackend("one", "backend-v2", 443, &weight30),
			},
			wantFilterChains: 1,
			wantStatPrefix:   "tls-passthrough:test.example.com",
			wantWeighted: []*envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight{
				{Name: "tcp:one:backend-v1:443", Weight: 70},
				{Name: "tcp:one:backend-v2:443", Weight: 30},
			},
		},
		{
			name: "omitted weights default to one",
			backends: []model.Backend{
				tlsBackend("one", "backend-v1", 443, nil),
				tlsBackend("one", "backend-v2", 443, nil),
			},
			wantFilterChains: 1,
			wantStatPrefix:   "tls-passthrough:test.example.com",
			wantWeighted: []*envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight{
				{Name: "tcp:one:backend-v1:443", Weight: 1},
				{Name: "tcp:one:backend-v2:443", Weight: 1},
			},
		},
		{
			name: "mixed omitted explicit zero and negative weights are deterministic",
			backends: []model.Backend{
				tlsBackend("one", "backend-v1", 443, nil),
				tlsBackend("one", "backend-v2", 443, &weight99),
				tlsBackend("one", "backend-v3", 443, &weight0),
				tlsBackend("one", "backend-v4", 443, &weightNegative),
			},
			wantFilterChains: 1,
			wantStatPrefix:   "tls-passthrough:test.example.com",
			wantWeighted: []*envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight{
				{Name: "tcp:one:backend-v1:443", Weight: 1},
				{Name: "tcp:one:backend-v2:443", Weight: 99},
				{Name: "tcp:one:backend-v3:443", Weight: 0},
				{Name: "tcp:one:backend-v4:443", Weight: 0},
			},
		},
		{
			name: "all zero weights preserve configured zero values",
			backends: []model.Backend{
				tlsBackend("one", "backend-v1", 443, &weight0),
				tlsBackend("one", "backend-v2", 443, &weight0),
			},
			wantFilterChains: 1,
			wantStatPrefix:   "tls-passthrough:test.example.com",
			wantWeighted: []*envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight{
				{Name: "tcp:one:backend-v1:443", Weight: 0},
				{Name: "tcp:one:backend-v2:443", Weight: 0},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filterChains := tlsFilterChains(&model.Model{
				TLS: []model.TLSListener{
					{
						Routes: []model.TLSRoute{
							{
								Hostnames: []string{"test.example.com"},
								Backends:  tt.backends,
							},
						},
					},
				},
			}, "")

			require.Len(t, filterChains, tt.wantFilterChains)
			if len(tt.backends) == 0 {
				assert.Equal(t, tlsTransportProtocol, filterChains[0].GetFilterChainMatch().GetTransportProtocol())
				assert.Equal(t, []string{"test.example.com"}, filterChains[0].GetFilterChainMatch().GetServerNames())
				assert.Empty(t, filterChains[0].Filters)
				assert.Nil(t, filterChains[0].GetTransportSocket())
				return
			}

			tcpProxy := getTCPProxy(t, filterChains[0])
			assert.Equal(t, tt.wantStatPrefix, tcpProxy.GetStatPrefix())
			if tt.wantCluster != "" {
				assert.Equal(t, tt.wantCluster, tcpProxy.GetCluster())
				assert.Nil(t, tcpProxy.GetWeightedClusters())
				return
			}

			assert.Empty(t, tcpProxy.GetCluster())
			require.NotNil(t, tcpProxy.GetWeightedClusters())
			assert.Equal(t, tt.wantWeighted, tcpProxy.GetWeightedClusters().GetClusters())
		})
	}
}

func Test_tlsFilterChainsForPort_NoBackends(t *testing.T) {
	m := &model.Model{
		TLS: []model.TLSListener{
			{
				Port: 443,
				Routes: []model.TLSRoute{
					{Hostnames: []string{"test.example.com"}},
				},
			},
		},
	}

	filterChains := tlsFilterChainsForPort(443, m, "")
	require.Len(t, filterChains, 1)
	assert.Equal(t, []string{"test.example.com"}, filterChains[0].GetFilterChainMatch().GetServerNames())
	assert.Equal(t, tlsTransportProtocol, filterChains[0].GetFilterChainMatch().GetTransportProtocol())
	assert.Empty(t, filterChains[0].GetFilters())
	assert.Nil(t, filterChains[0].GetTransportSocket())
	assert.Empty(t, tlsFilterChainsForPort(8443, m, ""))
}

func TestTLSRejectionPerPort(t *testing.T) {
	const healthy = "healthy.example.com"
	const rejected = "rejected.example.com"
	m := &model.Model{
		TLS: []model.TLSListener{
			{
				Port: 443,
				Routes: []model.TLSRoute{
					{Hostnames: []string{healthy, "*.example.com"}, Backends: []model.Backend{tlsBackend("default", "backend", 443, nil)}},
					{Hostnames: []string{healthy, rejected}},
					{Hostnames: []string{rejected}},
				},
			},
			{
				Port:   8443,
				Routes: []model.TLSRoute{{Hostnames: []string{healthy}}},
			},
		},
	}

	chains := tlsFilterChainsForPort(443, m, "")
	require.Len(t, chains, 2)
	assert.Equal(t, []string{"*.example.com", healthy}, chains[0].GetFilterChainMatch().GetServerNames())
	assert.NotEmpty(t, chains[0].Filters)
	assert.Equal(t, []string{rejected}, chains[1].GetFilterChainMatch().GetServerNames())
	assert.Empty(t, chains[1].Filters)

	chains = tlsFilterChainsForPort(8443, m, "")
	require.Len(t, chains, 1)
	assert.Equal(t, []string{healthy}, chains[0].GetFilterChainMatch().GetServerNames())
	assert.Empty(t, chains[0].Filters)
}

func TestDesiredEnvoyListenerTLSAccessLogs(t *testing.T) {
	m := &model.Model{
		TLS: []model.TLSListener{
			{
				Port: 443,
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"test.example.com"},
						Backends: []model.Backend{
							tlsBackend("one", "backend-v1", 443, nil),
						},
					},
				},
			},
		},
		Telemetry: &model.Telemetry{
			AccessLogs: map[model.AccessLogsTarget][]model.AccessLogs{
				model.AccessLogsTargetTCP: {
					{
						Format: model.AccessLogsFormatText,
						Text:   "%REQ(:METHOD)% %RESPONSE_CODE%",
					},
				},
			},
		},
	}

	for _, tt := range []struct {
		name      string
		httpPorts []uint32
		tlsPorts  []uint32
	}{
		{name: "combined", httpPorts: []uint32{80}, tlsPorts: []uint32{443}},
		{name: "multiple HTTP ports", httpPorts: []uint32{80, 8080}, tlsPorts: []uint32{443}},
		{name: "multiple TLS ports", httpPorts: []uint32{80}, tlsPorts: []uint32{443, 8443}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := *m
			for _, port := range tt.httpPorts {
				input.HTTP = append(input.HTTP, model.HTTPListener{Port: port, Hostname: "*"})
			}
			input.TLS = nil
			for _, port := range tt.tlsPorts {
				listener := m.TLS[0]
				listener.Port = port
				input.TLS = append(input.TLS, listener)
			}

			i := &cecTranslator{}
			resources, err := testDesiredEnvoyListener(t, i, &input)
			require.NoError(t, err)
			proxies := 0
			for _, resource := range resources {
				listener := &envoy_config_listener.Listener{}
				require.NoError(t, proto.Unmarshal(resource.Value, listener))
				for _, fc := range listener.FilterChains {
					if fc.Filters[0].Name != tcpProxyType {
						continue
					}
					proxies++
					tcpProxy := getTCPProxy(t, fc)
					require.Len(t, tcpProxy.GetAccessLog(), 1)
					require.Equal(t, "envoy.access_loggers.stdout", tcpProxy.GetAccessLog()[0].GetName())
				}
			}
			require.Equal(t, len(tt.tlsPorts), proxies)
		})
	}
}

func Test_tlsFilterChains_DuplicateSNIRoutesPreserveCurrentBehavior(t *testing.T) {
	filterChains := tlsFilterChains(&model.Model{
		TLS: []model.TLSListener{
			{
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"test.example.com"},
						Backends: []model.Backend{
							tlsBackend("one", "backend-v1", 443, nil),
						},
					},
					{
						Hostnames: []string{"test.example.com"},
						Backends: []model.Backend{
							tlsBackend("one", "backend-v2", 443, nil),
						},
					},
				},
			},
		},
	}, "")

	require.Len(t, filterChains, 2)
	assert.Equal(t, []string{"test.example.com"}, filterChains[0].GetFilterChainMatch().GetServerNames())
	assert.Equal(t, []string{"test.example.com"}, filterChains[1].GetFilterChainMatch().GetServerNames())
	assert.Equal(t, "tls-passthrough:test.example.com", getTCPProxy(t, filterChains[0]).GetStatPrefix())
	assert.Equal(t, "tls-passthrough:test.example.com", getTCPProxy(t, filterChains[1]).GetStatPrefix())
	assert.Equal(t, "tcp:one:backend-v1:443", getTCPProxy(t, filterChains[0]).GetCluster())
	assert.Equal(t, "tcp:one:backend-v2:443", getTCPProxy(t, filterChains[1]).GetCluster())
}

func Test_tlsFilterChains_DeterministicOrder(t *testing.T) {
	weight70 := int32(70)
	weight30 := int32(30)

	modelA := &model.Model{
		TLS: []model.TLSListener{
			{
				Name: "listener-z",
				Port: 443,
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"c.example.com"},
						Backends: []model.Backend{
							tlsBackend("two", "backend-z", 8443, nil),
						},
					},
				},
			},
			{
				Name: "listener-a",
				Port: 443,
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"b.example.com"},
						Backends: []model.Backend{
							tlsBackend("one", "backend-b", 443, nil),
						},
					},
					{
						Hostnames: []string{"a.example.com"},
						Backends: []model.Backend{
							tlsBackend("one", "backend-a", 443, &weight70),
							tlsBackend("one", "backend-c", 443, &weight30),
						},
					},
				},
			},
		},
	}

	modelB := &model.Model{
		TLS: []model.TLSListener{
			{
				Name: "listener-a",
				Port: 443,
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"a.example.com"},
						Backends: []model.Backend{
							tlsBackend("one", "backend-c", 443, &weight30),
							tlsBackend("one", "backend-a", 443, &weight70),
						},
					},
					{
						Hostnames: []string{"b.example.com"},
						Backends: []model.Backend{
							tlsBackend("one", "backend-b", 443, nil),
						},
					},
				},
			},
			{
				Name: "listener-z",
				Port: 443,
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"c.example.com"},
						Backends: []model.Backend{
							tlsBackend("two", "backend-z", 8443, nil),
						},
					},
				},
			},
		},
	}

	filterChainsA := tlsFilterChains(modelA, "")
	filterChainsB := tlsFilterChains(modelB, "")

	diffOutput := cmp.Diff(filterChainsA, filterChainsB, protocmp.Transform())
	if len(diffOutput) != 0 {
		t.Fatalf("TLS passthrough filter chains were not deterministic across equivalent inputs:\n%s\n", diffOutput)
	}

	require.Len(t, filterChainsA, 3)
	assert.Equal(t, []string{"a.example.com"}, filterChainsA[0].GetFilterChainMatch().GetServerNames())
	assert.Equal(t, []string{"b.example.com"}, filterChainsA[1].GetFilterChainMatch().GetServerNames())
	assert.Equal(t, []string{"c.example.com"}, filterChainsA[2].GetFilterChainMatch().GetServerNames())

	tcpProxy := getTCPProxy(t, filterChainsA[0])
	assert.Equal(t, "tls-passthrough:a.example.com", tcpProxy.GetStatPrefix())
	require.NotNil(t, tcpProxy.GetWeightedClusters())
	assert.Equal(t, []*envoy_extensions_filters_network_tcp_v3.TcpProxy_WeightedCluster_ClusterWeight{
		{Name: "tcp:one:backend-a:443", Weight: 70},
		{Name: "tcp:one:backend-c:443", Weight: 30},
	}, tcpProxy.GetWeightedClusters().GetClusters())
}

func Test_tlsFilterChains_MixedTerminationModes(t *testing.T) {
	filterChains := tlsFilterChains(&model.Model{
		TLS: []model.TLSListener{
			{
				Name:       "a-terminate",
				Port:       443,
				Mode:       model.TLSModeTerminate,
				TLSOptions: &model.TLSOptions{MinVersion: "1.2", MaxVersion: "1.3"},
				TLS: []model.TLSSecret{
					{Namespace: "gateway-ns", Name: "terminate-cert"},
				},
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"terminate.example.com"},
						Backends: []model.Backend{
							tlsBackend("one", "plaintext-backend", 8080, nil),
						},
					},
				},
			},
			{
				Name: "b-passthrough",
				Port: 443,
				Mode: model.TLSModePassthrough,
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"passthrough.example.com"},
						Backends: []model.Backend{
							tlsBackend("one", "tls-backend", 8443, nil),
						},
					},
				},
			},
		},
	}, "cilium-secrets")

	require.Len(t, filterChains, 2)

	terminated := filterChains[0]
	assert.Equal(t, []string{"terminate.example.com"}, terminated.GetFilterChainMatch().GetServerNames())
	require.NotNil(t, terminated.GetTransportSocket())
	assert.Equal(t, tlsTransportSocketType, terminated.GetTransportSocket().GetName())

	downstreamTLS := &envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext{}
	require.NoError(t, terminated.GetTransportSocket().GetTypedConfig().UnmarshalTo(downstreamTLS))
	require.Len(t, downstreamTLS.GetCommonTlsContext().GetTlsCertificateSdsSecretConfigs(), 1)
	assert.Equal(t,
		syncnames.SyncedSDSSecretName("cilium-secrets", types.NamespacedName{Namespace: "gateway-ns", Name: "terminate-cert"}),
		downstreamTLS.GetCommonTlsContext().GetTlsCertificateSdsSecretConfigs()[0].GetName(),
	)
	params := downstreamTLS.GetCommonTlsContext().GetTlsParams()
	require.NotNil(t, params)
	assert.Equal(t, envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_2, params.GetTlsMinimumProtocolVersion())
	assert.Equal(t, envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_3, params.GetTlsMaximumProtocolVersion())
	assert.Equal(t, "tls-terminate:terminate.example.com", getTCPProxy(t, terminated).GetStatPrefix())
	assert.Equal(t, "tcp:one:plaintext-backend:8080", getTCPProxy(t, terminated).GetCluster())

	passthrough := filterChains[1]
	assert.Equal(t, []string{"passthrough.example.com"}, passthrough.GetFilterChainMatch().GetServerNames())
	assert.Nil(t, passthrough.GetTransportSocket())
	assert.Equal(t, "tls-passthrough:passthrough.example.com", getTCPProxy(t, passthrough).GetStatPrefix())
	assert.Equal(t, "tcp:one:tls-backend:8443", getTCPProxy(t, passthrough).GetCluster())
}

func Test_tlsFilterChainsForPort_TLSOptions(t *testing.T) {
	filterChains := tlsFilterChainsForPort(443, &model.Model{
		TLS: []model.TLSListener{
			{
				Port:       443,
				Mode:       model.TLSModeTerminate,
				TLS:        []model.TLSSecret{{Namespace: "gateway-ns", Name: "terminate-cert"}},
				TLSOptions: &model.TLSOptions{MinVersion: "1.3"},
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"terminate.example.com"},
						Backends:  []model.Backend{tlsBackend("one", "plaintext-backend", 8080, nil)},
					},
				},
			},
		},
	}, "cilium-secrets")

	require.Len(t, filterChains, 1)
	downstreamTLS := &envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext{}
	require.NoError(t, filterChains[0].GetTransportSocket().GetTypedConfig().UnmarshalTo(downstreamTLS))
	params := downstreamTLS.GetCommonTlsContext().GetTlsParams()
	require.NotNil(t, params)
	assert.Equal(t, envoy_extensions_transport_sockets_tls_v3.TlsParameters_TLSv1_3, params.GetTlsMinimumProtocolVersion())
}

func tlsBackend(namespace, name string, port uint32, weight *int32) model.Backend {
	return model.Backend{
		Namespace: namespace,
		Name:      name,
		Port: &model.BackendPort{
			Port: port,
		},
		Weight: weight,
	}
}

func getTCPProxy(t *testing.T, filterChain *envoy_config_listener.FilterChain) *envoy_extensions_filters_network_tcp_v3.TcpProxy {
	require.Len(t, filterChain.GetFilters(), 1)

	tcpProxy := &envoy_extensions_filters_network_tcp_v3.TcpProxy{}
	require.NoError(t, filterChain.GetFilters()[0].GetTypedConfig().UnmarshalTo(tcpProxy))
	return tcpProxy
}

func Test_withUseRemoteAddress(t *testing.T) {
	tests := []struct {
		name               string
		useRemoteAddress   bool
		wantUseRemoteValue bool
	}{
		{
			name:               "use_remote_address_true",
			useRemoteAddress:   true,
			wantUseRemoteValue: true,
		},
		{
			name:               "use_remote_address_false",
			useRemoteAddress:   false,
			wantUseRemoteValue: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hcmAny := toAny(&envoy_extensions_filters_network_hcm_v3.HttpConnectionManager{})
			listener := &envoy_config_listener.Listener{
				Name: "listener",
				FilterChains: []*envoy_config_listener.FilterChain{
					{
						Filters: []*envoy_config_listener.Filter{
							{
								Name: httpConnectionManagerType,
								ConfigType: &envoy_config_listener.Filter_TypedConfig{
									TypedConfig: hcmAny,
								},
							},
						},
					},
				},
			}

			mutator := withUseRemoteAddress(tt.useRemoteAddress)
			listener = mutator(listener)

			require.Len(t, listener.FilterChains, 1)
			require.Len(t, listener.FilterChains[0].Filters, 1)

			filter := listener.FilterChains[0].Filters[0]
			typedConfig := filter.GetTypedConfig()
			hcm, err := typedConfig.UnmarshalNew()
			require.NoError(t, err)
			hcmConfig, ok := hcm.(*envoy_extensions_filters_network_hcm_v3.HttpConnectionManager)
			require.True(t, ok)
			assert.Equal(t, tt.wantUseRemoteValue, hcmConfig.UseRemoteAddress.GetValue())
		})
	}
}

func Test_desiredEnvoyListener_UseRemoteAddressFalse(t *testing.T) {
	translator := &cecTranslator{
		Config: Config{
			OriginalIPDetectionConfig: OriginalIPDetectionConfig{
				UseRemoteAddress: false,
			},
		},
	}

	resources, err := testDesiredEnvoyListener(t, translator, &model.Model{
		HTTP: []model.HTTPListener{{
			Name:     "listener",
			Port:     80,
			Hostname: "*",
		}},
	})
	require.NoError(t, err)
	require.Len(t, resources, 1)
	require.NotNil(t, resources[0].Any)

	msg, err := resources[0].Any.UnmarshalNew()
	require.NoError(t, err)

	listener, ok := msg.(*envoy_config_listener.Listener)
	require.True(t, ok)
	require.NotEmpty(t, listener.FilterChains)
	require.NotEmpty(t, listener.FilterChains[0].Filters)

	hcmAny := listener.FilterChains[0].Filters[0].GetTypedConfig()
	hcmMsg, err := hcmAny.UnmarshalNew()
	require.NoError(t, err)

	hcm, ok := hcmMsg.(*envoy_extensions_filters_network_hcm_v3.HttpConnectionManager)
	require.True(t, ok)
	require.NotNil(t, hcm.UseRemoteAddress)
	assert.False(t, hcm.UseRemoteAddress.GetValue(), "generated listener should honor UseRemoteAddress=false from config")
}

func Test_withUseRemoteAddress_NoHCMFilter(t *testing.T) {
	listener := &envoy_config_listener.Listener{
		Name: "listener",
		FilterChains: []*envoy_config_listener.FilterChain{
			{
				Filters: []*envoy_config_listener.Filter{
					{
						Name: "envoy.filters.network.tcp_proxy",
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: toAny(&envoy_extensions_filters_network_tcp_v3.TcpProxy{}),
						},
					},
				},
			},
		},
	}

	mutator := withUseRemoteAddress(true)
	modifiedListener := mutator(listener)

	require.Len(t, modifiedListener.FilterChains, 1)
	require.Len(t, modifiedListener.FilterChains[0].Filters, 1)
	assert.Equal(t, "envoy.filters.network.tcp_proxy", modifiedListener.FilterChains[0].Filters[0].Name)
}

func Test_withUseRemoteAddress_NoFilterChains(t *testing.T) {
	listener := &envoy_config_listener.Listener{
		Name: "listener",
	}

	mutator := withUseRemoteAddress(true)
	modifiedListener := mutator(listener)

	require.NotNil(t, modifiedListener)
}

func Test_withUseRemoteAddress_MultipleFilterChains(t *testing.T) {
	hcmAny := toAny(&envoy_extensions_filters_network_hcm_v3.HttpConnectionManager{})
	tcpProxyAny := toAny(&envoy_extensions_filters_network_tcp_v3.TcpProxy{})

	listener := &envoy_config_listener.Listener{
		Name: "listener",
		FilterChains: []*envoy_config_listener.FilterChain{
			{
				Filters: []*envoy_config_listener.Filter{
					{
						Name: httpConnectionManagerType,
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: hcmAny,
						},
					},
				},
			},
			{
				Filters: []*envoy_config_listener.Filter{
					{
						Name: "envoy.filters.network.tcp_proxy",
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: tcpProxyAny,
						},
					},
				},
			},
		},
	}

	mutator := withUseRemoteAddress(true)
	modifiedListener := mutator(listener)

	require.Len(t, modifiedListener.FilterChains, 2)

	// First filter chain should have HCM with default useRemoteAddress value (false).
	firstFilterChain := modifiedListener.FilterChains[0]
	require.Len(t, firstFilterChain.Filters, 1)
	filter := firstFilterChain.Filters[0]
	typedConfig := filter.GetTypedConfig()
	hcm, err := typedConfig.UnmarshalNew()
	require.NoError(t, err)
	hcmConfig, ok := hcm.(*envoy_extensions_filters_network_hcm_v3.HttpConnectionManager)
	require.True(t, ok)
	assert.True(t, hcmConfig.UseRemoteAddress.Value, "First filter chain HCM should have useRemoteAddress=true")

	// Second filter chain should be unchanged (no HCM)
	secondFilterChain := modifiedListener.FilterChains[1]
	require.Len(t, secondFilterChain.Filters, 1)
	assert.Equal(t, "envoy.filters.network.tcp_proxy", secondFilterChain.Filters[0].Name)
}

func Test_withUseRemoteAddress_Idempotent(t *testing.T) {
	hcmAny := toAny(&envoy_extensions_filters_network_hcm_v3.HttpConnectionManager{})

	listener := &envoy_config_listener.Listener{
		Name: "listener",
		FilterChains: []*envoy_config_listener.FilterChain{
			{
				Filters: []*envoy_config_listener.Filter{
					{
						Name: httpConnectionManagerType,
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: hcmAny,
						},
					},
				},
			},
		},
	}

	// Apply the mutator twice
	mutator := withUseRemoteAddress(true)
	firstModified := mutator(listener)
	secondModified := mutator(firstModified)

	// Both should be identical
	diffOutput := cmp.Diff(firstModified, secondModified, protocmp.Transform())
	require.Empty(t, diffOutput, "Applying the mutator twice should produce identical results")
}

func Test_withHostNetworkPortSorted(t *testing.T) {
	modifiedEnvoyListener1 := withHostNetworkPort(&model.Model{HTTP: []model.HTTPListener{{Port: 80}, {Port: 443}}}, true, true)(&envoy_config_listener.Listener{})
	modifiedEnvoyListener2 := withHostNetworkPort(&model.Model{HTTP: []model.HTTPListener{{Port: 443}, {Port: 80}}}, true, true)(&envoy_config_listener.Listener{})

	diffOutput := cmp.Diff(modifiedEnvoyListener1, modifiedEnvoyListener2, protocmp.Transform())
	if len(diffOutput) != 0 {
		t.Errorf("Modified Envoy Listeners did not match for different order of http listener ports:\n%s\n", diffOutput)
	}
}

// TestDesiredEnvoyListenerPerPort checks that desiredEnvoyListener emits one
// Listener per distinct HTTPS port.
func TestDesiredEnvoyListenerPerPort(t *testing.T) {
	i := &cecTranslator{
		Config: Config{
			SecretsNamespace: "cilium-secrets",
		},
	}

	res, err := testDesiredEnvoyListener(t, i, multiPortHTTPSModel)
	require.NoError(t, err)
	require.Len(t, res, 3, "expected 3 Envoy Listeners: insecure, listener-443, listener-50051")

	decodeListener := func(r ciliumv2.XDSResource) *envoy_config_listener.Listener {
		l := &envoy_config_listener.Listener{}
		require.NoError(t, proto.Unmarshal(r.Value, l))
		return l
	}
	decodeHCM := func(fc *envoy_config_listener.FilterChain) *envoy_extensions_filters_network_hcm_v3.HttpConnectionManager {
		require.Len(t, fc.Filters, 1)
		hcm := &envoy_extensions_filters_network_hcm_v3.HttpConnectionManager{}
		require.NoError(t, proto.Unmarshal(fc.Filters[0].GetTypedConfig().GetValue(), hcm))
		return hcm
	}

	// insecure listener
	l0 := decodeListener(res[0])
	require.Equal(t, "listener", l0.Name)
	require.Len(t, l0.FilterChains, 1, "insecure listener: one HTTP filter chain")
	require.Equal(t, rawBufferTransportProtocol, l0.FilterChains[0].FilterChainMatch.TransportProtocol)
	hcm0 := decodeHCM(l0.FilterChains[0])
	require.Equal(t, "listener-insecure", hcm0.StatPrefix)
	require.Equal(t, "routeconfig-insecure", hcm0.GetRds().GetRouteConfigName())

	// port 443
	l1 := decodeListener(res[1])
	require.Equal(t, "listener-443", l1.Name)
	require.Len(t, l1.FilterChains, 1, "HTTPS listener-443: one filter chain")
	require.Equal(t, tlsTransportProtocol, l1.FilterChains[0].FilterChainMatch.TransportProtocol)
	require.Equal(t, []string{"example.com"}, l1.FilterChains[0].FilterChainMatch.ServerNames)
	hcm1 := decodeHCM(l1.FilterChains[0])
	require.Equal(t, "routeconfig-443", hcm1.GetRds().GetRouteConfigName())
	require.Equal(t, tlsTransportSocketType, l1.FilterChains[0].TransportSocket.Name)

	// port 50051
	l2 := decodeListener(res[2])
	require.Equal(t, "listener-50051", l2.Name)
	require.Len(t, l2.FilterChains, 1, "HTTPS listener-50051: one filter chain")
	require.Equal(t, tlsTransportProtocol, l2.FilterChains[0].FilterChainMatch.TransportProtocol)
	require.Equal(t, []string{"example.com"}, l2.FilterChains[0].FilterChainMatch.ServerNames)
	hcm2 := decodeHCM(l2.FilterChains[0])
	require.Equal(t, "routeconfig-50051", hcm2.GetRds().GetRouteConfigName())
	require.Equal(t, tlsTransportSocketType, l2.FilterChains[0].TransportSocket.Name)
}

func TestDesiredEnvoyListenerSharedHTTPSAndTerminatingTLSWithMultiplePorts(t *testing.T) {
	i := &cecTranslator{Config: Config{SecretsNamespace: "cilium-secrets"}}
	m := &model.Model{
		HTTP: []model.HTTPListener{
			{Port: 443, Hostname: "web.example.test", TLS: []model.TLSSecret{{Name: "web-cert", Namespace: "default"}}},
			{Port: 8443, Hostname: "web.example.test", TLS: []model.TLSSecret{{Name: "web-cert", Namespace: "default"}}},
		},
		TLS: []model.TLSListener{{
			Port: 443,
			Mode: model.TLSModeTerminate,
			TLS:  []model.TLSSecret{{Name: "tcp-cert", Namespace: "default"}},
			Routes: []model.TLSRoute{{
				Hostnames: []string{"tcp.example.test"},
				Backends:  []model.Backend{tlsBackend("default", "tcp-backend", 8080, nil)},
			}},
		}},
	}

	res, err := testDesiredEnvoyListener(t, i, m)
	require.NoError(t, err)
	require.Len(t, res, 2)
	listeners := map[string]*envoy_config_listener.Listener{}
	for _, resource := range res {
		listener := &envoy_config_listener.Listener{}
		require.NoError(t, proto.Unmarshal(resource.Value, listener))
		listeners[listener.Name] = listener
	}
	require.Len(t, listeners, 2, "each port must have exactly one Envoy listener")
	shared := listeners["listener-443"]
	require.NotNil(t, shared)
	require.Len(t, shared.FilterChains, 2)
	require.Equal(t, []string{"web.example.test"}, shared.FilterChains[0].GetFilterChainMatch().GetServerNames())
	require.Equal(t, []string{"tcp.example.test"}, shared.FilterChains[1].GetFilterChainMatch().GetServerNames())
	require.Equal(t, tlsTransportSocketType, shared.FilterChains[1].GetTransportSocket().GetName())
	require.Equal(t, "tcp:default:tcp-backend:8080", getTCPProxy(t, shared.FilterChains[1]).GetCluster())
	other := listeners["listener-8443"]
	require.NotNil(t, other)
	require.Len(t, other.FilterChains, 1)
}

func TestDesiredEnvoyListenerCatchAllHTTPSWithMultiPortTLS(t *testing.T) {
	i := &cecTranslator{
		Config: Config{
			SecretsNamespace: "cilium-secrets",
		},
	}

	m := &model.Model{
		HTTP: []model.HTTPListener{
			{
				Port:     443,
				Hostname: "*",
				TLS: []model.TLSSecret{
					{Name: "example-tls", Namespace: "default"},
				},
			},
		},
		TLS: []model.TLSListener{
			{
				Port: 50051,
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"api.example.test"},
						Backends: []model.Backend{
							{Name: "tls-backend-50051", Namespace: "default", Port: &model.BackendPort{Port: 9443}},
						},
					},
				},
			},
			{
				Port: 9443,
				Routes: []model.TLSRoute{
					{
						Hostnames: []string{"api.example.test"},
						Backends: []model.Backend{
							{Name: "tls-backend-9443", Namespace: "default", Port: &model.BackendPort{Port: 9443}},
						},
					},
				},
			},
		},
	}

	res, err := testDesiredEnvoyListener(t, i, m)
	require.NoError(t, err)
	require.Len(t, res, 3, "expected listener-443 plus one listener per TLS passthrough port")

	decodeListener := func(r ciliumv2.XDSResource) *envoy_config_listener.Listener {
		l := &envoy_config_listener.Listener{}
		require.NoError(t, proto.Unmarshal(r.Value, l))
		return l
	}
	decodeHCM := func(fc *envoy_config_listener.FilterChain) *envoy_extensions_filters_network_hcm_v3.HttpConnectionManager {
		require.Len(t, fc.Filters, 1)
		hcm := &envoy_extensions_filters_network_hcm_v3.HttpConnectionManager{}
		require.NoError(t, proto.Unmarshal(fc.Filters[0].GetTypedConfig().GetValue(), hcm))
		return hcm
	}

	// HTTPS catch-all listener on port 443.
	l0 := decodeListener(res[0])
	require.Equal(t, "listener-443", l0.Name)
	require.Len(t, l0.FilterChains, 1)
	require.Equal(t, tlsTransportProtocol, l0.FilterChains[0].FilterChainMatch.TransportProtocol)
	require.Empty(t, l0.FilterChains[0].FilterChainMatch.ServerNames)
	hcm := decodeHCM(l0.FilterChains[0])
	require.Equal(t, "routeconfig-443", hcm.GetRds().GetRouteConfigName())
	require.Equal(t, tlsTransportSocketType, l0.FilterChains[0].TransportSocket.Name)

	// TLS passthrough listener on port 9443.
	l1 := decodeListener(res[1])
	require.Equal(t, "listener-9443", l1.Name)
	require.Len(t, l1.FilterChains, 1)
	require.Equal(t, tlsTransportProtocol, l1.FilterChains[0].FilterChainMatch.TransportProtocol)
	require.Equal(t, []string{"api.example.test"}, l1.FilterChains[0].FilterChainMatch.ServerNames)
	tcpProxy1 := getTCPProxy(t, l1.FilterChains[0])
	require.Equal(t, "tcp:default:tls-backend-9443:9443", tcpProxy1.GetCluster())

	// TLS passthrough listener on port 50051.
	l2 := decodeListener(res[2])
	require.Equal(t, "listener-50051", l2.Name)
	require.Len(t, l2.FilterChains, 1)
	require.Equal(t, tlsTransportProtocol, l2.FilterChains[0].FilterChainMatch.TransportProtocol)
	require.Equal(t, []string{"api.example.test"}, l2.FilterChains[0].FilterChainMatch.ServerNames)
	tcpProxy2 := getTCPProxy(t, l2.FilterChains[0])
	require.Equal(t, "tcp:default:tls-backend-50051:9443", tcpProxy2.GetCluster())
}

// TestDesiredEnvoyListenerSingleHTTPS checks that a single-HTTPS-port model
// still produces one combined Listener, preserving the original behaviour.
func TestDesiredEnvoyListenerSingleHTTPS(t *testing.T) {
	i := &cecTranslator{
		Config: Config{
			SecretsNamespace: "cilium-secrets",
		},
	}

	res, err := testDesiredEnvoyListener(t, i, hostRulesModel)
	require.NoError(t, err)
	require.Len(t, res, 1, "single HTTPS port: one combined listener")

	l := &envoy_config_listener.Listener{}
	require.NoError(t, proto.Unmarshal(res[0].Value, l))

	require.Equal(t, "listener", l.Name)
	require.Len(t, l.FilterChains, 2)

	decodeHCM := func(fc *envoy_config_listener.FilterChain) *envoy_extensions_filters_network_hcm_v3.HttpConnectionManager {
		hcm := &envoy_extensions_filters_network_hcm_v3.HttpConnectionManager{}
		require.NoError(t, proto.Unmarshal(fc.Filters[0].GetTypedConfig().GetValue(), hcm))
		return hcm
	}

	hcm0 := decodeHCM(l.FilterChains[0])
	require.Equal(t, "routeconfig-insecure", hcm0.GetRds().GetRouteConfigName())

	hcm1 := decodeHCM(l.FilterChains[1])
	require.Equal(t, "routeconfig-secure", hcm1.GetRds().GetRouteConfigName())
}

func Test_toTransportSocketFrontendValidation(t *testing.T) {
	tests := []struct {
		name                     string
		ciliumSecretNamespace    string
		tls                      []model.TLSSecret
		frontendValidation       *model.FrontendTLSValidation
		wantRequireClientCert    bool
		wantValidationContextSDS string
		wantAcceptUntrusted      bool
	}{
		{
			name:                  "server TLS only - no client validation",
			ciliumSecretNamespace: "cilium-secrets",
			tls: []model.TLSSecret{
				{Namespace: "default", Name: "server-cert"},
			},
			frontendValidation:       nil,
			wantRequireClientCert:    false,
			wantValidationContextSDS: "",
		},
		{
			name:                  "with frontend validation - AllowValidOnly mode",
			ciliumSecretNamespace: "cilium-secrets",
			tls: []model.TLSSecret{
				{Namespace: "default", Name: "server-cert"},
			},
			frontendValidation: &model.FrontendTLSValidation{
				CACertRefs: []model.FullyQualifiedResource{
					{Namespace: "default", Name: "client-ca"},
				},
				RequireClientCertificate: true,
			},
			wantRequireClientCert: true,
			wantValidationContextSDS: syncnames.SyncedConfigMapSDSSecretName(
				"cilium-secrets",
				types.NamespacedName{Namespace: "default", Name: "client-ca"},
			),
		},
		{
			name:                  "with frontend validation - AllowInsecureFallback mode",
			ciliumSecretNamespace: "cilium-secrets",
			tls: []model.TLSSecret{
				{Namespace: "default", Name: "server-cert"},
			},
			frontendValidation: &model.FrontendTLSValidation{
				CACertRefs: []model.FullyQualifiedResource{
					{Namespace: "gateway-ns", Name: "ca-bundle"},
				},
				RequireClientCertificate: false,
			},
			wantRequireClientCert: false,
			wantValidationContextSDS: syncnames.SyncedConfigMapSDSSecretName(
				"cilium-secrets",
				types.NamespacedName{Namespace: "gateway-ns", Name: "ca-bundle"},
			),
			wantAcceptUntrusted: true,
		},
		{
			name:                  "empty CACertRefs - no validation context",
			ciliumSecretNamespace: "cilium-secrets",
			tls: []model.TLSSecret{
				{Namespace: "default", Name: "server-cert"},
			},
			frontendValidation: &model.FrontendTLSValidation{
				CACertRefs:               []model.FullyQualifiedResource{},
				RequireClientCertificate: true,
			},
			wantRequireClientCert:    false,
			wantValidationContextSDS: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := toTransportSocket(tt.ciliumSecretNamespace, tt.tls, tt.frontendValidation, nil)
			require.NotNil(t, ts)
			assert.Equal(t, tlsTransportSocketType, ts.Name)

			// Unmarshal the DownstreamTlsContext
			typedConfig := ts.GetTypedConfig()
			require.NotNil(t, typedConfig)

			var downstreamCtx envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext
			err := proto.Unmarshal(typedConfig.GetValue(), &downstreamCtx)
			assert.NoError(t, err)

			// Check RequireClientCertificate
			if tt.wantRequireClientCert {
				require.NotNil(t, downstreamCtx.RequireClientCertificate)
				assert.True(t, downstreamCtx.RequireClientCertificate.GetValue())
			} else {
				// Either nil or false
				if downstreamCtx.RequireClientCertificate != nil {
					assert.False(t, downstreamCtx.RequireClientCertificate.GetValue())
				}
			}

			// Check ValidationContext SDS config
			if tt.wantValidationContextSDS != "" {
				sdsConfig := downstreamValidationContextSDS(&downstreamCtx)
				require.NotNil(t, sdsConfig, "expected ValidationContextSdsSecretConfig to be set")
				assert.Equal(t, tt.wantValidationContextSDS, sdsConfig.Name)
			} else {
				assert.Nil(t, downstreamValidationContextSDS(&downstreamCtx))
			}

			combined := downstreamCtx.CommonTlsContext.GetCombinedValidationContext()
			if tt.wantAcceptUntrusted {
				require.NotNil(t, combined)
				assert.Equal(t,
					envoy_extensions_transport_sockets_tls_v3.CertificateValidationContext_ACCEPT_UNTRUSTED,
					combined.DefaultValidationContext.TrustChainVerification)
			} else {
				assert.Nil(t, combined)
			}

			// Verify server TLS certificates are present
			assert.NotEmpty(t, downstreamCtx.CommonTlsContext.TlsCertificateSdsSecretConfigs)
		})
	}
}

func Test_httpsFilterChains_SharedSecretDifferentValidation(t *testing.T) {
	translator := &cecTranslator{
		Config: Config{
			SecretsNamespace: "cilium-secrets",
		},
	}

	sharedSecret := model.TLSSecret{Name: "server-cert", Namespace: "gateway-ns"}
	m := &model.Model{
		HTTP: []model.HTTPListener{
			{
				Hostname: "a.example.com",
				TLS:      []model.TLSSecret{sharedSecret},
				FrontendTLSValidation: &model.FrontendTLSValidation{
					CACertRefs: []model.FullyQualifiedResource{
						{Namespace: "gateway-ns", Name: "client-ca-a"},
					},
					RequireClientCertificate: true,
				},
			},
			{
				Hostname: "b.example.com",
				TLS:      []model.TLSSecret{sharedSecret},
				FrontendTLSValidation: &model.FrontendTLSValidation{
					CACertRefs: []model.FullyQualifiedResource{
						{Namespace: "gateway-ns", Name: "client-ca-b"},
					},
					RequireClientCertificate: false,
				},
			},
		},
	}

	chains, err := translator.httpsFilterChains("listener", m, testHTTPManagers(t, translator, m))
	assert.NoError(t, err)
	assert.Len(t, chains, 2)

	gotByHostname := map[string]struct {
		requireClientCert bool
		validationSDS     string
	}{}

	for _, chain := range chains {
		require.NotNil(t, chain.FilterChainMatch)
		assert.Len(t, chain.FilterChainMatch.ServerNames, 1)
		hostname := chain.FilterChainMatch.ServerNames[0]

		downstreamCtx := downstreamTLSContextFromTransportSocket(t, chain.TransportSocket)
		requireClientCert := downstreamCtx.RequireClientCertificate != nil && downstreamCtx.RequireClientCertificate.GetValue()
		validationSDS := ""
		if sds := downstreamValidationContextSDS(downstreamCtx); sds != nil {
			validationSDS = sds.Name
		}

		gotByHostname[hostname] = struct {
			requireClientCert bool
			validationSDS     string
		}{
			requireClientCert: requireClientCert,
			validationSDS:     validationSDS,
		}
	}

	assert.Equal(t, map[string]struct {
		requireClientCert bool
		validationSDS     string
	}{
		"a.example.com": {
			requireClientCert: true,
			validationSDS: syncnames.SyncedConfigMapSDSSecretName(
				"cilium-secrets",
				types.NamespacedName{Namespace: "gateway-ns", Name: "client-ca-a"},
			),
		},
		"b.example.com": {
			requireClientCert: false,
			validationSDS: syncnames.SyncedConfigMapSDSSecretName(
				"cilium-secrets",
				types.NamespacedName{Namespace: "gateway-ns", Name: "client-ca-b"},
			),
		},
	}, gotByHostname)
}

func downstreamValidationContextSDS(ctx *envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext) *envoy_extensions_transport_sockets_tls_v3.SdsSecretConfig {
	if sds := ctx.CommonTlsContext.GetValidationContextSdsSecretConfig(); sds != nil {
		return sds
	}
	return ctx.CommonTlsContext.GetCombinedValidationContext().GetValidationContextSdsSecretConfig()
}

func Test_httpsFilterChains_DeterministicAcrossListenerOrder(t *testing.T) {
	translator := &cecTranslator{
		Config: Config{
			SecretsNamespace: "cilium-secrets",
		},
	}

	listeners := []model.HTTPListener{
		{
			Hostname: "b.example.com",
			TLS:      []model.TLSSecret{{Name: "shared-cert", Namespace: "gateway-ns"}},
			FrontendTLSValidation: &model.FrontendTLSValidation{
				CACertRefs: []model.FullyQualifiedResource{
					{Namespace: "gateway-ns", Name: "ca-fallback"},
				},
				RequireClientCertificate: false,
			},
		},
		{
			Hostname: "a.example.com",
			TLS:      []model.TLSSecret{{Name: "shared-cert", Namespace: "gateway-ns"}},
			FrontendTLSValidation: &model.FrontendTLSValidation{
				CACertRefs: []model.FullyQualifiedResource{
					{Namespace: "gateway-ns", Name: "ca-valid-only"},
				},
				RequireClientCertificate: true,
			},
		},
	}

	first := &model.Model{HTTP: listeners}
	got1, err := translator.httpsFilterChains("listener", first, testHTTPManagers(t, translator, first))
	assert.NoError(t, err)

	second := &model.Model{HTTP: []model.HTTPListener{listeners[1], listeners[0]}}
	got2, err := translator.httpsFilterChains("listener", second, testHTTPManagers(t, translator, second))
	assert.NoError(t, err)

	diffOutput := cmp.Diff(got1, got2, protocmp.Transform())
	assert.Emptyf(t, diffOutput, "HTTPS filter chains differ for reordered listeners:\n%s", diffOutput)
}

func downstreamTLSContextFromTransportSocket(t *testing.T, ts *envoy_config_core_v3.TransportSocket) *envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext {
	t.Helper()

	require.NotNil(t, ts)
	typedConfig := ts.GetTypedConfig()
	require.NotNil(t, typedConfig)

	downstreamCtx := &envoy_extensions_transport_sockets_tls_v3.DownstreamTlsContext{}
	err := proto.Unmarshal(typedConfig.GetValue(), downstreamCtx)
	assert.NoError(t, err)

	return downstreamCtx
}

func testHTTPManagers(t *testing.T, translator *cecTranslator, m *model.Model) httpConnectionManagers {
	t.Helper()
	resources, err := translator.desiredHTTPRouteResources(m, nil, HTTPFilterContext{})
	require.NoError(t, err)
	return resources.managers
}

func testDesiredEnvoyListener(
	t *testing.T, translator *cecTranslator, m *model.Model,
) ([]ciliumv2.XDSResource, error) {
	t.Helper()
	return translator.desiredEnvoyListener(m, testHTTPManagers(t, translator, m))
}

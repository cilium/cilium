// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"testing"

	"k8s.io/apimachinery/pkg/types"

	envoy_config_cluster_v3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	ext_procv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	override_hostv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/load_balancing_policies/override_host/v3"
	envoy_config_tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	envoy_upstreams_http_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/operator/pkg/model"
	syncnames "github.com/cilium/cilium/pkg/secretsync/names"
)

func Test_withClusterLbPolicy(t *testing.T) {
	fn := withClusterLbPolicy(int32(envoy_config_cluster_v3.Cluster_LEAST_REQUEST))

	t.Run("input is nil", func(t *testing.T) {
		cluster := fn(nil)
		require.Nil(t, cluster)
	})

	t.Run("input is not nil", func(t *testing.T) {
		cluster := &envoy_config_cluster_v3.Cluster{}
		cluster = fn(cluster)
		require.Equal(t, envoy_config_cluster_v3.Cluster_LEAST_REQUEST, cluster.LbPolicy)
	})
}

func Test_withOutlierDetection(t *testing.T) {
	t.Run("input is nil", func(t *testing.T) {
		fn := withOutlierDetection(true)
		cluster := fn(nil)
		require.Nil(t, cluster)
	})

	t.Run("input is not nil", func(t *testing.T) {
		t.Run("enabled", func(t *testing.T) {
			fn := withOutlierDetection(true)
			cluster := &envoy_config_cluster_v3.Cluster{}
			cluster = fn(cluster)
			require.NotNil(t, cluster.OutlierDetection)
			require.True(t, cluster.OutlierDetection.SplitExternalLocalOriginErrors)
		})

		t.Run("disabled", func(t *testing.T) {
			fn := withOutlierDetection(false)
			cluster := &envoy_config_cluster_v3.Cluster{}
			cluster = fn(cluster)
			require.NotNil(t, cluster.OutlierDetection)
			require.False(t, cluster.OutlierDetection.SplitExternalLocalOriginErrors)
		})
	})
}

func Test_withConnectionTimeout(t *testing.T) {
	fn := withConnectionTimeout(10)

	t.Run("input is nil", func(t *testing.T) {
		cluster := fn(nil)
		require.Nil(t, cluster)
	})

	t.Run("input is not nil", func(t *testing.T) {
		cluster := &envoy_config_cluster_v3.Cluster{}
		cluster = fn(cluster)
		require.Equal(t, int64(10), cluster.ConnectTimeout.Seconds)
	})
}

func Test_httpCluster(t *testing.T) {
	c := &cecTranslator{Config: Config{ClusterConfig: ClusterConfig{
		IdleTimeoutSeconds:       60,
		MaxRequestsPerConnection: 1,
	}}}
	res, err := c.httpCluster("dummy-name", "dummy-name", false, "", nil)
	require.NoError(t, err)

	cluster := &envoy_config_cluster_v3.Cluster{}
	err = proto.Unmarshal(res.Value, cluster)

	require.NoError(t, err)
	require.Equal(t, "dummy-name", cluster.Name)
	require.Equal(t, &envoy_config_cluster_v3.Cluster_Type{
		Type: envoy_config_cluster_v3.Cluster_EDS,
	}, cluster.ClusterDiscoveryType)

	protocolOptions := &envoy_upstreams_http_v3.HttpProtocolOptions{}
	require.NoError(t, cluster.TypedExtensionProtocolOptions[httpProtocolOptionsType].UnmarshalTo(protocolOptions))
	require.Equal(t, int64(60), protocolOptions.CommonHttpProtocolOptions.IdleTimeout.Seconds)
	require.Equal(t, uint32(1), protocolOptions.CommonHttpProtocolOptions.MaxRequestsPerConnection.Value)
}

func Test_httpClusterWithTLSOriginationAllowsTLS13(t *testing.T) {
	c := &cecTranslator{}
	res, err := c.httpCluster("dummy-name", "dummy-name", false, "", &model.BackendTLSOrigination{
		SNI: "backend.example.com",
		CACertRef: &model.FullyQualifiedResource{
			Name:      "ca-cert",
			Namespace: "default",
		},
	})
	require.NoError(t, err)

	cluster := &envoy_config_cluster_v3.Cluster{}
	err = proto.Unmarshal(res.Value, cluster)
	require.NoError(t, err)
	require.Equal(t, "envoy.transport_sockets.tls", cluster.TransportSocket.Name)

	typedConfig := cluster.TransportSocket.ConfigType.(*envoy_config_core_v3.TransportSocket_TypedConfig)
	tlsContext := &envoy_config_tls.UpstreamTlsContext{}
	err = proto.Unmarshal(typedConfig.TypedConfig.Value, tlsContext)
	require.NoError(t, err)
	require.NotNil(t, tlsContext.CommonTlsContext.TlsParams)
	require.Equal(t, envoy_config_tls.TlsParameters_TLSv1_3, tlsContext.CommonTlsContext.TlsParams.TlsMaximumProtocolVersion)
}

func Test_desiredEnvoyCluster_sharedHTTPAndTLSRouteBackend(t *testing.T) {
	httpBackend := model.Backend{
		Namespace: "default", Name: "shared", Port: &model.BackendPort{Port: 8080},
		TLS: &model.BackendTLSOrigination{
			SNI:       "backend.example.test",
			CACertRef: &model.FullyQualifiedResource{Name: "ca-cert", Namespace: "default"},
		},
	}
	tcpBackend := model.Backend{Namespace: "default", Name: "shared", Port: &model.BackendPort{Port: 8080}}
	m := &model.Model{
		HTTP: []model.HTTPListener{{Routes: []model.HTTPRoute{{Backends: []model.Backend{httpBackend}}}}},
		TLS: []model.TLSListener{
			{Mode: model.TLSModePassthrough, Routes: []model.TLSRoute{{Backends: []model.Backend{tcpBackend}}}},
			{Mode: model.TLSModeTerminate, Routes: []model.TLSRoute{{Backends: []model.Backend{httpBackend}}}},
		},
	}

	c := &cecTranslator{}
	resources, err := c.desiredEnvoyCluster(m)
	require.NoError(t, err)
	require.Len(t, resources, 3)
	clusters := map[string]*envoy_config_cluster_v3.Cluster{}
	for _, resource := range resources {
		cluster := &envoy_config_cluster_v3.Cluster{}
		require.NoError(t, proto.Unmarshal(resource.Value, cluster))
		require.NotContains(t, clusters, cluster.Name)
		clusters[cluster.Name] = cluster
	}
	httpCluster := clusters["default:shared:8080"]
	tcpCluster := clusters["tcp:default:shared:8080"]
	require.NotNil(t, httpCluster)
	require.NotNil(t, tcpCluster)
	require.Equal(t, httpCluster.GetEdsClusterConfig().GetServiceName(), tcpCluster.GetEdsClusterConfig().GetServiceName())
	require.Contains(t, httpCluster.TypedExtensionProtocolOptions, httpProtocolOptionsType)
	require.NotNil(t, httpCluster.TransportSocket)
	require.Empty(t, tcpCluster.TypedExtensionProtocolOptions)
	require.Nil(t, tcpCluster.TransportSocket)

	terminatedRoute := m.TLS[1].Routes[0]
	tlsCluster := clusters[tcpProxyForTLSRoute(model.TLSModeTerminate, terminatedRoute, terminatedRoute.Backends).GetCluster()]
	require.NotNil(t, tlsCluster)
	require.Equal(t, "tcp:default:shared:8080:tls", tlsCluster.Name)
	require.Equal(t, tcpCluster.GetEdsClusterConfig().GetServiceName(), tlsCluster.GetEdsClusterConfig().GetServiceName())
	require.Empty(t, tlsCluster.TypedExtensionProtocolOptions)
	require.NotNil(t, tlsCluster.TransportSocket)
	require.Equal(t, httpCluster.TransportSocket, tlsCluster.TransportSocket)
}

func Test_withTLSOrigination(t *testing.T) {
	tls := &model.BackendTLSOrigination{
		SNI: "my-backend.svc.cluster.local",
		CACertRef: &model.FullyQualifiedResource{
			Name:      "my-ca-configmap",
			Namespace: "my-namespace",
		},
	}

	t.Run("uses configured secrets namespace in SDS name", func(t *testing.T) {
		fn := withTLSOrigination("my-secrets-ns", tls)
		cluster := fn(&envoy_config_cluster_v3.Cluster{})
		require.NotNil(t, cluster.TransportSocket)

		upstreamTLS := &envoy_config_tls.UpstreamTlsContext{}
		err := proto.Unmarshal(cluster.TransportSocket.GetTypedConfig().GetValue(), upstreamTLS)
		require.NoError(t, err)

		combined := upstreamTLS.CommonTlsContext.GetCombinedValidationContext()
		require.NotNil(t, combined)

		require.NotNil(t, combined.DefaultValidationContext)
		matchers := combined.DefaultValidationContext.GetMatchTypedSubjectAltNames()
		require.Len(t, matchers, 1)

		matcher := matchers[0]
		require.Equal(t, envoy_config_tls.SubjectAltNameMatcher_DNS, matcher.GetSanType())
		require.Equal(t, tls.SNI, matcher.GetMatcher().GetExact())

		sdsName := combined.ValidationContextSdsSecretConfig.GetName()
		require.Equal(t, syncnames.SyncedConfigMapSDSSecretName("my-secrets-ns", types.NamespacedName{Namespace: "my-namespace", Name: "my-ca-configmap"}), sdsName)
	})

	t.Run("default secrets namespace produces correct SDS name", func(t *testing.T) {
		fn := withTLSOrigination("cilium-secrets", tls)
		cluster := fn(&envoy_config_cluster_v3.Cluster{})
		require.NotNil(t, cluster.TransportSocket)

		upstreamTLS := &envoy_config_tls.UpstreamTlsContext{}
		err := proto.Unmarshal(cluster.TransportSocket.GetTypedConfig().GetValue(), upstreamTLS)
		require.NoError(t, err)

		combined := upstreamTLS.CommonTlsContext.GetCombinedValidationContext()
		require.NotNil(t, combined)

		require.NotNil(t, combined.DefaultValidationContext)
		matchers := combined.DefaultValidationContext.GetMatchTypedSubjectAltNames()
		require.Len(t, matchers, 1)

		matcher := matchers[0]
		require.Equal(t, envoy_config_tls.SubjectAltNameMatcher_DNS, matcher.GetSanType())
		require.Equal(t, tls.SNI, matcher.GetMatcher().GetExact())

		sdsName := combined.ValidationContextSdsSecretConfig.GetName()
		require.Equal(t, syncnames.SyncedConfigMapSDSSecretName("cilium-secrets", types.NamespacedName{Namespace: "my-namespace", Name: "my-ca-configmap"}), sdsName)
	})
}

func Test_tcpCluster(t *testing.T) {
	c := &cecTranslator{}
	res, err := c.httpCluster("dummy-name", "dummy-name", false, "", nil)
	require.NoError(t, err)

	cluster := &envoy_config_cluster_v3.Cluster{}
	err = proto.Unmarshal(res.Value, cluster)

	require.NoError(t, err)
	require.Equal(t, "dummy-name", cluster.Name)
	require.Equal(t, &envoy_config_cluster_v3.Cluster_Type{
		Type: envoy_config_cluster_v3.Cluster_EDS,
	}, cluster.ClusterDiscoveryType)
}

func extAuthBackend(ns, name string, port uint32, tls *model.BackendTLSOrigination) model.Backend {
	return model.Backend{
		Namespace: ns,
		Name:      name,
		Port:      &model.BackendPort{Port: port},
		TLS:       tls,
	}
}

func extAuthModel(protocol model.ExternalAuthProtocol, be model.Backend) *model.Model {
	return &model.Model{
		HTTP: []model.HTTPListener{
			{
				Routes: []model.HTTPRoute{
					{
						ExternalAuth: &model.HTTPExternalAuthFilter{
							Protocol: protocol,
							Backend:  be,
						},
					},
				},
			},
		},
	}
}

func Test_desiredEnvoyCluster_extProcSharesPortWithHTTPBackend(t *testing.T) {
	backend := model.Backend{
		Namespace: "default",
		Name:      "shared-service",
		Port:      &model.BackendPort{Port: 8080},
	}
	httpBackend := backend
	httpBackend.TLS = &model.BackendTLSOrigination{
		SNI:       "backend.example.com",
		CACertRef: &model.FullyQualifiedResource{Name: "ca-cert", Namespace: "default"},
	}
	m := &model.Model{HTTP: []model.HTTPListener{{Routes: []model.HTTPRoute{{
		Backends: []model.Backend{httpBackend},
		ExtensionRefFilter: &model.ExtensionRefFilter{
			Name:    "default/processor",
			Backend: &backend,
		},
	}}}}}

	i := &cecTranslator{}
	clusters, err := i.desiredEnvoyCluster(m)
	require.NoError(t, err)
	require.Len(t, clusters, 2)

	decoded := make(map[string]*envoy_config_cluster_v3.Cluster, len(clusters))
	for _, resource := range clusters {
		cluster := &envoy_config_cluster_v3.Cluster{}
		require.NoError(t, proto.Unmarshal(resource.Value, cluster))
		decoded[cluster.Name] = cluster
	}

	httpCluster := decoded[getClusterName(backend.Namespace, backend.Name, backend.Port.GetPort())]
	require.NotNil(t, httpCluster)
	require.NotNil(t, httpCluster.GetTransportSocket(), "ordinary backend must retain TLS")
	httpOptions := &envoy_upstreams_http_v3.HttpProtocolOptions{}
	require.NoError(t, httpCluster.TypedExtensionProtocolOptions[httpProtocolOptionsType].UnmarshalTo(httpOptions))
	require.NotNil(t, httpOptions.GetUseDownstreamProtocolConfig(), "ordinary HTTP backend must retain downstream protocol selection")
	require.Nil(t, httpOptions.GetExplicitHttpConfig())

	extProcClusterName := getExtProcClusterName(backend.Namespace, backend.Name, backend.Port.GetPort())
	extProcCluster := decoded[extProcClusterName]
	require.NotNil(t, extProcCluster)
	extProcOptions := &envoy_upstreams_http_v3.HttpProtocolOptions{}
	require.NoError(t, extProcCluster.TypedExtensionProtocolOptions[httpProtocolOptionsType].UnmarshalTo(extProcOptions))
	require.NotNil(t, extProcOptions.GetExplicitHttpConfig(), "ext_proc must use an explicit protocol")
	require.NotNil(t, extProcOptions.GetExplicitHttpConfig().GetHttp2ProtocolOptions(), "ext_proc must use HTTP/2")
	require.Nil(t, extProcOptions.GetUseDownstreamProtocolConfig())

	var filterConfig *ext_procv3.ExternalProcessor
	for _, filter := range i.getHTTPConnectionManagerHttpFilters(m) {
		if filter.GetName() == "envoy.filters.http.ext_proc/default/processor" {
			filterConfig = &ext_procv3.ExternalProcessor{}
			require.NoError(t, filter.GetTypedConfig().UnmarshalTo(filterConfig))
			break
		}
	}
	require.NotNil(t, filterConfig)
	require.Equal(t, extProcClusterName, filterConfig.GetGrpcService().GetEnvoyGrpc().GetClusterName())
	require.Equal(t, "default/shared-service:8080", extProcCluster.GetEdsClusterConfig().GetServiceName())
	require.Nil(t, extProcCluster.GetTransportSocket(), "ext_proc must not inherit TLS from the ordinary backend")
}

func Test_desiredEnvoyCluster_grpcExtAuthWithTLS(t *testing.T) {
	tls := &model.BackendTLSOrigination{
		SNI:       "authz.example.com",
		CACertRef: &model.FullyQualifiedResource{Name: "ca-cert", Namespace: "default"},
	}
	be := extAuthBackend("authns", "authsvc", 9001, tls)
	m := extAuthModel(model.ExternalAuthProtocolGRPC, be)

	c := &cecTranslator{}
	clusters, err := c.desiredEnvoyCluster(m)
	require.NoError(t, err)
	require.Len(t, clusters, 1)

	cluster := &envoy_config_cluster_v3.Cluster{}
	require.NoError(t, proto.Unmarshal(clusters[0].Value, cluster))

	require.Equal(t, "grpc:authns:authsvc:9001", cluster.Name)
	require.NotNil(t, cluster.TransportSocket, "expected TLS transport socket on gRPC ext_authz cluster")
	require.Equal(t, "envoy.transport_sockets.tls", cluster.TransportSocket.Name)

	typedConfig := cluster.TransportSocket.ConfigType.(*envoy_config_core_v3.TransportSocket_TypedConfig)
	tlsCtx := &envoy_config_tls.UpstreamTlsContext{}
	require.NoError(t, proto.Unmarshal(typedConfig.TypedConfig.Value, tlsCtx))
	require.Equal(t, "authz.example.com", tlsCtx.Sni)
}

func Test_desiredEnvoyCluster_httpExtAuthWithTLS(t *testing.T) {
	tls := &model.BackendTLSOrigination{
		SNI:       "authz.example.com",
		CACertRef: &model.FullyQualifiedResource{Name: "ca-cert", Namespace: "default"},
	}
	be := extAuthBackend("authns", "authsvc", 9001, tls)
	m := extAuthModel(model.ExternalAuthProtocolHTTP, be)

	c := &cecTranslator{}
	clusters, err := c.desiredEnvoyCluster(m)
	require.NoError(t, err)
	require.Len(t, clusters, 1)

	cluster := &envoy_config_cluster_v3.Cluster{}
	require.NoError(t, proto.Unmarshal(clusters[0].Value, cluster))

	require.Equal(t, "http:authns:authsvc:9001", cluster.Name)
	require.NotNil(t, cluster.TransportSocket, "expected TLS transport socket on HTTP ext_authz cluster")
	require.Equal(t, "envoy.transport_sockets.tls", cluster.TransportSocket.Name)

	typedConfig := cluster.TransportSocket.ConfigType.(*envoy_config_core_v3.TransportSocket_TypedConfig)
	tlsCtx := &envoy_config_tls.UpstreamTlsContext{}
	require.NoError(t, proto.Unmarshal(typedConfig.TypedConfig.Value, tlsCtx))
	require.Equal(t, "authz.example.com", tlsCtx.Sni)
}

func Test_getGRPCExtAuthBackends(t *testing.T) {
	grpcBe := extAuthBackend("ns", "grpc-svc", 8080, nil)
	httpBe := extAuthBackend("ns", "http-svc", 8081, nil)
	m := &model.Model{
		HTTP: []model.HTTPListener{
			{
				Routes: []model.HTTPRoute{
					{ExternalAuth: &model.HTTPExternalAuthFilter{Protocol: model.ExternalAuthProtocolGRPC, Backend: grpcBe}},
					{ExternalAuth: &model.HTTPExternalAuthFilter{Protocol: model.ExternalAuthProtocolHTTP, Backend: httpBe}},
					{ExternalAuth: &model.HTTPExternalAuthFilter{Protocol: model.ExternalAuthProtocolGRPC, Backend: grpcBe}},
				},
			},
		},
	}

	backends := getGRPCExtAuthBackends(m)
	require.Len(t, backends, 1)
	require.Equal(t, "grpc-svc", backends[0].Name)
}

func Test_getHTTPExtAuthBackends(t *testing.T) {
	grpcBe := extAuthBackend("ns", "grpc-svc", 8080, nil)
	httpBe := extAuthBackend("ns", "http-svc", 8081, nil)
	m := &model.Model{
		HTTP: []model.HTTPListener{
			{
				Routes: []model.HTTPRoute{
					{ExternalAuth: &model.HTTPExternalAuthFilter{Protocol: model.ExternalAuthProtocolGRPC, Backend: grpcBe}},
					{ExternalAuth: &model.HTTPExternalAuthFilter{Protocol: model.ExternalAuthProtocolHTTP, Backend: httpBe}},
					{ExternalAuth: &model.HTTPExternalAuthFilter{Protocol: model.ExternalAuthProtocolHTTP, Backend: httpBe}},
				},
			},
		},
	}

	backends := getHTTPExtAuthBackends(m)
	require.Len(t, backends, 1)
	require.Equal(t, "http-svc", backends[0].Name)
}

// endpoint picker test
func Test_desiredEnvoyCluster_epp(t *testing.T) {
	m := &model.Model{
		HTTP: []model.HTTPListener{
			{
				Routes: []model.HTTPRoute{
					{
						Backends: []model.Backend{
							{
								Name:      "llm-pool-shadow-service",
								Namespace: "default",
								Port:      &model.BackendPort{Port: 8000},
								EndpointPicker: &model.EndpointPicker{
									Name:        "llm-pool-epp",
									Namespace:   "default",
									Port:        9002,
									FailureMode: "FailClose",
								},
							},
						},
					},
				},
			},
		},
	}

	c := &cecTranslator{}
	clusters, err := c.desiredEnvoyCluster(m)
	require.NoError(t, err)

	byName := map[string]*envoy_config_cluster_v3.Cluster{}
	for _, res := range clusters {
		cl := &envoy_config_cluster_v3.Cluster{}
		require.NoError(t, proto.Unmarshal(res.Value, cl))
		byName[cl.Name] = cl
	}
	picker := m.HTTP[0].Routes[0].Backends[0].EndpointPicker
	eppName := getEPPClusterName(picker)
	epp, ok := byName[eppName]
	require.True(t, ok, "expected EPP cluster %q", eppName)

	require.Equal(t, &envoy_config_cluster_v3.Cluster_Type{
		Type: envoy_config_cluster_v3.Cluster_EDS,
	}, epp.ClusterDiscoveryType)

	require.Equal(t, getClusterServiceName("default", "llm-pool-epp", "9002"), epp.EdsClusterConfig.ServiceName)

	protocolOptions := &envoy_upstreams_http_v3.HttpProtocolOptions{}
	require.NoError(t, epp.TypedExtensionProtocolOptions[httpProtocolOptionsType].UnmarshalTo(protocolOptions))
	require.NotNil(t, protocolOptions.GetExplicitHttpConfig().GetHttp2ProtocolOptions(),
		"EPP cluster must speak HTTP/2 for ext_proc gRPC")
}

func Test_desiredEnvoyCluster_inferenceDestination(t *testing.T) {
	m := &model.Model{
		HTTP: []model.HTTPListener{{
			Routes: []model.HTTPRoute{{
				Backends: []model.Backend{{
					Name:      "llm-pool-shadow-service",
					Namespace: "default",
					Port:      &model.BackendPort{Port: 8000},
					EndpointPicker: &model.EndpointPicker{
						Name: "llm-pool-epp", Namespace: "default", Port: 9002, FailureMode: "FailClose",
					},
				}},
			}},
		}},
	}

	c := &cecTranslator{}
	clusters, err := c.desiredEnvoyCluster(m)
	require.NoError(t, err)

	byName := map[string]*envoy_config_cluster_v3.Cluster{}
	for _, res := range clusters {
		cl := &envoy_config_cluster_v3.Cluster{}
		require.NoError(t, proto.Unmarshal(res.Value, cl))
		byName[cl.Name] = cl
	}

	name := getClusterName("default", "llm-pool-shadow-service", "8000")
	cl, ok := byName[name]
	require.True(t, ok, "expected inference destination EDS cluster %q", name)

	require.Equal(t, envoy_config_cluster_v3.Cluster_EDS, cl.GetType())
	require.Equal(t, "default/llm-pool-shadow-service",
		cl.GetEdsClusterConfig().GetServiceName())

	// LB policy is override_host (reads the EPP destination header), round_robin fallback.
	pols := cl.GetLoadBalancingPolicy().GetPolicies()
	require.NotEmpty(t, pols)
	require.Equal(t, "envoy.load_balancing_policies.override_host",
		pols[0].GetTypedExtensionConfig().GetName())

	oh := &override_hostv3.OverrideHost{}
	require.NoError(t, pols[0].GetTypedExtensionConfig().GetTypedConfig().UnmarshalTo(oh))
	require.Len(t, oh.GetOverrideHostSources(), 1)
	require.Equal(t, "x-gateway-destination-endpoint", oh.GetOverrideHostSources()[0].GetHeader())

	// the pool must no longer emit an ORIGINAL_DST origdst: cluster.
	require.NotContains(t, byName, "origdst:default:llm-pool-shadow-service:8000",
		"pool backend should not emit an ORIGINAL_DST cluster")
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package envoy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	cilium "github.com/cilium/proxy/go/cilium/api"
	envoy_config_cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_endpoint "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_config_route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoy_http_router "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	envoy_config_http "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	envoy_config_tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	corev1 "k8s.io/api/core/v1"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/crypto/certificatemanager"
	"github.com/cilium/cilium/pkg/envoy/config"
	envoypolicy "github.com/cilium/cilium/pkg/envoy/policy"
	util "github.com/cilium/cilium/pkg/envoy/util"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/envoy/xdsnew"
	"github.com/cilium/cilium/pkg/envoy/xdsnew/typeurl"
	"github.com/cilium/cilium/pkg/flowdebug"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/node"
	nodetypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/proxy/accesslog"
	"github.com/cilium/cilium/pkg/revert"
	testipcache "github.com/cilium/cilium/pkg/testutils/ipcache"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
)

const (
	standaloneHeaderMatchSecretNamespace = "cilium-secrets"
	standaloneHeaderMatchSecretName      = "header-match-secret"
	standaloneHeaderMatchSecretValue     = "header-value-from-sds"
)

// This test is not run in CI and is meant to be run locally when iterating on the Envoy (xDS) integration.
// It tests the basic functionality of the standalone Envoy proxy, including starting the proxy, adding and removing resources, and handling NACKs from Envoy.
// To run the standalone_envoy_test, the following have to be met:
//
// - Environment variable `CILIUM_ENABLE_ENVOY_UNIT_TEST` must be set
// - `cilium-envoy-starter` and `cilium-envoy` must exist in the PATH
//   - if these were left running from a previous test, these must be killed
//     (`pkill -9 cilium-envoy`)
//   - `cilium-envoy-starter` must have capabilities CAP_NET_ADMIN and CAP_BPF
//     (`sudo setcap 'cap_net_admin,cap_bpf+pe' `which cilium-envoy-starter` `)
//   - note that 'setcap' can fail if the binary is on a filesystem mounted from the host that
//     does not support extended attributes. If running on a VM place the binaries to the native
//     Linux filesystem rather than a mount.
//
// Run the test: 'go test -run=TestEnvoy -timeout 30s -v ./pkg/envoy/.'
type EnvoySuite struct {
	tb        testing.TB
	waitGroup *completion.WaitGroup
}

func TestIsExpectedEnvoyWarning(t *testing.T) {
	tests := []struct {
		name    string
		message string
		adsMode bool
		want    bool
	}{
		{
			name:    "initial fetch timeout",
			message: "[gRPC config: initial fetch timed out for type.googleapis.com/example",
			want:    true,
		},
		{
			name:    "ADS secret response after unsubscribe",
			message: "[Ignoring unwatched type URL " + SecretTypeURL,
			adsMode: true,
			want:    true,
		},
		{
			name:    "ADS endpoint response after unsubscribe",
			message: "[Ignoring unwatched type URL " + EndpointTypeURL,
			adsMode: true,
			want:    true,
		},
		{
			name:    "split endpoint response",
			message: "[Ignoring unwatched type URL " + EndpointTypeURL,
		},
		{
			name:    "unrelated ADS warning",
			message: "[Ignoring unwatched type URL " + ListenerTypeURL,
			adsMode: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isExpectedEnvoyWarning(tt.message, tt.adsMode))
		})
	}
}

func setupEnvoySuite(tb testing.TB) *EnvoySuite {
	return &EnvoySuite{
		tb: tb,
	}
}

var ADS_RESOURCES = xds.Resources{
	Listeners: map[string]*envoy_config_listener.Listener{
		"listener1": {
			Name: "listener1",
			Address: &envoy_config_core.Address{
				Address: &envoy_config_core.Address_SocketAddress{
					SocketAddress: &envoy_config_core.SocketAddress{
						Protocol: envoy_config_core.SocketAddress_TCP,
						Address:  "0.0.0.0",
						PortSpecifier: &envoy_config_core.SocketAddress_PortValue{
							PortValue: 8080,
						},
					},
				},
			},
			ListenerFilters: []*envoy_config_listener.ListenerFilter{{
				Name: "cilium.bpf_metadata",
				ConfigType: &envoy_config_listener.ListenerFilter_TypedConfig{
					TypedConfig: ToAny(&cilium.BpfMetadata{
						ProxyId:  15,
						IsL7Lb:   true,
						UseNphds: true,
						CiliumConfigSource: &envoy_config_core.ConfigSource{
							ConfigSourceSpecifier: &envoy_config_core.ConfigSource_Ads{
								Ads: &envoy_config_core.AggregatedConfigSource{},
							},
						},
					}),
				},
			}},
			FilterChains: []*envoy_config_listener.FilterChain{
				{
					Filters: []*envoy_config_listener.Filter{{
						Name: "envoy.http_connection_manager",
						ConfigType: &envoy_config_listener.Filter_TypedConfig{
							TypedConfig: ToAny(&envoy_config_http.HttpConnectionManager{
								StatPrefix: "http_proxy",
								RouteSpecifier: &envoy_config_http.HttpConnectionManager_Rds{
									Rds: &envoy_config_http.Rds{
										RouteConfigName: "routeConfig1",
										ConfigSource: &envoy_config_core.ConfigSource{
											ConfigSourceSpecifier: &envoy_config_core.ConfigSource_Ads{
												Ads: &envoy_config_core.AggregatedConfigSource{},
											},
										},
									},
								},
							}),
						},
					}},
				},
			},
		},
	},
	Clusters: map[string]*envoy_config_cluster.Cluster{
		"cluster1": {
			Name:                 "cluster1",
			ClusterDiscoveryType: &envoy_config_cluster.Cluster_Type{Type: envoy_config_cluster.Cluster_ORIGINAL_DST},
			ConnectTimeout:       &durationpb.Duration{Seconds: 600, Nanos: 0},
			CleanupInterval:      &durationpb.Duration{Seconds: 1000, Nanos: 500000000},
			LbPolicy:             envoy_config_cluster.Cluster_CLUSTER_PROVIDED,
			TransportSocket: &envoy_config_core.TransportSocket{
				Name: "cluster1.tls_wrapper",
				ConfigType: &envoy_config_core.TransportSocket_TypedConfig{
					TypedConfig: ToAny(
						&envoy_config_tls.UpstreamTlsContext{
							CommonTlsContext: &envoy_config_tls.CommonTlsContext{
								TlsCertificateSdsSecretConfigs: []*envoy_config_tls.SdsSecretConfig{
									{
										Name: "secret1",
										SdsConfig: &envoy_config_core.ConfigSource{
											ConfigSourceSpecifier: &envoy_config_core.ConfigSource_Ads{
												Ads: &envoy_config_core.AggregatedConfigSource{},
											},
										},
									},
								},
							},
						},
					),
				},
			},
		},
	},
	Secrets: map[string]*envoy_config_tls.Secret{
		"secret1": {
			Name: "secret1",
			Type: &envoy_config_tls.Secret_TlsCertificate{
				TlsCertificate: &envoy_config_tls.TlsCertificate{
					CertificateChain: &envoy_config_core.DataSource{
						Specifier: &envoy_config_core.DataSource_InlineBytes{
							InlineBytes: []byte{1, 2, 3},
						},
					},
					PrivateKey: &envoy_config_core.DataSource{
						Specifier: &envoy_config_core.DataSource_InlineBytes{
							InlineBytes: []byte{4, 5, 6},
						},
					},
				},
			},
		},
	},
	Routes: map[string]*envoy_config_route.RouteConfiguration{
		"routeConfig1": {
			Name: "routeConfig1",
		},
	},
}

func validADSTestResources(t *testing.T) xds.Resources {
	t.Helper()
	// Positive tests must not race their Listener ACK against the SDS NACK of
	// the placeholder bytes in ADS_RESOURCES. A NACK can undo the whole API
	// transaction, including its Listener, Cluster and Route changes.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	secret := proto.Clone(ADS_RESOURCES.Secrets["secret1"]).(*envoy_config_tls.Secret)
	secret.GetTlsCertificate().CertificateChain.Specifier = &envoy_config_core.DataSource_InlineBytes{
		InlineBytes: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}),
	}
	secret.GetTlsCertificate().PrivateKey.Specifier = &envoy_config_core.DataSource_InlineBytes{
		InlineBytes: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}),
	}
	resources := ADS_RESOURCES
	resources.Secrets = maps.Clone(resources.Secrets)
	resources.Secrets[secret.Name] = secret
	return resources
}

func (s *EnvoySuite) waitForProxyCompletion() error {
	start := time.Now()
	s.tb.Log("Waiting for proxy updates to complete...")
	err := s.waitGroup.Wait()
	s.tb.Log("Wait time for proxy updates: ", time.Since(start))
	return err
}

func runStandaloneADSModes(t *testing.T, run func(*testing.T, config.XDSMode)) {
	t.Helper()
	if os.Getenv("CILIUM_ENABLE_ENVOY_UNIT_TEST") == "" {
		t.Skip("skipping envoy unit test; CILIUM_ENABLE_ENVOY_UNIT_TEST not set")
	}
	for _, mode := range []config.XDSMode{config.EnvoyXDSModeADS, config.EnvoyXDSModeDeltaADS} {
		t.Run(string(mode), func(t *testing.T) {
			run(t, mode)
		})
	}
}

func TestEnvoyAds(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAds)
}

func testEnvoyAds(t *testing.T, mode config.XDSMode) {
	s := setupEnvoySuite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	s.waitGroup = completion.NewWaitGroup(ctx)

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)

	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()
	logger := hivetest.Logger(t)

	xdsServer := newTestADSServer(t, logger, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      mode,
		},
		certificatemanager.NewMockSecretManagerInline(), nil)
	require.NotNil(t, xdsServer)

	go func() {
		require.NoError(t, xdsServer.run(t.Context()))
	}()
	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		require.NoError(t, accessLogServer.run(t.Context()))
	}()

	// launch debug variant of the Envoy proxy
	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         15,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	t.Log("started Envoy")

	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	t.Log("adding metrics listener")
	xdsServer.AddMetricsListener(ctx, 9964, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding metrics listener")
	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("adding listener1")
	xdsServer.AddListener(ctx, "listener1", policy.ParserTypeHTTP, 8081, true, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("adding listener2")
	xdsServer.AddListener(ctx, "listener2", policy.ParserTypeHTTP, 8082, true, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("adding listener3")
	xdsServer.AddListener(ctx, "listener3", policy.ParserTypeHTTP, 8083, false, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("completed adding listener1, listener2, listener3")

	s.waitGroup = completion.NewWaitGroup(ctx)
	// Remove listener3
	t.Log("removing listener 3")
	xdsServer.RemoveListener(ctx, "listener3", s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed removing listener 3")
	s.waitGroup = completion.NewWaitGroup(ctx)

	// Add listener3 again
	t.Log("adding listener 3")
	xdsServer.AddListener(ctx, "listener3", policy.ParserTypeHTTP, 8083, false, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding listener 3")
	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("stopping Envoy")
	stopEnvoy()

	time.Sleep(2 * time.Second) // Wait for Envoy to really terminate.

	// Remove listener3 again, and wait for timeout after stopping Envoy.
	t.Log("removing listener 3")
	xdsServer.RemoveListener(ctx, "listener3", s.waitGroup)
	err = s.waitForProxyCompletion()
	require.Error(t, err)
	t.Logf("failed to remove listener 3: %s", err)
}

func TestEnvoyAdsResourcesHandling(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsResourcesHandling)
}

func testEnvoyAdsResourcesHandling(t *testing.T, mode config.XDSMode) {
	s := setupEnvoySuite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	s.waitGroup = completion.NewWaitGroup(ctx)

	resources := validADSTestResources(t)

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)

	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()

	logger := hivetest.Logger(t)

	xdsServer := newTestADSServer(t, logger, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      mode,
		},
		certificatemanager.NewMockSecretManagerInline(), nil)
	require.NotNil(t, xdsServer)

	go func() {
		require.NoError(t, xdsServer.run(t.Context()))
	}()
	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		require.NoError(t, accessLogServer.run(t.Context()))
	}()

	// launch debug variant of the Envoy proxy
	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         15,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	t.Log("started Envoy")

	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	t.Log("adding admin listener")
	xdsServer.AddAdminListener(ctx, 19001, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding metrics listener")

	s.waitGroup = completion.NewWaitGroup(ctx)
	t.Log("Upserting Envoy resources")
	endpoints := []*testableEndpointUpdater{
		{id: 40, ipv4: "10.0.0.4"},
		{id: 30, ipv4: "10.0.0.3"},
	}
	for _, endpoint := range endpoints {
		seedADSNetworkPolicy(t, xdsServer, endpoint)
	}
	err = xdsServer.UpsertEnvoyResources(ctx, resources, s.waitGroup)
	require.NoError(t, err)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)

	t.Log("updating an ADS listener additional address with SO_REUSEPORT disabled")
	oldListener := proto.Clone(ADS_RESOURCES.Listeners["listener1"]).(*envoy_config_listener.Listener)
	oldListener.Name = "listener-address-update"
	oldAddresses := testListenerWithPorts(18080, 18443)
	oldListener.Address = oldAddresses.Address
	oldListener.AdditionalAddresses = oldAddresses.AdditionalAddresses
	oldListener.EnableReusePort = wrapperspb.Bool(false)
	oldListenerResources := xds.NewResources()
	oldListenerResources.Listeners[oldListener.Name] = oldListener
	s.waitGroup = completion.NewWaitGroup(ctx)
	require.NoError(t, xdsServer.UpsertEnvoyResources(ctx, oldListenerResources, s.waitGroup))
	require.NoError(t, s.waitForProxyCompletion())

	newListener := proto.Clone(oldListener).(*envoy_config_listener.Listener)
	newAddresses := testListenerWithPorts(18080, 18444)
	newListener.Address = newAddresses.Address
	newListener.AdditionalAddresses = newAddresses.AdditionalAddresses
	newListenerResources := xds.NewResources()
	newListenerResources.Listeners[newListener.Name] = newListener
	require.NoError(t, xdsServer.UpdateEnvoyResources(ctx, oldListenerResources, newListenerResources, nil))
	s.waitGroup = completion.NewWaitGroup(ctx)
	require.NoError(t, xdsServer.DeleteEnvoyResources(ctx, newListenerResources, s.waitGroup))
	require.NoError(t, s.waitForProxyCompletion())
	t.Log("completed updating an ADS listener additional address")

	t.Log("Updating Envoy resources")
	s.waitGroup = completion.NewWaitGroup(ctx)
	updatedResources := resources
	updatedResources.Secrets = maps.Clone(resources.Secrets)
	for k := range updatedResources.Secrets {
		delete(updatedResources.Secrets, k)
	}
	endpoints[0].ipv4 = "10.0.0.9"
	err = xdsServer.UpdateEnvoyResources(ctx, resources, updatedResources, s.waitGroup)
	require.NoError(t, err)
	seedADSNetworkPolicy(t, xdsServer, endpoints[0])
	err = s.waitForProxyCompletion()
	require.NoError(t, err)

	t.Log("Deleting Envoy resources")
	s.waitGroup = completion.NewWaitGroup(ctx)
	err = xdsServer.DeleteEnvoyResources(ctx, resources, s.waitGroup)
	require.NoError(t, err)
	err = s.waitForProxyCompletion()
	require.NoError(t, err)

	t.Log("stopping Envoy")
	stopEnvoy()
}

func TestEnvoyAdsNetworkPoliciesHandling(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsNetworkPoliciesHandling)
}

func testEnvoyAdsNetworkPoliciesHandling(t *testing.T, mode config.XDSMode) {
	s := setupEnvoySuite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	s.waitGroup = completion.NewWaitGroup(ctx)

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)

	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()

	logger := hivetest.Logger(t)

	xdsServer := newTestADSServer(t, logger, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      mode,
		},
		certificatemanager.NewMockSecretManagerInline(), nil)
	require.NotNil(t, xdsServer)

	go func() {
		require.NoError(t, xdsServer.run(t.Context()))
	}()
	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		require.NoError(t, accessLogServer.run(t.Context()))
	}()

	// launch debug variant of the Envoy proxy
	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         15,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	t.Log("started Envoy")

	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	// Step 1: Upsert base Envoy resources and the separate endpoint policies.
	t.Log("upserting base ADS resources with network policies")
	endpoints := adsTestEndpoints()
	for _, ep := range endpoints {
		seedADSNetworkPolicy(t, xdsServer, ep)
	}
	err = xdsServer.UpsertEnvoyResources(ctx, validADSTestResources(t), s.waitGroup)
	require.NoError(t, err)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed upserting base resources")

	// Step 2: Read each policy by endpoint ID and verify its IP addresses.
	t.Log("getting endpoint network policies")
	for _, ep := range endpoints {
		policy := cachedNetworkPolicy(t, xdsServer.cache, localNodeID, strconv.FormatUint(ep.id, 10))
		require.Equal(t, ep.id, policy.GetEndpointId())
		require.Equal(t, ep.GetPolicyNames(), policy.GetEndpointIps())
		requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "NetworkPoliciesConfigDump", ep.ipv4)
	}

	// Step 3: An unknown policy name returns no resource.
	t.Log("getting nonexistent network policy")
	requireNoCachedResource(t, xdsServer.cache, localNodeID, NetworkPolicyTypeURL, "nonexistent")

	// Step 4: Remove endpoint 40's policy without affecting endpoint 30.
	t.Log("removing network policy for endpoint 40")
	s.waitGroup = completion.NewWaitGroup(ctx)
	xdsServer.RemoveNetworkPolicy(ctx, endpoints[0])

	// Verify removal
	requireNoCachedResource(t, xdsServer.cache, localNodeID, NetworkPolicyTypeURL, "40")
	policy := cachedNetworkPolicy(t, xdsServer.cache, localNodeID, "30")
	require.Equal(t, uint64(30), policy.GetEndpointId())
	require.Equal(t, endpoints[1].GetPolicyNames(), policy.GetEndpointIps())
	require.Eventually(t, func() bool {
		dump, err := envoyProxy.GetAdminClient().Get("config_dump")
		return err == nil &&
			!configDumpContains(dump, "NetworkPoliciesConfigDump", endpoints[0].ipv4) &&
			configDumpContains(dump, "NetworkPoliciesConfigDump", endpoints[1].ipv4)
	}, 5*time.Second, 100*time.Millisecond, "Envoy must remove only endpoint 40's policy")
	t.Log("completed removing network policy for endpoint 40")

	// Step 5: Remove the remaining endpoint's policy.
	t.Log("removing network policy for endpoint 30")
	xdsServer.RemoveNetworkPolicy(ctx, endpoints[1])

	for _, ep := range endpoints {
		requireNoCachedResource(t, xdsServer.cache, localNodeID, NetworkPolicyTypeURL, strconv.FormatUint(ep.id, 10))
	}
	require.Eventually(t, func() bool {
		dump, err := envoyProxy.GetAdminClient().Get("config_dump")
		if err != nil || !json.Valid([]byte(dump)) {
			return false
		}
		for _, ep := range endpoints {
			if configDumpContains(dump, "NetworkPoliciesConfigDump", ep.ipv4) {
				return false
			}
		}
		return true
	}, 5*time.Second, 100*time.Millisecond, "Envoy must remove both endpoint policies")
	t.Log("completed removing remaining network policy")

	t.Log("stopping Envoy")
	stopEnvoy()
}

// Regression test for https://github.com/cilium/cilium/issues/47624.
func TestEnvoyAdsNetworkPolicyUnsubscribeAfterLastListener(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsNetworkPolicyUnsubscribeAfterLastListener)
}

func testEnvoyAdsNetworkPolicyUnsubscribeAfterLastListener(t *testing.T, mode config.XDSMode) {
	s := setupEnvoySuite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	s.waitGroup = completion.NewWaitGroup(ctx)

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)

	envoyLogPath := filepath.Join(testRunDir, "cilium-envoy.log")
	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelWarn))

	xdsServer := newTestADSServer(t, logger, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      mode,
		},
		certificatemanager.NewMockSecretManagerInline(), nil)
	require.NotNil(t, xdsServer)

	go func() {
		runErr := xdsServer.run(ctx)
		require.NoError(t, runErr)
	}()
	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		runErr := accessLogServer.run(ctx)
		require.NoError(t, runErr)
	}()

	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        envoyLogPath,
		baseID:                         15,
		connectTimeout:                 1,
		drainTimeSeconds:               1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	resources := validADSTestResources(t)
	ep := adsTestEndpoints()[0]
	seedADSNetworkPolicy(t, xdsServer, ep)

	t.Log("upserting a listener and its network policy")
	err = xdsServer.UpsertEnvoyResources(ctx, resources, s.waitGroup)
	require.NoError(t, err)
	require.NoError(t, s.waitForProxyCompletion())
	requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "NetworkPoliciesConfigDump", "10.0.0.1")

	// Keep the NetworkPolicy resource in the server snapshot while removing the
	// final listener. In ADS mode, the NPDS watch must remain active for the
	// lifetime of the stream.
	s.waitGroup = completion.NewWaitGroup(ctx)
	t.Log("removing the final network-policy listener")
	err = xdsServer.UpdateEnvoyResources(ctx,
		xds.Resources{Listeners: resources.Listeners},
		xds.Resources{},
		s.waitGroup,
	)
	require.NoError(t, err)
	require.NoError(t, s.waitForProxyCompletion())

	// Wait past listener drain to ensure the policy map is not destroyed with
	// the final listener.
	time.Sleep(2 * time.Second)
	requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "NetworkPoliciesConfigDump", "10.0.0.1")

	unwatchedNetworkPolicy := "Ignoring unwatched type URL " + NetworkPolicyTypeURL
	baselineWarnings := countEnvoyLogOccurrences(t, envoyLogPath, unwatchedNetworkPolicy)

	t.Log("updating the retained network policy after final listener removal")
	ep.ipv4 = "10.0.0.9"
	seedADSNetworkPolicy(t, xdsServer, ep)
	policy := cachedNetworkPolicy(t, xdsServer.cache, localNodeID, "40")
	require.Equal(t, uint64(40), policy.GetEndpointId())
	require.Equal(t, ep.GetPolicyNames(), policy.GetEndpointIps())
	requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "NetworkPoliciesConfigDump", "10.0.0.9")
	requireNoRepeatedEnvoyLog(t, envoyLogPath, unwatchedNetworkPolicy, baselineWarnings, 2*time.Second)

	stopEnvoy()
}

func cleanupStandaloneEnvoy(t *testing.T, envoyProxy *StandaloneEnvoy) func() {
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			require.NoError(t, envoyProxy.Stop())
		})
	}
	t.Cleanup(stop)
	return stop
}

func newStandaloneTestPolicyRepo(t *testing.T, logger *slog.Logger, secretManager certificatemanager.SecretManager, includeHeaderMatchSecret bool) (*policy.Repository, *identity.Identity) {
	localIdentity := identity.NewIdentity(9001, labels.LabelArray{
		labels.NewLabel("id", "a", labels.LabelSourceK8s),
	}.Labels())
	idCache := maps.Clone(IdentityCache)
	idCache[localIdentity.ID] = localIdentity.Labels
	idMgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(
		logger,
		cmtypes.DefaultClusterInfo,
		idCache,
		nil,
		envoypolicy.NewEnvoyL7RulesTranslator(logger, secretManager),
		idMgr,
		testpolicy.NewPolicyMetricsNoop(),
	)
	// Production keeps the repository's subject selector cache synchronized
	// through IdentityPolicyComputer. This test computes policy directly, so
	// mirror the identity add/remove notifications here.
	idMgr.Add(localIdentity)
	repo.UpdateIdentities(identity.IdentityMap{localIdentity.ID: localIdentity.Labels}, nil)
	t.Cleanup(func() {
		repo.UpdateIdentities(nil, identity.IdentityMap{localIdentity.ID: localIdentity.Labels})
		idMgr.Remove(localIdentity)
	})

	ingressHTTPRules := []api.PortRuleHTTP{*PortRuleHTTP1, *PortRuleHTTP2}
	if includeHeaderMatchSecret {
		ingressHTTPRules = append(ingressHTTPRules, api.PortRuleHTTP{
			Path:   "/secret",
			Method: "GET",
			HeaderMatches: []*api.HeaderMatch{{
				Mismatch: api.MismatchActionAdd,
				Name:     "VeryImportantHeader",
				Secret: &api.Secret{
					Namespace: standaloneHeaderMatchSecretNamespace,
					Name:      standaloneHeaderMatchSecretName,
				},
			}},
		})
	}

	rule := &api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("id=a")),
		Ingress: []api.IngressRule{{
			IngressCommonRule: api.IngressCommonRule{
				FromEndpoints: []api.EndpointSelector{EndpointSelector1},
			},
			ToPorts: []api.PortRule{{
				Ports: []api.PortProtocol{{
					Port:     "80",
					Protocol: api.ProtoTCP,
				}},
				Rules: &api.L7Rules{
					HTTP: ingressHTTPRules,
				},
			}},
		}},
		Egress: []api.EgressRule{{
			EgressCommonRule: api.EgressCommonRule{
				ToEndpoints: []api.EndpointSelector{EndpointSelector2},
			},
			ToPorts: []api.PortRule{{
				Ports: []api.PortProtocol{{
					Port:     "8080",
					Protocol: api.ProtoTCP,
				}},
				Rules: &api.L7Rules{
					HTTP: []api.PortRuleHTTP{*PortRuleHTTP1},
				},
			}},
		}},
	}
	require.NoError(t, rule.ValidateAndSanitize())
	repo.MustAddList(api.Rules{rule})

	return repo, localIdentity
}

func standaloneHeaderMatchSecret() *envoy_config_tls.Secret {
	return &envoy_config_tls.Secret{
		Name: standaloneHeaderMatchSDSSecretName(),
		Type: &envoy_config_tls.Secret_GenericSecret{
			GenericSecret: &envoy_config_tls.GenericSecret{
				Secret: &envoy_config_core.DataSource{
					Specifier: &envoy_config_core.DataSource_InlineString{
						InlineString: standaloneHeaderMatchSecretValue,
					},
				},
			},
		},
	}
}

func standaloneHeaderMatchSDSSecretName() string {
	return standaloneHeaderMatchSecretNamespace + "/" + standaloneHeaderMatchSecretName
}

func newStandaloneTestEndpointPolicy(t *testing.T, logger *slog.Logger, repo policy.PolicyRepository, localIdentity *identity.Identity) (*listenerProxyUpdaterMock, *policy.EndpointPolicy) {
	policyOwner := &listenerProxyUpdaterMock{
		ProxyUpdaterMock:   ep,
		listenerProxyPorts: map[string]uint16{},
	}
	selPolicy, _, err := repo.ComputeSelectorPolicy(localIdentity)
	require.NoError(t, err)
	t.Cleanup(func() { selPolicy.Supersede() })

	epp := selPolicy.DistillPolicy(logger, policyOwner, nil)
	t.Cleanup(func() {
		_ = epp.Ready()
		epp.Detach(logger)
	})

	return policyOwner, epp
}

func TestEnvoyDelta(t *testing.T) {
	s := setupEnvoySuite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	s.waitGroup = completion.NewWaitGroup(ctx)

	if os.Getenv("CILIUM_ENABLE_ENVOY_UNIT_TEST") == "" {
		t.Skip("skipping envoy unit test; CILIUM_ENABLE_ENVOY_UNIT_TEST not set")
	}

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)

	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()

	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	secretManager := certificatemanager.NewMockSecretManagerSDS()
	repo, localIdentity := newStandaloneTestPolicyRepo(t, logger, secretManager, true)
	policyOwner, epp := newStandaloneTestEndpointPolicy(t, logger, repo, localIdentity)

	xdsServer := newXDSServer(logger, nil, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			useNPHDS:          true,
			useSDS:            true,
			envoyXDSMode:      config.EnvoyXDSModeDeltaSplit,
		},
		secretManager)
	require.NotNil(t, xdsServer)
	xdsServer.l7RulesTranslator = envoypolicy.NewEnvoyL7RulesTranslator(logger, secretManager)

	go func() {
		err = xdsServer.run(ctx)
		require.NoError(t, err)
	}()

	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		err = accessLogServer.run(t.Context())
		require.NoError(t, err)
	}()

	// launch debug variant of the Envoy proxy
	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         15,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		idleTimeout:                    60,
		maxConcurrentRetries:           128,
		maxConnections:                 1024,
		maxRequests:                    1024,
		maxPendingRequests:             1024,
		xdsMode:                        config.EnvoyXDSModeDeltaSplit,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	t.Log("started Envoy")

	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	t.Log("adding metrics listener")
	xdsServer.AddMetricsListener(ctx, 9964, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding metrics listener")
	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("adding listener1")
	xdsServer.AddListener(ctx, "listener1", policy.ParserTypeHTTP, 8081, true, false, s.waitGroup)

	t.Log("adding listener2")
	xdsServer.AddListener(ctx, "listener2", policy.ParserTypeHTTP, 8082, true, false, s.waitGroup)

	t.Log("adding listener3")
	xdsServer.AddListener(ctx, "listener3", policy.ParserTypeHTTP, 8083, false, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding listener1, listener2, listener3")
	s.waitGroup = completion.NewWaitGroup(ctx)

	// Remove listener3
	t.Log("removing listener 3")
	xdsServer.RemoveListener(ctx, "listener3", s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed removing listener 3")
	s.waitGroup = completion.NewWaitGroup(ctx)

	// Add listener3 again
	t.Log("adding listener 3")
	xdsServer.AddListener(t.Context(), "listener3", policy.ParserTypeHTTP, 8083, false, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding listener 3")

	err = xdsServer.UpsertEnvoyResources(ctx, xds.Resources{Secrets: map[string]*envoy_config_tls.Secret{
		standaloneHeaderMatchSDSSecretName(): standaloneHeaderMatchSecret()}}, nil)
	require.NoError(t, err)
	t.Log("completed adding HeaderMatch SDS Secret")

	// Push Network Policies with Selectors
	s.waitGroup = completion.NewWaitGroup(ctx)
	var policyRevertible revert.Revertible
	err, policyRevertible = xdsServer.UpdateNetworkPolicy(t.Context(), policyOwner, epp, s.waitGroup)
	require.NoError(t, err)
	if policyRevertible != nil {
		policyRevertible.Finalize()
	}
	err = s.waitForProxyCompletion()
	require.NoError(t, err)

	requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "NetworkPoliciesConfigDump", `"value_sds_secret":"`+standaloneHeaderMatchSDSSecretName()+`"`)
	requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "SecretsConfigDump", standaloneHeaderMatchSDSSecretName())
	t.Log("completed adding NetworkPolicy")

	time.Sleep(5 * time.Second) // Wait for Envoy to really terminate.

	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("stopping Envoy")
	stopEnvoy()

	time.Sleep(2 * time.Second) // Wait for Envoy to really terminate.

	// Remove listener3 again, and wait for timeout after stopping Envoy.
	t.Log("removing listener 3")
	xdsServer.RemoveListener(ctx, "listener3", s.waitGroup)
	err = s.waitForProxyCompletion()
	require.Error(t, err)
	t.Logf("failed to remove listener 3: %s", err)
}

func TestEnvoy(t *testing.T) {
	s := setupEnvoySuite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	s.waitGroup = completion.NewWaitGroup(ctx)

	if os.Getenv("CILIUM_ENABLE_ENVOY_UNIT_TEST") == "" {
		t.Skip("skipping envoy unit test; CILIUM_ENABLE_ENVOY_UNIT_TEST not set")
	}

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)

	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()

	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	secretManager := certificatemanager.NewMockSecretManagerSDS()
	repo, localIdentity := newStandaloneTestPolicyRepo(t, logger, secretManager, true)
	policyOwner, epp := newStandaloneTestEndpointPolicy(t, logger, repo, localIdentity)

	xdsServer := newXDSServer(logger, nil, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			useNPHDS:          true,
			useSDS:            true,
			envoyXDSMode:      config.EnvoyXDSModeSplit,
		},
		secretManager)
	require.NotNil(t, xdsServer)
	xdsServer.l7RulesTranslator = envoypolicy.NewEnvoyL7RulesTranslator(logger, secretManager)

	go func() {
		err = xdsServer.run(ctx)
		require.NoError(t, err)
	}()

	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		err = accessLogServer.run(t.Context())
		require.NoError(t, err)
	}()

	// launch debug variant of the Envoy proxy
	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         15,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		idleTimeout:                    60,
		maxConcurrentRetries:           128,
		maxConnections:                 1024,
		maxRequests:                    1024,
		maxPendingRequests:             1024,
		xdsMode:                        config.EnvoyXDSModeSplit,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	t.Log("started Envoy")

	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	t.Log("adding metrics listener")
	xdsServer.AddMetricsListener(ctx, 9964, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding metrics listener")
	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("adding listener1")
	xdsServer.AddListener(ctx, "listener1", policy.ParserTypeHTTP, 8081, true, false, s.waitGroup)

	t.Log("adding listener2")
	xdsServer.AddListener(ctx, "listener2", policy.ParserTypeHTTP, 8082, true, false, s.waitGroup)

	t.Log("adding listener3")
	xdsServer.AddListener(ctx, "listener3", policy.ParserTypeHTTP, 8083, false, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding listener1, listener2, listener3")
	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("updating a listener additional address with SO_REUSEPORT disabled")
	oldListener := xdsServer.getListenerConf("listener-address-update", policy.ParserTypeHTTP, 18080, true, false)
	oldAddresses := testListenerWithPorts(18080, 18443)
	oldListener.Address = oldAddresses.Address
	oldListener.AdditionalAddresses = oldAddresses.AdditionalAddresses
	oldListener.EnableReusePort = wrapperspb.Bool(false)
	oldResources := xds.NewResources()
	oldResources.Listeners[oldListener.Name] = oldListener
	require.NoError(t, xdsServer.UpsertEnvoyResources(ctx, oldResources, nil))

	newListener := xdsServer.getListenerConf("listener-address-update", policy.ParserTypeHTTP, 18080, true, false)
	newAddresses := testListenerWithPorts(18080, 18444)
	newListener.Address = newAddresses.Address
	newListener.AdditionalAddresses = newAddresses.AdditionalAddresses
	newListener.EnableReusePort = wrapperspb.Bool(false)
	newResources := xds.NewResources()
	newResources.Listeners[newListener.Name] = newListener
	require.NoError(t, xdsServer.UpdateEnvoyResources(ctx, oldResources, newResources, nil))
	require.NoError(t, xdsServer.DeleteEnvoyResources(ctx, newResources, nil))
	t.Log("completed updating a listener additional address")

	// Remove listener3
	t.Log("removing listener 3")
	xdsServer.RemoveListener(ctx, "listener3", s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed removing listener 3")
	s.waitGroup = completion.NewWaitGroup(ctx)

	// Add listener3 again
	t.Log("adding listener 3")
	xdsServer.AddListener(t.Context(), "listener3", policy.ParserTypeHTTP, 8083, false, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding listener 3")

	err = xdsServer.UpsertEnvoyResources(ctx, xds.Resources{Secrets: map[string]*envoy_config_tls.Secret{
		standaloneHeaderMatchSDSSecretName(): standaloneHeaderMatchSecret()}}, nil)
	require.NoError(t, err)
	t.Log("completed adding HeaderMatch SDS Secret")

	// Push Network Policies with Selectors
	s.waitGroup = completion.NewWaitGroup(ctx)
	var policyRevertible revert.Revertible
	err, policyRevertible = xdsServer.UpdateNetworkPolicy(t.Context(), policyOwner, epp, s.waitGroup)
	require.NoError(t, err)
	if policyRevertible != nil {
		policyRevertible.Finalize()
	}
	err = s.waitForProxyCompletion()
	require.NoError(t, err)

	requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "NetworkPoliciesConfigDump", `"value_sds_secret":"`+standaloneHeaderMatchSDSSecretName()+`"`)
	requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "SecretsConfigDump", standaloneHeaderMatchSDSSecretName())
	t.Log("completed adding NetworkPolicy")

	time.Sleep(5 * time.Second) // Wait for Envoy to really terminate.

	s.waitGroup = completion.NewWaitGroup(ctx)

	t.Log("stopping Envoy")
	stopEnvoy()

	time.Sleep(2 * time.Second) // Wait for Envoy to really terminate.

	// Remove listener3 again, and wait for timeout after stopping Envoy.
	t.Log("removing listener 3")
	xdsServer.RemoveListener(ctx, "listener3", s.waitGroup)
	err = s.waitForProxyCompletion()
	require.Error(t, err)
	t.Logf("failed to remove listener 3: %s", err)
}

func TestEnvoyNACK(t *testing.T) {
	s := setupEnvoySuite(t)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()

	s.waitGroup = completion.NewWaitGroup(ctx)

	if os.Getenv("CILIUM_ENABLE_ENVOY_UNIT_TEST") == "" {
		t.Skip("skipping envoy unit test; CILIUM_ENABLE_ENVOY_UNIT_TEST not set")
	}

	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)

	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()

	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	secretManager := certificatemanager.NewMockSecretManagerInline()
	xdsServer := newXDSServer(logger, nil, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      config.EnvoyXDSModeSplit,
		}, secretManager)
	require.NotNil(t, xdsServer)
	xdsServer.l7RulesTranslator = envoypolicy.NewEnvoyL7RulesTranslator(logger, secretManager)

	go func() {
		err = xdsServer.run(ctx)
		require.NoError(t, err)
	}()

	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		err = accessLogServer.run(t.Context())
		require.NoError(t, err)
	}()

	// launch debug variant of the Envoy proxy
	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         42,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		idleTimeout:                    60,
		maxConcurrentRetries:           128,
		maxConnections:                 1024,
		maxRequests:                    1024,
		maxPendingRequests:             1024,
		xdsMode:                        config.EnvoyXDSModeSplit,
	})
	require.NotNil(t, envoyProxy)
	require.NoError(t, err)
	t.Log("started Envoy")

	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	rName := "listener:22"

	t.Log("adding ", rName)
	xdsServer.AddListener(ctx, rName, policy.ParserTypeHTTP, 22, true, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.Error(t, err)
	require.EqualValues(t, &xds.ProxyError{Err: xds.ErrNackReceived, Detail: "Error adding/updating listener(s) listener:22: cannot bind '127.0.0.1:22': Address already in use\n"}, err)

	s.waitGroup = completion.NewWaitGroup(ctx)
	// Remove listener1
	t.Log("removing ", rName)
	// nil WaitGroup mirrors production use; Delta xDS may not send anything so any wait could
	// be futile.
	xdsServer.RemoveListener(t.Context(), rName, nil)

	t.Log("stopping Envoy")
	stopEnvoy()
}

func TestEnvoyAdsNACKRevert(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsNACKRevert)
}

func testEnvoyAdsNACKRevert(t *testing.T, mode config.XDSMode) {
	s := setupEnvoySuite(t)

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	s.waitGroup = completion.NewWaitGroup(ctx)

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)
	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()
	logger := hivetest.Logger(t)

	xdsServer := newTestADSServer(t, logger, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      mode,
		},
		nil, nil)
	require.NotNil(t, xdsServer)

	go func() {
		require.NoError(t, xdsServer.run(t.Context()))
	}()
	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		require.NoError(t, accessLogServer.run(t.Context()))
	}()

	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         42,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	t.Log("started Envoy")
	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	// Step 1: Add a valid listener so Envoy has a known-good baseline.
	t.Log("adding valid listener on port 8081")
	xdsServer.AddListener(ctx, "good-listener", policy.ParserTypeHTTP, 8081, true, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("completed adding good-listener")

	// Verify the listener exists in the snapshot.
	listeners := cachedListeners(xdsServer.cache, localNodeID)
	require.Contains(t, listeners, "good-listener")

	// Step 2: Reserve an unprivileged port so Envoy deterministically NACKs the listener.
	blocked, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, blocked.Close()) })
	blockedPort := uint16(blocked.Addr().(*net.TCPAddr).Port)
	s.waitGroup = completion.NewWaitGroup(ctx)
	t.Logf("adding listener on occupied port %d (expect NACK)", blockedPort)
	xdsServer.AddListener(ctx, "bad-listener", policy.ParserTypeHTTP, blockedPort, true, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.ErrorContains(t, err, "NACK received from "+localNodeID+" for "+ListenerTypeURL)
	t.Logf("NACK received as expected: %s", err)

	// Step 3: Wait briefly for revert to complete (revert runs asynchronously via the callback).
	time.Sleep(3 * time.Second)

	// Step 4: Verify the bad listener was reverted out of the snapshot.
	listeners = cachedListeners(xdsServer.cache, localNodeID)
	require.NotContains(t, listeners, "bad-listener",
		"bad-listener should have been reverted from the snapshot after NACK")
	// The good listener should still be present.
	require.Contains(t, listeners, "good-listener",
		"good-listener should still exist after NACK revert")
	t.Log("verified snapshot was reverted after NACK")

	// Step 5: Verify we can still add new valid listeners after the revert.
	s.waitGroup = completion.NewWaitGroup(ctx)
	t.Log("adding another valid listener on port 8082 after NACK revert")
	xdsServer.AddListener(ctx, "post-revert-listener", policy.ParserTypeHTTP, 8082, true, false, s.waitGroup)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)

	listeners = cachedListeners(xdsServer.cache, localNodeID)
	require.Contains(t, listeners, "post-revert-listener")
	require.Contains(t, listeners, "good-listener")
	t.Log("successfully added listener after NACK revert — xDS server is healthy")

	t.Log("stopping Envoy")
	stopEnvoy()
}

func TestEnvoyAdsMultipleVersionsSentBeforeAckReceived(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsMultipleVersionsSentBeforeAckReceived)
}

func testEnvoyAdsMultipleVersionsSentBeforeAckReceived(t *testing.T, mode config.XDSMode) {
	s := setupEnvoySuite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)
	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()
	logger := hivetest.Logger(t)

	xdsServer := newTestADSServer(t, logger, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      mode,
		},
		nil, nil)
	require.NotNil(t, xdsServer)

	go func() {
		require.NoError(t, xdsServer.run(t.Context()))
	}()
	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		require.NoError(t, accessLogServer.run(t.Context()))
	}()

	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         15,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	t.Log("started Envoy")
	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	// Step 1: Add a first listener so Envoy connects and we have a baseline.
	s.waitGroup = completion.NewWaitGroup(ctx)
	t.Log("adding baseline listener")
	xdsServer.AddListener(ctx, "baseline", policy.ParserTypeHTTP, 8081, true, false, s.waitGroup)
	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("baseline listener added")

	// Step 2: Rapidly add multiple listeners, each producing a new snapshot version.
	// Use a single WaitGroup that collects all completions — when Envoy ACKs
	// the latest generation, it should complete all earlier generations too.
	s.waitGroup = completion.NewWaitGroup(ctx)
	listenerNames := []string{"rapid-1", "rapid-2", "rapid-3"}
	for i, name := range listenerNames {
		t.Logf("adding listener %s (port %d)", name, 8090+i)
		xdsServer.AddListener(ctx, name, policy.ParserTypeHTTP, uint16(8090+i), true, false, s.waitGroup)
	}

	// Wait for all completions — this will only succeed if the generation-aware
	// callbacks complete earlier updates when the latest is ACKed.
	err = s.waitForProxyCompletion()
	require.NoError(t, err, "all completions should have been resolved, none stuck")

	// Step 3: Verify no pending completions remain.
	pendingCount := xdsServer.cache.GetCompletionCallbacks().PendingCompletionCount()
	require.Equal(t, 0, pendingCount, "expected no pending completions after ACK of latest version")

	// Verify all listeners exist in the snapshot.
	listeners := cachedListeners(xdsServer.cache, localNodeID)
	for _, name := range listenerNames {
		require.Contains(t, listeners, name)
	}
	t.Log("all rapid listeners present and all completions resolved")

	t.Log("stopping Envoy")
	stopEnvoy()
}

// Repro for https://github.com/cilium/cilium/issues/43519: an ADS update
// without a WaitGroup may be coalesced with an older tracked generation before
// Envoy can consume either one. The ACK for the snapshot Envoy actually sees
// must also release the older completion.
func TestEnvoyAdsUntrackedSnapshotCompletesEarlierTrackedUpdate(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsUntrackedSnapshotCompletesEarlierTrackedUpdate)
}

func testEnvoyAdsUntrackedSnapshotCompletesEarlierTrackedUpdate(t *testing.T, mode config.XDSMode) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)
	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()
	logger := hivetest.Logger(t)

	xdsServer := newTestADSServer(t, logger, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      mode,
		},
		nil, nil)
	require.NotNil(t, xdsServer)

	go func() {
		require.NoError(t, xdsServer.run(t.Context()))
	}()
	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		require.NoError(t, accessLogServer.run(t.Context()))
	}()

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	trackedWaitGroup := completion.NewWaitGroup(waitCtx)
	defer trackedWaitGroup.Cancel()
	require.NoError(t, xdsServer.AddListener(ctx, "tracked-listener", policy.ParserTypeHTTP, 18081, true, false, trackedWaitGroup))
	require.Equal(t, 1, xdsServer.cache.GetCompletionCallbacks().PendingCompletionCount())

	// Stage a newer generation without a waiter before Envoy connects. The first
	// LDS watch must finalize one snapshot containing both generations.
	require.NoError(t, xdsServer.AddListener(ctx, "untracked-listener", policy.ParserTypeHTTP, 18082, true, false, nil))
	require.Equal(t, 1, xdsServer.cache.GetCompletionCallbacks().PendingCompletionCount())
	_, err = xdsServer.cache.GetSnapshotCache().GetSnapshot(localNodeID)
	require.Error(t, err, "snapshot generation must remain lazy until Envoy opens a watch")

	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         43,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "ListenersConfigDump", "tracked-listener")
	requireEnvoyConfigDumpContains(t, envoyProxy.GetAdminClient(), "ListenersConfigDump", "untracked-listener")
	require.NoError(t, trackedWaitGroup.Wait(), "ACK of the untracked generation should complete the older update")
	require.Zero(t, xdsServer.cache.GetCompletionCallbacks().PendingCompletionCount())

	stopEnvoy()
}

func TestEnvoyAdsMultipleVersionsSentBeforeNackReceived(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsMultipleVersionsSentBeforeNackReceived)
}

func testEnvoyAdsMultipleVersionsSentBeforeNackReceived(t *testing.T, mode config.XDSMode) {
	s := setupEnvoySuite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)
	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()
	logger := hivetest.Logger(t)

	xdsServer := newTestADSServer(t, logger, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      mode,
		},
		nil, nil)
	require.NotNil(t, xdsServer)

	go func() {
		require.NoError(t, xdsServer.run(t.Context()))
	}()
	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		require.NoError(t, accessLogServer.run(t.Context()))
	}()

	starter := &onDemandXdsStarter{logger: logger}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         42,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	t.Log("started Envoy")
	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	// Step 1: Add a valid baseline listener.
	s.waitGroup = completion.NewWaitGroup(ctx)
	t.Log("adding baseline listener")
	xdsServer.AddListener(ctx, "baseline", policy.ParserTypeHTTP, 8081, true, false, s.waitGroup)
	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	t.Log("baseline listener added")

	// Step 2: Rapidly add multiple listeners where the last one will cause a NACK.
	// Keep the last port occupied to force a NACK without privileged-port assumptions.
	// Updates coalesced into the rejected response must fail; earlier ACKed
	// updates may succeed, but no completion may remain pending.
	blocked, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, blocked.Close()) })
	blockedPort := uint16(blocked.Addr().(*net.TCPAddr).Port)
	s.waitGroup = completion.NewWaitGroup(ctx)
	t.Logf("rapidly adding listeners: valid-1 (8090), valid-2 (8091), bad (%d)", blockedPort)
	xdsServer.AddListener(ctx, "valid-1", policy.ParserTypeHTTP, 8090, true, false, s.waitGroup)
	xdsServer.AddListener(ctx, "valid-2", policy.ParserTypeHTTP, 8091, true, false, s.waitGroup)
	xdsServer.AddListener(ctx, "bad", policy.ParserTypeHTTP, blockedPort, true, false, s.waitGroup)

	// All completions must resolve, and the rejected listener must report a NACK.
	err = s.waitForProxyCompletion()
	require.ErrorContains(t, err, "NACK received from "+localNodeID+" for "+ListenerTypeURL)
	t.Logf("NACK received as expected: %s", err)

	// Step 3: Wait for revert to complete.
	time.Sleep(3 * time.Second)

	// Step 4: Verify no pending completions remain.
	pendingCount := xdsServer.cache.GetCompletionCallbacks().PendingCompletionCount()
	require.Equal(t, 0, pendingCount, "expected no pending completions after NACK")

	// Step 5: Verify the bad listener was reverted from the snapshot.
	listeners := cachedListeners(xdsServer.cache, localNodeID)
	require.NotContains(t, listeners, "bad",
		"bad listener should have been reverted from snapshot after NACK")
	// The baseline should still be present.
	require.Contains(t, listeners, "baseline",
		"baseline listener should still exist after NACK revert")
	t.Log("verified snapshot was reverted after NACK, no completions stuck")

	t.Log("stopping Envoy")
	stopEnvoy()
}

func TestEnvoyAdsLocalityClusterEndpointsACK(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsLocalityClusterEndpointsACK)
}

func testEnvoyAdsLocalityClusterEndpointsACK(t *testing.T, mode config.XDSMode) {
	s := setupEnvoySuite(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	logging.SetLogLevel(slog.LevelDebug)
	flowdebug.Enable()

	testRunDir, err := os.MkdirTemp("", "envoy_go_test")
	require.NoError(t, err)
	t.Logf("run directory: %s", testRunDir)

	localEndpointStore := newLocalEndpointStore()
	logger := hivetest.Logger(t)

	xdsServer := newTestADSServer(t, logger, testipcache.NewMockIPCache(), localEndpointStore,
		xdsServerConfig{
			envoySocketDir:    util.GetSocketDir(testRunDir),
			proxyGID:          1337,
			httpNormalizePath: true,
			metrics:           xds.NewXDSMetric(),
			envoyXDSMode:      mode,
		},
		nil, nil)
	require.NotNil(t, xdsServer)

	go func() {
		require.NoError(t, xdsServer.run(t.Context()))
	}()

	accessLogServer := newAccessLogServer(logger, &proxyAccessLoggerMock{}, testRunDir, 1337, localEndpointStore, 4096)
	require.NotNil(t, accessLogServer)
	go func() {
		require.NoError(t, accessLogServer.run(t.Context()))
	}()

	starter := &onDemandXdsStarter{
		logger: logger,
		localNodeStore: node.NewTestLocalNodeStore(node.LocalNode{
			Node: nodetypes.Node{
				Labels: map[string]string{
					corev1.LabelTopologyZone: "zone-a",
				},
			},
		}),
	}
	envoyProxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         testRunDir,
		logPath:                        filepath.Join(testRunDir, "cilium-envoy.log"),
		baseID:                         15,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		nodeLocalityEnabled:            true,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	require.NotNil(t, envoyProxy)
	t.Log("started Envoy")
	stopEnvoy := cleanupStandaloneEnvoy(t, envoyProxy)

	resources := xds.NewResources()
	resources.Endpoints[LocalityClusterName] = &envoy_config_endpoint.ClusterLoadAssignment{
		ClusterName: LocalityClusterName,
		Endpoints: []*envoy_config_endpoint.LocalityLbEndpoints{{
			Locality: &envoy_config_core_v3.Locality{Zone: "zone-a"},
			LbEndpoints: []*envoy_config_endpoint.LbEndpoint{{
				HostIdentifier: &envoy_config_endpoint.LbEndpoint_Endpoint{
					Endpoint: &envoy_config_endpoint.Endpoint{
						Address: &envoy_config_core_v3.Address{
							Address: &envoy_config_core_v3.Address_SocketAddress{
								SocketAddress: &envoy_config_core_v3.SocketAddress{
									Protocol: envoy_config_core_v3.SocketAddress_TCP,
									Address:  "127.0.0.1",
									PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
										PortValue: 8080,
									},
								},
							},
						},
					},
				},
			}},
		}},
	}

	s.waitGroup = completion.NewWaitGroup(ctx)
	// UpsertEnvoyResources intentionally does not wait for endpoint ACKs. This
	// regression test needs to observe the EDS ACK for the bootstrap locality cluster.
	waitTypeURLs := typeurl.NewSet(typeurl.Endpoint)
	xdsServer.mutex.Lock()
	err = xdsServer.cache.ApplyResources(ctx, localNodeID, xdsnew.ResourceMutations{Upserted: resources}, s.waitGroup, waitTypeURLs)
	xdsServer.mutex.Unlock()
	require.NoError(t, err)

	err = s.waitForProxyCompletion()
	require.NoError(t, err)
	require.Zero(t, xdsServer.cache.GetCompletionCallbacks().PendingCompletionCount())
	t.Log("locality cluster endpoints ACKed")

	t.Log("stopping Envoy")
	stopEnvoy()
}

// TestEnvoyParentReplacementWarming observes the CDS/EDS/SDS and
// LDS/RDS/CDS/SDS dependency chains against a real Envoy in every supported
// xDS mode supported at this point in the series. The traffic log distinguishes
// an Envoy request from a server response and includes the nonce so an ACK is
// not mistaken for a re-request.
func TestEnvoyParentReplacementWarming(t *testing.T) {
	if os.Getenv("CILIUM_ENABLE_ENVOY_UNIT_TEST") == "" {
		t.Skip("skipping envoy unit test; CILIUM_ENABLE_ENVOY_UNIT_TEST not set")
	}

	for _, mode := range []config.XDSMode{
		config.EnvoyXDSModeADS,
		config.EnvoyXDSModeDeltaADS,
		config.EnvoyXDSModeStrictADS,
		config.EnvoyXDSModeSplit,
		config.EnvoyXDSModeDeltaSplit,
	} {
		t.Run(string(mode), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			runDir := t.TempDir()
			traffic := &xdsTrafficRecorder{}
			logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
			logger = slog.New(&xdsTrafficHandler{next: logger.Handler(), traffic: traffic})
			serverConfig := xdsServerConfig{
				envoySocketDir: util.GetSocketDir(runDir),
				proxyGID:       1337,
				metrics:        xds.NewXDSMetric(),
				envoyXDSMode:   mode,
			}
			var server xds.XDSServer
			var runServer func(context.Context) error
			if mode.IsADS() {
				ads := newTestADSServer(t, logger, testipcache.NewMockIPCache(), newLocalEndpointStore(), serverConfig, nil, nil)
				server = ads
				runServer = ads.run
			} else {
				legacy := newXDSServer(logger, nil, testipcache.NewMockIPCache(), newLocalEndpointStore(), serverConfig, nil)
				server = legacy
				runServer = legacy.run
			}
			serverCtx, stopServer := context.WithCancel(t.Context())
			serverDone := make(chan error, 1)
			go func() { serverDone <- runServer(serverCtx) }()
			// The Envoy cleanup registered below runs first. Wait for the gRPC
			// server to unlink its socket before t.TempDir removes the directory.
			t.Cleanup(func() {
				stopServer()
				require.NoError(t, <-serverDone)
			})

			starter := &onDemandXdsStarter{logger: logger}
			proxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
				runDir:                         runDir,
				logPath:                        filepath.Join(runDir, "cilium-envoy.log"),
				baseID:                         15,
				connectTimeout:                 1,
				maxActiveDownstreamConnections: 100,
				defaultLogLevel:                "debug",
				maxConnections:                 10,
				maxRequests:                    100,
				maxConcurrentRetries:           10,
				maxPendingRequests:             1024,
				xdsMode:                        mode,
			})
			require.NoError(t, err)
			cleanupStandaloneEnvoy(t, proxy)
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(upstream.Close)
			upstreamHost, upstreamPortString, err := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "https://"))
			require.NoError(t, err)
			upstreamPort, err := strconv.Atoi(upstreamPortString)
			require.NoError(t, err)
			certificate := upstream.TLS.Certificates[0]
			certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
			privateKeyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
			require.NoError(t, err)
			privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
			trustedRoots := x509.NewCertPool()
			trustedRoots.AddCert(upstream.Certificate())
			sdsConfig := proto.Clone(CiliumConfigSource(mode)).(*envoy_config_core.ConfigSource)
			sdsConfig.InitialFetchTimeout = durationpb.New(10 * time.Second)
			upstreamSecret := &envoy_config_tls.Secret{
				Name: "warming-upstream-ca",
				Type: &envoy_config_tls.Secret_ValidationContext{ValidationContext: &envoy_config_tls.CertificateValidationContext{
					TrustedCa: &envoy_config_core.DataSource{Specifier: &envoy_config_core.DataSource_InlineBytes{InlineBytes: certificatePEM}},
				}},
			}
			listenerSecret := &envoy_config_tls.Secret{
				Name: "warming-listener-certificate",
				Type: &envoy_config_tls.Secret_TlsCertificate{TlsCertificate: &envoy_config_tls.TlsCertificate{
					CertificateChain: &envoy_config_core.DataSource{Specifier: &envoy_config_core.DataSource_InlineBytes{InlineBytes: certificatePEM}},
					PrivateKey:       &envoy_config_core.DataSource{Specifier: &envoy_config_core.DataSource_InlineBytes{InlineBytes: privateKeyPEM}},
				}},
			}

			edsConfig := proto.Clone(CiliumConfigSource(mode)).(*envoy_config_core.ConfigSource)
			// Keep the replacement warming long enough to distinguish a fresh
			// EDS response from Envoy's initial-fetch-timeout fallback.
			edsConfig.InitialFetchTimeout = durationpb.New(10 * time.Second)
			cluster := &envoy_config_cluster.Cluster{
				Name:                 "warming-cluster",
				ClusterDiscoveryType: &envoy_config_cluster.Cluster_Type{Type: envoy_config_cluster.Cluster_EDS},
				EdsClusterConfig: &envoy_config_cluster.Cluster_EdsClusterConfig{
					EdsConfig:   edsConfig,
					ServiceName: "warming-shared-endpoints",
				},
				ConnectTimeout: durationpb.New(time.Second),
				LbPolicy:       envoy_config_cluster.Cluster_ROUND_ROBIN,
				TransportSocket: &envoy_config_core.TransportSocket{
					Name: "envoy.transport_sockets.tls",
					ConfigType: &envoy_config_core.TransportSocket_TypedConfig{TypedConfig: ToAny(&envoy_config_tls.UpstreamTlsContext{
						CommonTlsContext: &envoy_config_tls.CommonTlsContext{
							ValidationContextType: &envoy_config_tls.CommonTlsContext_ValidationContextSdsSecretConfig{
								ValidationContextSdsSecretConfig: &envoy_config_tls.SdsSecretConfig{Name: upstreamSecret.Name, SdsConfig: sdsConfig},
							},
						},
					})},
				},
			}
			endpoint := &envoy_config_endpoint.ClusterLoadAssignment{
				ClusterName: cluster.EdsClusterConfig.ServiceName,
				Endpoints: []*envoy_config_endpoint.LocalityLbEndpoints{{
					LbEndpoints: []*envoy_config_endpoint.LbEndpoint{{
						HostIdentifier: &envoy_config_endpoint.LbEndpoint_Endpoint{Endpoint: &envoy_config_endpoint.Endpoint{
							Address: &envoy_config_core.Address{Address: &envoy_config_core.Address_SocketAddress{
								SocketAddress: &envoy_config_core.SocketAddress{
									Address:       upstreamHost,
									PortSpecifier: &envoy_config_core.SocketAddress_PortValue{PortValue: uint32(upstreamPort)},
								},
							}},
						}},
					}},
				}},
			}
			initialClusterBaseline := traffic.mark()
			require.NoError(t, server.UpsertEnvoyResources(ctx, xds.Resources{
				Clusters:  map[string]*envoy_config_cluster.Cluster{cluster.Name: cluster},
				Endpoints: map[string]*envoy_config_endpoint.ClusterLoadAssignment{endpoint.ClusterName: endpoint},
				Secrets:   map[string]*envoy_config_tls.Secret{upstreamSecret.Name: upstreamSecret},
			}, nil))
			requireEnvoyActiveCluster(t, proxy.GetAdminClient(), cluster.Name, "")
			requireEnvoyConfigDumpContains(t, proxy.GetAdminClient(), "EndpointsConfigDump", endpoint.ClusterName)
			requireEnvoyConfigDumpContains(t, proxy.GetAdminClient(), "SecretsConfigDump", upstreamSecret.Name)
			require.Eventually(t, func() bool {
				return traffic.seenNonceRequestSince(initialClusterBaseline, typeurl.Endpoint.URL())
			}, 5*time.Second, 10*time.Millisecond, "initial EDS subscription did not acknowledge its response")
			traffic.settle()
			t.Logf("initial CDS/EDS/SDS xDS traffic: %s", traffic.since(initialClusterBaseline))
			require.True(t, traffic.seenSince(initialClusterBaseline, typeurl.Secret.URL(), true), "Envoy did not subscribe to the CDS-dependent SDS secret")
			require.True(t, traffic.seenSince(initialClusterBaseline, typeurl.Secret.URL(), false), "xDS server did not deliver the CDS-dependent SDS secret")

			route := &envoy_config_route.RouteConfiguration{
				Name: "warming-route",
				VirtualHosts: []*envoy_config_route.VirtualHost{{
					Name: "warming-host", Domains: []string{"*"},
					Routes: []*envoy_config_route.Route{{
						Match: &envoy_config_route.RouteMatch{PathSpecifier: &envoy_config_route.RouteMatch_Prefix{Prefix: "/"}},
						Action: &envoy_config_route.Route_Route{Route: &envoy_config_route.RouteAction{
							ClusterSpecifier: &envoy_config_route.RouteAction_Cluster{Cluster: cluster.Name},
						}},
					}},
				}},
			}
			rdsConfig := proto.Clone(CiliumConfigSource(mode)).(*envoy_config_core.ConfigSource)
			rdsConfig.InitialFetchTimeout = durationpb.New(10 * time.Second)
			listener := &envoy_config_listener.Listener{
				Name: "warming-listener",
				Address: &envoy_config_core.Address{Address: &envoy_config_core.Address_SocketAddress{
					SocketAddress: &envoy_config_core.SocketAddress{Address: "127.0.0.1", PortSpecifier: &envoy_config_core.SocketAddress_PortValue{PortValue: 18088}},
				}},
				FilterChains: []*envoy_config_listener.FilterChain{{Filters: []*envoy_config_listener.Filter{{
					Name: "envoy.filters.network.http_connection_manager",
					ConfigType: &envoy_config_listener.Filter_TypedConfig{TypedConfig: ToAny(&envoy_config_http.HttpConnectionManager{
						StatPrefix: "warming-http-before",
						RouteSpecifier: &envoy_config_http.HttpConnectionManager_Rds{Rds: &envoy_config_http.Rds{
							RouteConfigName: route.Name, ConfigSource: rdsConfig,
						}},
						HttpFilters: []*envoy_config_http.HttpFilter{{
							Name:       "envoy.filters.http.router",
							ConfigType: &envoy_config_http.HttpFilter_TypedConfig{TypedConfig: ToAny(&envoy_http_router.Router{})},
						}},
					})},
				}}, TransportSocket: &envoy_config_core.TransportSocket{
					Name: "envoy.transport_sockets.tls",
					ConfigType: &envoy_config_core.TransportSocket_TypedConfig{TypedConfig: ToAny(&envoy_config_tls.DownstreamTlsContext{
						CommonTlsContext: &envoy_config_tls.CommonTlsContext{
							TlsCertificateSdsSecretConfigs: []*envoy_config_tls.SdsSecretConfig{{Name: listenerSecret.Name, SdsConfig: sdsConfig}},
						},
					})},
				}}},
			}
			initialListenerBaseline := traffic.mark()
			require.NoError(t, server.UpsertEnvoyResources(ctx, xds.Resources{
				Listeners: map[string]*envoy_config_listener.Listener{listener.Name: listener},
				Routes:    map[string]*envoy_config_route.RouteConfiguration{route.Name: route},
				Secrets:   map[string]*envoy_config_tls.Secret{listenerSecret.Name: listenerSecret},
			}, nil))
			requireEnvoyActiveListener(t, proxy.GetAdminClient(), listener.Name, "warming-http-before")
			requireEnvoyConfigDumpContains(t, proxy.GetAdminClient(), "RoutesConfigDump", route.Name)
			requireEnvoyConfigDumpContains(t, proxy.GetAdminClient(), "SecretsConfigDump", listenerSecret.Name)
			requireEnvoyHTTPResponse(t, "https://127.0.0.1:18088/", trustedRoots)
			traffic.settle()
			t.Logf("initial LDS/RDS/CDS/SDS xDS traffic: %s", traffic.since(initialListenerBaseline))
			require.True(t, traffic.seenSince(initialListenerBaseline, typeurl.Secret.URL(), true), "Envoy did not subscribe to the LDS-dependent SDS secret")
			require.True(t, traffic.seenSince(initialListenerBaseline, typeurl.Secret.URL(), false), "xDS server did not deliver the LDS-dependent SDS secret")
			sharedCluster := proto.Clone(cluster).(*envoy_config_cluster.Cluster)
			sharedCluster.Name = "warming-cluster-sharing-eds"
			sharedCluster.AltStatName = "warming-shared-eds"
			sharedEndpointBaseline := traffic.mark()
			require.NoError(t, server.UpsertEnvoyResources(ctx, xds.Resources{
				Clusters: map[string]*envoy_config_cluster.Cluster{sharedCluster.Name: sharedCluster},
			}, nil))
			// Both clusters use the same already-delivered CLA. Activation must
			// precede the ten-second EDS initial-fetch-timeout fallback.
			requireEnvoyActiveCluster(t, proxy.GetAdminClient(), sharedCluster.Name, sharedCluster.AltStatName)
			requireEnvoyHTTPResponse(t, "https://127.0.0.1:18088/", trustedRoots)
			// The original and shared Clusters have both consumed EDS before the
			// replacement below. Split xDS may still open another EDS stream for
			// the new warming instance of the replaced Cluster.
			require.Eventually(t, func() bool {
				return traffic.seenNonceRequestSince(sharedEndpointBaseline, typeurl.Endpoint.URL())
			}, 5*time.Second, 10*time.Millisecond, "shared EDS subscription did not acknowledge its response")
			traffic.settle()
			t.Logf("new CDS sharing existing EDS/SDS xDS traffic: %s", traffic.since(sharedEndpointBaseline))
			require.True(t, traffic.seenSince(sharedEndpointBaseline, typeurl.Endpoint.URL(), false),
				"the new Cluster must receive the already-subscribed EDS resource before it finishes warming")

			clusterBaseline := traffic.mark()
			updatedCluster := proto.Clone(cluster).(*envoy_config_cluster.Cluster)
			updatedCluster.AltStatName = "warming-cluster-updated"
			updatedCluster.ConnectTimeout = durationpb.New(2 * time.Second)
			require.NoError(t, server.UpsertEnvoyResources(ctx, xds.Resources{
				Clusters: map[string]*envoy_config_cluster.Cluster{cluster.Name: updatedCluster},
			}, nil))
			requireEnvoyActiveCluster(t, proxy.GetAdminClient(), cluster.Name, updatedCluster.AltStatName)
			requireEnvoyConfigDumpContains(t, proxy.GetAdminClient(), "EndpointsConfigDump", endpoint.ClusterName)
			requireEnvoyConfigDumpContains(t, proxy.GetAdminClient(), "SecretsConfigDump", upstreamSecret.Name)
			requireEnvoyHTTPResponse(t, "https://127.0.0.1:18088/", trustedRoots)
			traffic.settle()
			t.Logf("CDS replacement with unchanged EDS/SDS xDS traffic: %s", traffic.since(clusterBaseline))
			listenerBaseline := traffic.mark()

			updatedListener := proto.Clone(listener).(*envoy_config_listener.Listener)
			hcm := &envoy_config_http.HttpConnectionManager{}
			require.NoError(t, updatedListener.FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm))
			hcm.StatPrefix = "warming-http-after"
			updatedListener.FilterChains[0].Filters[0].ConfigType = &envoy_config_listener.Filter_TypedConfig{TypedConfig: ToAny(hcm)}
			require.NoError(t, server.UpsertEnvoyResources(ctx, xds.Resources{
				Listeners: map[string]*envoy_config_listener.Listener{listener.Name: updatedListener},
			}, nil))
			requireEnvoyActiveListener(t, proxy.GetAdminClient(), listener.Name, hcm.StatPrefix)
			requireEnvoyConfigDumpContains(t, proxy.GetAdminClient(), "RoutesConfigDump", route.Name)
			requireEnvoyConfigDumpContains(t, proxy.GetAdminClient(), "SecretsConfigDump", listenerSecret.Name)
			requireEnvoyHTTPResponse(t, "https://127.0.0.1:18088/", trustedRoots)
			traffic.settle()
			t.Logf("LDS replacement xDS traffic: %s", traffic.since(listenerBaseline))
			secondListenerBaseline := traffic.mark()
			secondListener := proto.Clone(updatedListener).(*envoy_config_listener.Listener)
			secondListener.Name = "warming-listener-second"
			secondListener.Address.GetSocketAddress().PortSpecifier = &envoy_config_core.SocketAddress_PortValue{PortValue: 18089}
			require.NoError(t, server.UpsertEnvoyResources(ctx, xds.Resources{
				Listeners: map[string]*envoy_config_listener.Listener{secondListener.Name: secondListener},
			}, nil))
			requireEnvoyActiveListener(t, proxy.GetAdminClient(), secondListener.Name, hcm.StatPrefix)
			requireEnvoyHTTPResponse(t, "https://127.0.0.1:18089/", trustedRoots)
			traffic.settle()
			t.Logf("LDS addition with shared RDS/SDS/CDS xDS traffic: %s", traffic.since(secondListenerBaseline))

			// Exercise the second cluster's EDS and SDS configuration on the
			// data path, not only its active state in Envoy's config dump.
			sharedRoute := proto.Clone(route).(*envoy_config_route.RouteConfiguration)
			sharedRoute.VirtualHosts[0].Routes[0].GetRoute().ClusterSpecifier =
				&envoy_config_route.RouteAction_Cluster{Cluster: sharedCluster.Name}
			require.NoError(t, server.UpsertEnvoyResources(ctx, xds.Resources{
				Routes: map[string]*envoy_config_route.RouteConfiguration{route.Name: sharedRoute},
			}, nil))
			requireEnvoyConfigDumpContains(t, proxy.GetAdminClient(), "RoutesConfigDump", sharedCluster.Name)
			requireEnvoyHTTPResponse(t, "https://127.0.0.1:18089/", trustedRoots)
		})
	}
}

// xdsTrafficRecorder observes requests received and responses sent by the real
// xDS server. A request with a nonce may just ACK a response; the event order
// keeps that distinct from a new subscription or an unsolicited re-request.
type xdsTrafficRecorder struct {
	mu     lock.Mutex
	events []xdsTrafficEvent
}

type xdsTrafficEvent struct {
	typeURL string
	nonce   string
	request bool
}

func (r *xdsTrafficRecorder) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func (r *xdsTrafficRecorder) seenSince(mark int, typeURL string, request bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, event := range r.events[mark:] {
		if event.typeURL == typeURL && event.request == request {
			return true
		}
	}
	return false
}

func (r *xdsTrafficRecorder) seenNonceRequestSince(mark int, typeURL string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, event := range r.events[mark:] {
		if event.request && event.typeURL == typeURL && event.nonce != "" {
			return true
		}
	}
	return false
}

func (r *xdsTrafficRecorder) settle() {
	// The active config is visible before its final xDS ACK reaches the server.
	// Give that asynchronous ACK a chance to arrive before measuring the next
	// update. The observations are diagnostic, not timing-sensitive assertions.
	time.Sleep(100 * time.Millisecond)
}

func (r *xdsTrafficRecorder) since(mark int) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var summary strings.Builder
	for _, event := range r.events[mark:] {
		if summary.Len() != 0 {
			summary.WriteString(", ")
		}
		kind := "response"
		if event.request {
			kind = "request"
		}
		name := event.typeURL
		switch event.typeURL {
		case typeurl.Cluster.URL():
			name = "CDS"
		case typeurl.Endpoint.URL():
			name = "EDS"
		case typeurl.Listener.URL():
			name = "LDS"
		case typeurl.Route.URL():
			name = "RDS"
		case typeurl.Secret.URL():
			name = "SDS"
		}
		fmt.Fprintf(&summary, "%s %s(nonce=%q)", name, kind, event.nonce)
	}
	if summary.Len() == 0 {
		return "none"
	}
	return summary.String()
}

type xdsTrafficHandler struct {
	next    slog.Handler
	traffic *xdsTrafficRecorder
	attrs   []slog.Attr
}

func (h *xdsTrafficHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *xdsTrafficHandler) Handle(ctx context.Context, record slog.Record) error {
	request := false
	response := false
	switch record.Message {
	case "OnStreamRequest", "OnStreamDeltaRequest", "received request from xDS stream", "received request from Delta xDS stream":
		request = true
	case "OnStreamResponse", "OnStreamDeltaResponse", "sending xDS response with resources":
		response = true
	}
	if request || response {
		event := xdsTrafficEvent{request: request}
		visit := func(attr slog.Attr) {
			switch attr.Key {
			case logfields.XDSTypeURL:
				event.typeURL = attr.Value.String()
			case logfields.XDSNonce:
				event.nonce = attr.Value.String()
			}
		}
		for _, attr := range h.attrs {
			visit(attr)
		}
		record.Attrs(func(attr slog.Attr) bool { visit(attr); return true })
		if event.typeURL != "" {
			h.traffic.mu.Lock()
			h.traffic.events = append(h.traffic.events, event)
			h.traffic.mu.Unlock()
		}
	}
	if h.next.Enabled(ctx, record.Level) {
		return h.next.Handle(ctx, record)
	}
	return nil
}

func (h *xdsTrafficHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &xdsTrafficHandler{
		next:    h.next.WithAttrs(attrs),
		traffic: h.traffic,
		attrs:   append(append([]slog.Attr(nil), h.attrs...), attrs...),
	}
}

func (h *xdsTrafficHandler) WithGroup(group string) slog.Handler {
	return &xdsTrafficHandler{next: h.next.WithGroup(group), traffic: h.traffic, attrs: h.attrs}
}

func requireEnvoyHTTPResponse(t *testing.T, url string, roots *x509.CertPool) {
	t.Helper()
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	require.Eventually(t, func() bool {
		response, err := client.Get(url)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		return response.StatusCode == http.StatusOK
	}, 5*time.Second, 100*time.Millisecond)
}

func requireEnvoyActiveCluster(t *testing.T, admin *EnvoyAdminClient, name, altStatName string) {
	t.Helper()
	var lastErr error
	require.Eventually(t, func() bool {
		body, err := admin.Get("config_dump")
		lastErr = err
		if err != nil {
			return false
		}
		var dump struct {
			Configs []struct {
				TypeURL        string `json:"@type"`
				ActiveClusters []struct {
					Cluster struct {
						Name        string `json:"name"`
						AltStatName string `json:"alt_stat_name"`
					} `json:"cluster"`
				} `json:"dynamic_active_clusters"`
			} `json:"configs"`
		}
		if json.Unmarshal([]byte(body), &dump) != nil {
			return false
		}
		for _, section := range dump.Configs {
			if !strings.Contains(section.TypeURL, "ClustersConfigDump") {
				continue
			}
			for _, active := range section.ActiveClusters {
				if active.Cluster.Name == name && active.Cluster.AltStatName == altStatName {
					return true
				}
			}
		}
		return false
	}, 5*time.Second, 100*time.Millisecond, "cluster %q with alt stat name %q did not become active; last admin error: %v", name, altStatName, lastErr)
}

func requireEnvoyActiveListener(t *testing.T, admin *EnvoyAdminClient, name, statPrefix string) {
	t.Helper()
	var lastErr error
	require.Eventually(t, func() bool {
		body, err := admin.Get("config_dump")
		lastErr = err
		if err != nil {
			return false
		}
		var dump struct {
			Configs []struct {
				TypeURL          string `json:"@type"`
				DynamicListeners []struct {
					Name        string `json:"name"`
					ActiveState struct {
						Listener json.RawMessage `json:"listener"`
					} `json:"active_state"`
				} `json:"dynamic_listeners"`
			} `json:"configs"`
		}
		if json.Unmarshal([]byte(body), &dump) != nil {
			return false
		}
		for _, section := range dump.Configs {
			if !strings.Contains(section.TypeURL, "ListenersConfigDump") {
				continue
			}
			for _, active := range section.DynamicListeners {
				if active.Name == name && strings.Contains(string(active.ActiveState.Listener), statPrefix) {
					return true
				}
			}
		}
		return false
	}, 5*time.Second, 100*time.Millisecond, "listener %q with stat prefix %q did not become active; last admin error: %v", name, statPrefix, lastErr)
}

func requireEnvoyConfigDumpContains(t *testing.T, admin *EnvoyAdminClient, configType string, needle string) {
	t.Helper()

	var lastErr error
	var lastDump string
	query := "config_dump"
	if configType == "EndpointsConfigDump" {
		query += "?include_eds"
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		lastDump, lastErr = admin.Get(query)
		if lastErr == nil && configDumpContains(lastDump, configType, needle) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	require.Failf(t, "missing Envoy config dump entry", "Envoy config dump %q did not contain %q; last error: %v; last dump: %s", configType, needle, lastErr, truncateForTest(lastDump, 4096))
}

func countEnvoyLogOccurrences(t *testing.T, path, needle string) int {
	t.Helper()

	contents, err := os.ReadFile(path)
	require.NoError(t, err)
	return strings.Count(string(contents), needle)
}

func requireNoRepeatedEnvoyLog(t *testing.T, path, needle string, baseline int, duration time.Duration) {
	t.Helper()

	deadline := time.Now().Add(duration)
	for time.Now().Before(deadline) {
		count := countEnvoyLogOccurrences(t, path, needle)
		require.LessOrEqualf(t, count-baseline, 1,
			"repeated Envoy xDS response after local watch removal: found %d new occurrences of %q in %s",
			count-baseline, needle, path)
		time.Sleep(50 * time.Millisecond)
	}
}

func configDumpContains(body, configType, needle string) bool {
	var dump struct {
		Configs []map[string]any `json:"configs"`
	}
	if err := json.Unmarshal([]byte(body), &dump); err != nil {
		return false
	}

	for _, config := range dump.Configs {
		typeURL, _ := config["@type"].(string)
		if !strings.Contains(typeURL, configType) {
			continue
		}
		section, err := json.Marshal(config)
		if err != nil {
			return false
		}
		if strings.Contains(string(section), needle) {
			return true
		}
	}

	return false
}

func truncateForTest(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "...<truncated>"
}

type proxyAccessLoggerMock struct{}

func (p *proxyAccessLoggerMock) NewLogRecord(ctx context.Context, t accesslog.FlowType, ingress bool, tags ...accesslog.LogTag) (*accesslog.LogRecord, error) {
	panic("unimplemented")
}

func (p *proxyAccessLoggerMock) Log(lr *accesslog.LogRecord) {}

// TestEnvoyAdsNewClusterWhileEndpointUpdateInFlight changes the endpoints of an
// existing cluster in the same transaction that adds a new EDS cluster. Envoy
// can subscribe to the new cluster's endpoints before it ACKs the endpoint
// update already in flight, so a Delta stream holds two outstanding EDS
// responses. The ACK of the earlier response must still complete the update.
func TestEnvoyAdsNewClusterWhileEndpointUpdateInFlight(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsNewClusterWhileEndpointUpdateInFlight)
}

func testEnvoyAdsNewClusterWhileEndpointUpdateInFlight(t *testing.T, mode config.XDSMode) {
	h := startStandaloneADSHarness(t, mode)
	require.NoError(t, h.apply(t, xds.Resources{
		Clusters:  map[string]*envoy_config_cluster.Cluster{"a": standaloneEDSCluster(mode, "a")},
		Endpoints: map[string]*envoy_config_endpoint.ClusterLoadAssignment{"a": standaloneEndpoint("a", 9000)},
	}))
	requireEnvoyActiveCluster(t, h.proxy.GetAdminClient(), "a", "")

	// The response order of one transaction is not fixed, so repeat it to
	// give the subscribe-before-ACK ordering a chance to occur.
	for i := 1; i <= 5; i++ {
		name := fmt.Sprintf("b%d", i)
		baseline := h.traffic.mark()
		err := h.apply(t, xds.Resources{
			Clusters: map[string]*envoy_config_cluster.Cluster{name: standaloneEDSCluster(mode, name)},
			Endpoints: map[string]*envoy_config_endpoint.ClusterLoadAssignment{
				"a":  standaloneEndpoint("a", uint32(9000+i)),
				name: standaloneEndpoint(name, 9000),
			},
		})
		h.traffic.settle()
		t.Logf("iteration %d xDS traffic: %s", i, h.traffic.since(baseline))
		require.NoError(t, err, "iteration %d", i)
		requireEnvoyActiveCluster(t, h.proxy.GetAdminClient(), name, "")
	}
	require.Zero(t, h.server.cache.GetCompletionCallbacks().PendingCompletionCount())
}

// TestEnvoyAdsReconnectWithUnchangedResources restarts the xDS gRPC server on
// the same cache while Envoy keeps running. Closing the stream discards its
// acceptance, and Envoy reconnects reporting the versions it holds. An
// unchanged update must still complete afterwards.
func TestEnvoyAdsReconnectWithUnchangedResources(t *testing.T) {
	runStandaloneADSModes(t, testEnvoyAdsReconnectWithUnchangedResources)
}

func testEnvoyAdsReconnectWithUnchangedResources(t *testing.T, mode config.XDSMode) {
	h := startStandaloneADSHarness(t, mode)
	resources := func() xds.Resources {
		return xds.Resources{
			Clusters:  map[string]*envoy_config_cluster.Cluster{"reconnect": standaloneEDSCluster(mode, "reconnect")},
			Endpoints: map[string]*envoy_config_endpoint.ClusterLoadAssignment{"reconnect": standaloneEndpoint("reconnect", 9000)},
		}
	}
	require.NoError(t, h.apply(t, resources()))
	requireEnvoyActiveCluster(t, h.proxy.GetAdminClient(), "reconnect", "")
	h.traffic.settle()

	baseline := h.traffic.mark()
	h.restartServer(t)
	require.Eventually(t, func() bool {
		return h.traffic.seenSince(baseline, typeurl.Cluster.URL(), true) &&
			h.traffic.seenSince(baseline, typeurl.Endpoint.URL(), true)
	}, 15*time.Second, 50*time.Millisecond, "Envoy did not resubscribe after the xDS server restarted")
	h.traffic.settle()
	t.Logf("reconnect xDS traffic: %s", h.traffic.since(baseline))

	unchangedBaseline := h.traffic.mark()
	err := h.apply(t, resources())
	h.traffic.settle()
	t.Logf("unchanged update xDS traffic: %s", h.traffic.since(unchangedBaseline))
	require.NoError(t, err, "unchanged update after reconnect did not complete")
	requireEnvoyActiveCluster(t, h.proxy.GetAdminClient(), "reconnect", "")
	require.Zero(t, h.server.cache.GetCompletionCallbacks().PendingCompletionCount())
}

// standaloneADSHarness runs an ADS server against a standalone Envoy. The gRPC
// server can be restarted on the same cache while Envoy keeps running.
type standaloneADSHarness struct {
	server     *adsServer
	traffic    *xdsTrafficRecorder
	proxy      *StandaloneEnvoy
	stopServer func()
}

func startStandaloneADSHarness(t *testing.T, mode config.XDSMode) *standaloneADSHarness {
	t.Helper()
	runDir := t.TempDir()
	h := &standaloneADSHarness{traffic: &xdsTrafficRecorder{}}
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	logger = slog.New(&xdsTrafficHandler{next: logger.Handler(), traffic: h.traffic})
	h.server = newTestADSServer(t, logger, testipcache.NewMockIPCache(), newLocalEndpointStore(), xdsServerConfig{
		envoySocketDir: util.GetSocketDir(runDir),
		proxyGID:       1337,
		metrics:        xds.NewXDSMetric(),
		envoyXDSMode:   mode,
	}, nil, nil)
	h.startServer(t)
	// Envoy's cleanup, registered below, runs first. Wait for the gRPC server
	// to unlink its socket before t.TempDir removes the directory.
	t.Cleanup(func() { h.stopServer() })

	starter := &onDemandXdsStarter{logger: logger}
	proxy, err := starter.startStandaloneEnvoyInternal(standaloneEnvoyConfig{
		runDir:                         runDir,
		logPath:                        filepath.Join(runDir, "cilium-envoy.log"),
		baseID:                         15,
		connectTimeout:                 1,
		maxActiveDownstreamConnections: 100,
		defaultLogLevel:                "debug",
		maxConnections:                 10,
		maxRequests:                    100,
		maxConcurrentRetries:           10,
		maxPendingRequests:             1024,
		xdsMode:                        mode,
	})
	require.NoError(t, err)
	cleanupStandaloneEnvoy(t, proxy)
	h.proxy = proxy
	return h
}

func (h *standaloneADSHarness) startServer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.server.run(ctx) }()
	var once sync.Once
	h.stopServer = func() {
		once.Do(func() {
			cancel()
			require.NoError(t, <-done)
		})
	}
}

func (h *standaloneADSHarness) restartServer(t *testing.T) {
	h.stopServer()
	// run returns once Serve does, which can be before the server's shutdown
	// goroutine unlinks the socket. Let that happen before the new listener
	// creates the socket again.
	time.Sleep(500 * time.Millisecond)
	h.startServer(t)
}

// apply upserts resources and waits for Envoy to ACK their clusters and
// endpoints. UpsertEnvoyResources does not wait for endpoint ACKs.
func (h *standaloneADSHarness) apply(t *testing.T, resources xds.Resources) error {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	wg := completion.NewWaitGroup(ctx)
	h.server.mutex.Lock()
	err := h.server.cache.ApplyResources(ctx, localNodeID, xdsnew.ResourceMutations{Upserted: resources}, wg,
		typeurl.NewSet(typeurl.Cluster, typeurl.Endpoint))
	h.server.mutex.Unlock()
	if err != nil {
		return err
	}
	return wg.Wait()
}

func standaloneEDSCluster(mode config.XDSMode, name string) *envoy_config_cluster.Cluster {
	return &envoy_config_cluster.Cluster{
		Name:                 name,
		ClusterDiscoveryType: &envoy_config_cluster.Cluster_Type{Type: envoy_config_cluster.Cluster_EDS},
		EdsClusterConfig: &envoy_config_cluster.Cluster_EdsClusterConfig{
			EdsConfig: proto.Clone(CiliumConfigSource(mode)).(*envoy_config_core.ConfigSource),
		},
		ConnectTimeout: durationpb.New(time.Second),
		LbPolicy:       envoy_config_cluster.Cluster_ROUND_ROBIN,
	}
}

func standaloneEndpoint(cluster string, port uint32) *envoy_config_endpoint.ClusterLoadAssignment {
	return &envoy_config_endpoint.ClusterLoadAssignment{
		ClusterName: cluster,
		Endpoints: []*envoy_config_endpoint.LocalityLbEndpoints{{
			LbEndpoints: []*envoy_config_endpoint.LbEndpoint{{
				HostIdentifier: &envoy_config_endpoint.LbEndpoint_Endpoint{Endpoint: &envoy_config_endpoint.Endpoint{
					Address: &envoy_config_core.Address{Address: &envoy_config_core.Address_SocketAddress{
						SocketAddress: &envoy_config_core.SocketAddress{
							Address:       "127.0.0.1",
							PortSpecifier: &envoy_config_core.SocketAddress_PortValue{PortValue: port},
						},
					}},
				}},
			}},
		}},
	}
}

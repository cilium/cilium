// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package envoy

import (
	"testing"

	cilium "github.com/cilium/proxy/go/cilium/api"
	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_http "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	config "github.com/cilium/cilium/pkg/envoy/config"
)

func TestGetHttpFilterChainProtoCONNECTPassThrough(t *testing.T) {
	serverConfig := xdsServerConfig{
		httpRequestTimeout: 10,
		httpIdleTimeout:    20,
		httpRetryCount:     3,
		httpRetryTimeout:   5,
	}
	chain := GetHttpFilterChainProto("test-cluster", false, false, "", serverConfig)
	require.Len(t, chain.Filters, 2)

	msg, err := chain.Filters[1].GetTypedConfig().UnmarshalNew()
	require.NoError(t, err)
	hcm, ok := msg.(*envoy_config_http.HttpConnectionManager)
	require.True(t, ok)

	require.Len(t, hcm.UpgradeConfigs, 2)
	assert.Equal(t, "CONNECT", hcm.UpgradeConfigs[1].UpgradeType)

	virtualHosts := hcm.GetRouteConfig().GetVirtualHosts()
	require.Len(t, virtualHosts, 1)
	routes := virtualHosts[0].GetRoutes()
	require.Len(t, routes, 3)
	connectRoute := routes[0]
	require.NotNil(t, connectRoute.GetMatch().GetConnectMatcher())
	connectAction := connectRoute.GetRoute()
	require.NotNil(t, connectAction)
	assert.Equal(t, "test-cluster", connectAction.GetCluster())
	assert.Empty(t, connectAction.GetUpgradeConfigs(), "the upstream HTTP proxy must terminate CONNECT")

	defaultAction := routes[2].GetRoute()
	require.NotNil(t, defaultAction)
	assert.Equal(t, defaultAction.GetTimeout(), connectAction.GetTimeout())
	assert.Equal(t, defaultAction.GetIdleTimeout(), connectAction.GetIdleTimeout())
	assert.Equal(t, defaultAction.GetRetryPolicy(), connectAction.GetRetryPolicy())
}

func TestGetListenerFilterADSMode(t *testing.T) {
	t.Run("ADS disabled: UseNphds not set", func(t *testing.T) {
		serverConfig := &xdsServerConfig{envoyXDSMode: config.EnvoyXDSModeSplit}
		lf := GetListenerFilter(true, false, 1234, -1, serverConfig)
		require.NotNil(t, lf)
		msg, err := lf.GetTypedConfig().UnmarshalNew()
		require.NoError(t, err)
		meta, ok := msg.(*cilium.BpfMetadata)
		require.True(t, ok)
		assert.Nil(t, meta.CiliumConfigSource) // not set for the legacy SotW mode
	})

	for _, mode := range []config.XDSMode{config.EnvoyXDSModeADS, config.EnvoyXDSModeDeltaADS} {
		t.Run(mode.String(), func(t *testing.T) {
			serverConfig := &xdsServerConfig{envoyXDSMode: mode}
			lf := GetListenerFilter(true, false, 1234, -1, serverConfig)
			require.NotNil(t, lf)
			msg, err := lf.GetTypedConfig().UnmarshalNew()
			require.NoError(t, err)
			meta, ok := msg.(*cilium.BpfMetadata)
			require.True(t, ok)
			require.NotNil(t, meta.CiliumConfigSource)
			assert.NotNil(t, meta.CiliumConfigSource.GetAds(), "CiliumConfigSource should use ADS aggregated source")
			assert.Equal(t, envoy_config_core.ApiVersion_V3, meta.CiliumConfigSource.ResourceApiVersion)
		})
	}
}

func TestHTTPTransparency(t *testing.T) {
	for _, mode := range []cilium.HttpTransparency{
		cilium.HttpTransparency_NONE,
		cilium.HttpTransparency_TRACE,
		cilium.HttpTransparency_FULL,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			serverConfig := xdsServerConfig{httpTransparency: mode}

			msg, err := GetListenerFilter(true, false, 1234, -1, &serverConfig).GetTypedConfig().UnmarshalNew()
			require.NoError(t, err)
			assert.Equal(t, mode, msg.(*cilium.BpfMetadata).GetHttpTransparency())

			for _, tls := range []bool{false, true} {
				chain := GetHttpFilterChainProto("test-cluster", tls, false, "", serverConfig)
				msg, err = chain.Filters[1].GetTypedConfig().UnmarshalNew()
				require.NoError(t, err)
				extensions := msg.(*envoy_config_http.HttpConnectionManager).GetEarlyHeaderMutationExtensions()

				// Older Envoy images do not know the extension.
				if mode == cilium.HttpTransparency_NONE {
					assert.Empty(t, extensions)
					continue
				}
				require.Len(t, extensions, 1)
				assert.Equal(t, "cilium.http_transparency", extensions[0].GetName())
				assert.True(t, extensions[0].GetTypedConfig().MessageIs(&cilium.HttpTransparencyCapture{}))
			}
		})
	}
}

func TestGetHTTPRetryPolicy(t *testing.T) {
	policy := GetHTTPRetryPolicy(3, 5)

	assert.Equal(t, "5xx", policy.RetryOn)
	assert.Equal(t, uint32(3), policy.GetNumRetries().GetValue())
	assert.Equal(t, int64(5), policy.GetPerTryTimeout().GetSeconds())
}

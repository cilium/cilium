// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"testing"

	envoy_config_route_v3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/operator/pkg/model"
)

func TestHTTPRouteConfigurationUsesConnectionManagerName(t *testing.T) {
	translator := &cecTranslator{}
	res, err := translator.desiredHTTPRouteResources(&model.Model{HTTP: []model.HTTPListener{{
		Port:     80,
		Hostname: "example.test",
		Routes:   []model.HTTPRoute{{}},
	}}}, nil, HTTPFilterContext{})
	require.NoError(t, err)
	require.Len(t, res.routes, 1)

	var routeConfig envoy_config_route_v3.RouteConfiguration
	require.NoError(t, res.routes[0].UnmarshalTo(&routeConfig))
	require.Equal(t, "routeconfig-insecure", routeConfig.GetName())
	require.Equal(t, res.managers[insecureHost].GetRds().GetRouteConfigName(), routeConfig.GetName())
	require.Len(t, routeConfig.GetVirtualHosts(), 1)
	require.Equal(t, "example.test", routeConfig.GetVirtualHosts()[0].GetName())
}

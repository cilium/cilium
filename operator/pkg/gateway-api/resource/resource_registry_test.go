// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

func TestGatewayRegistryExtProcFilters(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		enabled                  bool
		wantServiceHandlers      int
		wantExtProcRegistrations int
	}{
		{name: "disabled", wantServiceHandlers: 2},
		{name: "enabled", enabled: true, wantServiceHandlers: 3, wantExtProcRegistrations: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := hivetest.Logger(t)
			scheme := runtime.NewScheme()
			c := fake.NewClientBuilder().WithScheme(scheme).Build()
			registry := NewGatewayRegistry(helpers.ResourceConfig{
				IncludeInferencePools: true,
				IncludeExtProcFilters: tc.enabled,
			})

			wantIndexOwner := map[string]client.Object{
				indexers.ExtProcFilterHTTPRouteIndex: &gatewayv1.HTTPRoute{},
				indexers.ExtProcFilterGRPCRouteIndex: &gatewayv1.GRPCRoute{},
			}
			indexRegistrations := map[string]int{}
			var filterRegistrations, serviceRegistrations int
			for _, r := range registry.GetResources() {
				obj := r.GetResource()
				switch obj.(type) {
				case *v2alpha1.CiliumEnvoyExtProcFilter:
					filterRegistrations++
					require.False(t, r.ShouldIndex())
					require.False(t, r.HasStatusSubresource())
					require.True(t, r.ShouldWatch())
					require.Len(t, r.GetWatchHandlers(c, logger, scheme, "io.cilium/gateway-controller"), 1)
				case *corev1.Service:
					serviceRegistrations++
					require.True(t, r.ShouldWatch())
					require.Len(t, r.GetWatchHandlers(c, logger, scheme, "io.cilium/gateway-controller"), tc.wantServiceHandlers)
				}
				if r.ShouldIndex() {
					for name, index := range r.GetIndexers(logger) {
						if owner, ok := wantIndexOwner[name]; ok {
							require.IsType(t, owner, obj)
							require.NotNil(t, index)
							indexRegistrations[name]++
						}
					}
				}
			}
			require.Equal(t, 1, serviceRegistrations)
			require.Equal(t, tc.wantExtProcRegistrations, filterRegistrations)
			for name := range wantIndexOwner {
				require.Equal(t, tc.wantExtProcRegistrations, indexRegistrations[name], name)
			}
		})
	}
}

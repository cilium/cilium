// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"testing"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
)

func TestOrderTranslationExtensions(t *testing.T) {
	tests := []struct {
		name        string
		extensions  []TranslationExtension
		expected    []TranslationExtension
		wantErrText string
	}{
		{
			name: "orders extensions",
			extensions: []TranslationExtension{
				testTranslationExtension{name: "last", order: 20},
				testTranslationExtension{name: "first", order: 10},
			},
			expected: []TranslationExtension{
				testTranslationExtension{name: "first", order: 10},
				testTranslationExtension{name: "last", order: 20},
			},
		},
		{
			name: "rejects duplicate names",
			extensions: []TranslationExtension{
				testTranslationExtension{name: "duplicate", order: 10},
				testTranslationExtension{name: "duplicate", order: 20},
			},
			wantErrText: "registered more than once",
		},
		{
			name: "rejects duplicate orders",
			extensions: []TranslationExtension{
				testTranslationExtension{name: "first", order: 10},
				testTranslationExtension{name: "second", order: 10},
			},
			wantErrText: "use the same order 10",
		},
		{
			name: "rejects empty names",
			extensions: []TranslationExtension{
				testTranslationExtension{order: 10},
			},
			wantErrText: "name must not be empty",
		},
		{
			name:        "rejects nil extensions",
			extensions:  []TranslationExtension{nil},
			wantErrText: "must not be nil",
		},
		{
			name: "accepts no extensions",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ordered, err := orderTranslationExtensions(tt.extensions)
			if tt.wantErrText != "" {
				require.ErrorContains(t, err, tt.wantErrText)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tt.expected, ordered)
		})
	}
}

func TestTranslationExtensionPreservesRDSFilterChain(t *testing.T) {
	tests := []struct {
		name          string
		changeFilters bool
	}{
		{name: "allow other changes"},
		{name: "reject filter changes", changeFilters: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager := &hcmv3.HttpConnectionManager{
				RouteSpecifier: &hcmv3.HttpConnectionManager_Rds{
					Rds: &hcmv3.Rds{RouteConfigName: "routeconfig-insecure"},
				},
				HttpFilters: []*hcmv3.HttpFilter{{Name: "envoy.filters.http.router"}},
			}
			config, err := anypb.New(manager)
			require.NoError(t, err)
			listener := &listenerv3.Listener{
				DefaultFilterChain: &listenerv3.FilterChain{Filters: []*listenerv3.Filter{{
					ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: config},
				}}},
			}
			resource, err := anypb.New(listener)
			require.NoError(t, err)
			cec := &ciliumv2.CiliumEnvoyConfig{
				Spec: ciliumv2.CiliumEnvoyConfigSpec{Resources: []ciliumv2.XDSResource{{Any: resource}}},
			}
			reconciler := &gatewayReconciler{translationExtensions: []TranslationExtension{
				testTranslationExtension{name: "test", apply: func() {
					if tt.changeFilters {
						manager.HttpFilters = append([]*hcmv3.HttpFilter{{Name: "new-filter"}}, manager.HttpFilters...)
					} else {
						manager.StatPrefix = "updated"
					}
					require.NoError(t, config.MarshalFrom(manager))
					require.NoError(t, resource.MarshalFrom(listener))
				}},
			}}
			deferReconcile, err := reconciler.applyTranslationExtensions(t.Context(), &gatewayv1.Gateway{}, cec)
			require.False(t, deferReconcile)
			if tt.changeFilters {
				require.ErrorContains(t, err, "changed the HTTP filter chain")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

type testTranslationExtension struct {
	TranslationExtension
	name  string
	order int
	apply func()
}

func (e testTranslationExtension) Name() string {
	return e.name
}

func (e testTranslationExtension) Order() int {
	return e.order
}

func (e testTranslationExtension) Enabled() bool {
	return e.apply != nil
}

func (e testTranslationExtension) Apply(
	context.Context, *gatewayv1.Gateway, *ciliumv2.CiliumEnvoyConfig,
) (TranslationExtensionResult, error) {
	e.apply()
	return TranslationExtensionResult{}, nil
}

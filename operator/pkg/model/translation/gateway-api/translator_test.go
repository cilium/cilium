// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	envoy_config_cluster_v3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_listener_v3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	ext_procv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	envoy_http_connection_manager_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/testing/protocmp"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	k8syaml "sigs.k8s.io/yaml"

	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/translation"
	"github.com/cilium/cilium/pkg/annotation"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/shortener"
)

func Test_translator_Translate(t *testing.T) {
	tests := []struct {
		name    string
		wantErr bool
	}{
		// Gateway API related tests
		{name: "basic_http_listener"},
		{name: "basic_http_multi_port_listener"},
		{name: "basic_http_listener_without_grpc_web_translation"},
		{name: "basic_http_listener_nodeport"},
		{name: "basic_http_listener_external_traffic_policy"},
		{name: "basic_http_listener_load_balancer"},
		{name: "basic_tls_sni_listener"},
		{name: "tls_sni_weighted_backends"},
		{name: "basic_https_multi_port_listener"},
		{name: "conformance/httproute_simple_same_namespace"},
		{name: "conformance/httproute_backend_protocol_h_2_c"},
		{name: "conformance/httproute_cross_namespace"},
		{name: "conformance/httpexact_path_matching"},
		{name: "conformance/httproute_header_matching"},
		{name: "conformance/httproute_hostname_intersection"},
		{name: "conformance/httproute_listener_hostname_matching"},
		{name: "conformance/httproute_matching_across_routes"},
		{name: "conformance/httproute_matching"},
		{name: "conformance/httproute_method_matching"},
		{name: "conformance/httproute_query_param_matching"},
		{name: "conformance/httproute_request_header_modifier"},
		{name: "conformance/httproute_backend_refs_request_header_modifier"},
		{name: "conformance/httproute_request_redirect"},
		{name: "conformance/httproute_response_header_modifier"},
		{name: "conformance/httproute_backend_refs_response_header_modifier"},
		{name: "conformance/httproute_rewrite_host"},
		{name: "conformance/httproute_rewrite_path"},
		{name: "conformance/httproute_request_mirror"},
		{name: "conformance/httproute_request_redirect_with_multi_httplisteners"},
		{name: "conformance/httproute_backend_protocol_h_2_c_app_protocol"},
		{name: "httproute_redirect_same_match_order"},

		// TLSRoute related tests

		{name: "conformance/tlsroute_hostname_intersection"},

		// GAMMA related tests
		{name: "conformance/gamma/mesh_frontend"},
		{name: "conformance/gamma/mesh_ports"},
		{name: "conformance/gamma/mesh_splits"},
		{name: "httproute_external_auth_grpc"},
		{name: "httproute_external_auth_grpc_with_tls"},
		{name: "httproute_external_auth_http"},
		{name: "httproute_external_auth_http_with_tls"},
		{name: "httproute_external_auth_mixed"},
		{name: "httproute_external_auth_shared_and_no_auth"},
		{name: "tcproute_basic"},
		{name: "udproute_basic"},

		// Server header related tests
		{name: "server_header_append_if_absent"},
		{name: "server_header_pass_through"},
		{name: "server_header_overwrite"},

		// ExtensionRef ext_proc filter tests
		{name: "httproute_ext_proc_filter"},
		{name: "grpcroute_ext_proc_filter"},
		{name: "httproute_ext_proc_with_ext_authz"},
		{name: "httproute_ext_proc_filter_isolation"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := translation.Config{}
			readInput(t, fmt.Sprintf("testdata/%s/config-input.yaml", tt.name), &cfg)
			trans := &gatewayAPITranslator{
				cecTranslator: translation.NewCECTranslator(cfg),
			}

			input := &model.Model{}
			readInput(t, fmt.Sprintf("testdata/%s/input.yaml", tt.name), input)
			expectedCEC := &ciliumv2.CiliumEnvoyConfig{}
			// An empty cec-output.yaml means no CEC is expected (L4-only paths,
			// e.g. TCPRoute/UDPRoute, don't produce a CiliumEnvoyConfig).
			cecYaml := readOutput(t, fmt.Sprintf("testdata/%s/cec-output.yaml", tt.name), expectedCEC)
			var wantCEC *ciliumv2.CiliumEnvoyConfig
			if cecYaml != "" {
				wantCEC = expectedCEC
			}
			expectedService := &corev1.Service{}
			readOutput(t, fmt.Sprintf("testdata/%s/service-output.yaml", tt.name), expectedService)

			cec, svc, eps, err := trans.Translate(input)

			require.Equal(t, tt.wantErr, err != nil, "Error mismatch")
			require.Equal(t, expectedService, svc, "Service mismatch")
			require.NotNil(t, eps)
			for i, ep := range eps {
				require.Equal(t, svc.Name, ep.Labels[discoveryv1.LabelServiceName], "EndpointSlice[%d] must carry the Service association label", i)
			}

			requireExtProcClusterReferencesResolve(t, cec)

			diffOutput := cmp.Diff(wantCEC, cec, protocmp.Transform())
			if len(diffOutput) != 0 {
				t.Errorf("CiliumEnvoyConfigs did not match:\n%s\n", diffOutput)
			}
		})
	}
}

func Test_translator_Translate_RouteOrder(t *testing.T) {
	for _, name := range []string{
		"httproute_external_auth_order",
		"httproute_endpoint_picker_order",
	} {
		t.Run(name, func(t *testing.T) {
			trans := &gatewayAPITranslator{cecTranslator: translation.NewCECTranslator(translation.Config{})}
			inputPath := fmt.Sprintf("testdata/%s/input.yaml", name)
			var original, reversed model.Model
			readInput(t, inputPath, &original)
			readInput(t, inputPath, &reversed)
			require.Len(t, reversed.HTTP, 1)
			require.Len(t, reversed.HTTP[0].Routes, 2)
			slices.Reverse(reversed.HTTP[0].Routes)

			want, _, _, err := trans.Translate(&original)
			require.NoError(t, err)
			require.NotNil(t, want)
			got, _, _, err := trans.Translate(&reversed)
			require.NoError(t, err)
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("Reversing routes changed the CiliumEnvoyConfig (-original +reversed):\n%s", diff)
			}
		})
	}
}

func Test_translator_Translate_HostNetwork(t *testing.T) {
	tests := []struct {
		name              string
		nodeLabelSelector *slim_metav1.LabelSelector
		ipv4Enabled       bool
		ipv6Enabled       bool
		wantErr           bool
	}{
		{
			name:        "host_network/basic_http_listener",
			ipv4Enabled: true,
		},
		{
			name:        "host_network/basic_http_listener_with_different_port",
			ipv4Enabled: true,
		},
		{
			name:        "host_network/basic_http_listener_with_different_port_and_ipv_6",
			ipv4Enabled: false,
			ipv6Enabled: true,
		},
		{
			name:        "host_network/basic_http_listener_with_label_selector",
			ipv4Enabled: true,
			nodeLabelSelector: &slim_metav1.LabelSelector{
				MatchLabels: map[string]slim_metav1.MatchLabelsValue{
					"a": "b",
				},
			},
		},
	}
	for _, tt := range tests {
		translatorCases := []struct {
			name string
			cfg  translation.Config
		}{
			{
				name: "without_external_traffic_policy",
				cfg: translation.Config{
					SecretsNamespace: "cilium-secrets",
					RouteConfig: translation.RouteConfig{
						HostNameSuffixMatch: true,
					},
					ListenerConfig: translation.ListenerConfig{
						StreamIdleTimeoutSeconds: 300,
					},
					ClusterConfig: translation.ClusterConfig{
						IdleTimeoutSeconds: 60,
					},
					HostNetworkConfig: translation.HostNetworkConfig{
						Enabled:           true,
						NodeLabelSelector: tt.nodeLabelSelector,
					},
					IPConfig: translation.IPConfig{
						IPv4Enabled: tt.ipv4Enabled,
						IPv6Enabled: tt.ipv6Enabled,
					},
					OriginalIPDetectionConfig: translation.OriginalIPDetectionConfig{
						UseRemoteAddress:  true,
						XFFNumTrustedHops: 0,
					},
				},
			},
			{
				name: "with_external_traffic_policy",
				cfg: translation.Config{
					SecretsNamespace: "cilium-secrets",
					ServiceConfig: translation.ServiceConfig{
						ExternalTrafficPolicy: "Cluster",
					},
					RouteConfig: translation.RouteConfig{
						HostNameSuffixMatch: true,
					},
					ListenerConfig: translation.ListenerConfig{
						StreamIdleTimeoutSeconds: 300,
					},
					ClusterConfig: translation.ClusterConfig{
						IdleTimeoutSeconds: 60,
					},
					HostNetworkConfig: translation.HostNetworkConfig{
						Enabled:           true,
						NodeLabelSelector: tt.nodeLabelSelector,
					},
					IPConfig: translation.IPConfig{
						IPv4Enabled: tt.ipv4Enabled,
						IPv6Enabled: tt.ipv6Enabled,
					},
					OriginalIPDetectionConfig: translation.OriginalIPDetectionConfig{
						UseRemoteAddress:  true,
						XFFNumTrustedHops: 0,
					},
				},
			},
		}

		t.Run(tt.name, func(t *testing.T) {
			for _, translatorCase := range translatorCases {
				t.Run(translatorCase.name, func(t *testing.T) {
					trans := &gatewayAPITranslator{
						cecTranslator: translation.NewCECTranslator(translatorCase.cfg),
						cfg:           translatorCase.cfg,
					}
					input := &model.Model{}
					readInput(t, fmt.Sprintf("testdata/%s/%s/input.yaml", tt.name, translatorCase.name), input)
					output := &ciliumv2.CiliumEnvoyConfig{}
					readOutput(t, fmt.Sprintf("testdata/%s/%s/cec-output.yaml", tt.name, translatorCase.name), output)
					expectedService := &corev1.Service{}
					readOutput(t, fmt.Sprintf("testdata/%s/%s/service-output.yaml", tt.name, translatorCase.name), expectedService)

					cec, svc, eps, err := trans.Translate(input)
					require.Equal(t, tt.wantErr, err != nil, "Error mismatch")
					require.Equal(t, expectedService, svc, "Service mismatch")
					require.NotNil(t, eps)
					for i, ep := range eps {
						require.Equal(t, svc.Name, ep.Labels[discoveryv1.LabelServiceName], "EndpointSlice[%d] must carry the Service association label", i)
					}

					diffOutput := cmp.Diff(output, cec, protocmp.Transform())
					if len(diffOutput) != 0 {
						t.Errorf("CiliumEnvoyConfigs did not match:\n%s\n", diffOutput)
					}
				})
			}
		})
	}
}

func Test_translator_Translate_WithXffNumTrustedHops(t *testing.T) {
	tests := []struct {
		name    string
		wantErr bool
	}{
		{name: "basic_http_listener_with_xff_num_trusted_hops"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := translation.Config{
				HostNetworkConfig: translation.HostNetworkConfig{
					Enabled: true,
				},
				OriginalIPDetectionConfig: translation.OriginalIPDetectionConfig{
					UseRemoteAddress:  true,
					XFFNumTrustedHops: 2,
				},
				ListenerConfig: translation.ListenerConfig{
					StreamIdleTimeoutSeconds: 300,
				},
				ClusterConfig: translation.ClusterConfig{
					IdleTimeoutSeconds: 60,
				},
				IPConfig: translation.IPConfig{
					IPv4Enabled: true,
					IPv6Enabled: true,
				},
			}
			trans := &gatewayAPITranslator{
				cecTranslator: translation.NewCECTranslator(cfg),
				cfg:           cfg,
			}

			input := &model.Model{}
			readInput(t, fmt.Sprintf("testdata/%s/input.yaml", tt.name), input)
			output := &ciliumv2.CiliumEnvoyConfig{}
			readOutput(t, fmt.Sprintf("testdata/%s/cec-output.yaml", tt.name), output)
			expectedService := &corev1.Service{}
			readOutput(t, fmt.Sprintf("testdata/%s/service-output.yaml", tt.name), expectedService)

			cec, svc, ep, err := trans.Translate(input)
			require.Equal(t, tt.wantErr, err != nil, "Error mismatch")
			require.Equal(t, expectedService, svc, "Service mismatch")
			diffOutput := cmp.Diff(output, cec, protocmp.Transform())
			if len(diffOutput) != 0 {
				t.Errorf("CiliumEnvoyConfigs did not match:\n%s\n", diffOutput)
			}

			require.NotNil(t, svc)
			assert.Equal(t, corev1.ServiceTypeNodePort, svc.Spec.Type)

			require.NotNil(t, ep)
		})
	}
}

func Test_translator_Translate_L4Only(t *testing.T) {
	trans := &gatewayAPITranslator{
		cecTranslator: translation.NewCECTranslator(translation.Config{}),
	}
	source := model.FullyQualifiedResource{
		Name:      "test",
		Namespace: "default",
		Kind:      "Gateway",
		UID:       "uid",
	}
	input := &model.Model{
		L4: []model.L4Listener{
			{
				Name:     "tcp",
				Sources:  []model.FullyQualifiedResource{source},
				Port:     80,
				Protocol: model.L4ProtocolTCP,
			},
			{
				Name:     "udp",
				Sources:  []model.FullyQualifiedResource{source},
				Port:     53,
				Protocol: model.L4ProtocolUDP,
			},
		},
	}

	cec, svc, _, err := trans.Translate(input)
	require.NoError(t, err)
	require.NotNil(t, svc)
	require.Nil(t, cec)
	assert.ElementsMatch(t, []corev1.ServicePort{
		{
			Name:     "port-80",
			Port:     80,
			Protocol: corev1.ProtocolTCP,
		},
		{
			Name:     "port-53-udp",
			Port:     53,
			Protocol: corev1.ProtocolUDP,
		},
	}, svc.Spec.Ports)
}

func Test_translator_Translate_L4MaglevWeightAnnotation(t *testing.T) {
	trans := &gatewayAPITranslator{
		cecTranslator: translation.NewCECTranslator(translation.Config{}),
	}
	source := model.FullyQualifiedResource{
		Name:      "test",
		Namespace: "default",
		Kind:      "Gateway",
		UID:       "uid",
	}
	l4 := func(backend model.Backend) []model.L4Listener {
		return []model.L4Listener{
			{
				Name:     "tcp",
				Sources:  []model.FullyQualifiedResource{source},
				Port:     80,
				Protocol: model.L4ProtocolTCP,
				Routes: []model.L4Route{
					{Backends: []model.Backend{backend}},
				},
			},
		}
	}

	// Weighted L4 backend -> maglev annotation set (datapath honors weights).
	input := &model.Model{L4: l4(model.Backend{
		Name: "echo", Namespace: "default",
		Port: &model.BackendPort{Port: 9090}, Weight: ptr.To(int32(50)),
	})}
	_, svc, eps, err := trans.Translate(input)
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.Equal(t, lbAlgorithmMaglev, svc.Annotations[lbAlgorithmAnnotation])
	require.NotEmpty(t, eps, "weighted L4 backend must yield EndpointSlices")

	// No weights -> no maglev annotation.
	input = &model.Model{L4: l4(model.Backend{
		Name: "echo", Namespace: "default", Port: &model.BackendPort{Port: 9090},
	})}
	_, svc, _, err = trans.Translate(input)
	require.NoError(t, err)
	require.NotNil(t, svc)
	_, ok := svc.Annotations[lbAlgorithmAnnotation]
	assert.False(t, ok, "unweighted L4 backend must not set maglev annotation")
}

func Test_decorateCECDoesNotPropagateCECAnnotations(t *testing.T) {
	const (
		ordinaryAnnotation  = "example.com/annotation"
		futureCECAnnotation = annotation.CECPrefix + "/future-control"
	)

	cec := &ciliumv2.CiliumEnvoyConfig{
		ObjectMeta: metav1.ObjectMeta{
			Annotations: map[string]string{
				annotation.CECUseOriginalSourceAddress: "false",
			},
		},
	}
	infrastructureAnnotations := map[string]string{
		ordinaryAnnotation:                     "preserved",
		annotation.CECInjectCiliumFilters:      "false",
		annotation.CECIsL7LB:                   "false",
		annotation.CECUseOriginalSourceAddress: "true",
		futureCECAnnotation:                    "false",
	}
	originalInfrastructureAnnotations := maps.Clone(infrastructureAnnotations)

	err := decorateCEC(cec, &model.FullyQualifiedResource{
		Name: "gateway",
		Kind: "Gateway",
	}, nil, infrastructureAnnotations)
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		ordinaryAnnotation:                     "preserved",
		annotation.CECUseOriginalSourceAddress: "false",
	}, cec.Annotations)

	// Infrastructure annotations are also used to decorate the generated Service.
	// Filtering CEC annotations must not mutate the source map.
	require.Equal(t, originalInfrastructureAnnotations, infrastructureAnnotations)
}

func Test_translator_toServicePorts_MixedProtocolsSamePort(t *testing.T) {
	trans := &gatewayAPITranslator{}
	listeners := []model.Listener{
		&model.L4Listener{
			Port:     80,
			Protocol: model.L4ProtocolUDP,
		},
		&model.HTTPListener{
			Port: 80,
		},
		&model.TLSListener{
			Port: 53,
		},
		&model.L4Listener{
			Port:     53,
			Protocol: model.L4ProtocolUDP,
		},
	}

	servicePorts := trans.toServicePorts(listeners)
	assert.Equal(t, []corev1.ServicePort{
		{
			Name:     "port-53",
			Port:     53,
			Protocol: corev1.ProtocolTCP,
		},
		{
			Name:     "port-53-udp",
			Port:     53,
			Protocol: corev1.ProtocolUDP,
		},
		{
			Name:     "port-80",
			Port:     80,
			Protocol: corev1.ProtocolTCP,
		},
		{
			Name:     "port-80-udp",
			Port:     80,
			Protocol: corev1.ProtocolUDP,
		},
	}, servicePorts)
}

func Test_getService(t *testing.T) {
	type args struct {
		resource              *model.FullyQualifiedResource
		params                *model.Service
		allPorts              []corev1.ServicePort
		labels                map[string]string
		annotations           map[string]string
		externalTrafficPolicy string
		hostNetworkEnabled    bool
		nodeLabelSelector     *slim_metav1.LabelSelector
	}
	tests := []struct {
		name string
		args args
		want *corev1.Service
	}{
		{
			name: "configured node selector is ignored when host network is disabled",
			args: args{
				resource: &model.FullyQualifiedResource{
					Name:      "test-node-selector",
					Namespace: "default",
					Version:   "v1",
					Kind:      "Gateway",
					UID:       "2a79c3f5-c7d1-42c6-b60f-c828f7d78827",
				},
				allPorts: []corev1.ServicePort{{Name: "port-80", Port: 80, Protocol: corev1.ProtocolTCP}},
				nodeLabelSelector: &slim_metav1.LabelSelector{
					MatchLabels: map[string]slim_metav1.MatchLabelsValue{
						"component": "gateway-api",
						"role":      "infra",
					},
				},
			},
			want: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "cilium-gateway-test-node-selector",
					Namespace: "default",
					Labels: map[string]string{
						owningGatewayLabel:                       "test-node-selector",
						"gateway.networking.k8s.io/gateway-name": "test-node-selector",
					},
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: gatewayv1.GroupVersion.String(),
							Kind:       "Gateway",
							Name:       "test-node-selector",
							UID:        types.UID("2a79c3f5-c7d1-42c6-b60f-c828f7d78827"),
							Controller: ptr.To(true),
						},
					},
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{{
						Name:     fmt.Sprintf("port-%d", 80),
						Port:     80,
						Protocol: corev1.ProtocolTCP,
					}},
					Type: corev1.ServiceTypeLoadBalancer,
				},
			},
		},
		{
			name: "host network nodeport service inherits configured node selector",
			args: args{
				resource: &model.FullyQualifiedResource{
					Name:      "test-nodeport-selector",
					Namespace: "default",
					Version:   "v1",
					Kind:      "Gateway",
					UID:       "46965fd5-af46-4b55-9cfd-fdbebbaf2ff6",
				},
				params:             &model.Service{Type: string(corev1.ServiceTypeNodePort)},
				hostNetworkEnabled: true,
				allPorts:           []corev1.ServicePort{{Name: "port-80", Port: 80, Protocol: corev1.ProtocolTCP}},
				nodeLabelSelector: &slim_metav1.LabelSelector{
					MatchLabels: map[string]slim_metav1.MatchLabelsValue{
						"component": "gateway-api",
						"role":      "infra",
					},
				},
			},
			want: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "cilium-gateway-test-nodeport-selector",
					Namespace: "default",
					Labels: map[string]string{
						owningGatewayLabel:                       "test-nodeport-selector",
						"gateway.networking.k8s.io/gateway-name": "test-nodeport-selector",
					},
					Annotations: map[string]string{
						annotation.ServiceNodeSelectorExposure: "component=gateway-api,role=infra",
						annotation.ServiceSourceRangesPolicy:   "",
					},
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: gatewayv1.GroupVersion.String(),
							Kind:       "Gateway",
							Name:       "test-nodeport-selector",
							UID:        types.UID("46965fd5-af46-4b55-9cfd-fdbebbaf2ff6"),
							Controller: ptr.To(true),
						},
					},
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{{
						Name:     fmt.Sprintf("port-%d", 80),
						Port:     80,
						Protocol: corev1.ProtocolTCP,
					}},
					Type: corev1.ServiceTypeNodePort,
				},
			},
		},
		{
			name: "explicit infrastructure node selector overrides default",
			args: args{
				resource: &model.FullyQualifiedResource{
					Name:      "test-explicit-node-selector",
					Namespace: "default",
					Version:   "v1",
					Kind:      "Gateway",
					UID:       "12345678-1234-1234-1234-123456789abc",
				},
				params:             &model.Service{Type: string(corev1.ServiceTypeNodePort)},
				hostNetworkEnabled: true,
				allPorts:           []corev1.ServicePort{{Name: "port-80", Port: 80, Protocol: corev1.ProtocolTCP}},
				annotations: map[string]string{
					annotation.ServiceNodeSelectorExposure: "role=custom",
				},
				nodeLabelSelector: &slim_metav1.LabelSelector{
					MatchLabels: map[string]slim_metav1.MatchLabelsValue{
						"role": "infra",
					},
				},
			},
			want: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "cilium-gateway-test-explicit-node-selector",
					Namespace: "default",
					Labels: map[string]string{
						owningGatewayLabel:                       "test-explicit-node-selector",
						"gateway.networking.k8s.io/gateway-name": "test-explicit-node-selector",
					},
					Annotations: map[string]string{
						annotation.ServiceNodeSelectorExposure: "role=custom",
						annotation.ServiceSourceRangesPolicy:   "",
					},
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: gatewayv1.GroupVersion.String(),
							Kind:       "Gateway",
							Name:       "test-explicit-node-selector",
							UID:        types.UID("12345678-1234-1234-1234-123456789abc"),
							Controller: ptr.To(true),
						},
					},
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{{
						Name:     fmt.Sprintf("port-%d", 80),
						Port:     80,
						Protocol: corev1.ProtocolTCP,
					}},
					Type: corev1.ServiceTypeNodePort,
				},
			},
		},
		{
			name: "long name - more than 64 characters",
			args: args{
				resource: &model.FullyQualifiedResource{
					Name:      "test-long-long-long-long-long-long-long-long-long-long-long-long-name",
					Namespace: "default",
					Version:   "v1",
					Kind:      "Gateway",
					UID:       "57889650-380b-4c05-9a2e-3baee7fd5271",
				},
				allPorts: []corev1.ServicePort{
					{
						Name:     fmt.Sprintf("port-%d", 80),
						Port:     80,
						Protocol: corev1.ProtocolTCP,
					},
				},
				externalTrafficPolicy: "Cluster",
			},
			want: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "cilium-gateway-test-long-long-long-long-long-long-lo-8tfth549c6",
					Namespace: "default",
					Labels: map[string]string{
						owningGatewayLabel:                       "test-long-long-long-long-long-long-long-long-long-lo-4bftbgh5ht",
						"gateway.networking.k8s.io/gateway-name": "test-long-long-long-long-long-long-long-long-long-lo-4bftbgh5ht",
					},
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: gatewayv1.GroupVersion.String(),
							Kind:       "Gateway",
							Name:       "test-long-long-long-long-long-long-long-long-long-long-long-long-name",
							UID:        types.UID("57889650-380b-4c05-9a2e-3baee7fd5271"),
							Controller: ptr.To(true),
						},
					},
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{
						{
							Name:     fmt.Sprintf("port-%d", 80),
							Port:     80,
							Protocol: corev1.ProtocolTCP,
						},
					},
					Type:                  corev1.ServiceTypeLoadBalancer,
					ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyCluster,
				},
			},
		},
		{
			name: "externaltrafficpolicy set to local",
			args: args{
				resource: &model.FullyQualifiedResource{
					Name:      "test-externaltrafficpolicy-local",
					Namespace: "default",
					Version:   "v1",
					Kind:      "Gateway",
					UID:       "41b82697-2d8d-4776-81b6-44d0bbac7faa",
				},
				allPorts:              []corev1.ServicePort{{Name: "port-80", Port: 80, Protocol: corev1.ProtocolTCP}},
				externalTrafficPolicy: "Local",
			},
			want: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "cilium-gateway-test-externaltrafficpolicy-local",
					Namespace: "default",
					Labels: map[string]string{
						owningGatewayLabel:                       "test-externaltrafficpolicy-local",
						"gateway.networking.k8s.io/gateway-name": "test-externaltrafficpolicy-local",
					},
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: gatewayv1.GroupVersion.String(),
							Kind:       "Gateway",
							Name:       "test-externaltrafficpolicy-local",
							UID:        types.UID("41b82697-2d8d-4776-81b6-44d0bbac7faa"),
							Controller: ptr.To(true),
						},
					},
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{
						{
							Name:     fmt.Sprintf("port-%d", 80),
							Port:     80,
							Protocol: corev1.ProtocolTCP,
						},
					},
					Type:                  corev1.ServiceTypeLoadBalancer,
					ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			trans := &gatewayAPITranslator{cfg: translation.Config{
				ServiceConfig: translation.ServiceConfig{
					ExternalTrafficPolicy: tt.args.externalTrafficPolicy,
				},
				HostNetworkConfig: translation.HostNetworkConfig{
					Enabled:           tt.args.hostNetworkEnabled,
					NodeLabelSelector: tt.args.nodeLabelSelector,
				},
			}}
			got := trans.desiredService(tt.args.params, tt.args.resource, tt.args.allPorts, tt.args.labels, tt.args.annotations)
			assert.Equalf(t, tt.want, got, "desiredService(%v, %v, %v, %v)", tt.args.resource, tt.args.allPorts, tt.args.labels, tt.args.annotations)
			assert.LessOrEqual(t, len(got.Name), 63, "Service name is too long")
		})
	}
}

func Test_desiredL7DummyEndpointSlice(t *testing.T) {
	trans := &gatewayAPITranslator{}
	owner := &model.FullyQualifiedResource{
		Name:      "dummy-gateway",
		Namespace: "dummy-namespace",
		Version:   "v1",
		Kind:      "Gateway",
		UID:       "57889650-380b-4c05-9a2e-3baee7fd5271",
	}

	got := trans.desiredL7DummyEndpointSlice(owner, nil, nil)

	require.Equal(t, []*discoveryv1.EndpointSlice{{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cilium-gateway-dummy-gateway",
			Namespace: "dummy-namespace",
			Labels: map[string]string{
				owningGatewayLabel:           "dummy-gateway",
				gatewayNameLabel:             "dummy-gateway",
				discoveryv1.LabelServiceName: "cilium-gateway-dummy-gateway",
			},
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion: gatewayv1.GroupVersion.String(),
					Kind:       "Gateway",
					Name:       "dummy-gateway",
					UID:        types.UID("57889650-380b-4c05-9a2e-3baee7fd5271"),
					Controller: ptr.To(true),
				},
			},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{
			{
				Addresses: []string{"192.192.192.192"},
				Conditions: discoveryv1.EndpointConditions{
					Ready: ptr.To(true),
				},
			},
		},
		Ports: []discoveryv1.EndpointPort{
			{Port: ptr.To[int32](9999)},
		},
	}}, got)
}

func Test_translator_Translate_ShortensCECName(t *testing.T) {
	trans := &gatewayAPITranslator{
		cecTranslator: translation.NewCECTranslator(translation.Config{}),
	}

	longName := "test-long-long-long-long-long-long-long-long-long-long-long-long-name"
	input := &model.Model{
		HTTP: []model.HTTPListener{
			{
				Name: "listener",
				Sources: []model.FullyQualifiedResource{
					{
						Name:      longName,
						Namespace: "default",
						Group:     gatewayv1.GroupVersion.Group,
						Version:   gatewayv1.GroupVersion.Version,
						Kind:      "Gateway",
						UID:       "57889650-380b-4c05-9a2e-3baee7fd5271",
					},
				},
				Port: 80,
			},
		},
	}

	cec, svc, ep, err := trans.Translate(input)
	require.NoError(t, err)
	require.NotNil(t, cec)
	require.NotNil(t, svc)
	require.NotNil(t, ep)
	require.Equal(t, shortener.ShortenDNSLabelK8sName(CiliumGatewayPrefix+longName), cec.Name)
	require.Equal(t, svc.Name, cec.Name)
	require.LessOrEqual(t, len(cec.Name), 63, "CiliumEnvoyConfig name is too long")
}

func requireExtProcClusterReferencesResolve(t *testing.T, cec *ciliumv2.CiliumEnvoyConfig) {
	t.Helper()
	if cec == nil {
		return
	}

	clusters := map[string]struct{}{}
	var extProcClusterReferences []string
	for _, resource := range cec.Spec.Resources {
		switch resource.GetTypeUrl() {
		case "type.googleapis.com/envoy.config.cluster.v3.Cluster":
			cluster := &envoy_config_cluster_v3.Cluster{}
			require.NoError(t, resource.UnmarshalTo(cluster))
			clusters[cluster.GetName()] = struct{}{}

		case "type.googleapis.com/envoy.config.listener.v3.Listener":
			listener := &envoy_config_listener_v3.Listener{}
			require.NoError(t, resource.UnmarshalTo(listener))
			for _, filterChain := range listener.GetFilterChains() {
				for _, filter := range filterChain.GetFilters() {
					if filter.GetName() != "envoy.filters.network.http_connection_manager" {
						continue
					}

					hcm := &envoy_http_connection_manager_v3.HttpConnectionManager{}
					require.NoError(t, filter.GetTypedConfig().UnmarshalTo(hcm))
					for _, httpFilter := range hcm.GetHttpFilters() {
						if !strings.HasPrefix(httpFilter.GetName(), translation.ExtProcFilterNamePrefix+"/") {
							continue
						}

						extProc := &ext_procv3.ExternalProcessor{}
						require.NoError(t, httpFilter.GetTypedConfig().UnmarshalTo(extProc))
						envoyGrpc := extProc.GetGrpcService().GetEnvoyGrpc()
						require.NotNil(t, envoyGrpc, "ext_proc filter %q must use Envoy gRPC", httpFilter.GetName())
						extProcClusterReferences = append(extProcClusterReferences, envoyGrpc.GetClusterName())
					}
				}
			}
		}
	}

	for _, clusterName := range extProcClusterReferences {
		_, ok := clusters[clusterName]
		require.True(t, ok, "ext_proc cluster reference %q must resolve to an emitted CEC cluster", clusterName)
	}
}

func readInput(t *testing.T, file string, obj any) {
	inputYaml, err := os.ReadFile(file)
	require.NoError(t, err)

	require.NoError(t, k8syaml.Unmarshal(inputYaml, obj))
}

func readOutput(t *testing.T, file string, obj any) string {
	// unmarshal and marshal to prevent formatting diffs
	outputYaml, err := os.ReadFile(file)
	require.NoError(t, err)

	if strings.TrimSpace(string(outputYaml)) == "" {
		return strings.TrimSpace(string(outputYaml))
	}

	require.NoError(t, k8syaml.Unmarshal(outputYaml, obj))

	yamlText := toYaml(t, obj)

	return strings.TrimSpace(yamlText)
}

func toYaml(t *testing.T, obj any) string {
	yamlText, err := k8syaml.Marshal(obj)
	require.NoError(t, err)

	return strings.TrimSpace(string(yamlText))
}

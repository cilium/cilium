// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/testing/protocmp"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gateway_inf_ext "sigs.k8s.io/gateway-api-inference-extension/api/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers/testhelpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
	"github.com/cilium/cilium/operator/pkg/gateway-api/resource"
	"github.com/cilium/cilium/operator/pkg/model/translation"
	gatewayApiTranslation "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	slim_meta_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	k8stestutils "github.com/cilium/cilium/pkg/k8s/testutils"
	"github.com/cilium/cilium/pkg/shortener"
)

func typeMetaInterceptor(scheme *runtime.Scheme) interceptor.Funcs {
	setTypeMeta := func(obj runtime.Object) error {
		if _, isCEC := obj.(*ciliumv2.CiliumEnvoyConfig); isCEC {
			return nil
		}
		gvks, _, err := scheme.ObjectKinds(obj)
		if err != nil {
			return err
		}
		obj.GetObjectKind().SetGroupVersionKind(gvks[0])
		return nil
	}

	return interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := c.Get(ctx, key, obj, opts...); err != nil {
				return err
			}
			return setTypeMeta(obj)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := c.List(ctx, list, opts...); err != nil {
				return err
			}
			if err := setTypeMeta(list); err != nil {
				return err
			}
			return meta.EachListItem(list, setTypeMeta)
		},
	}
}

func Test_Conformance(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	cecTranslator := translation.NewCECTranslator(translation.Config{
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
		OriginalIPDetectionConfig: translation.OriginalIPDetectionConfig{
			UseRemoteAddress: true,
		},
	})
	cecTranslatorWithProxy := translation.NewCECTranslator(translation.Config{
		SecretsNamespace: "cilium-secrets",
		RouteConfig: translation.RouteConfig{
			HostNameSuffixMatch: true,
		},
		ListenerConfig: translation.ListenerConfig{
			UseProxyProtocol:         true,
			StreamIdleTimeoutSeconds: 300,
		},
		ClusterConfig: translation.ClusterConfig{
			IdleTimeoutSeconds: 60,
		},
		OriginalIPDetectionConfig: translation.OriginalIPDetectionConfig{
			UseRemoteAddress: true,
		},
	})

	type gwDetails struct {
		FullName types.NamespacedName
		wantErr  bool
		skipCEC  bool
	}

	var (
		gatewaySameNamespace          = gwDetails{FullName: types.NamespacedName{Name: "same-namespace", Namespace: "gateway-conformance-infra"}}
		gatewaySameNamespaceWithHTTPS = gwDetails{FullName: types.NamespacedName{Name: "same-namespace-with-https-listener", Namespace: "gateway-conformance-infra"}}
		gatewayBackendNamespace       = gwDetails{FullName: types.NamespacedName{Name: "backend-namespaces", Namespace: "gateway-conformance-infra"}}
	)

	tests := []struct {
		name                 string
		gateway              []gwDetails
		disableServiceImport bool
		disableTCPRoute      bool
		disableUDPRoute      bool
		skipCEC              bool
		wantErr              bool
		hostNetwork          bool
		nodeLabelSelector    metav1.LabelSelector
		proxyProtocol        bool
	}{
		{
			name: "gateway-http-listener-isolation",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "http-listener-isolation", Namespace: "gateway-conformance-infra"}},
				{FullName: types.NamespacedName{Name: "http-listener-isolation-with-hostname-intersection", Namespace: "gateway-conformance-infra"}},
			},
		},
		{
			name:    "gateway-infrastructure",
			gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-with-infrastructure-metadata", Namespace: "gateway-conformance-infra"}}},
		},
		{
			name: "gateway-invalid-parameters-ref",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-invalid-parameters-ref", Namespace: "gateway-conformance-infra"}, skipCEC: true},
			},
		},
		{
			name: "gateway-invalid-route-kind",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-only-invalid-route-kind", Namespace: "gateway-conformance-infra"}, wantErr: true},
				{FullName: types.NamespacedName{Name: "gateway-supported-and-invalid-route-kind", Namespace: "gateway-conformance-infra"}},
			},
		},
		{
			name: "gateway-invalid-tls-configuration",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-certificate-nonexistent-secret", Namespace: "gateway-conformance-infra"}, wantErr: true},
				{FullName: types.NamespacedName{Name: "gateway-certificate-unsupported-group", Namespace: "gateway-conformance-infra"}, wantErr: true},
				{FullName: types.NamespacedName{Name: "gateway-certificate-unsupported-kind", Namespace: "gateway-conformance-infra"}, wantErr: true},
				{FullName: types.NamespacedName{Name: "gateway-certificate-malformed-secret", Namespace: "gateway-conformance-infra"}, wantErr: true},
			},
		},
		{
			name: "gateway-modify-listeners",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-add-listener", Namespace: "gateway-conformance-infra"}, wantErr: true},
				{FullName: types.NamespacedName{Name: "gateway-remove-listener", Namespace: "gateway-conformance-infra"}},
			},
		},
		{
			name: "gateway-observed-generation-bump",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-observed-generation-bump", Namespace: "gateway-conformance-infra"}},
			},
		},
		{
			name: "gateway-secret-invalid-reference-grant",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-secret-invalid-reference-grant", Namespace: "gateway-conformance-infra"}, wantErr: true},
			},
		},
		{
			name: "gateway-secret-missing-reference-grant",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-secret-missing-reference-grant", Namespace: "gateway-conformance-infra"}, wantErr: true},
			},
		},
		// gateway-secret-reference-grant-all-in-namespace
		{
			name: "gateway-secret-reference-grant-all-in-namespace",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-secret-reference-grant-all-in-namespace", Namespace: "gateway-conformance-infra"}},
			},
		},
		{
			name: "gateway-secret-reference-grant-specific",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-secret-reference-grant-specific", Namespace: "gateway-conformance-infra"}},
			},
		},
		{
			name: "gateway-static-addresses",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-static-addresses", Namespace: "gateway-conformance-infra"}},
			},
		},
		{
			name: "gateway-static-addresses",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-static-addresses-invalid", Namespace: "gateway-conformance-infra"}, skipCEC: true},
			},
		},
		{
			name: "gateway-with-attached-routes",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "gateway-with-one-attached-route", Namespace: "gateway-conformance-infra"}},
				{FullName: types.NamespacedName{Name: "gateway-with-two-attached-routes", Namespace: "gateway-conformance-infra"}},
				{FullName: types.NamespacedName{Name: "unresolved-gateway-with-one-attached-unresolved-route", Namespace: "gateway-conformance-infra"}, wantErr: true},
			},
		},
		{
			name: "gateway-multiple-listeners",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{
					Name:      "gateway-multiple-listeners",
					Namespace: "gateway-conformance-infra",
				}},
			},
		},
		{
			name: "gateway-omit-sectionName-listeners",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{
					Name:      "gateway-omit-sectionName-listeners",
					Namespace: "gateway-conformance-infra-label",
				}},
			},
		},
		{name: "grpcroute-exact-method-matching", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "grpcroute-header-matching", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "grpcroute-listener-hostname-matching", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "grpcroute-listener-hostname-matching", Namespace: "gateway-conformance-infra"}}}},
		{name: "httproute-backend-protocol-h2c", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-backend-protocol-websocket", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-cors", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-cross-namespace", gateway: []gwDetails{gatewayBackendNamespace}},
		{
			name:    "httproute-allowed-kind-by-section-name",
			gateway: []gwDetails{{FullName: types.NamespacedName{Name: "kind-restricted-multi-listener", Namespace: "gateway-conformance-infra"}}},
		},
		{
			name:    "httproute-disallowed-kind",
			gateway: []gwDetails{{FullName: types.NamespacedName{Name: "tlsroutes-only", Namespace: "gateway-conformance-infra"}}},
		},
		{name: "httproute-exact-path-matching", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-header-matching", gateway: []gwDetails{gatewaySameNamespace}},
		{
			name: "httproute-hostname-intersection",
			gateway: []gwDetails{
				{FullName: types.NamespacedName{Name: "httproute-hostname-intersection", Namespace: "gateway-conformance-infra"}},
				{FullName: types.NamespacedName{Name: "httproute-hostname-intersection-all", Namespace: "gateway-conformance-infra"}},
			},
		},
		{name: "httproute-https-listener", gateway: []gwDetails{gatewaySameNamespaceWithHTTPS}},
		{name: "httproute-invalid-backendref-unknown-kind", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-backendref-missing-service-port", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-backendref-missing-serviceimport-port", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-cross-namespace-backend-ref", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-cross-namespace-parent-ref", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-nonexistent-backendref", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-parentref-not-matching-listener-port", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-parentref-not-matching-section-name", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-parentref-section-name-not-matching-port", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-reference-grant", gateway: []gwDetails{gatewaySameNamespace}},
		{
			name:    "httproute-listener-hostname-matching",
			gateway: []gwDetails{{FullName: types.NamespacedName{Name: "httproute-listener-hostname-matching", Namespace: "gateway-conformance-infra"}}},
		},
		{
			name:    "httproute-listener-port-matching",
			gateway: []gwDetails{{FullName: types.NamespacedName{Name: "httproute-listener-port-matching", Namespace: "gateway-conformance-infra"}}},
		},
		{name: "httproute-matching", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-matching-across-routes", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-method-matching", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-identical-rule-order", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-identical-rule-invalid-backend", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-observed-generation-bump", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-partially-invalid-via-invalid-reference-grant", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-path-match-order", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-query-param-matching", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-redirect-host-and-status", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-redirect-path", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-redirect-port", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-redirect-port-and-scheme", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-redirect-scheme", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-reference-grant", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-request-header-modifier", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-request-header-modifier-backend-weights", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-request-mirror", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-request-multiple-mirrors", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-request-percentage-mirror", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-response-header-modifier", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "route-session-persistence", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-timeout-backend-request", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-timeout-request", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-weight", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-service-types", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-invalid-parentref-types", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-simple-same-namespace", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-serviceimport-backend", gateway: []gwDetails{gatewaySameNamespace}},
		{
			name: "httproute-invalid-serviceimport-no-crd", gateway: []gwDetails{gatewaySameNamespace},
			disableServiceImport: true,
		},
		{name: "httproute-backendtlspolicy-valid", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-backendtlspolicy-reencrypt", gateway: []gwDetails{gatewaySameNamespaceWithHTTPS}},
		{name: "httproute-backendtlspolicy-multiparent", gateway: []gwDetails{gatewaySameNamespace, gatewaySameNamespaceWithHTTPS}},
		{name: "httproute-backendtlspolicy-conflict-resolution", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-backendtlspolicy-invalid-ca-cert", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "httproute-backendtlspolicy-invalid-kind", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "grpcroute-backendtlspolicy", gateway: []gwDetails{gatewaySameNamespace}},
		{name: "gateway-multi-port-https", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "multi-port-https", Namespace: "gateway-conformance-infra"}}}},
		{name: "gateway-tls-options", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-tls-options", Namespace: "gateway-conformance-infra"}}}},
		{name: "tcproute-invalid-reference-grant", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-tcproute-referencegrant", Namespace: "gateway-conformance-infra"}, skipCEC: true}}},
		{name: "tcproute-simple-same-namespace", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-tcproute", Namespace: "gateway-conformance-infra"}, skipCEC: true}}},
		{name: "udproute-invalid-reference-grant", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-udproute-referencegrant", Namespace: "gateway-conformance-infra"}, skipCEC: true}}},
		{name: "udproute-simple-same-namespace", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-udproute", Namespace: "gateway-conformance-infra"}, skipCEC: true}}},
		{name: "gateway-frontend-tls-validation", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "invalid-frontend-ca-ref-kind", Namespace: "gateway-conformance-infra"}, wantErr: true},
			{FullName: types.NamespacedName{Name: "frontend-configmap-does-not-exist", Namespace: "gateway-conformance-infra"}, wantErr: true},
			{FullName: types.NamespacedName{Name: "frontend-configmap-missing-ca-crt-key", Namespace: "gateway-conformance-infra"}, wantErr: true},
			{FullName: types.NamespacedName{Name: "frontend-configmap-ca-crt-empty", Namespace: "gateway-conformance-infra"}, wantErr: true},
			{FullName: types.NamespacedName{Name: "frontend-configmap-ca-crt-not-pem", Namespace: "gateway-conformance-infra"}, wantErr: true},
			{FullName: types.NamespacedName{Name: "valid-frontend-configmap-reference", Namespace: "gateway-conformance-infra"}},
			{FullName: types.NamespacedName{Name: "valid-first-frontend-configmap-ref-invalid-second-ref", Namespace: "gateway-conformance-infra"}},
			{FullName: types.NamespacedName{Name: "invalid-first-frontend-configmap-ref-valid-second-ref", Namespace: "gateway-conformance-infra"}, wantErr: true},
			{FullName: types.NamespacedName{Name: "invalid-default-frontend-validation-http-listener", Namespace: "gateway-conformance-infra"}},
		}},
		// A single Gateway mixing an L7 (HTTP) and an L4 (TCP) listener: the
		// L7 path produces a CiliumEnvoyConfig while the L4 path produces a
		// managed EndpointSlice for the TCP backend (no dummy slice is added
		// because a real L4 slice already exists).
		{name: "gateway-mixed-http-tcp", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-mixed", Namespace: "gateway-conformance-infra"}}}},
		{name: "tcproute-crd-not-installed", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-tcproute", Namespace: "gateway-conformance-infra"}, skipCEC: true}}, disableTCPRoute: true},
		{name: "udproute-crd-not-installed", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-udproute", Namespace: "gateway-conformance-infra"}, skipCEC: true}}, disableUDPRoute: true},
		{name: "tlsroute-invalid-reference-grant", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-tlsroute-referencegrant", Namespace: "gateway-conformance-infra"}}}},
		{name: "tlsroute-simple-same-namespace", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "gateway-tlsroute", Namespace: "gateway-conformance-infra"}}}},
		{name: "tlsroute-hostname-intersection", gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "gw-tlsroute-empty-hostname-x-4", Namespace: "gateway-conformance-infra"}},
			{FullName: types.NamespacedName{Name: "gw-tlsroute-exact-hostname-x-1", Namespace: "gateway-conformance-infra"}},
			{FullName: types.NamespacedName{Name: "gw-tlsroute-less-specific-wc-hostname-x-3", Namespace: "gateway-conformance-infra"}},
			{FullName: types.NamespacedName{Name: "gw-tlsroute-more-specific-wc-hostname-x-2", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "tlsroute-invalid-no-matching-listener", gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "gateway-tlsroute-http-only", Namespace: "gateway-conformance-infra"}, wantErr: false},
			{FullName: types.NamespacedName{Name: "gateway-tlsroute-https-only", Namespace: "gateway-conformance-infra"}, wantErr: false},
			{FullName: types.NamespacedName{Name: "gateway-tlsroute-tls-passthrough-only", Namespace: "gateway-conformance-infra"}, wantErr: false},
		}},
		{name: "tlsroute-mixed-protocol-listeners", gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "gateway-tlsroute-mixed", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "gateway-multi-port-tls-passthrough", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "multi-port-tls-passthrough", Namespace: "gateway-conformance-infra"}}}},
		{name: "gateway-multi-port-https-with-multi-port-tls-passthrough", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "multi-port-https-with-multi-port-tls-passthrough", Namespace: "gateway-conformance-infra"}}}},
		{name: "gateway-cross-protocol-same-hostname", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "cross-protocol-same-hostname", Namespace: "gateway-conformance-infra"}}}},
		{name: "gateway-cross-protocol-same-port-same-hostname", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "cross-protocol-same-port-same-hostname", Namespace: "gateway-conformance-infra"}, wantErr: true}}},
		{name: "gateway-ns-restricted-same-hostname", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "ns-restricted-same-hostname", Namespace: "gateway-conformance-infra"}}}},
		{name: "gatewayclassconfig-nodeport", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "nodeport-gateway", Namespace: "gateway-conformance-infra"}}}},
		// hostNetwork mode tests
		{name: "hostNetwork-enabled-valid", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "hostnetwork-enabled", Namespace: "gateway-conformance-infra"}}}, hostNetwork: true},
		{name: "hostNetwork-enabled-exceed-max-address", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "hostnetwork-enabled", Namespace: "gateway-conformance-infra"}}}, hostNetwork: true},
		{name: "hostNetwork-enabled-no-l4-listeners", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "host-networking", Namespace: "gateway-conformance-infra"}}}, hostNetwork: true},
		{name: "hostNetwork-enabled-mixed-routes", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "host-networking", Namespace: "gateway-conformance-infra"}}}, hostNetwork: true},
		{name: "hostNetwork-enabled-tcp-route", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "host-networking", Namespace: "gateway-conformance-infra"}, wantErr: true, skipCEC: true}}, hostNetwork: true},
		{name: "hostNetwork-enabled-udp-route", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "host-networking", Namespace: "gateway-conformance-infra"}, wantErr: true, skipCEC: true}}, hostNetwork: true},
		{
			name: "hostNetwork-enabled-nodelabel", gateway: []gwDetails{{FullName: types.NamespacedName{Name: "hostnetwork-enabled-nodeselector", Namespace: "gateway-conformance-infra"}, wantErr: false, skipCEC: true}}, hostNetwork: true,
			nodeLabelSelector: metav1.LabelSelector{MatchLabels: map[string]string{
				"role": "gateway",
			}},
		},

		// ListenerSet tests
		{name: "listenerset-default-not-allowed", gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "default-not-allowed", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-allowed-namespace-none", gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "allowed-namespace-none", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-allowed-namespace-same", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "allowed-namespace-same", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-allowed-namespace-selector", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "allowed-namespace-selector", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-protocol-conflict", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "protocol-conflict", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-hostname-conflict", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "hostname-conflict", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-tls-protocol-conflict", gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "tls-protocol-conflict", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-cross-listenerset-hostname-conflict", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "cross-listenerset-hostname-conflict", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-cross-listenerset-protocol-conflict", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "cross-listenerset-protocol-conflict", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-allowed-routes-kinds", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "allowed-route-kinds", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-route-hostname-independence", gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "route-hostname-independence", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "listenerset-valid-with-invalid-gateway-listener", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "valid-listenerset-only", Namespace: "gateway-conformance-infra"}, wantErr: true},
		}},
		// A Route that targets the Gateway must not leak into a ListenerSet's
		// L4 listeners, even when the Route lives in a namespace the ListenerSet
		// listener would otherwise allow.
		{name: "listenerset-l4-namespace-isolation", skipCEC: true, gateway: []gwDetails{
			{FullName: types.NamespacedName{Name: "l4-namespace-isolation", Namespace: "gateway-conformance-infra"}},
		}},
		{name: "proxy-protocol-enabled", proxyProtocol: true, gateway: []gwDetails{gatewaySameNamespace}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			disabledKinds := map[string]bool{
				helpers.ServiceImportKind: tt.disableServiceImport,
				helpers.TCPRouteKind:      tt.disableTCPRoute,
				helpers.UDPRouteKind:      tt.disableUDPRoute,
			}
			optionalKinds := make([]schema.GroupVersionKind, 0, len(helpers.AllOptionalKinds))
			for _, k := range helpers.AllOptionalKinds {
				if disabledKinds[k.Kind] {
					continue
				}
				optionalKinds = append(optionalKinds, k)
			}
			scheme := testhelpers.TestScheme(optionalKinds, helpers.RegisterGatewayAPITypesToScheme)
			base := k8stestutils.ReadObjectsDir(t, "testdata/gateway/base", scheme)
			input := k8stestutils.ReadObjectsDir(t, fmt.Sprintf("testdata/gateway/%s/input", tt.name), scheme)

			resourceConfig := helpers.ResourceConfig{
				IncludeTCPRoutes:        !tt.disableTCPRoute,
				IncludeUDPRoutes:        !tt.disableUDPRoute,
				IncludeServiceImports:   helpers.HasServiceImportSupport(scheme),
				IncludeListenerSets:     helpers.HasListenerSetSupport(scheme),
				IncludeInferencePools:   helpers.HasInferencePoolSupport(scheme),
				TCPRouteUDPRouteSupport: !tt.hostNetwork,
				TCPUDPUnsupportedReason: hostNetworkTCPUDPRouteUnsupportedReason,
			}

			resourceRegistry := resource.NewGatewayRegistry(resourceConfig)

			clientBuilder := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(append(base, input...)...).
				WithStatusSubresource(&corev1.Service{}).
				WithStatusSubresource(&corev1.Namespace{}).
				WithStatusSubresource(&gatewayv1.Gateway{}).
				WithStatusSubresource(&gatewayv1.GatewayClass{}).
				WithInterceptorFuncs(typeMetaInterceptor(scheme))

			// Ensure all Resources have Indexers registered for the test
			addStatusAndIndexersToClient(logger, clientBuilder, resourceRegistry)

			c := clientBuilder.Build()
			nodeLabel := &slim_meta_v1.LabelSelector{MatchLabels: tt.nodeLabelSelector.MatchLabels}
			selectedCECTranslator := cecTranslator
			if tt.proxyProtocol {
				selectedCECTranslator = cecTranslatorWithProxy
			}
			gatewayAPITranslator := gatewayApiTranslation.NewTranslator(selectedCECTranslator, translation.Config{
				ServiceConfig: translation.ServiceConfig{
					ExternalTrafficPolicy: string(corev1.ServiceExternalTrafficPolicyCluster),
				},
				OriginalIPDetectionConfig: translation.OriginalIPDetectionConfig{
					UseRemoteAddress: true,
				},
				HostNetworkConfig: translation.HostNetworkConfig{
					Enabled:           tt.hostNetwork,
					NodeLabelSelector: nodeLabel,
				},
			})

			r := &gatewayReconciler{
				client:                        c,
				scheme:                        c.Scheme(),
				translator:                    gatewayAPITranslator,
				inputLoader:                   loading.NewTranslationInputLoader(c, logger, defaultControllerName, resourceConfig),
				gatewayStatusManager:          NewGatewayStatusManager(c, logger, tt.nodeLabelSelector),
				listenerStatusManager:         NewListenerStatusManager(c, logger, defaultControllerName, resourceConfig),
				routeStatusManager:            NewRouteStatusManager(c, logger, defaultControllerName, resourceConfig, nil),
				backendTLSPolicyStatusManager: NewBackendTLSPolicyStatusManager(c, defaultControllerName),
				logger:                        logger,
				controllerName:                defaultControllerName,
				resourceRegistry:              resourceRegistry,
			}

			// Reconcile all related HTTPRoute objects
			hrList := &gatewayv1.HTTPRouteList{}
			err := c.List(t.Context(), hrList)
			require.NoError(t, err)

			// Reconcile all related TLSRoute objects
			tlsrList := &gatewayv1.TLSRouteList{}
			err = c.List(t.Context(), tlsrList)
			require.NoError(t, err)

			// Reconcile all related GRPCRoute objects
			grpcrList := &gatewayv1.GRPCRouteList{}
			err = c.List(t.Context(), grpcrList)
			require.NoError(t, err)

			// Reconcile all BackendTLSPolicy objects
			btlspList := &gatewayv1.BackendTLSPolicyList{}
			err = c.List(t.Context(), btlspList)
			require.NoError(t, err)

			// Reconcile all TCPRoute objects
			tcprList := &gatewayv1.TCPRouteList{}
			if !tt.disableTCPRoute {
				err = c.List(t.Context(), tcprList)
				require.NoError(t, err)
			}

			// Reconcile all UDPRoute objects
			udprList := &gatewayv1.UDPRouteList{}
			if !tt.disableUDPRoute {
				err = c.List(t.Context(), udprList)
				require.NoError(t, err)
			}

			for _, gwDetail := range tt.gateway {
				// Reconcile the gateway under test
				result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: gwDetail.FullName})
				require.Equal(t, gwDetail.wantErr, err != nil, "Got an unexpected reconciliation error for Gateway %s. want: %t, got: %t, err %s", gwDetail.FullName.Name, gwDetail.wantErr, err != nil, err)
				require.Equal(t, ctrl.Result{}, result)
				// Checking the output for Gateway
				actualGateway := &gatewayv1.Gateway{}
				err = c.Get(t.Context(), gwDetail.FullName, actualGateway)
				require.NoError(t, err)
				expectedGateway := &gatewayv1.Gateway{}
				k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/%s.yaml", tt.name, gwDetail.FullName.Name), expectedGateway)
				require.Empty(t, cmp.Diff(expectedGateway, actualGateway, cmpIgnoreFields...))
				if !gwDetail.wantErr && !gwDetail.skipCEC && !tt.skipCEC {
					// Checking the output for CiliumEnvoyConfig
					actualCEC := &ciliumv2.CiliumEnvoyConfig{}
					err = c.Get(t.Context(), client.ObjectKey{
						Namespace: gwDetail.FullName.Namespace,
						Name:      shortener.ShortenDNSLabelK8sName(gatewayApiTranslation.CiliumGatewayPrefix + gwDetail.FullName.Name),
					}, actualCEC)
					require.NoError(t, err, "Could not get CiliumEnvoyConfig and wasn't expecting a reconciliation error")
					expectedCEC := &ciliumv2.CiliumEnvoyConfig{}
					k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/cec-%s.yaml", tt.name, gwDetail.FullName.Name), expectedCEC)
					require.NoError(t, err)
					require.Empty(t, cmp.Diff(expectedCEC, actualCEC, protocmp.Transform()))
				}

			}

			// Checking the output for EndpointSlices
			epsList := &discoveryv1.EndpointSliceList{}
			err = c.List(t.Context(), epsList, client.MatchingLabels{
				gatewayApiTranslation.EndpointSliceManagedByLabel: gatewayApiTranslation.EndpointSliceManagedByValue,
			})
			require.NoError(t, err)
			for _, eps := range epsList.Items {
				actualEPS := &discoveryv1.EndpointSlice{}
				err = c.Get(t.Context(), client.ObjectKeyFromObject(&eps), actualEPS)
				require.NoError(t, err, "error getting EndpointSlice %s/%s: %v", eps.Namespace, eps.Name, err)
				expectedEPS := &discoveryv1.EndpointSlice{}
				k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/endpointslice-%s.yaml", tt.name, eps.Name), expectedEPS)
				require.Empty(t, cmp.Diff(expectedEPS, actualEPS, cmpIgnoreFields...))
			}

			// Checking the output for related HTTPRoute objects
			for _, hr := range hrList.Items {
				actualHR := &gatewayv1.HTTPRoute{}
				err = c.Get(t.Context(), client.ObjectKeyFromObject(&hr), actualHR)
				require.NoError(t, err, "error getting HTTPRoute %s/%s: %v", hr.Namespace, hr.Name, err)
				expectedHR := &gatewayv1.HTTPRoute{}
				k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/httproute-%s.yaml", tt.name, hr.Name), expectedHR)
				require.Empty(t, cmp.Diff(expectedHR, actualHR, cmpIgnoreFields...))
			}

			for _, tlsr := range tlsrList.Items {
				actualTLSR := &gatewayv1.TLSRoute{}
				err = c.Get(t.Context(), client.ObjectKeyFromObject(&tlsr), actualTLSR)
				require.NoError(t, err, "error getting TLSRoute %s/%s: %v", tlsr.Namespace, tlsr.Name, err)
				expectedTLSR := &gatewayv1.TLSRoute{}
				k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/tlsroute-%s.yaml", tt.name, tlsr.Name), expectedTLSR)
				require.Empty(t, cmp.Diff(expectedTLSR, actualTLSR, cmpIgnoreFields...))
			}

			for _, grpcr := range grpcrList.Items {
				actualGRPCR := &gatewayv1.GRPCRoute{}
				err = c.Get(t.Context(), client.ObjectKeyFromObject(&grpcr), actualGRPCR)
				require.NoError(t, err, "error getting GRPCRoute %s/%s: %v", grpcr.Namespace, grpcr.Name, err)
				expectedGRPCR := &gatewayv1.GRPCRoute{}
				k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/grpcroute-%s.yaml", tt.name, grpcr.Name), expectedGRPCR)
				require.Empty(t, cmp.Diff(expectedGRPCR, actualGRPCR, cmpIgnoreFields...))
			}

			for _, btlsp := range btlspList.Items {
				actualBTLSP := &gatewayv1.BackendTLSPolicy{}
				err = c.Get(t.Context(), client.ObjectKeyFromObject(&btlsp), actualBTLSP)
				require.NoError(t, err, "error getting BackendTLSPolicy %s/%s: %v", btlsp.Namespace, btlsp.Name, err)
				expectedBTLSP := &gatewayv1.BackendTLSPolicy{}
				k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/backendtlspolicy-%s.yaml", tt.name, btlsp.Name), expectedBTLSP)
				require.Empty(t, cmp.Diff(expectedBTLSP, actualBTLSP, cmpIgnoreFields...))
			}

			for _, tcpr := range tcprList.Items {
				actualTCPR := &gatewayv1.TCPRoute{}
				err = c.Get(t.Context(), client.ObjectKeyFromObject(&tcpr), actualTCPR)
				require.NoError(t, err, "error getting TCPRoute %s/%s: %v", tcpr.Namespace, tcpr.Name, err)
				expectedTCPR := &gatewayv1.TCPRoute{}
				k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/tcproute-%s.yaml", tt.name, tcpr.Name), expectedTCPR)
				require.Empty(t, cmp.Diff(expectedTCPR, actualTCPR, cmpIgnoreFields...))
			}

			for _, udpr := range udprList.Items {
				actualUDPR := &gatewayv1.UDPRoute{}
				err = c.Get(t.Context(), client.ObjectKeyFromObject(&udpr), actualUDPR)
				require.NoError(t, err, "error getting UDPRoute %s/%s: %v", udpr.Namespace, udpr.Name, err)
				expectedUDPR := &gatewayv1.UDPRoute{}
				k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/udproute-%s.yaml", tt.name, udpr.Name), expectedUDPR)
				require.Empty(t, cmp.Diff(expectedUDPR, actualUDPR, cmpIgnoreFields...))
			}

			lsList := &gatewayv1.ListenerSetList{}
			err = c.List(t.Context(), lsList)
			require.NoError(t, err)
			for _, ls := range lsList.Items {
				actualLS := &gatewayv1.ListenerSet{}
				err = c.Get(t.Context(), client.ObjectKeyFromObject(&ls), actualLS)
				require.NoError(t, err, "error getting ListenerSet %s/%s: %v", ls.Namespace, ls.Name, err)
				expectedLS := &gatewayv1.ListenerSet{}
				k8stestutils.ReadYAML(t, fmt.Sprintf("testdata/gateway/%s/output/listenerset-%s.yaml", tt.name, ls.Name), expectedLS)
				require.Empty(t, cmp.Diff(expectedLS, actualLS, cmpIgnoreFields...))
			}
		})
	}
}

func Test_grpcWebTranslationEnabled(t *testing.T) {
	tests := []struct {
		name   string
		config *v2alpha1.CiliumGatewayClassConfig
		want   bool
	}{
		{
			name: "nil config",
			want: true,
		},
		{
			name:   "empty config",
			config: &v2alpha1.CiliumGatewayClassConfig{},
			want:   true,
		},
		{
			name: "nil enabled",
			config: &v2alpha1.CiliumGatewayClassConfig{
				Spec: v2alpha1.CiliumGatewayClassConfigSpec{
					HTTPOptions: &v2alpha1.HTTPOptions{
						GRPCWebTranslation: &v2alpha1.GRPCWebTranslationConfig{},
					},
				},
			},
			want: true,
		},
		{
			name: "explicitly enabled",
			config: &v2alpha1.CiliumGatewayClassConfig{
				Spec: v2alpha1.CiliumGatewayClassConfigSpec{
					HTTPOptions: &v2alpha1.HTTPOptions{
						GRPCWebTranslation: &v2alpha1.GRPCWebTranslationConfig{
							Enabled: ptr.To(true),
						},
					},
				},
			},
			want: true,
		},
		{
			name: "disabled",
			config: &v2alpha1.CiliumGatewayClassConfig{
				Spec: v2alpha1.CiliumGatewayClassConfigSpec{
					HTTPOptions: &v2alpha1.HTTPOptions{
						GRPCWebTranslation: &v2alpha1.GRPCWebTranslationConfig{
							Enabled: ptr.To(false),
						},
					},
				},
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.config.GRPCWebTranslationEnabled())
		})
	}
}

func Test_isAccessLogsConfigured(t *testing.T) {
	tests := []struct {
		name   string
		config *v2alpha1.Telemetry
		want   bool
	}{
		{
			name: "nil config",
			want: false,
		},
		{
			name:   "empty config",
			config: &v2alpha1.Telemetry{},
			want:   false,
		},
		{
			name:   "telemetry without access logs",
			config: &v2alpha1.Telemetry{},
			want:   false,
		},
		{
			name: "empty access logs",
			config: &v2alpha1.Telemetry{
				AccessLogs: []v2alpha1.AccessLogs{},
			},
			want: false,
		},
		{
			name: "access logs",
			config: &v2alpha1.Telemetry{
				AccessLogs: []v2alpha1.AccessLogs{
					{
						Format: v2alpha1.AccessLogsFormatText,
						Text:   "%REQ(:METHOD)%",
					},
				},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.config.IsAccessLogsConfigured())
		})
	}
}

func Test_gatewayReconciler_Reconcile_GRPCRouteOrdering(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "grpc-ordering",
			Namespace: "default",
			UID:       "gateway-uid",
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "cilium",
			Listeners: []gatewayv1.Listener{{
				Name:     "http",
				Protocol: gatewayv1.HTTPProtocolType,
				Port:     80,
				Hostname: ptr.To[gatewayv1.Hostname]("example.com"),
			}},
		},
	}
	objects := []client.Object{
		gw,
		&gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "cilium"},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayv1.GatewayController(defaultControllerName),
			},
		},
	}
	for i, route := range []struct {
		name   string
		header gatewayv1.GRPCHeaderName
		value  string
	}{
		{name: "older", header: "x-version", value: "v2"},
		{name: "newer", header: "x-region", value: "eu"},
	} {
		objects = append(objects,
			&corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: route.name, Namespace: gw.Namespace},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{{Port: 8080}},
				},
			},
			&gatewayv1.GRPCRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:              route.name,
					Namespace:         gw.Namespace,
					CreationTimestamp: metav1.Unix(1700000000+int64(i), 0),
				},
				Spec: gatewayv1.GRPCRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}},
					},
					Hostnames: []gatewayv1.Hostname{"example.com"},
					Rules: []gatewayv1.GRPCRouteRule{{
						Matches: []gatewayv1.GRPCRouteMatch{{
							Method: &gatewayv1.GRPCMethodMatch{
								Service: ptr.To("service.Echo"),
								Method:  ptr.To("Ping"),
							},
							Headers: []gatewayv1.GRPCHeaderMatch{{
								Name:  route.header,
								Value: route.value,
							}},
						}},
						BackendRefs: []gatewayv1.GRPCBackendRef{{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: gatewayv1.ObjectName(route.name),
									Port: ptr.To[gatewayv1.PortNumber](8080),
								},
							},
						}},
					}},
				},
			},
		)
	}

	scheme := testhelpers.TestScheme(nil, helpers.RegisterGatewayAPITypesToScheme)
	funcs := typeMetaInterceptor(scheme)
	list := funcs.List
	reverseRouteOrder := false
	var routeOrders [][]string
	cecPatches := 0
	funcs.List = func(ctx context.Context, c client.WithWatch, obj client.ObjectList, opts ...client.ListOption) error {
		if err := list(ctx, c, obj, opts...); err != nil {
			return err
		}
		if routes, ok := obj.(*gatewayv1.GRPCRouteList); ok {
			require.Len(t, routes.Items, 2)
			slices.SortFunc(routes.Items, func(a, b gatewayv1.GRPCRoute) int {
				return a.CreationTimestamp.Time.Compare(b.CreationTimestamp.Time)
			})
			if reverseRouteOrder {
				slices.Reverse(routes.Items)
			}
			routeOrders = append(routeOrders, []string{routes.Items[0].Name, routes.Items[1].Name})
		}
		return nil
	}
	funcs.Patch = func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
		if _, ok := obj.(*ciliumv2.CiliumEnvoyConfig); ok {
			cecPatches++
		}
		return c.Patch(ctx, obj, patch, opts...)
	}

	resourceConfig := helpers.ResourceConfig{}
	resourceRegistry := resource.NewGatewayRegistry(resourceConfig)

	clientBuilder := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(&gatewayv1.Gateway{}, &gatewayv1.GRPCRoute{}).
		WithInterceptorFuncs(funcs)

	// Ensure all Resources have Indexers registered for the test
	addStatusAndIndexersToClient(logger, clientBuilder, resourceRegistry)

	c := clientBuilder.Build()

	config := translation.Config{}

	r := &gatewayReconciler{
		client:                        c,
		scheme:                        scheme,
		logger:                        logger,
		controllerName:                defaultControllerName,
		inputLoader:                   loading.NewTranslationInputLoader(c, logger, defaultControllerName, helpers.ResourceConfig{}),
		translator:                    gatewayApiTranslation.NewTranslator(translation.NewCECTranslator(config), config),
		gatewayStatusManager:          NewGatewayStatusManager(c, logger),
		listenerStatusManager:         NewListenerStatusManager(c, logger, defaultControllerName, resourceConfig),
		routeStatusManager:            NewRouteStatusManager(c, logger, defaultControllerName, resourceConfig, nil),
		backendTLSPolicyStatusManager: NewBackendTLSPolicyStatusManager(c, defaultControllerName),
		resourceRegistry:              resource.NewGatewayRegistry(resourceConfig),
	}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}
	result, err := r.Reconcile(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, ctrl.Result{}, result)

	for _, name := range []string{"older", "newer"} {
		route := &gatewayv1.GRPCRoute{}
		require.NoError(t, c.Get(t.Context(), client.ObjectKey{Namespace: gw.Namespace, Name: name}, route))
		require.Len(t, route.Status.Parents, 1)
		require.True(t, meta.IsStatusConditionTrue(route.Status.Parents[0].Conditions, string(gatewayv1.RouteConditionAccepted)))
		require.True(t, meta.IsStatusConditionTrue(route.Status.Parents[0].Conditions, string(gatewayv1.RouteConditionResolvedRefs)))
	}
	cecKey := client.ObjectKey{Namespace: gw.Namespace, Name: gatewayApiTranslation.CiliumGatewayPrefix + gw.Name}
	before := &ciliumv2.CiliumEnvoyConfig{}
	require.NoError(t, c.Get(t.Context(), cecKey, before))
	require.NotEmpty(t, before.Spec.Resources)
	cecPatches = 0
	reverseRouteOrder = true

	result, err = r.Reconcile(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, ctrl.Result{}, result)
	after := &ciliumv2.CiliumEnvoyConfig{}
	require.NoError(t, c.Get(t.Context(), cecKey, after))

	assert.Equal(t, [][]string{{"older", "newer"}, {"newer", "older"}}, routeOrders)
	assert.Empty(t, cmp.Diff(before.Spec, after.Spec, protocmp.Transform()))
	assert.Zero(t, cecPatches, "Reordering GRPCRoutes must not patch CiliumEnvoyConfig")
	assert.Equal(t, before.ResourceVersion, after.ResourceVersion)
}

func Test_gatewayReconciler_Reconcile_cleansUpResourcesOnHandoff(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		gatewayClass string
		objects      []client.Object
	}{
		{
			name:         "gatewayclass missing",
			gatewayClass: "missing",
		},
		{
			name:         "gatewayclass controller no longer matches",
			gatewayClass: "other",
			objects: []client.Object{
				&gatewayv1.GatewayClass{
					ObjectMeta: metav1.ObjectMeta{Name: "other"},
					Spec: gatewayv1.GatewayClassSpec{
						ControllerName: "example.com/other-controller",
					},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "handoff-gateway",
					Namespace: "default",
					UID:       types.UID("gateway-uid"),
				},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: gatewayv1.ObjectName(tc.gatewayClass),
					// Ensure handoff cleanup takes precedence over Gateway validation.
					Infrastructure: &gatewayv1.GatewayInfrastructure{
						ParametersRef: &gatewayv1.LocalParametersReference{
							Group: gatewayv1.Group("invalid.io"),
							Kind:  gatewayv1.Kind("InvalidParameters"),
							Name:  "invalid",
						},
					},
				},
			}

			serviceName := shortener.ShortenDNSLabelK8sName(gatewayApiTranslation.CiliumGatewayPrefix + gw.Name)
			shortGatewayName := shortener.ShortenDNSLabelK8sName(gw.Name)
			svc := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      serviceName,
					Namespace: gw.Namespace,
					Labels: map[string]string{
						owningGatewayLabel:                       shortGatewayName,
						"gateway.networking.k8s.io/gateway-name": shortGatewayName,
					},
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: gatewayv1.GroupVersion.String(),
							Kind:       "Gateway",
							Name:       gw.Name,
							UID:        gw.UID,
							Controller: ptr.To(true),
						},
					},
				},
			}
			cec := &ciliumv2.CiliumEnvoyConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      shortener.ShortenDNSLabelK8sName(gatewayApiTranslation.CiliumGatewayPrefix + gw.Name),
					Namespace: gw.Namespace,
					Labels: map[string]string{
						"gateway.networking.k8s.io/gateway-name": shortGatewayName,
					},
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: gatewayv1.GroupVersion.String(),
							Kind:       "Gateway",
							Name:       gw.Name,
							UID:        gw.UID,
							Controller: ptr.To(true),
						},
					},
				},
			}

			objects := append([]client.Object{gw, svc, cec}, tc.objects...)
			c := fake.NewClientBuilder().
				WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
				WithObjects(objects...).
				Build()

			resourceConfig := helpers.ResourceConfig{
				TCPRouteUDPRouteSupport: true,
				TCPUDPUnsupportedReason: hostNetworkTCPUDPRouteUnsupportedReason,
			}

			r := &gatewayReconciler{
				client: c,
				scheme: c.Scheme(),
				inputLoader: loading.NewTranslationInputLoader(c, hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug)), defaultControllerName, helpers.ResourceConfig{
					IncludeTCPRoutes:      helpers.HasTCPRouteSupport(c.Scheme()),
					IncludeUDPRoutes:      helpers.HasUDPRouteSupport(c.Scheme()),
					IncludeServiceImports: helpers.HasServiceImportSupport(c.Scheme()),
					IncludeListenerSets:   helpers.HasListenerSetSupport(c.Scheme()),
				}),
				gatewayStatusManager:  NewGatewayStatusManager(c, hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))),
				listenerStatusManager: NewListenerStatusManager(c, hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug)), defaultControllerName, resourceConfig),
				logger:                hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug)),
				controllerName:        defaultControllerName,
			}

			result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
			require.NoError(t, err)
			require.Equal(t, ctrl.Result{}, result)

			err = c.Get(t.Context(), client.ObjectKeyFromObject(svc), &corev1.Service{})
			require.ErrorContains(t, err, "not found")

			err = c.Get(t.Context(), client.ObjectKeyFromObject(cec), &ciliumv2.CiliumEnvoyConfig{})
			require.ErrorContains(t, err, "not found")

			actualGateway := &gatewayv1.Gateway{}
			require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(gw), actualGateway))
		})
	}
}

func Test_gatewayReconciler_Reconcile_deletesOwnedCECWithoutListeners(t *testing.T) {
	t.Parallel()

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "gateway",
			Namespace: "default",
			UID:       types.UID("gateway-uid"),
		},
		Spec: gatewayv1.GatewaySpec{GatewayClassName: "cilium"},
	}
	gwClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "cilium"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: gatewayv1.GatewayController(defaultControllerName)},
	}
	cec := &ciliumv2.CiliumEnvoyConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      shortener.ShortenDNSLabelK8sName(gatewayApiTranslation.CiliumGatewayPrefix + gw.Name),
			Namespace: gw.Namespace,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: gatewayv1.GroupVersion.String(),
				Kind:       "Gateway",
				Name:       gw.Name,
				UID:        gw.UID,
				Controller: ptr.To(true),
			}},
		},
	}

	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	scheme := testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)
	resourceConfig := helpers.ResourceConfig{}
	resourceRegistry := resource.NewGatewayRegistry(resourceConfig)
	clientBuilder := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(gw, gwClass, cec).
		WithStatusSubresource(&gatewayv1.Gateway{})

	addStatusAndIndexersToClient(logger, clientBuilder, resourceRegistry)

	c := clientBuilder.Build()
	r := &gatewayReconciler{
		client:                        c,
		inputLoader:                   loading.NewTranslationInputLoader(c, logger, defaultControllerName, helpers.ResourceConfig{}),
		gatewayStatusManager:          NewGatewayStatusManager(c, logger),
		listenerStatusManager:         NewListenerStatusManager(c, logger, defaultControllerName, resourceConfig),
		routeStatusManager:            NewRouteStatusManager(c, logger, defaultControllerName, resourceConfig, nil),
		backendTLSPolicyStatusManager: NewBackendTLSPolicyStatusManager(c, defaultControllerName),
		logger:                        logger,
		controllerName:                defaultControllerName,
	}

	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
	require.ErrorContains(t, err, "no Accepted Listeners for Gateway")
	require.ErrorContains(t, c.Get(t.Context(), client.ObjectKeyFromObject(cec), &ciliumv2.CiliumEnvoyConfig{}), "not found")
}

func ordinaryRouteForStatusTest(gw client.ObjectKey) *gatewayv1.HTTPRoute {
	return &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: "ordinary", Generation: 2},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
			Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
				BackendObjectReference: gatewayv1.BackendObjectReference{Name: "infra-backend-v1", Port: ptr.To[gatewayv1.PortNumber](8080)},
			}}}}},
		},
	}
}

func Test_gatewayReconciler_Reconcile_publishesRouteStatusOnShadowServiceCollision(t *testing.T) {
	t.Parallel()

	gw := client.ObjectKey{Namespace: "gateway-conformance-infra", Name: "same-namespace"}
	ordinary := ordinaryRouteForStatusTest(gw)
	pool := &gateway_inf_ext.InferencePool{
		ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: "pool"},
		Spec: gateway_inf_ext.InferencePoolSpec{
			EndpointPickerRef: &gateway_inf_ext.EndpointPickerRef{Name: "infra-backend-v1", Port: &gateway_inf_ext.Port{Number: 8080}},
			TargetPorts:       []gateway_inf_ext.Port{{Number: 8080}},
		},
	}
	inference := ordinary.DeepCopy()
	inference.Name = "inference"
	inference.Spec.Rules[0].BackendRefs[0].BackendObjectReference = gatewayv1.BackendObjectReference{
		Group: ptr.To(gatewayv1.Group(gateway_inf_ext.GroupVersion.Group)), Kind: ptr.To[gatewayv1.Kind]("InferencePool"), Name: gatewayv1.ObjectName(pool.Name),
	}
	collision := helpers.DesiredShadowService(pool)
	collision.OwnerReferences = nil

	logger := hivetest.Logger(t)
	scheme := testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)
	cfg := helpers.ResourceConfig{IncludeInferencePools: true}
	builder := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(k8stestutils.ReadObjectsDir(t, "testdata/gateway/base", scheme)...).
		WithObjects(ordinary, inference, pool, collision).
		WithStatusSubresource(&gatewayv1.Gateway{}, pool).
		WithInterceptorFuncs(typeMetaInterceptor(scheme))
	addStatusAndIndexersToClient(logger, builder, resource.NewGatewayRegistry(cfg))
	c := builder.Build()
	r := &gatewayReconciler{
		client: c, logger: logger, controllerName: defaultControllerName,
		gatewayAPIInferenceExtensionEnabled: true,
		inputLoader:                         loading.NewTranslationInputLoader(c, logger, defaultControllerName, cfg),
		gatewayStatusManager:                NewGatewayStatusManager(c, logger),
		listenerStatusManager:               NewListenerStatusManager(c, logger, defaultControllerName, cfg),
		routeStatusManager:                  NewRouteStatusManager(c, logger, defaultControllerName, cfg, nil),
		backendTLSPolicyStatusManager:       NewBackendTLSPolicyStatusManager(c, defaultControllerName),
		inferencePoolStatusManager:          NewInferencePoolStatusManager(c, defaultControllerName),
	}
	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: gw})
	require.ErrorContains(t, err, "refusing to overwrite it")

	var got gatewayv1.HTTPRoute
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(ordinary), &got))
	require.Len(t, got.Status.Parents, 1, "the unrelated Route must still receive its parent status")
	parent := got.Status.Parents[0]
	require.Equal(t, ordinary.Spec.ParentRefs[0], parent.ParentRef)
	require.Equal(t, gatewayv1.GatewayController(defaultControllerName), parent.ControllerName)
	accepted := findRouteAcceptedCondition(parent.Conditions)
	require.NotNil(t, accepted)
	require.Equal(t, metav1.ConditionTrue, accepted.Status)
	require.Equal(t, ordinary.Generation, accepted.ObservedGeneration)
}

func Test_gatewayReconciler_Reconcile_routeStatusOnPolicyWriteError(t *testing.T) {
	t.Parallel()

	gw := client.ObjectKey{Namespace: "gateway-conformance-infra", Name: "same-namespace"}
	ordinary := ordinaryRouteForStatusTest(gw)
	filtered := ordinary.DeepCopy()
	filtered.Name = "filtered"
	rule := &filtered.Spec.Rules[0]
	rule.BackendRefs[0].Name = "infra-backend-v2"
	filter := &v2alpha1.CiliumEnvoyExtProcFilter{
		ObjectMeta: metav1.ObjectMeta{Name: "processor", Namespace: gw.Namespace},
		Spec:       v2alpha1.CiliumEnvoyExtProcFilterSpec{BackendRef: v2alpha1.ExtProcBackendRef{Name: "infra-backend-v1", Port: 8080}},
	}
	ref := gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{
		Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: gatewayv1.ObjectName(filter.Name),
	}}
	// The duplicate is rejected during ingestion, not by the initial reference checks.
	rule.Filters = []gatewayv1.HTTPRouteFilter{ref, ref}
	policy := &gatewayv1.BackendTLSPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "backend-tls", Namespace: gw.Namespace},
		Spec: gatewayv1.BackendTLSPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Kind: "Service", Name: rule.BackendRefs[0].Name}}},
			Validation: gatewayv1.BackendTLSPolicyValidation{Hostname: "backend.example.com", WellKnownCACertificates: ptr.To[gatewayv1.WellKnownCACertificatesType]("System")},
		},
	}

	scheme := testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)
	calls := typeMetaInterceptor(scheme)
	policyErr := errors.New("policy status write failed")
	var filteredWrites int
	calls.SubResourceUpdate = func(ctx context.Context, c client.Client, subresource string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
		if subresource == "status" {
			switch obj.(type) {
			case *gatewayv1.BackendTLSPolicy:
				return policyErr
			case *gatewayv1.HTTPRoute:
				if obj.GetName() == filtered.Name {
					filteredWrites++
				}
			}
		}
		return c.SubResource(subresource).Update(ctx, obj, opts...)
	}
	logger := hivetest.Logger(t)
	cfg := helpers.ResourceConfig{IncludeExtProcFilters: true}
	builder := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(calls).
		WithObjects(k8stestutils.ReadObjectsDir(t, "testdata/gateway/base", scheme)...).
		WithObjects(ordinary, filtered, filter, policy)
	addStatusAndIndexersToClient(logger, builder, resource.NewGatewayRegistry(cfg))
	c := builder.Build()
	r := &gatewayReconciler{
		client: c, logger: logger, controllerName: defaultControllerName, enableExtensionRefFilters: true,
		inputLoader:                   loading.NewTranslationInputLoader(c, logger, defaultControllerName, cfg),
		routeStatusManager:            NewRouteStatusManager(c, logger, defaultControllerName, cfg, nil),
		backendTLSPolicyStatusManager: NewBackendTLSPolicyStatusManager(c, defaultControllerName),
	}
	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: gw})
	require.ErrorIs(t, err, policyErr)
	require.Zero(t, filteredWrites, "the filtered Route must not publish provisional status")

	var got gatewayv1.HTTPRoute
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(ordinary), &got))
	require.Len(t, got.Status.Parents, 1, "the ordinary Route must publish status independently of the policy")
	parent := got.Status.Parents[0]
	require.Equal(t, ordinary.Spec.ParentRefs[0], parent.ParentRef)
	require.Equal(t, gatewayv1.GatewayController(defaultControllerName), parent.ControllerName)
	accepted := findRouteAcceptedCondition(parent.Conditions)
	require.NotNil(t, accepted)
	require.Equal(t, metav1.ConditionTrue, accepted.Status)
	require.Equal(t, ordinary.Generation, accepted.ObservedGeneration)
}

func Test_gatewayReconciler_Reconcile_failsOnGatewayClassGetError(t *testing.T) {
	t.Parallel()

	expectedErr := errors.New("client unavailable")
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "gateway",
			Namespace: "default",
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "cilium",
		},
	}

	c := fake.NewClientBuilder().
		WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
		WithObjects(gw).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*gatewayv1.GatewayClass); ok {
					return expectedErr
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()

	r := &gatewayReconciler{
		client:         c,
		logger:         hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug)),
		controllerName: defaultControllerName,
	}

	result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
	require.ErrorIs(t, err, expectedErr)
	require.ErrorContains(t, err, `failed to get GatewayClass "cilium"`)
	require.Equal(t, ctrl.Result{}, result)
}

// Test_gatewayReconciler_ensureEnvoyConfig_deletesStaleCEC verifies that a
// CiliumEnvoyConfig left over from a previous HTTP/TLS state is cleaned up when
// the Gateway no longer needs Envoy (e.g. it switches to pure L4 TCP/UDP
// Routes, so the translator returns a nil desired CEC).
func Test_gatewayReconciler_ensureEnvoyConfig_deletesStaleCEC(t *testing.T) {
	t.Parallel()

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "l4-gateway",
			Namespace: "default",
			UID:       types.UID("gateway-uid"),
		},
	}

	cecKey := types.NamespacedName{
		Namespace: gw.Namespace,
		Name:      shortener.ShortenDNSLabelK8sName(gatewayApiTranslation.CiliumGatewayPrefix + gw.Name),
	}

	ownedCEC := func() *ciliumv2.CiliumEnvoyConfig {
		return &ciliumv2.CiliumEnvoyConfig{
			ObjectMeta: metav1.ObjectMeta{
				Name:      cecKey.Name,
				Namespace: cecKey.Namespace,
				OwnerReferences: []metav1.OwnerReference{
					{
						APIVersion: gatewayv1.GroupVersion.String(),
						Kind:       "Gateway",
						Name:       gw.Name,
						UID:        gw.UID,
						Controller: ptr.To(true),
					},
				},
			},
		}
	}

	t.Run("deletes owned stale CEC when desired is nil", func(t *testing.T) {
		c := fake.NewClientBuilder().
			WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
			WithObjects(gw, ownedCEC()).
			Build()
		r := &gatewayReconciler{
			client: c,
			logger: hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug)),
		}

		require.NoError(t, r.ensureEnvoyConfig(t.Context(), gw, nil))

		err := c.Get(t.Context(), cecKey, &ciliumv2.CiliumEnvoyConfig{})
		require.ErrorContains(t, err, "not found")
	})

	t.Run("keeps CEC not owned by the Gateway", func(t *testing.T) {
		foreign := ownedCEC()
		foreign.OwnerReferences[0].UID = types.UID("other-uid")
		foreign.OwnerReferences[0].Name = "other-gateway"
		c := fake.NewClientBuilder().
			WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
			WithObjects(gw, foreign).
			Build()
		r := &gatewayReconciler{
			client: c,
			logger: hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug)),
		}

		require.NoError(t, r.ensureEnvoyConfig(t.Context(), gw, nil))

		require.NoError(t, c.Get(t.Context(), cecKey, &ciliumv2.CiliumEnvoyConfig{}))
	})

	t.Run("no error when no CEC exists", func(t *testing.T) {
		c := fake.NewClientBuilder().
			WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
			WithObjects(gw).
			Build()
		r := &gatewayReconciler{
			client: c,
			logger: hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug)),
		}

		require.NoError(t, r.ensureEnvoyConfig(t.Context(), gw, nil))
	})
}

func Test_gatewayReconciler_setListenerStatus(t *testing.T) {
	tests := []struct {
		name          string
		listeners     []gatewayv1.Listener
		wantStatus    ListenersStatus
		wantListeners map[gatewayv1.SectionName]metav1.Condition
	}{
		{
			name: "all listeners valid",
			listeners: []gatewayv1.Listener{
				{
					Name:     "http",
					Port:     80,
					Protocol: gatewayv1.HTTPProtocolType,
				},
				{
					Name:     "https",
					Port:     443,
					Protocol: gatewayv1.HTTPSProtocolType,
					TLS: &gatewayv1.ListenerTLSConfig{
						Mode: ptr.To(gatewayv1.TLSModeTerminate),
					},
				},
			},
			wantStatus: ListenersStatusAllValid,
			wantListeners: map[gatewayv1.SectionName]metav1.Condition{
				"http": {
					Type:   string(gatewayv1.ListenerConditionAccepted),
					Status: metav1.ConditionTrue,
					Reason: string(gatewayv1.ListenerReasonAccepted),
				},
				"https": {
					Type:   string(gatewayv1.ListenerConditionAccepted),
					Status: metav1.ConditionTrue,
					Reason: string(gatewayv1.ListenerReasonAccepted),
				},
			},
		},
		{
			name: "only unsupported protocol",
			listeners: []gatewayv1.Listener{{
				Name:     "invalid",
				Port:     1111,
				Protocol: gatewayv1.ProtocolType("INVALID"),
			}},
			wantStatus: ListenersStatusNoneValid,
			wantListeners: map[gatewayv1.SectionName]metav1.Condition{
				"invalid": {
					Type:   string(gatewayv1.ListenerConditionAccepted),
					Status: metav1.ConditionFalse,
					Reason: string(gatewayv1.ListenerReasonUnsupportedProtocol),
				},
			},
		},
		{
			name: "valid listener with unsupported protocol listener",
			listeners: []gatewayv1.Listener{
				{
					Name:     "http",
					Port:     80,
					Protocol: gatewayv1.HTTPProtocolType,
				},
				{
					Name:     "invalid",
					Port:     1111,
					Protocol: gatewayv1.ProtocolType("INVALID"),
				},
			},
			wantStatus: ListenersStatusValidWithUnsupportedProtocol,
			wantListeners: map[gatewayv1.SectionName]metav1.Condition{
				"http": {
					Type:   string(gatewayv1.ListenerConditionAccepted),
					Status: metav1.ConditionTrue,
					Reason: string(gatewayv1.ListenerReasonAccepted),
				},
				"invalid": {
					Type:   string(gatewayv1.ListenerConditionAccepted),
					Status: metav1.ConditionFalse,
					Reason: string(gatewayv1.ListenerReasonUnsupportedProtocol),
				},
			},
		},
		{
			name: "valid listener with invalid route kind listener",
			listeners: []gatewayv1.Listener{
				{
					Name:     "http",
					Port:     80,
					Protocol: gatewayv1.HTTPProtocolType,
				},
				{
					Name:     "invalid-route-kind",
					Port:     81,
					Protocol: gatewayv1.HTTPProtocolType,
					AllowedRoutes: &gatewayv1.AllowedRoutes{
						Kinds: []gatewayv1.RouteGroupKind{{
							Kind: "InvalidRouteKind",
						}},
					},
				},
			},
			wantStatus: ListenersStatusSomeInvalid,
			wantListeners: map[gatewayv1.SectionName]metav1.Condition{
				"http": {
					Type:   string(gatewayv1.ListenerConditionAccepted),
					Status: metav1.ConditionTrue,
					Reason: string(gatewayv1.ListenerReasonAccepted),
				},
				"invalid-route-kind": {
					Type:   string(gatewayv1.ListenerConditionAccepted),
					Status: metav1.ConditionFalse,
					Reason: string(gatewayv1.ListenerReasonInvalid),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gw := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "gateway",
					Namespace:  "gateway-conformance-infra",
					Generation: 1,
				},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "cilium",
					Listeners:        tt.listeners,
				},
			}

			r := &gatewayReconciler{
				client: func() client.WithWatch {
					return fake.NewClientBuilder().
						WithScheme(testhelpers.TestScheme(
							helpers.AllOptionalKinds,
							helpers.RegisterGatewayAPITypesToScheme,
						)).
						Build()
				}(),
			}
			resourceConfig := helpers.ResourceConfig{
				TCPRouteUDPRouteSupport: true,
				TCPUDPUnsupportedReason: hostNetworkTCPUDPRouteUnsupportedReason,
			}
			r.listenerStatusManager = NewListenerStatusManager(r.client, hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug)), defaultControllerName, resourceConfig)
			gotStatus := r.listenerStatusManager.setGatewayListenerStatus(t.Context(), gw, nil, nil)
			require.Equal(t, tt.wantStatus, gotStatus)

			for name, wantCond := range tt.wantListeners {
				gotCond := listenerStatusCondition(t, gw.Status.Listeners, name, string(gatewayv1.ListenerConditionAccepted))
				require.Equal(t, wantCond.Status, gotCond.Status)
				require.Equal(t, wantCond.Reason, gotCond.Reason)
			}
		})
	}
}

func Test_gatewayReconciler_setAddressStatus_updatesAcceptedListenerProgrammedCondition(t *testing.T) {
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "gateway",
			Namespace:  "gateway-conformance-infra",
			Generation: 7,
		},
		Status: gatewayv1.GatewayStatus{
			Listeners: []gatewayv1.ListenerStatus{
				{
					Name: "http",
					Conditions: []metav1.Condition{
						{
							Type:               string(gatewayv1.ListenerConditionAccepted),
							Status:             metav1.ConditionTrue,
							Reason:             string(gatewayv1.ListenerReasonAccepted),
							ObservedGeneration: 7,
						},
					},
				},
			},
		},
	}

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "gateway-service",
			Namespace: gw.Namespace,
			Labels: map[string]string{
				owningGatewayLabel: shortener.ShortenDNSLabelK8sName(gw.Name),
			},
		},
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeLoadBalancer,
		},
		Status: corev1.ServiceStatus{
			LoadBalancer: corev1.LoadBalancerStatus{
				Ingress: []corev1.LoadBalancerIngress{
					{IP: "192.0.2.10"},
				},
			},
		},
	}

	c := fake.NewClientBuilder().
		WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
		WithObjects(svc).
		Build()

	require.NoError(t, NewGatewayStatusManager(c, hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))).SetAddressStatus(t.Context(), gw))

	require.Len(t, gw.Status.Addresses, 1)
	require.Equal(t, "192.0.2.10", gw.Status.Addresses[0].Value)

	programmed := listenerStatusCondition(t, gw.Status.Listeners, "http", string(gatewayv1.ListenerConditionProgrammed))
	require.Equal(t, metav1.ConditionTrue, programmed.Status)
	require.Equal(t, string(gatewayv1.ListenerReasonProgrammed), programmed.Reason)
	require.Equal(t, int64(7), programmed.ObservedGeneration)
}

func listenerStatusCondition(t *testing.T, listeners []gatewayv1.ListenerStatus, name gatewayv1.SectionName, conditionType string) metav1.Condition {
	t.Helper()

	for _, listener := range listeners {
		if listener.Name != name {
			continue
		}
		for _, cond := range listener.Conditions {
			if cond.Type == conditionType {
				return cond
			}
		}
		require.Failf(t, "missing listener condition", "listener %q condition %q not found", name, conditionType)
	}

	require.Failf(t, "missing listener status", "listener %q not found", name)
	return metav1.Condition{}
}

func filterHTTPRoute(hrList *gatewayv1.HTTPRouteList, gatewayName string, namespace string) []gatewayv1.HTTPRoute {
	var filterList []gatewayv1.HTTPRoute
	for _, hr := range hrList.Items {
		if len(hr.Spec.CommonRouteSpec.ParentRefs) > 0 {
			for _, parentRef := range hr.Spec.CommonRouteSpec.ParentRefs {
				if string(parentRef.Name) == gatewayName &&
					((parentRef.Namespace == nil && hr.Namespace == namespace) || string(*parentRef.Namespace) == namespace) {
					filterList = append(filterList, hr)
					break
				}
			}
		}
	}
	return filterList
}

func filterGRPCRoute(hrList *gatewayv1.GRPCRouteList, gatewayName string, namespace string) []gatewayv1.GRPCRoute {
	var filterList []gatewayv1.GRPCRoute
	for _, grpcr := range hrList.Items {
		if len(grpcr.Spec.CommonRouteSpec.ParentRefs) > 0 {
			for _, parentRef := range grpcr.Spec.CommonRouteSpec.ParentRefs {
				if string(parentRef.Name) == gatewayName &&
					((parentRef.Namespace == nil && grpcr.Namespace == namespace) || string(*parentRef.Namespace) == namespace) {
					filterList = append(filterList, grpcr)
					break
				}
			}
		}
	}
	return filterList
}

func Test_setListenerStatus_FrontendTLSConfigMapReferenceGrant(t *testing.T) {
	targetNamespace := gatewayv1.Namespace("ca-namespace")
	configMapName := gatewayv1.ObjectName("frontend-ca")

	tests := []struct {
		name           string
		grant          *gatewayv1.ReferenceGrant
		wantStatus     ListenersStatus
		wantResolved   metav1.ConditionStatus
		wantResolvedRS gatewayv1.ListenerConditionReason
		wantAccepted   metav1.ConditionStatus
	}{
		{
			name: "allowed by named ReferenceGrant",
			grant: &gatewayv1.ReferenceGrant{
				ObjectMeta: metav1.ObjectMeta{Namespace: string(targetNamespace)},
				Spec: gatewayv1.ReferenceGrantSpec{
					From: []gatewayv1.ReferenceGrantFrom{{
						Group:     gatewayv1.GroupName,
						Kind:      "Gateway",
						Namespace: "gateway-namespace",
					}},
					To: []gatewayv1.ReferenceGrantTo{{
						Group: corev1.GroupName,
						Kind:  "ConfigMap",
						Name:  ptr.To(configMapName),
					}},
				},
			},
			wantStatus:   ListenersStatusAllValid,
			wantResolved: metav1.ConditionTrue,
			wantAccepted: metav1.ConditionTrue,
		},
		{
			name: "allowed by unrestricted ReferenceGrant",
			grant: &gatewayv1.ReferenceGrant{
				ObjectMeta: metav1.ObjectMeta{Namespace: string(targetNamespace)},
				Spec: gatewayv1.ReferenceGrantSpec{
					From: []gatewayv1.ReferenceGrantFrom{{
						Group:     gatewayv1.GroupName,
						Kind:      "Gateway",
						Namespace: "gateway-namespace",
					}},
					To: []gatewayv1.ReferenceGrantTo{{
						Group: corev1.GroupName,
						Kind:  "ConfigMap",
					}},
				},
			},
			wantStatus:   ListenersStatusAllValid,
			wantResolved: metav1.ConditionTrue,
			wantAccepted: metav1.ConditionTrue,
		},
		{
			name: "denied when ReferenceGrant names another ConfigMap",
			grant: &gatewayv1.ReferenceGrant{
				ObjectMeta: metav1.ObjectMeta{Namespace: string(targetNamespace)},
				Spec: gatewayv1.ReferenceGrantSpec{
					From: []gatewayv1.ReferenceGrantFrom{{
						Group:     gatewayv1.GroupName,
						Kind:      "Gateway",
						Namespace: "gateway-namespace",
					}},
					To: []gatewayv1.ReferenceGrantTo{{
						Group: corev1.GroupName,
						Kind:  "ConfigMap",
						Name:  ptr.To(gatewayv1.ObjectName("different-ca")),
					}},
				},
			},
			wantStatus:     ListenersStatusNoneValid,
			wantResolved:   metav1.ConditionFalse,
			wantResolvedRS: gatewayv1.ListenerReasonRefNotPermitted,
			wantAccepted:   metav1.ConditionFalse,
		},
		{
			name:           "denied without ReferenceGrant",
			wantStatus:     ListenersStatusNoneValid,
			wantResolved:   metav1.ConditionFalse,
			wantResolvedRS: gatewayv1.ListenerReasonRefNotPermitted,
			wantAccepted:   metav1.ConditionFalse,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objects := []client.Object{
				&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      string(configMapName),
						Namespace: string(targetNamespace),
					},
					Data: map[string]string{
						"ca.crt": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
					},
				},
			}
			if tt.grant != nil {
				objects = append(objects, tt.grant)
			}
			var grants []gatewayv1.ReferenceGrant
			if tt.grant != nil {
				grants = []gatewayv1.ReferenceGrant{*tt.grant}
			}

			c := fake.NewClientBuilder().
				WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
				WithObjects(objects...).
				Build()
			manager := NewListenerStatusManager(c, hivetest.Logger(t), defaultControllerName, helpers.ResourceConfig{})
			gw := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "gateway",
					Namespace:  "gateway-namespace",
					Generation: 1,
				},
				Spec: gatewayv1.GatewaySpec{
					Listeners: []gatewayv1.Listener{{
						Name:     "https",
						Port:     443,
						Protocol: gatewayv1.HTTPSProtocolType,
					}},
					TLS: &gatewayv1.GatewayTLSConfig{
						Frontend: &gatewayv1.FrontendTLSConfig{
							Default: gatewayv1.TLSConfig{
								Validation: &gatewayv1.FrontendTLSValidation{
									CACertificateRefs: []gatewayv1.ObjectReference{{
										Group:     corev1.GroupName,
										Kind:      "ConfigMap",
										Name:      configMapName,
										Namespace: &targetNamespace,
									}},
								},
							},
						},
					},
				},
			}

			gotStatus := manager.setGatewayListenerStatus(t.Context(), gw, nil, grants)
			require.Equal(t, tt.wantStatus, gotStatus)

			listener := findListenerStatus(gw.Status.Listeners, "https")
			require.NotNil(t, listener)
			resolved := findListenerCondition(listener.Conditions, string(gatewayv1.ListenerConditionResolvedRefs))
			require.NotNil(t, resolved)
			assert.Equal(t, tt.wantResolved, resolved.Status)
			if tt.wantResolvedRS != "" {
				assert.Equal(t, string(tt.wantResolvedRS), resolved.Reason)
			}

			accepted := findListenerCondition(listener.Conditions, string(gatewayv1.ListenerConditionAccepted))
			require.NotNil(t, accepted)
			assert.Equal(t, tt.wantAccepted, accepted.Status)
		})
	}
}

func findListenerCondition(conditions []metav1.Condition, condType string) *metav1.Condition {
	for i := range conditions {
		if conditions[i].Type == condType {
			return &conditions[i]
		}
	}
	return nil
}

func findListenerStatus(statuses []gatewayv1.ListenerStatus, name gatewayv1.SectionName) *gatewayv1.ListenerStatus {
	for i := range statuses {
		if statuses[i].Name == name {
			return &statuses[i]
		}
	}
	return nil
}

func testReconcilerWithTCPRouteAndUDPRoute(t *testing.T, obj ...client.Object) (*gatewayReconciler, client.WithWatch) {
	t.Helper()

	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	fakeClient := fake.NewClientBuilder().
		WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
		WithObjects(obj...).
		WithStatusSubresource(&gatewayv1.HTTPRoute{}, &gatewayv1.GRPCRoute{}).
		Build()

	resourceConfig := helpers.ResourceConfig{
		IncludeTCPRoutes:        true,
		IncludeUDPRoutes:        true,
		TCPRouteUDPRouteSupport: true,
		TCPUDPUnsupportedReason: hostNetworkTCPUDPRouteUnsupportedReason,
	}

	resourceRegistry := resource.NewGatewayRegistry(resourceConfig)

	reconciler := &gatewayReconciler{
		client:                        fakeClient,
		logger:                        logger,
		controllerName:                defaultControllerName,
		gatewayStatusManager:          NewGatewayStatusManager(fakeClient, logger),
		listenerStatusManager:         NewListenerStatusManager(fakeClient, logger, defaultControllerName, resourceConfig),
		routeStatusManager:            NewRouteStatusManager(fakeClient, logger, defaultControllerName, resourceConfig, nil),
		backendTLSPolicyStatusManager: NewBackendTLSPolicyStatusManager(fakeClient, defaultControllerName),
		resourceRegistry:              resourceRegistry,
	}

	return reconciler, fakeClient
}

func findRouteAcceptedCondition(conds []metav1.Condition) *metav1.Condition {
	for _, cond := range conds {
		if cond.Type == string(gatewayv1.RouteConditionAccepted) {
			return &cond
		}
	}
	return nil
}

func TestGatewayReconciler_statuses(t *testing.T) {
	ciliumGWClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "cilium"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: gatewayv1.GatewayController(defaultControllerName)},
	}
	otherGWClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "other"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.com/other-controller"},
	}

	listener := gatewayv1.Listener{
		Name:     "http",
		Port:     80,
		Protocol: gatewayv1.HTTPProtocolType,
		AllowedRoutes: &gatewayv1.AllowedRoutes{
			Namespaces: &gatewayv1.RouteNamespaces{From: new(gatewayv1.NamespacesFromAll)},
		},
	}

	ciliumGW := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "cilium-gw", Namespace: "default"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "cilium", Listeners: []gatewayv1.Listener{listener}},
	}
	otherGW := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "other-gw", Namespace: "default"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "other", Listeners: []gatewayv1.Listener{listener}},
	}

	t.Run("setHTTPRouteStatuses sets related parent statuses", func(t *testing.T) {
		ctx := t.Context()

		validRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route", Namespace: "default"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{
						{Name: gatewayv1.ObjectName(ciliumGW.Name)},
						{Name: gatewayv1.ObjectName(otherGW.Name)},
					},
				},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{
						Path: &gatewayv1.HTTPPathMatch{
							Type:  new(gatewayv1.PathMatchRegularExpression),
							Value: new("^/api/v1$"),
						},
					}},
				}},
			},
		}

		invalidRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "invalid-route", Namespace: "default"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{
						{Name: gatewayv1.ObjectName(ciliumGW.Name)},
						{Name: gatewayv1.ObjectName(otherGW.Name)},
					},
				},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{
						Path: &gatewayv1.HTTPPathMatch{
							Type:  new(gatewayv1.PathMatchRegularExpression),
							Value: new("[invalid"),
						},
					}},
				}},
			},
		}

		r, c := testReconcilerWithTCPRouteAndUDPRoute(t, ciliumGWClass, ciliumGW, otherGWClass, otherGW, validRoute, invalidRoute)

		hrList := &gatewayv1.HTTPRouteList{}
		require.NoError(t, c.List(ctx, hrList))
		_, err := r.routeStatusManager.setHTTPRouteStatuses(ctx, r.logger, RouteStatusInputs{HTTPRoutes: hrList.Items})
		require.NoError(t, err)

		var updatedValidRoute, updatedInvalidRoute gatewayv1.HTTPRoute
		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: validRoute.Name, Namespace: validRoute.Namespace}, &updatedValidRoute))
		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: invalidRoute.Name, Namespace: invalidRoute.Namespace}, &updatedInvalidRoute))

		require.Len(t, updatedValidRoute.Status.Parents, 1, "Should not set status of unrelated parent")
		assert.EqualValues(t, defaultControllerName, updatedValidRoute.Status.Parents[0].ControllerName)

		validAcceptedCond := findRouteAcceptedCondition(updatedValidRoute.Status.Parents[0].Conditions)
		assert.NotNil(t, validAcceptedCond)
		assert.Equal(t, metav1.ConditionTrue, validAcceptedCond.Status)

		require.Len(t, updatedInvalidRoute.Status.Parents, 1, "Should not set status of unrelated parent")
		assert.EqualValues(t, defaultControllerName, updatedInvalidRoute.Status.Parents[0].ControllerName)

		invalidAcceptedCond := findRouteAcceptedCondition(updatedInvalidRoute.Status.Parents[0].Conditions)
		assert.NotNil(t, invalidAcceptedCond)
		assert.Equal(t, metav1.ConditionFalse, invalidAcceptedCond.Status)
	})

	t.Run("setGRPCRouteStatuses sets related parent statuses", func(t *testing.T) {
		ctx := t.Context()

		validRoute := &gatewayv1.GRPCRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route", Namespace: "default"},
			Spec: gatewayv1.GRPCRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{
						{Name: gatewayv1.ObjectName(ciliumGW.Name)},
						{Name: gatewayv1.ObjectName(otherGW.Name)},
					},
				},
				Rules: []gatewayv1.GRPCRouteRule{{
					Matches: []gatewayv1.GRPCRouteMatch{{
						Method: &gatewayv1.GRPCMethodMatch{
							Type:    new(gatewayv1.GRPCMethodMatchRegularExpression),
							Service: new("^ordersV[12]$"),
						},
					}},
				}},
			},
		}

		invalidRoute := &gatewayv1.GRPCRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "invalid-route", Namespace: "default"},
			Spec: gatewayv1.GRPCRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{
						{Name: gatewayv1.ObjectName(ciliumGW.Name)},
						{Name: gatewayv1.ObjectName(otherGW.Name)},
					},
				},
				Rules: []gatewayv1.GRPCRouteRule{{
					Matches: []gatewayv1.GRPCRouteMatch{{
						Method: &gatewayv1.GRPCMethodMatch{
							Type:    new(gatewayv1.GRPCMethodMatchRegularExpression),
							Service: new("(unclosed"),
						},
					}},
				}},
			},
		}

		r, c := testReconcilerWithTCPRouteAndUDPRoute(t, ciliumGWClass, ciliumGW, otherGWClass, otherGW, validRoute, invalidRoute)

		hrList := &gatewayv1.GRPCRouteList{}
		require.NoError(t, c.List(ctx, hrList))
		_, err := r.routeStatusManager.setGRPCRouteStatuses(ctx, r.logger, RouteStatusInputs{GRPCRoutes: hrList.Items})
		require.NoError(t, err)

		var updatedValidRoute, updatedInvalidRoute gatewayv1.GRPCRoute
		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: validRoute.Name, Namespace: validRoute.Namespace}, &updatedValidRoute))
		require.NoError(t, c.Get(ctx, types.NamespacedName{Name: invalidRoute.Name, Namespace: invalidRoute.Namespace}, &updatedInvalidRoute))

		require.Len(t, updatedValidRoute.Status.Parents, 1, "Should not set status of unrelated parent")
		assert.EqualValues(t, defaultControllerName, updatedValidRoute.Status.Parents[0].ControllerName)

		validAcceptedCond := findRouteAcceptedCondition(updatedValidRoute.Status.Parents[0].Conditions)
		assert.NotNil(t, validAcceptedCond)
		assert.Equal(t, metav1.ConditionTrue, validAcceptedCond.Status)

		require.Len(t, updatedInvalidRoute.Status.Parents, 1, "Should not set status of unrelated parent")
		assert.EqualValues(t, defaultControllerName, updatedInvalidRoute.Status.Parents[0].ControllerName)

		invalidAcceptedCond := findRouteAcceptedCondition(updatedInvalidRoute.Status.Parents[0].Conditions)
		assert.NotNil(t, invalidAcceptedCond)
		assert.Equal(t, metav1.ConditionFalse, invalidAcceptedCond.Status)
	})
}

func Test_gatewayStatusManager_SetStaticAddressStatus(t *testing.T) {
	t.Parallel()

	gateway := func(addr string) *gatewayv1.Gateway {
		return &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "static-address-gateway",
				Namespace: "default",
			},
			Spec: gatewayv1.GatewaySpec{
				Addresses: []gatewayv1.GatewaySpecAddress{
					{
						Type:  ptr.To(gatewayv1.IPAddressType),
						Value: addr,
					},
				},
			},
		}
	}

	service := func(ingress ...corev1.LoadBalancerIngress) *corev1.Service {
		return &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "cilium-gateway-static-address-gateway",
				Namespace: "default",
				Labels: map[string]string{
					owningGatewayLabel: shortener.ShortenDNSLabelK8sName("static-address-gateway"),
				},
			},
			Status: corev1.ServiceStatus{
				LoadBalancer: corev1.LoadBalancerStatus{
					Ingress: ingress,
				},
			},
		}
	}

	tests := []struct {
		name                string
		specAddr            string
		ingress             []corev1.LoadBalancerIngress
		wantProgrammedFalse bool
	}{
		{
			name:     "IPv6 spelled with :: matches the canonical status address",
			specAddr: "2001:db8:1:2:3:4::6",
			ingress:  []corev1.LoadBalancerIngress{{IP: "2001:db8:1:2:3:4:0:6"}},
		},
		{
			name:     "IPv6 with leading zeroes matches the canonical status address",
			specAddr: "2001:0db8::0001",
			ingress:  []corev1.LoadBalancerIngress{{IP: "2001:db8::1"}},
		},
		{
			name:     "identical IPv4 addresses match",
			specAddr: "10.0.0.1",
			ingress:  []corev1.LoadBalancerIngress{{IP: "10.0.0.1"}},
		},
		{
			name:     "hostname entry is ignored when a matching IP is present",
			specAddr: "2001:db8::1",
			ingress: []corev1.LoadBalancerIngress{
				{Hostname: "gateway.example.com"},
				{IP: "2001:db8::1"},
			},
		},
		{
			name:                "a different address is reflected in status",
			specAddr:            "2001:db8::1",
			ingress:             []corev1.LoadBalancerIngress{{IP: "2001:db8::2"}},
			wantProgrammedFalse: true,
		},
		{
			name:                "hostname-only ingress is reflected in status",
			specAddr:            "2001:db8::1",
			ingress:             []corev1.LoadBalancerIngress{{Hostname: "gateway.example.com"}},
			wantProgrammedFalse: true,
		},
		{
			name:                "invalid ingress IP is reflected in status",
			specAddr:            "2001:db8::1",
			ingress:             []corev1.LoadBalancerIngress{{IP: "not-an-ip"}},
			wantProgrammedFalse: true,
		},
		{
			name:                "invalid Gateway spec address is reflected in status",
			specAddr:            "not-an-ip",
			ingress:             []corev1.LoadBalancerIngress{{IP: "2001:db8::1"}},
			wantProgrammedFalse: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw := gateway(tc.specAddr)
			setGatewayProgrammed(gw, metav1.ConditionTrue, "Gateway Programmed", gatewayv1.GatewayReasonProgrammed)
			c := fake.NewClientBuilder().
				WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
				WithObjects(gw, service(tc.ingress...)).
				Build()
			err := NewGatewayStatusManager(c, hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))).SetStaticAddressStatus(t.Context(), gw)
			require.NoError(t, err)
			programmed := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
			require.NotNil(t, programmed)
			if tc.wantProgrammedFalse {
				require.Equal(t, metav1.ConditionFalse, programmed.Status)
				require.Equal(t, string(gatewayv1.GatewayReasonAddressNotUsable), programmed.Reason)
				require.Contains(t, programmed.Message, "can't be used")
				return
			}
			require.Equal(t, metav1.ConditionTrue, programmed.Status)
		})
	}
}

func addStatusAndIndexersToClient(logger *slog.Logger, clientBuilder *fake.ClientBuilder, resourceRegistry resource.Registry) {
	for _, resource := range resourceRegistry.GetResources() {
		if resource.HasStatusSubresource() {
			clientBuilder.WithStatusSubresource(resource.GetResource())
		}
		if resource.ShouldIndex() {
			for indexName, indexFunc := range resource.GetIndexers(logger) {
				clientBuilder.WithIndex(resource.GetResource(), indexName, indexFunc)
			}
		}
	}
}

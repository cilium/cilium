// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package routechecks

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers/testhelpers"
	v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

func TestCheckExtensionRefs(t *testing.T) {
	parentRef := gatewayv1.ParentReference{Name: "gateway"}

	tests := []struct {
		name                 string
		input                *HTTPRouteInput
		wantResult           bool
		wantReason           gatewayv1.RouteConditionReason
		wantMessageSubstring string
	}{
		{
			name: "same namespace backend is allowed",
			input: httpRouteInputWithExtensionRef(
				"default",
				extProcService("default"),
				extensionRef("ext-proc"),
				true,
				[]v2alpha1.CiliumEnvoyExtProcFilter{extProcFilter("default", "ext-proc", "ext-proc-service", nil)},
				nil,
			),
			wantResult: true,
		},
		{
			name: "feature disabled",
			input: httpRouteInputWithExtensionRef(
				"default",
				extProcService("default"),
				extensionRef("ext-proc"),
				false,
				[]v2alpha1.CiliumEnvoyExtProcFilter{extProcFilter("default", "ext-proc", "ext-proc-service", nil)},
				nil,
			),
			wantReason: gatewayv1.RouteReasonInvalidKind,
		},
		{
			name: "ext_proc kind in an unsupported group",
			input: httpRouteInputWithExtensionRef(
				"default",
				nil,
				gatewayv1.LocalObjectReference{Group: "example.com", Kind: v2alpha1.CEEPFKindDefinition, Name: "ext-proc"},
				true,
				nil,
				nil,
			),
			wantReason:           gatewayv1.RouteReasonInvalidKind,
			wantMessageSubstring: "example.com/CiliumEnvoyExtProcFilter",
		},
		{
			name: "missing CiliumEnvoyExtProcFilter",
			input: httpRouteInputWithExtensionRef(
				"default",
				nil,
				extensionRef("missing"),
				true,
				nil,
				nil,
			),
			wantReason:           gatewayv1.RouteReasonBackendNotFound,
			wantMessageSubstring: "default/missing",
		},
		{
			name: "cross namespace backend without ReferenceGrant",
			input: httpRouteInputWithExtensionRef(
				"default",
				extProcService("other"),
				extensionRef("ext-proc"),
				true,
				[]v2alpha1.CiliumEnvoyExtProcFilter{extProcFilter("default", "ext-proc", "ext-proc-service", ptr.To("other"))},
				nil,
			),
			wantReason: gatewayv1.RouteReasonRefNotPermitted,
		},
		{
			name: "cross namespace backend with ReferenceGrant",
			input: httpRouteInputWithExtensionRef(
				"default",
				extProcService("other"),
				extensionRef("ext-proc"),
				true,
				[]v2alpha1.CiliumEnvoyExtProcFilter{extProcFilter("default", "ext-proc", "ext-proc-service", ptr.To("other"))},
				[]gatewayv1.ReferenceGrant{extProcServiceReferenceGrant("other", "default", "ext-proc-service")},
			),
			wantResult: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotResult, err := CheckExtensionRefs(tt.input, parentRef)
			require.NoError(t, err)
			require.Equal(t, tt.wantResult, gotResult)

			if tt.wantResult {
				require.Empty(t, tt.input.HTTPRoute.Status.Parents)
				return
			}

			require.Len(t, tt.input.HTTPRoute.Status.Parents, 1)
			conditions := tt.input.HTTPRoute.Status.Parents[0].Conditions
			require.Len(t, conditions, 1)
			require.Equal(t, string(gatewayv1.RouteConditionResolvedRefs), conditions[0].Type)
			require.Equal(t, metav1.ConditionFalse, conditions[0].Status)
			require.Equal(t, string(tt.wantReason), conditions[0].Reason)
			if tt.wantMessageSubstring != "" {
				require.Contains(t, conditions[0].Message, tt.wantMessageSubstring)
			}
		})
	}
}

func TestCheckExtensionRefsResolvesNestedBackendService(t *testing.T) {
	parentRef := gatewayv1.ParentReference{Name: "gateway"}
	filter := extProcFilter("default", "ext-proc", "ext-proc-service", nil)
	ref := extensionRef("ext-proc")

	tests := []struct {
		name        string
		service     *corev1.Service
		wantReason  gatewayv1.RouteConditionReason
		wantMessage string
	}{
		{
			name:    "service with declared port and no endpoints is resolved",
			service: extProcService("default"),
		},
		{
			name:        "missing service",
			wantReason:  gatewayv1.RouteReasonBackendNotFound,
			wantMessage: "CiliumEnvoyExtProcFilter backend Service default/ext-proc-service does not exist",
		},
		{
			name:        "declared port is missing",
			service:     &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "ext-proc-service", Namespace: "default"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 4318}}}},
			wantReason:  gatewayv1.RouteReasonBackendNotFound,
			wantMessage: "TCP Service port 4317 could not be resolved for backend default/ext-proc-service",
		},
		{
			name:        "declared port is UDP only",
			service:     &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "ext-proc-service", Namespace: "default"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 4317, Protocol: corev1.ProtocolUDP}}}},
			wantReason:  gatewayv1.RouteReasonBackendNotFound,
			wantMessage: "TCP Service port 4317 could not be resolved for backend default/ext-proc-service",
		},
		{
			name: "ExternalName Service with a declared TCP port",
			service: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "ext-proc-service", Namespace: "default"},
				Spec: corev1.ServiceSpec{
					Type:         corev1.ServiceTypeExternalName,
					ExternalName: "processor.example.com",
					Ports:        []corev1.ServicePort{{Port: 4317, Protocol: corev1.ProtocolTCP}},
				},
			},
			wantReason:  gatewayv1.RouteReasonInvalidKind,
			wantMessage: "CiliumEnvoyExtProcFilter backend Service default/ext-proc-service is of unsupported type ExternalName",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := httpRouteInputWithExtensionRef("default", tt.service, ref, true, []v2alpha1.CiliumEnvoyExtProcFilter{filter}, nil)

			gotResult, err := CheckExtensionRefs(input, parentRef)
			require.NoError(t, err)
			require.Equal(t, tt.wantReason == "", gotResult)
			if tt.wantReason == "" {
				require.Empty(t, input.HTTPRoute.Status.Parents)
				return
			}

			require.Len(t, input.HTTPRoute.Status.Parents, 1)
			conditions := input.HTTPRoute.Status.Parents[0].Conditions
			require.Len(t, conditions, 1)
			require.Equal(t, string(gatewayv1.RouteConditionResolvedRefs), conditions[0].Type)
			require.Equal(t, metav1.ConditionFalse, conditions[0].Status)
			require.Equal(t, string(tt.wantReason), conditions[0].Reason)
			require.Equal(t, tt.wantMessage, conditions[0].Message)
		})
	}
}

func TestCheckExtensionRefsOnlyChecksReferences(t *testing.T) {
	parentRef := gatewayv1.ParentReference{Name: "gateway"}
	ref := extensionRef("ext-proc")
	filter := extProcFilter("default", "ext-proc", "ext-proc-service", nil)
	extProc := gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: &ref}
	extAuth := gatewayv1.HTTPRouteFilter{
		Type:         gatewayv1.HTTPRouteFilterExternalAuth,
		ExternalAuth: &gatewayv1.HTTPExternalAuthFilter{BackendRef: gatewayv1.BackendObjectReference{Name: "auth-service", Port: ptr.To(gatewayv1.PortNumber(9000))}},
	}
	for name, filters := range map[string][]gatewayv1.HTTPRouteFilter{
		"duplicate reference":         {extProc, extProc},
		"ext_proc after ExternalAuth": {extAuth, extProc},
	} {
		t.Run(name, func(t *testing.T) {
			input := httpRouteInputWithExtensionRef("default", extProcService("default"), ref, true, []v2alpha1.CiliumEnvoyExtProcFilter{filter}, nil)
			input.HTTPRoute.Spec.Rules[0].Filters = filters
			resolved, err := CheckExtensionRefs(input, parentRef)
			require.NoError(t, err)
			require.True(t, resolved)
			require.Empty(t, input.HTTPRoute.Status.Parents)
		})
	}
}

func TestCheckExtensionRefs_GRPCRouteNilGrants(t *testing.T) {
	parentRef := gatewayv1.ParentReference{Name: "gateway"}
	input := &GRPCRouteInput{
		Grants:                     nil,
		ExtensionRefFilters:        []v2alpha1.CiliumEnvoyExtProcFilter{extProcFilter("default", "ext-proc", "ext-proc-service", ptr.To("other"))},
		ExtensionRefFiltersEnabled: true,
		GRPCRoute: &gatewayv1.GRPCRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
			Spec: gatewayv1.GRPCRouteSpec{
				Rules: []gatewayv1.GRPCRouteRule{
					{
						Filters: []gatewayv1.GRPCRouteFilter{
							{
								Type:         gatewayv1.GRPCRouteFilterExtensionRef,
								ExtensionRef: ptr.To(extensionRef("ext-proc")),
							},
						},
					},
				},
			},
		},
	}

	require.Nil(t, input.GetGrants())
	gotResult, err := CheckExtensionRefs(input, parentRef)
	require.NoError(t, err)
	require.False(t, gotResult)
	require.Len(t, input.GRPCRoute.Status.Parents, 1)
	require.Equal(t, string(gatewayv1.RouteReasonRefNotPermitted), input.GRPCRoute.Status.Parents[0].Conditions[0].Reason)
}

func TestCheckExtensionRefs_TLSRoute(t *testing.T) {
	parentRef := gatewayv1.ParentReference{Name: "gateway"}
	input := &TLSRouteInput{
		Grants: nil,
		TLSRoute: &gatewayv1.TLSRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
			Spec: gatewayv1.TLSRouteSpec{
				Rules: []gatewayv1.TLSRouteRule{{}},
			},
		},
	}

	gotResult, err := CheckExtensionRefs(input, parentRef)
	require.NoError(t, err)
	require.True(t, gotResult)
	require.Empty(t, input.TLSRoute.Status.Parents)
}

func TestCheckGammaExtensionRefs(t *testing.T) {
	parent := gatewayv1.ParentReference{Group: new(gatewayv1.Group("")), Kind: new(gatewayv1.Kind("Service")), Name: "parent"}
	filter := extProcFilter("default", "ext-proc", "ext-proc-service", nil)
	input := httpRouteInputWithExtensionRef("default", extProcService("default"), extensionRef("ext-proc"), true, []v2alpha1.CiliumEnvoyExtProcFilter{filter}, nil)

	resolved, err := CheckGammaExtensionRefs(input, parent)
	require.NoError(t, err)
	require.False(t, resolved)
	require.Len(t, input.HTTPRoute.Status.Parents, 1)
	require.Equal(t, parent, input.HTTPRoute.Status.Parents[0].ParentRef)
	conditions := input.HTTPRoute.Status.Parents[0].Conditions
	require.Len(t, conditions, 1)
	require.Equal(t, string(gatewayv1.RouteConditionResolvedRefs), conditions[0].Type)
	require.Equal(t, metav1.ConditionFalse, conditions[0].Status)
	require.Equal(t, string(gatewayv1.RouteReasonInvalidKind), conditions[0].Reason)
}

func TestCheckGammaExtensionRefs_BackendOnly(t *testing.T) {
	parent := gatewayv1.ParentReference{Group: new(gatewayv1.Group("")), Kind: new(gatewayv1.Kind("Service")), Name: "parent"}
	ref := extensionRef("ext-proc")
	backend := gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: new(gatewayv1.PortNumber(80))}}

	httpRoute := &gatewayv1.HTTPRoute{}
	httpRoute.Spec.Rules = []gatewayv1.HTTPRouteRule{{
		BackendRefs: []gatewayv1.HTTPBackendRef{{
			BackendRef: backend,
			Filters: []gatewayv1.HTTPRouteFilter{{
				Type:         gatewayv1.HTTPRouteFilterExtensionRef,
				ExtensionRef: &ref,
			}},
		}},
	}}
	grpcRoute := &gatewayv1.GRPCRoute{}
	grpcRoute.Spec.Rules = []gatewayv1.GRPCRouteRule{{
		BackendRefs: []gatewayv1.GRPCBackendRef{{
			BackendRef: backend,
			Filters: []gatewayv1.GRPCRouteFilter{{
				Type:         gatewayv1.GRPCRouteFilterExtensionRef,
				ExtensionRef: &ref,
			}},
		}},
	}}

	for _, tt := range []struct {
		name   string
		input  Input
		status *gatewayv1.RouteStatus
	}{
		{name: "HTTPRoute", input: &HTTPRouteInput{HTTPRoute: httpRoute}, status: &httpRoute.Status.RouteStatus},
		{name: "GRPCRoute", input: &GRPCRouteInput{GRPCRoute: grpcRoute}, status: &grpcRoute.Status.RouteStatus},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resolved, err := CheckGammaExtensionRefs(tt.input, parent)
			require.NoError(t, err)
			require.False(t, resolved)
			require.Len(t, tt.status.Parents, 1)
			require.Equal(t, parent, tt.status.Parents[0].ParentRef)
			conditions := tt.status.Parents[0].Conditions
			require.Len(t, conditions, 1)
			require.Equal(t, string(gatewayv1.RouteConditionResolvedRefs), conditions[0].Type)
			require.Equal(t, metav1.ConditionFalse, conditions[0].Status)
			require.Equal(t, string(gatewayv1.RouteReasonInvalidKind), conditions[0].Reason)
		})
	}
}

func httpRouteInputWithExtensionRef(namespace string, service *corev1.Service, ref gatewayv1.LocalObjectReference, enabled bool, filters []v2alpha1.CiliumEnvoyExtProcFilter, grants []gatewayv1.ReferenceGrant) *HTTPRouteInput {
	builder := fake.NewClientBuilder().WithScheme(testhelpers.TestScheme(nil, helpers.RegisterGatewayAPITypesToScheme))
	if service != nil {
		builder.WithObjects(service)
	}
	return &HTTPRouteInput{
		Ctx:                        context.Background(),
		Logger:                     slog.New(slog.DiscardHandler),
		Client:                     builder.Build(),
		Grants:                     grants,
		ExtensionRefFilters:        filters,
		ExtensionRefFiltersEnabled: enabled,
		HTTPRoute: &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace},
			Spec: gatewayv1.HTTPRouteSpec{
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Filters: []gatewayv1.HTTPRouteFilter{
							{
								Type:         gatewayv1.HTTPRouteFilterExtensionRef,
								ExtensionRef: ptr.To(ref),
							},
						},
					},
				},
			},
		},
	}
}

func extensionRef(name string) gatewayv1.LocalObjectReference {
	return gatewayv1.LocalObjectReference{
		Group: "cilium.io",
		Kind:  "CiliumEnvoyExtProcFilter",
		Name:  gatewayv1.ObjectName(name),
	}
}

func extProcFilter(namespace, name, backendName string, backendNamespace *string) v2alpha1.CiliumEnvoyExtProcFilter {
	return v2alpha1.CiliumEnvoyExtProcFilter{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: v2alpha1.CiliumEnvoyExtProcFilterSpec{
			BackendRef: v2alpha1.ExtProcBackendRef{
				Name:      backendName,
				Namespace: backendNamespace,
				Port:      4317,
			},
		},
	}
}

func extProcService(namespace string) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "ext-proc-service", Namespace: namespace},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 4317}}},
	}
}

func extProcServiceReferenceGrant(targetNamespace, fromNamespace, serviceName string) gatewayv1.ReferenceGrant {
	return gatewayv1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "allow-ext-proc",
			Namespace: targetNamespace,
		},
		Spec: gatewayv1.ReferenceGrantSpec{
			From: []gatewayv1.ReferenceGrantFrom{
				{
					Group:     "cilium.io",
					Kind:      "CiliumEnvoyExtProcFilter",
					Namespace: gatewayv1.Namespace(fromNamespace),
				},
			},
			To: []gatewayv1.ReferenceGrantTo{
				{
					Group: "",
					Kind:  "Service",
					Name:  ptr.To(gatewayv1.ObjectName(serviceName)),
				},
			},
		},
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestIsExtProcExtensionRef(t *testing.T) {
	tests := []struct {
		name string
		ref  *gatewayv1.LocalObjectReference
		want bool
	}{
		{name: "nil"},
		{name: "ext proc", ref: &gatewayv1.LocalObjectReference{Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: "filter"}, want: true},
		{name: "other group", ref: &gatewayv1.LocalObjectReference{Group: "example.com", Kind: "CiliumEnvoyExtProcFilter", Name: "filter"}},
		{name: "other kind", ref: &gatewayv1.LocalObjectReference{Group: "cilium.io", Kind: "OtherFilter", Name: "filter"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsExtProcExtensionRef(tt.ref); got != tt.want {
				t.Errorf("IsExtProcExtensionRef(%v) = %v, want %v", tt.ref, got, tt.want)
			}
		})
	}
}

func TestHTTPRouteRuleExtProcError(t *testing.T) {
	extProc := func(name gatewayv1.ObjectName) gatewayv1.HTTPRouteFilter {
		return gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{
			Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: name,
		}}
	}
	a, b := extProc("a"), extProc("b")
	other := extProc("other")
	other.ExtensionRef.Group = "example.com"
	auth := gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterExternalAuth, ExternalAuth: &gatewayv1.HTTPExternalAuthFilter{}}
	for _, tt := range []struct {
		name string
		rule gatewayv1.HTTPRouteRule
		want string
	}{
		{name: "none"},
		{name: "one before ExternalAuth", rule: gatewayv1.HTTPRouteRule{Filters: []gatewayv1.HTTPRouteFilter{a, auth}}},
		{name: "one with a foreign ExtensionRef", rule: gatewayv1.HTTPRouteRule{Filters: []gatewayv1.HTTPRouteFilter{other, a}}},
		{name: "same name twice", rule: gatewayv1.HTTPRouteRule{Filters: []gatewayv1.HTTPRouteFilter{a, a}}, want: extProcMultiplicityError},
		{name: "different names", rule: gatewayv1.HTTPRouteRule{Filters: []gatewayv1.HTTPRouteFilter{a, b}}, want: extProcMultiplicityError},
		{name: "after ExternalAuth", rule: gatewayv1.HTTPRouteRule{Filters: []gatewayv1.HTTPRouteFilter{auth, a}}, want: `declares ext_proc filter "a" after ExternalAuth; ext_proc must be declared before ExternalAuth`},
		{name: "on a backend", rule: gatewayv1.HTTPRouteRule{BackendRefs: []gatewayv1.HTTPBackendRef{{Filters: []gatewayv1.HTTPRouteFilter{a}}}}, want: extProcBackendPlacementError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := HTTPRouteRuleExtProcError(tt.rule); got != tt.want {
				t.Errorf("HTTPRouteRuleExtProcError() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGRPCRouteRuleExtProcError(t *testing.T) {
	extProc := func(name gatewayv1.ObjectName) gatewayv1.GRPCRouteFilter {
		return gatewayv1.GRPCRouteFilter{Type: gatewayv1.GRPCRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{
			Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: name,
		}}
	}
	a, b := extProc("a"), extProc("b")
	other := extProc("other")
	other.ExtensionRef.Kind = "OtherFilter"
	for _, tt := range []struct {
		name string
		rule gatewayv1.GRPCRouteRule
		want string
	}{
		{name: "none"},
		{name: "one with a foreign ExtensionRef", rule: gatewayv1.GRPCRouteRule{Filters: []gatewayv1.GRPCRouteFilter{other, a}}},
		{name: "same name twice", rule: gatewayv1.GRPCRouteRule{Filters: []gatewayv1.GRPCRouteFilter{a, a}}, want: extProcMultiplicityError},
		{name: "different names", rule: gatewayv1.GRPCRouteRule{Filters: []gatewayv1.GRPCRouteFilter{a, b}}, want: extProcMultiplicityError},
		{name: "on a backend", rule: gatewayv1.GRPCRouteRule{BackendRefs: []gatewayv1.GRPCBackendRef{{Filters: []gatewayv1.GRPCRouteFilter{a}}}}, want: extProcBackendPlacementError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := GRPCRouteRuleExtProcError(tt.rule); got != tt.want {
				t.Errorf("GRPCRouteRuleExtProcError() = %q, want %q", got, tt.want)
			}
		})
	}
}

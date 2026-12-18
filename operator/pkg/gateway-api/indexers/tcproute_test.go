// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package indexers

import (
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"
)

func TestIndexTCPRouteByGateway(t *testing.T) {
	tests := []struct {
		name string
		obj  client.Object
		want []string
	}{
		{
			name: "parentRef is Gateway",
			obj: &gatewayv1.TCPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "valid-gateway",
					Namespace: "default",
				},
				Spec: gatewayv1.TCPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:      "valid",
								Namespace: new(gatewayv1.Namespace("default")),
							},
						},
					},
				},
			},
			want: []string{
				"default/valid",
			},
		},
		{
			name: "parentRef is a Gateway, nil namespace",
			obj: &gatewayv1.TCPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "valid-gateway",
					Namespace: "default",
				},
				Spec: gatewayv1.TCPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name: "valid-nil-namespace",
							},
						},
					},
				},
			},
			want: []string{
				"default/valid-nil-namespace",
			},
		},
		{
			name: "parentRef is not a Gateway",
			obj: &gatewayv1.TCPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "invalid-parent",
					Namespace: "default",
				},
				Spec: gatewayv1.TCPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:      "invalid",
								Namespace: new(gatewayv1.Namespace("default")),
								Kind:      new(gatewayv1.Kind("OtherKind")),
								Group:     new(gatewayv1.Group("somegroup.io")),
							},
						},
					},
				},
			},
			want: []string(nil),
		},
		{
			name: "parentRef has explicit Gateway kind/group",
			obj: &gatewayv1.TCPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "explicit-gateway",
					Namespace: "default",
				},
				Spec: gatewayv1.TCPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:      "gw-explicit",
								Namespace: new(gatewayv1.Namespace("default")),
								Kind:      new(gatewayv1.Kind("Gateway")),
								Group:     new(gatewayv1.Group(gatewayv1.GroupName)),
							},
						},
					},
				},
			},
			want: []string{"default/gw-explicit"},
		},
		{
			name: "parentRef has Gateway kind but wrong group",
			obj: &gatewayv1.TCPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "gateway-wrong-group",
					Namespace: "default",
				},
				Spec: gatewayv1.TCPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{
							{
								Name:      "gw-wrong-group",
								Namespace: new(gatewayv1.Namespace("default")),
								Kind:      new(gatewayv1.Kind("Gateway")),
								Group:     new(gatewayv1.Group("example.io")),
							},
						},
					},
				},
			},
			want: []string(nil),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IndexTCPRouteByGateway(tt.obj); !slices.Equal(got, tt.want) {
				t.Errorf("IndexTCPRouteByGateway() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestIndexTCPRouteByBackendServiceImport(t *testing.T) {
	tests := []struct {
		name string
		obj  client.Object
		want []string
	}{
		{
			name: "has ServiceImport backend refs",
			obj: &gatewayv1.TCPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "has-serviceimport",
					Namespace: "default",
				},
				Spec: gatewayv1.TCPRouteSpec{
					Rules: []gatewayv1.TCPRouteRule{
						{
							BackendRefs: []gatewayv1.BackendRef{
								{
									BackendObjectReference: gatewayv1.BackendObjectReference{
										Group:     new(gatewayv1.Group(mcsapiv1beta1.GroupName)),
										Kind:      new(gatewayv1.Kind("ServiceImport")),
										Name:      "backend-import",
										Namespace: new(gatewayv1.Namespace("backend-ns")),
									},
								},
								{
									BackendObjectReference: gatewayv1.BackendObjectReference{
										Name: "backend-svc",
									},
								},
							},
						},
					},
				},
			},
			want: []string{"backend-ns/backend-import"},
		},
		{
			name: "has no ServiceImport refs",
			obj: &gatewayv1.TCPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "no-serviceimport",
					Namespace: "default",
				},
				Spec: gatewayv1.TCPRouteSpec{
					Rules: []gatewayv1.TCPRouteRule{
						{
							BackendRefs: []gatewayv1.BackendRef{
								{
									BackendObjectReference: gatewayv1.BackendObjectReference{
										Name: "backend-svc",
									},
								},
							},
						},
					},
				},
			},
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IndexTCPRouteByBackendServiceImport(tt.obj); !slices.Equal(got, tt.want) {
				t.Errorf("IndexTCPRouteByBackendServiceImport() = %v, want %v", got, tt.want)
			}
		})
	}
}

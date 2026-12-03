// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	envoy_config_route_v3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers/testhelpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routechecks"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"

	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/operator/pkg/model/translation"
	gatewayApiTranslation "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

func TestPersistExtProcRouteStatusesPreservesSnapshotResourceVersion(t *testing.T) {
	original := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "route", Namespace: "default", ResourceVersion: "1"},
		Spec: gatewayv1.HTTPRouteSpec{Rules: []gatewayv1.HTTPRouteRule{{Filters: []gatewayv1.HTTPRouteFilter{{
			Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: "processor"},
		}}}}},
		Status: gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{{
			Conditions: []metav1.Condition{{Type: string(gatewayv1.RouteConditionAccepted), Status: metav1.ConditionTrue}},
		}}}},
	}
	desired := *original.DeepCopy()
	desired.Status.Parents[0].Conditions[0].Reason = "OrderingConflict"

	var update client.Object
	c := fake.NewClientBuilder().
		WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
		WithStatusSubresource(&gatewayv1.HTTPRoute{}).
		WithObjects(&original).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(_ context.Context, _ client.Client, subresource string, obj client.Object, _ ...client.SubResourceUpdateOption) error {
				require.Equal(t, "status", subresource)
				update = obj
				return apierrors.NewConflict(schema.GroupResource{Group: gatewayv1.GroupName, Resource: "httproutes"}, original.Name, nil)
			},
		}).
		Build()

	m := &RouteStatusManager{client: c}
	err := m.persistExtProcRouteStatuses(t.Context(), slog.Default(), []gatewayv1.HTTPRoute{original}, []gatewayv1.HTTPRoute{desired}, nil, nil)
	require.Error(t, err)
	require.NotNil(t, update)
	require.Equal(t, "1", update.GetResourceVersion())
}

func TestSetRouteStatusesDefersOnlyExtProcRoutes(t *testing.T) {
	gatewayClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "class"},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayv1.GatewayController(defaultControllerName),
		},
	}
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "default"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "class",
			Listeners: []gatewayv1.Listener{{
				Name:     "http",
				Port:     80,
				Protocol: gatewayv1.HTTPProtocolType,
			}},
		},
	}
	httpRoute := gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "http-route", Namespace: "default"},
		Spec: gatewayv1.HTTPRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{
			ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}},
		}},
	}
	grpcRoute := gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "grpc-route", Namespace: "default"},
		Spec: gatewayv1.GRPCRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{
			ParentRefs: []gatewayv1.ParentReference{{Name: "gateway"}},
		}},
	}

	// Unsupported backend-level declarations also need the post-ingestion decision.
	grpcRoute.Spec.Rules = []gatewayv1.GRPCRouteRule{{BackendRefs: []gatewayv1.GRPCBackendRef{{Filters: []gatewayv1.GRPCRouteFilter{{
		Type: gatewayv1.GRPCRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: "processor"},
	}}}}}}

	var statusUpdates []string
	c := fake.NewClientBuilder().
		WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
		WithObjects(gatewayClass, gateway).
		WithStatusSubresource(&gatewayv1.HTTPRoute{}, &gatewayv1.GRPCRoute{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(_ context.Context, _ client.Client, subresource string, obj client.Object, _ ...client.SubResourceUpdateOption) error {
				if subresource == "status" {
					statusUpdates = append(statusUpdates, obj.GetName())
				}
				return nil
			},
		}).
		Build()

	manager := NewRouteStatusManager(c, slog.Default(), defaultControllerName, helpers.ResourceConfig{}, nil)
	httpInput := []gatewayv1.HTTPRoute{httpRoute}
	grpcInput := []gatewayv1.GRPCRoute{grpcRoute}
	result, err := manager.SetRouteStatuses(t.Context(), slog.Default(), RouteStatusInputs{
		HTTPRoutes: httpInput,
		GRPCRoutes: grpcInput,
	})
	require.NoError(t, err)
	require.Len(t, result.HTTPRoutes[0].Status.Parents, 1)
	require.Len(t, result.GRPCRoutes[0].Status.Parents, 1)
	require.Empty(t, httpInput[0].Status.Parents)
	require.Empty(t, grpcInput[0].Status.Parents)
	require.Equal(t, []string{httpRoute.Name}, statusUpdates)
	require.NoError(t, manager.persistExtProcRouteStatuses(t.Context(), slog.Default(), httpInput, result.HTTPRoutes, grpcInput, result.GRPCRoutes))
	require.Equal(t, []string{httpRoute.Name, grpcRoute.Name}, statusUpdates)
}

func TestSetRouteStatusesPreservesAttachmentDenial(t *testing.T) {
	gw := extProcOrderingGateway("gateway")
	parent := extProcGatewayParent(gw.Name, "missing", 80)
	route := extProcOrderingHTTPRoute("route", "route-uid", time.Time{}, []gatewayv1.ParentReference{parent}, "missing", "missing")
	class := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: string(gw.Spec.GatewayClassName)},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: gatewayv1.GatewayController(defaultControllerName)},
	}
	backend := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: gw.Namespace},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 8080}}},
	}
	c := fake.NewClientBuilder().
		WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
		WithObjects(gw, class, backend).Build()
	logger := hivetest.Logger(t)
	manager := NewRouteStatusManager(c, logger, defaultControllerName, helpers.ResourceConfig{IncludeExtProcFilters: true}, nil)
	result, err := manager.SetRouteStatuses(t.Context(), logger, RouteStatusInputs{
		Gateway:    gw,
		HTTPRoutes: []gatewayv1.HTTPRoute{*route},
	})
	require.NoError(t, err)
	require.Len(t, result.HTTPRoutes[0].Status.Parents, 1)
	conditions := result.HTTPRoutes[0].Status.Parents[0].Conditions
	accepted := findRouteAcceptedCondition(conditions)
	require.NotNil(t, accepted)
	require.Equal(t, metav1.ConditionFalse, accepted.Status)
	require.Equal(t, string(gatewayv1.RouteReasonNoMatchingParent), accepted.Reason)
	resolvedRefs := meta.FindStatusCondition(conditions, string(gatewayv1.RouteConditionResolvedRefs))
	require.NotNil(t, resolvedRefs)
	require.Equal(t, metav1.ConditionFalse, resolvedRefs.Status)
	require.Equal(t, string(gatewayv1.RouteReasonBackendNotFound), resolvedRefs.Reason)
}

func TestOverlayExtProcOrderingConflicts(t *testing.T) {
	old := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	parentRef := extProcGatewayParent("gateway", "http", 80)

	modelRoute := func(name string, creation time.Time) model.HTTPRoute {
		return model.HTTPRoute{ExtensionRefFilters: []model.ExtensionRefFilter{
			extProcStatusFilter("alpha", name, creation, 0),
			extProcStatusFilter("beta", name, creation, 1),
		}}
	}
	modelRouteNewer := model.HTTPRoute{ExtensionRefFilters: []model.ExtensionRefFilter{
		extProcStatusFilter("beta", "new", newer, 0),
		extProcStatusFilter("alpha", "new", newer, 1),
	}}

	routes := []gatewayv1.HTTPRoute{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: "default", UID: "old-uid", Generation: 1},
			Status:     gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{extProcStatusParent(parentRef, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted)}}},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "new", Namespace: "default", Generation: 1},
			Status:     gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{extProcStatusParent(parentRef, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted)}}},
		},
	}
	m := &model.Model{HTTP: []model.HTTPListener{{
		Name:    "http",
		Port:    80,
		Sources: []model.FullyQualifiedResource{{Name: "gateway", Namespace: "default", Kind: "Gateway"}},
		Routes:  []model.HTTPRoute{modelRoute("old", old), modelRouteNewer},
	}}}

	foreign := extProcStatusParent(parentRef, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted)
	foreign.ControllerName = "example.com/other-controller"
	routes[1].Status.Parents = append(routes[1].Status.Parents, *foreign.DeepCopy())

	grpcRoutes := []gatewayv1.GRPCRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: routes[1].Name, Namespace: routes[1].Namespace},
		Status:     gatewayv1.GRPCRouteStatus{RouteStatus: *routes[1].Status.RouteStatus.DeepCopy()},
	}}
	originalGRPCStatus := grpcRoutes[0].Status.DeepCopy()
	(&gatewayReconciler{controllerName: defaultControllerName}).overlayExtProcOrderingConflictsInMemory(m, routes, grpcRoutes)
	require.Equal(t, *originalGRPCStatus, grpcRoutes[0].Status)

	require.Equal(t, foreign, routes[1].Status.Parents[1])
	oldCondition := routes[0].Status.Parents[0].Conditions[0]
	require.Equal(t, metav1.ConditionTrue, oldCondition.Status)
	require.Equal(t, string(gatewayv1.RouteReasonAccepted), oldCondition.Reason)
	newCondition := routes[1].Status.Parents[0].Conditions[0]
	require.Equal(t, metav1.ConditionFalse, newCondition.Status)
	require.Equal(t, "OrderingConflict", newCondition.Reason)
	require.True(t, strings.HasPrefix(newCondition.Message, "Rejected Rule:"))
	require.Contains(t, newCondition.Message, routeOrderingConflictMessage)

	require.Nil(t, m.HTTP[0].Routes[0].DirectResponse)
	require.Len(t, m.HTTP[0].Routes[0].ExtensionRefFilters, 2)
	require.NotNil(t, m.HTTP[0].Routes[1].DirectResponse)
	require.Equal(t, 500, m.HTTP[0].Routes[1].DirectResponse.StatusCode)
	require.Nil(t, m.HTTP[0].Routes[1].Backends)
	require.Nil(t, m.HTTP[0].Routes[1].ExternalAuth)
	require.Empty(t, m.HTTP[0].Routes[1].ExtensionRefFilters)
}

func TestOverlayExtProcOrderingConflictPreservesValidSiblingRule(t *testing.T) {
	old := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	parentRef := extProcGatewayParent("gateway", "http", 80)
	parents := []gatewayv1.ParentReference{parentRef}
	gw := extProcOrderingGateway("gateway")
	peer := extProcOrderingHTTPRoute("peer", "peer-uid", old, parents, "alpha", "beta")
	target := extProcOrderingHTTPRoute("target", "target-uid", newer, parents, "beta", "alpha")
	peer.Spec.Rules[0].Matches = extProcExactPath("/peer")
	target.Spec.Rules[0].Matches = extProcExactPath("/rejected")
	missingFilter := target.Spec.Rules[0].Filters[0].DeepCopy()
	missingFilter.ExtensionRef.Name = "missing"
	target.Spec.Rules = append(target.Spec.Rules, gatewayv1.HTTPRouteRule{
		Matches:     extProcExactPath("/missing"),
		Filters:     []gatewayv1.HTTPRouteFilter{*missingFilter, *missingFilter},
		BackendRefs: target.Spec.Rules[0].BackendRefs,
	}, gatewayv1.HTTPRouteRule{
		BackendRefs: target.Spec.Rules[0].BackendRefs,
	})
	target.Status.Parents = []gatewayv1.RouteParentStatus{extProcStatusParent(parentRef, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted)}
	routes := []gatewayv1.HTTPRoute{*peer, *target}

	var filters []v2alpha1.CiliumEnvoyExtProcFilter
	for _, name := range []string{"alpha", "beta"} {
		filters = append(filters, v2alpha1.CiliumEnvoyExtProcFilter{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       v2alpha1.CiliumEnvoyExtProcFilterSpec{BackendRef: v2alpha1.ExtProcBackendRef{Name: "backend", Port: 8080}},
		})
	}
	m := ingestion.GatewayAPI(hivetest.Logger(t), ingestion.Input{
		Gateway:                   *gw,
		HTTPRoutes:                routes,
		MergedListeners:           []ingestion.ListenerWithContext{{Listener: gw.Spec.Listeners[0], Source: gatewayFQR(gw)}},
		EnableExtensionRefFilters: true,
		CiliumEnvoyExtProcFilters: filters,
		Services: []corev1.Service{{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: "default"},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 8080, Protocol: corev1.ProtocolTCP}}},
		}},
	})
	require.Len(t, m.HTTP, 1)
	require.Len(t, m.HTTP[0].Routes, 4)
	require.Equal(t, "/rejected", m.HTTP[0].Routes[1].PathMatch.Exact)
	require.Len(t, m.HTTP[0].Routes[1].ExtensionRefFilters, 2)
	require.Nil(t, m.HTTP[0].Routes[1].DirectResponse)

	(&gatewayReconciler{controllerName: defaultControllerName}).overlayExtProcOrderingConflictsInMemory(m, routes, nil)

	byMatch := make(map[model.StringMatch]model.HTTPRoute)
	for _, route := range m.HTTP[0].Routes {
		require.NotContains(t, byMatch, route.PathMatch)
		byMatch[route.PathMatch] = route
	}
	require.Len(t, byMatch, 3)
	require.NotContains(t, byMatch, model.StringMatch{Exact: "/rejected"})

	require.Contains(t, byMatch, model.StringMatch{Exact: "/peer"})
	require.Contains(t, byMatch, model.StringMatch{Exact: "/missing"})
	missing := byMatch[model.StringMatch{Exact: "/missing"}]
	require.NotNil(t, missing.DirectResponse)
	require.Equal(t, 500, missing.DirectResponse.StatusCode)
	require.Empty(t, missing.Backends)

	require.Contains(t, byMatch, model.StringMatch{})
	catchAll := byMatch[model.StringMatch{}]
	require.NotNil(t, catchAll.SourceRoute)
	require.Nil(t, catchAll.SourceRule)
	require.Nil(t, catchAll.DirectResponse)
	require.Len(t, catchAll.Backends, 1)
	require.Equal(t, "backend", catchAll.Backends[0].Name)

	conditions := routes[1].Status.Parents[0].Conditions
	accepted := findRouteAcceptedCondition(conditions)
	require.NotNil(t, accepted)
	require.Equal(t, metav1.ConditionTrue, accepted.Status)
	require.Equal(t, string(gatewayv1.RouteReasonAccepted), accepted.Reason)
	partial := meta.FindStatusCondition(conditions, string(gatewayv1.RouteConditionPartiallyInvalid))
	require.NotNil(t, partial)
	require.Equal(t, metav1.ConditionTrue, partial.Status)
	require.Equal(t, string(routeReasonOrderingConflict), partial.Reason)
	require.Contains(t, partial.Message, "Dropped Rule: "+helpers.ExtProcConditionMessagePrefix+"rule 0:")
	require.Contains(t, partial.Message, "HTTP 500: rule 1:")
}

func TestOverlayExtProcStaticInvalidityPreservesValidSiblingRule(t *testing.T) {
	parentRef := extProcGatewayParent("gateway", "http", 80)
	parent := model.FullyQualifiedResource{Name: "gateway", Namespace: "default", Kind: "Gateway"}

	tests := []struct {
		name           string
		routeKind      string
		invalidMessage string
	}{
		{name: "HTTPRoute declaration order", routeKind: "HTTPRoute", invalidMessage: "declares ext_proc filter \"filter-a\" after ExternalAuth"},
		{name: "HTTPRoute duplicate", routeKind: "HTTPRoute", invalidMessage: "references ext_proc filter \"filter-a\" more than once"},
		{name: "GRPCRoute duplicate", routeKind: "GRPCRoute", invalidMessage: "references ext_proc filter \"filter-a\" more than once"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := model.FullyQualifiedResource{Name: "target", Namespace: "default", Kind: tt.routeKind, UID: "target-uid"}
			validRule := &model.HTTPRouteRule{Source: source, RuleIndex: 0}
			invalidRule := &model.HTTPRouteRule{Source: source, RuleIndex: 1}
			m := &model.Model{HTTP: []model.HTTPListener{{
				Name: "http", Port: 80, Sources: []model.FullyQualifiedResource{parent},
				Routes: []model.HTTPRoute{
					{SourceRoute: &source, SourceRule: validRule},
					{SourceRoute: &source, SourceRule: invalidRule, ExtProcInvalidReason: string(gatewayv1.RouteReasonIncompatibleFilters), ExtProcInvalidMessage: tt.invalidMessage},
				},
			}}}

			statusParent := extProcStatusParent(parentRef, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted)
			foreign := extProcStatusParent(parentRef, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted)
			foreign.ControllerName = "example.com/other-controller"
			status := gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{statusParent, *foreign.DeepCopy()}}
			r := &gatewayReconciler{controllerName: defaultControllerName}
			var parents []gatewayv1.RouteParentStatus
			if tt.routeKind == "HTTPRoute" {
				routes := []gatewayv1.HTTPRoute{{
					ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid", Generation: 1},
					Status:     gatewayv1.HTTPRouteStatus{RouteStatus: status},
				}}
				r.overlayExtProcOrderingConflictsInMemory(m, routes, nil)
				parents = routes[0].Status.Parents
			} else {
				routes := []gatewayv1.GRPCRoute{{
					ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid", Generation: 1},
					Status:     gatewayv1.GRPCRouteStatus{RouteStatus: status},
				}}
				r.overlayExtProcOrderingConflictsInMemory(m, nil, routes)
				parents = routes[0].Status.Parents
			}

			require.Len(t, parents, 2)
			require.Equal(t, foreign, parents[1])
			conditions := parents[0].Conditions
			accepted := findRouteAcceptedCondition(conditions)
			require.NotNil(t, accepted)
			require.Equal(t, metav1.ConditionTrue, accepted.Status)
			require.Equal(t, string(gatewayv1.RouteReasonAccepted), accepted.Reason)
			require.Nil(t, meta.FindStatusCondition(conditions, string(gatewayv1.RouteConditionPartiallyInvalid)))
			require.Contains(t, accepted.Message, "HTTP 500: rule 1: "+tt.invalidMessage)
			require.Nil(t, m.HTTP[0].Routes[0].DirectResponse)
			require.NotNil(t, m.HTTP[0].Routes[1].DirectResponse)
			require.Equal(t, 500, m.HTTP[0].Routes[1].DirectResponse.StatusCode)
		})
	}
}

func TestBackendExtProcFilterRejected(t *testing.T) {
	gw := extProcOrderingGateway("gateway")
	parent := extProcGatewayParent(gw.Name, "http", 80)
	serviceParent := gatewayv1.ParentReference{Name: "frontend", Group: ptr.To(gatewayv1.Group("")), Kind: ptr.To(gatewayv1.Kind("Service"))}
	ref := &gatewayv1.LocalObjectReference{Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: "filter"}
	backend := gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: ptr.To(gatewayv1.PortNumber(8080))}}
	service := corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: gw.Namespace},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 8080, Protocol: corev1.ProtocolTCP}}},
	}

	for _, tt := range []struct {
		name        string
		enabled     bool
		withSibling bool
	}{
		{name: "partially invalid", enabled: true, withSibling: true},
		{name: "flag disabled", withSibling: true},
		{name: "fully rejected", enabled: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			common := gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{parent, serviceParent}}
			status := func() gatewayv1.RouteStatus {
				return gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{extProcStatusParent(parent, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted)}}
			}
			httpRoutes := []gatewayv1.HTTPRoute{{
				ObjectMeta: metav1.ObjectMeta{Name: "http", Namespace: gw.Namespace},
				Spec: gatewayv1.HTTPRouteSpec{CommonRouteSpec: common, Hostnames: []gatewayv1.Hostname{"http.example.com"}, Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr.To(gatewayv1.PathMatchExact), Value: ptr.To("/filtered")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: backend, Filters: []gatewayv1.HTTPRouteFilter{{
						Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: ref,
					}}}},
				}}},
				Status: gatewayv1.HTTPRouteStatus{RouteStatus: status()},
			}}
			grpcRoutes := []gatewayv1.GRPCRoute{{
				ObjectMeta: metav1.ObjectMeta{Name: "grpc", Namespace: gw.Namespace},
				Spec: gatewayv1.GRPCRouteSpec{CommonRouteSpec: common, Hostnames: []gatewayv1.Hostname{"grpc.example.com"}, Rules: []gatewayv1.GRPCRouteRule{{
					Matches: []gatewayv1.GRPCRouteMatch{{Method: &gatewayv1.GRPCMethodMatch{Service: ptr.To("test.Echo"), Method: ptr.To("Filtered")}}},
					BackendRefs: []gatewayv1.GRPCBackendRef{{BackendRef: backend, Filters: []gatewayv1.GRPCRouteFilter{{
						Type: gatewayv1.GRPCRouteFilterExtensionRef, ExtensionRef: ref,
					}}}},
				}}},
				Status: gatewayv1.GRPCRouteStatus{RouteStatus: status()},
			}}
			ruleCount := 1
			if tt.withSibling {
				ruleCount++
				httpRoutes[0].Spec.Rules = append(httpRoutes[0].Spec.Rules, gatewayv1.HTTPRouteRule{
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: backend}},
				})
				grpcRoutes[0].Spec.Rules = append(grpcRoutes[0].Spec.Rules, gatewayv1.GRPCRouteRule{
					BackendRefs: []gatewayv1.GRPCBackendRef{{BackendRef: backend}},
				})
			}

			m := ingestion.GatewayAPI(hivetest.Logger(t), ingestion.Input{
				Gateway: *gw, HTTPRoutes: httpRoutes, GRPCRoutes: grpcRoutes, Services: []corev1.Service{service},
				MergedListeners:           []ingestion.ListenerWithContext{{Listener: gw.Spec.Listeners[0], Source: gatewayFQR(gw)}},
				EnableExtensionRefFilters: tt.enabled,
			})
			require.Len(t, m.HTTP, 1)
			(&gatewayReconciler{controllerName: defaultControllerName}).overlayExtProcOrderingConflictsInMemory(m, httpRoutes, grpcRoutes)
			routes := m.HTTP[0].Routes
			require.Len(t, routes, 2*ruleCount)
			for _, offset := range []int{0, ruleCount} {
				rejected := routes[offset]
				require.Equal(t, &model.DirectResponse{StatusCode: 500}, rejected.DirectResponse)
				require.Empty(t, rejected.Backends)
				require.Empty(t, rejected.ExtensionRefFilters)
				if tt.withSibling {
					require.Nil(t, routes[offset+1].DirectResponse)
					require.Len(t, routes[offset+1].Backends, 1)
				}
			}

			for _, input := range []routechecks.Input{
				&routechecks.HTTPRouteInput{HTTPRoute: &httpRoutes[0], ControllerName: defaultControllerName},
				&routechecks.GRPCRouteInput{GRPCRoute: &grpcRoutes[0], ControllerName: defaultControllerName},
			} {
				ok, err := routechecks.CheckGammaExtensionRefs(input, serviceParent)
				require.NoError(t, err)
				require.False(t, ok)
			}
			for _, parents := range [][]gatewayv1.RouteParentStatus{httpRoutes[0].Status.Parents, grpcRoutes[0].Status.Parents} {
				require.Len(t, parents, 2)
				require.Equal(t, parent, parents[0].ParentRef)
				accepted := findRouteAcceptedCondition(parents[0].Conditions)
				require.NotNil(t, accepted)
				require.Nil(t, meta.FindStatusCondition(parents[0].Conditions, string(gatewayv1.RouteConditionPartiallyInvalid)))
				if tt.withSibling {
					require.Equal(t, metav1.ConditionTrue, accepted.Status)
					require.Contains(t, accepted.Message, "HTTP 500")
				} else {
					require.Equal(t, metav1.ConditionFalse, accepted.Status)
					require.Equal(t, string(gatewayv1.RouteReasonIncompatibleFilters), accepted.Reason)
				}
				require.Contains(t, accepted.Message, "backendRefs[].filters")
				require.Contains(t, accepted.Message, "rules[].filters")

				require.Equal(t, serviceParent, parents[1].ParentRef)
				resolved := meta.FindStatusCondition(parents[1].Conditions, string(gatewayv1.RouteConditionResolvedRefs))
				require.NotNil(t, resolved)
				require.Equal(t, metav1.ConditionFalse, resolved.Status)
				require.Equal(t, string(gatewayv1.RouteReasonInvalidKind), resolved.Reason)
			}
		})
	}
}

func TestClearExtProcPartiallyInvalidConditionsScopesOwnership(t *testing.T) {
	ciliumController := gatewayv1.GatewayController(defaultControllerName)
	otherController := gatewayv1.GatewayController("example.com/other")
	extProcPartial := metav1.Condition{
		Type: string(gatewayv1.RouteConditionPartiallyInvalid), Status: metav1.ConditionTrue,
		Reason:  string(gatewayv1.RouteReasonIncompatibleFilters),
		Message: "Dropped Rule: " + helpers.ExtProcConditionMessagePrefix + "rule 1: invalid",
	}
	unrelatedPartial := metav1.Condition{
		Type: string(gatewayv1.RouteConditionPartiallyInvalid), Status: metav1.ConditionTrue,
		Reason: string(gatewayv1.RouteReasonIncompatibleFilters), Message: "Dropped Rule: unrelated",
	}
	parentA := extProcGatewayParent("gateway-a", "http", 80)
	parentB := extProcGatewayParent("gateway-b", "http", 80)
	parents := []gatewayv1.RouteParentStatus{
		{ParentRef: parentA, ControllerName: ciliumController, Conditions: []metav1.Condition{extProcPartial, unrelatedPartial}},
		{ParentRef: parentA, ControllerName: otherController, Conditions: []metav1.Condition{extProcPartial}},
		{ParentRef: parentB, ControllerName: ciliumController, Conditions: []metav1.Condition{extProcPartial}},
	}

	clearExtProcPartiallyInvalidConditions(parents, defaultControllerName, func(ref gatewayv1.ParentReference) bool {
		return ref.Name == parentA.Name
	})

	require.Equal(t, []metav1.Condition{unrelatedPartial}, parents[0].Conditions)
	require.Equal(t, []metav1.Condition{extProcPartial}, parents[1].Conditions)
	require.Equal(t, []metav1.Condition{extProcPartial}, parents[2].Conditions)
}

func TestOverlayExtProcOrderingConflictRequiresAcceptedParent(t *testing.T) {
	creation := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	parentRef := extProcGatewayParent("gateway", "http", 80)
	m := &model.Model{HTTP: []model.HTTPListener{{
		Name:    "http",
		Port:    80,
		Sources: []model.FullyQualifiedResource{{Name: "gateway", Namespace: "default", Kind: "Gateway"}},
		Routes: []model.HTTPRoute{
			{ExtensionRefFilters: []model.ExtensionRefFilter{
				extProcStatusFilter("alpha", "old", creation, 0),
				extProcStatusFilter("beta", "old", creation, 1),
			}},
			{ExtensionRefFilters: []model.ExtensionRefFilter{
				extProcStatusFilter("beta", "new", creation.Add(time.Hour), 0),
				extProcStatusFilter("alpha", "new", creation.Add(time.Hour), 1),
			}},
		},
	}}}

	for _, status := range []metav1.ConditionStatus{metav1.ConditionFalse, metav1.ConditionUnknown} {
		route := gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "new", Namespace: "default", UID: "new-uid", Generation: 1},
			Status: gatewayv1.HTTPRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{
				extProcStatusParent(parentRef, status, gatewayv1.RouteReasonAccepted),
			}}},
		}
		routes := []gatewayv1.HTTPRoute{route}
		(&gatewayReconciler{controllerName: defaultControllerName}).overlayExtProcOrderingConflictsInMemory(m, routes, nil)
		condition := routes[0].Status.Parents[0].Conditions[0]
		require.Equal(t, status, condition.Status)
		require.NotEqual(t, "OrderingConflict", condition.Reason)
		require.NotNil(t, m.HTTP[0].Routes[1].DirectResponse)
		require.Equal(t, 500, m.HTTP[0].Routes[1].DirectResponse.StatusCode)
	}
}

func TestAlternatingReconciliationScopesExtProcOrderingConflict(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))
	parentA := extProcGatewayParent("gateway-a", "http", 80)
	parentB := extProcGatewayParent("gateway-b", "http", 80)
	listenerSetParent := extProcParent("ListenerSet", "listener-set", "http-alt", 8081)
	old := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	peer := extProcOrderingHTTPRoute("peer", "peer-uid", old, []gatewayv1.ParentReference{parentA, listenerSetParent}, "alpha", "beta")
	target := extProcOrderingHTTPRoute("target", "target-uid", newer, []gatewayv1.ParentReference{parentA, parentB, listenerSetParent}, "beta", "alpha")
	peer.Spec.Rules[0].Matches = extProcExactPath("/peer")
	target.Spec.Rules[0].Matches = extProcExactPath("/target")
	gatewayClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "cilium"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: gatewayv1.GatewayController(defaultControllerName)},
	}
	gatewayA := extProcOrderingGateway("gateway-a")
	gatewayA.Spec.AllowedListeners = &gatewayv1.AllowedListeners{
		Namespaces: &gatewayv1.ListenerNamespaces{From: ptr.To(gatewayv1.NamespacesFromSame)},
	}
	gatewayB := extProcOrderingGateway("gateway-b")
	listenerSet := &gatewayv1.ListenerSet{
		ObjectMeta: metav1.ObjectMeta{Name: string(listenerSetParent.Name), Namespace: gatewayA.Namespace},
		Spec: gatewayv1.ListenerSetSpec{
			ParentRef: gatewayv1.ParentGatewayReference{Name: gatewayv1.ObjectName(gatewayA.Name)},
			Listeners: []gatewayv1.ListenerEntry{{Name: "http-alt", Port: 8081, Protocol: gatewayv1.HTTPProtocolType}},
		},
	}
	extProcService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "ext-proc", Namespace: "default"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.10", Ports: []corev1.ServicePort{{Name: "grpc", Port: 9000}}},
	}
	backendService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: "default"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.11", Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
	}
	filters := []client.Object{
		&v2alpha1.CiliumEnvoyExtProcFilter{ObjectMeta: metav1.ObjectMeta{Name: "alpha", Namespace: "default"}, Spec: v2alpha1.CiliumEnvoyExtProcFilterSpec{BackendRef: v2alpha1.ExtProcBackendRef{Name: "ext-proc", Port: 9000}}},
		&v2alpha1.CiliumEnvoyExtProcFilter{ObjectMeta: metav1.ObjectMeta{Name: "beta", Namespace: "default"}, Spec: v2alpha1.CiliumEnvoyExtProcFilterSpec{BackendRef: v2alpha1.ExtProcBackendRef{Name: "ext-proc", Port: 9000}}},
	}

	scheme := testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)
	clientBuilder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(gatewayClass, gatewayA, gatewayB, listenerSet, peer, target, extProcService, backendService).
		WithStatusSubresource(&gatewayv1.Gateway{}, &gatewayv1.GatewayClass{}, &gatewayv1.HTTPRoute{}, &gatewayv1.ListenerSet{}).
		WithIndex(&gatewayv1.HTTPRoute{}, indexers.GatewayHTTPRouteIndex, indexers.IndexHTTPRouteByGateway).
		WithIndex(&gatewayv1.GRPCRoute{}, indexers.GatewayGRPCRouteIndex, indexers.IndexGRPCRouteByGateway).
		WithIndex(&gatewayv1.TLSRoute{}, indexers.GatewayTLSRouteIndex, indexers.IndexTLSRouteByGateway).
		WithIndex(&gatewayv1.ListenerSet{}, indexers.ListenerSetGatewayIndex, indexers.IndexListenerSetByGateway).
		WithIndex(&gatewayv1.HTTPRoute{}, indexers.HTTPRouteListenerSetIndex, indexers.IndexHTTPRouteByListenerSet).
		WithIndex(&gatewayv1.GRPCRoute{}, indexers.GRPCRouteListenerSetIndex, indexers.IndexGRPCRouteByListenerSet).
		WithIndex(&gatewayv1.TLSRoute{}, indexers.TLSRouteListenerSetIndex, indexers.IndexTLSRouteByListenerSet)
	for _, filter := range filters {
		clientBuilder = clientBuilder.WithObjects(filter)
	}
	c := clientBuilder.Build()

	cecTranslator := translation.NewCECTranslator(translation.Config{
		SecretsNamespace: "cilium-secrets",
		RouteConfig:      translation.RouteConfig{HostNameSuffixMatch: true},
		ListenerConfig:   translation.ListenerConfig{StreamIdleTimeoutSeconds: 300},
		ClusterConfig:    translation.ClusterConfig{IdleTimeoutSeconds: 60},
	})
	translator := gatewayApiTranslation.NewTranslator(cecTranslator, translation.Config{
		ServiceConfig:             translation.ServiceConfig{ExternalTrafficPolicy: string(corev1.ServiceExternalTrafficPolicyCluster)},
		OriginalIPDetectionConfig: translation.OriginalIPDetectionConfig{UseRemoteAddress: true},
	})
	resourceConfig := helpers.ResourceConfig{IncludeExtProcFilters: true, IncludeListenerSets: true, TCPRouteUDPRouteSupport: true}
	r := &gatewayReconciler{
		client: c, scheme: scheme, translator: translator,
		inputLoader:                   loading.NewTranslationInputLoader(c, logger, defaultControllerName, resourceConfig),
		listenerStatusManager:         NewListenerStatusManager(c, logger, defaultControllerName, resourceConfig),
		routeStatusManager:            NewRouteStatusManager(c, logger, defaultControllerName, resourceConfig, nil),
		backendTLSPolicyStatusManager: NewBackendTLSPolicyStatusManager(c, defaultControllerName),
		gatewayStatusManager:          NewGatewayStatusManager(c, logger),
		logger:                        logger, controllerName: defaultControllerName, enableExtensionRefFilters: true,
	}
	reconcile := func(gatewayName string) {
		_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Name: gatewayName, Namespace: "default"}})
		require.NoError(t, err)
	}
	getTarget := func() gatewayv1.HTTPRoute {
		var current gatewayv1.HTTPRoute
		require.NoError(t, c.Get(t.Context(), types.NamespacedName{Name: "target", Namespace: "default"}, &current))
		return current
	}
	parentStatusFor := func(route gatewayv1.HTTPRoute, parent gatewayv1.ParentReference) gatewayv1.RouteParentStatus {
		for _, status := range route.Status.Parents {
			if status.ParentRef.Name == parent.Name && string(status.ControllerName) == defaultControllerName {
				return status
			}
		}
		t.Fatalf("parent %q missing from Route status", parent.Name)
		return gatewayv1.RouteParentStatus{}
	}
	conditionFor := func(route gatewayv1.HTTPRoute, parent gatewayv1.ParentReference) metav1.Condition {
		condition := findRouteAcceptedCondition(parentStatusFor(route, parent).Conditions)
		require.NotNil(t, condition)
		return *condition
	}
	reasonFor := func(route gatewayv1.HTTPRoute, parent gatewayv1.ParentReference) string {
		return conditionFor(route, parent).Reason
	}
	requireAttachedRoutes := func(want int32) {
		t.Helper()
		var gw gatewayv1.Gateway
		require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(gatewayA), &gw))
		status := findListenerStatus(gw.Status.Listeners, "http")
		require.NotNil(t, status)
		require.Equal(t, want, status.AttachedRoutes, "Gateway listener")

		var ls gatewayv1.ListenerSet
		require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(listenerSet), &ls))
		require.Len(t, ls.Status.Listeners, 1)
		require.Equal(t, want, ls.Status.Listeners[0].AttachedRoutes, "ListenerSet listener")
	}

	// The newer target loses its reverse ordering constraint to the older peer
	// in Gateway A's aggregate, while Gateway B sees only the target.
	reconcile("gateway-b")
	reconcile("gateway-a")
	targetStatus := getTarget()
	require.Equal(t, metav1.ConditionFalse, conditionFor(targetStatus, parentA).Status)
	require.Equal(t, string(routeReasonOrderingConflict), reasonFor(targetStatus, parentA))
	require.Equal(t, metav1.ConditionTrue, conditionFor(targetStatus, parentB).Status)
	require.Equal(t, string(gatewayv1.RouteReasonAccepted), reasonFor(targetStatus, parentB))
	requireCECRouteActions(t, c, "gateway-a", []string{"/peer"}, []string{"/target"})
	require.Equal(t, metav1.ConditionFalse, conditionFor(targetStatus, listenerSetParent).Status)
	requireAttachedRoutes(1)

	reconcile("gateway-b")
	targetStatus = getTarget()
	require.Equal(t, metav1.ConditionFalse, conditionFor(targetStatus, parentA).Status)
	require.Equal(t, string(routeReasonOrderingConflict), reasonFor(targetStatus, parentA))
	require.Equal(t, metav1.ConditionTrue, conditionFor(targetStatus, parentB).Status)
	require.Equal(t, string(gatewayv1.RouteReasonAccepted), reasonFor(targetStatus, parentB))
	requireCECRouteActions(t, c, "gateway-b", []string{"/target"}, nil)

	reconcile("gateway-a")
	targetStatus = getTarget()
	require.Equal(t, metav1.ConditionFalse, conditionFor(targetStatus, parentA).Status)
	require.Equal(t, string(routeReasonOrderingConflict), reasonFor(targetStatus, parentA))
	require.Equal(t, metav1.ConditionTrue, conditionFor(targetStatus, parentB).Status)
	require.Equal(t, string(gatewayv1.RouteReasonAccepted), reasonFor(targetStatus, parentB))
	requireCECRouteActions(t, c, "gateway-a", []string{"/peer"}, []string{"/target"})

	require.NoError(t, c.Delete(t.Context(), peer))
	reconcile("gateway-a")
	targetStatus = getTarget()
	require.Equal(t, metav1.ConditionTrue, conditionFor(targetStatus, parentA).Status)
	require.Equal(t, string(gatewayv1.RouteReasonAccepted), reasonFor(targetStatus, parentA))
	require.Equal(t, metav1.ConditionTrue, conditionFor(targetStatus, parentB).Status)
	require.Equal(t, string(gatewayv1.RouteReasonAccepted), reasonFor(targetStatus, parentB))
	requireCECRouteActions(t, c, "gateway-a", []string{"/target"}, nil)

	// Reject a duplicate declaration in the first rule while the second rule
	// stays valid. Reconciling B must preserve A's entire partial acceptance.
	targetStatus.Spec.Rules[0].Filters[1] = targetStatus.Spec.Rules[0].Filters[0]
	targetStatus.Spec.Rules = append(targetStatus.Spec.Rules, gatewayv1.HTTPRouteRule{
		Matches:     extProcExactPath("/sibling"),
		BackendRefs: targetStatus.Spec.Rules[0].BackendRefs,
	})
	require.NoError(t, c.Update(t.Context(), &targetStatus))
	reconcile("gateway-a")
	targetStatus = getTarget()
	require.Equal(t, metav1.ConditionTrue, conditionFor(targetStatus, parentA).Status)
	statusA := parentStatusFor(targetStatus, parentA)
	require.Nil(t, meta.FindStatusCondition(statusA.Conditions, string(gatewayv1.RouteConditionPartiallyInvalid)))
	require.Contains(t, conditionFor(targetStatus, parentA).Message, "HTTP 500: rule 0:")
	requireCECRouteActions(t, c, "gateway-a", []string{"/sibling"}, []string{"/target"})
	requireAttachedRoutes(1)

	reconcile("gateway-b")
	targetStatus = getTarget()
	require.Equal(t, statusA, parentStatusFor(targetStatus, parentA))
	require.Equal(t, metav1.ConditionTrue, conditionFor(targetStatus, parentB).Status)
	requireCECRouteActions(t, c, "gateway-b", []string{"/sibling"}, []string{"/target"})
}

func requireCECRouteActions(t *testing.T, c client.Client, gatewayName string, forwarded, rejected []string) {
	t.Helper()

	cec := &ciliumv2.CiliumEnvoyConfig{}
	require.NoError(t, c.Get(t.Context(), types.NamespacedName{
		Namespace: "default",
		Name:      gatewayApiTranslation.CiliumGatewayPrefix + gatewayName,
	}, cec))

	seen := map[string]bool{}
	for _, resource := range cec.Spec.Resources {
		if resource.Any == nil || resource.TypeUrl != "type.googleapis.com/envoy.config.route.v3.RouteConfiguration" {
			continue
		}

		routeConfig := &envoy_config_route_v3.RouteConfiguration{}
		require.NoError(t, proto.Unmarshal(resource.Value, routeConfig))
		for _, virtualHost := range routeConfig.VirtualHosts {
			for _, route := range virtualHost.Routes {
				path := route.GetMatch().GetPath()
				switch {
				case slices.Contains(forwarded, path):
					const backend = "default:backend:8080"
					action := route.GetRoute()
					require.NotNil(t, action, "%s %s", gatewayName, path)
					if weighted := action.GetWeightedClusters(); weighted != nil {
						require.NotEmpty(t, weighted.Clusters)
						for _, cluster := range weighted.Clusters {
							require.Equal(t, backend, cluster.Name, "%s %s", gatewayName, path)
						}
					} else {
						require.Equal(t, backend, action.GetCluster(), "%s %s", gatewayName, path)
					}
				case slices.Contains(rejected, path):
					require.Equal(t, uint32(500), route.GetDirectResponse().GetStatus(), "%s %s", gatewayName, path)
				default:
					t.Fatalf("%s: unexpected route match %v", gatewayName, route.GetMatch())
				}
				seen[path] = true
			}
		}
	}

	require.Len(t, seen, len(forwarded)+len(rejected), "%s routes: %v", gatewayName, seen)
}

func extProcExactPath(path string) []gatewayv1.HTTPRouteMatch {
	return []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{
		Type: ptr.To(gatewayv1.PathMatchExact), Value: &path,
	}}}
}

func extProcOrderingGateway(name string) *gatewayv1.Gateway {
	return &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "cilium", Listeners: []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}}}
}

func extProcOrderingHTTPRoute(name, uid string, creation time.Time, parents []gatewayv1.ParentReference, first, second string) *gatewayv1.HTTPRoute {
	extensionRef := func(filterName string) gatewayv1.HTTPRouteFilter {
		return gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{Group: "cilium.io", Kind: "CiliumEnvoyExtProcFilter", Name: gatewayv1.ObjectName(filterName)}}
	}
	return &gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", UID: types.UID(uid), CreationTimestamp: metav1.NewTime(creation), Generation: 1}, Spec: gatewayv1.HTTPRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: parents}, Rules: []gatewayv1.HTTPRouteRule{{Filters: []gatewayv1.HTTPRouteFilter{extensionRef(first), extensionRef(second)}, BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: ptr.To(gatewayv1.PortNumber(8080))}}}}}}}}
}

func TestListenerSetRouteChecksValidateExtensionRefs(t *testing.T) {
	// A ListenerSet ParentRef must reach CheckExtensionRefs through
	// RouteStatusManager.runListenerSetRouteChecks: the manager has to resolve the
	// ListenerSet, then its parent Gateway, then confirm the controller matches
	// before any backend check runs. Calling CheckExtensionRefs directly would
	// prove none of that.
	logger := hivetest.Logger(t)
	gatewayClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "cilium"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: gatewayv1.GatewayController(defaultControllerName)},
	}
	gateway := extProcOrderingGateway("gateway")
	listenerSet := &gatewayv1.ListenerSet{
		ObjectMeta: metav1.ObjectMeta{Name: "my-listenerset", Namespace: "default"},
		Spec: gatewayv1.ListenerSetSpec{
			ParentRef: gatewayv1.ParentGatewayReference{Name: gatewayv1.ObjectName(gateway.Name)},
			Listeners: []gatewayv1.ListenerEntry{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
		},
	}
	backendService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: "default"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.11", Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
	}
	route := extProcOrderingHTTPRoute("route", "route-uid", time.Time{},
		[]gatewayv1.ParentReference{extProcParent("ListenerSet", "my-listenerset", "http", 80)}, "missing", "missing")

	c := fake.NewClientBuilder().
		WithScheme(testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)).
		WithObjects(gatewayClass, gateway, listenerSet, backendService, route).
		Build()
	m := NewRouteStatusManager(c, logger, defaultControllerName, helpers.ResourceConfig{IncludeExtProcFilters: true}, nil)

	result, err := m.SetRouteStatuses(t.Context(), logger, RouteStatusInputs{
		Gateway:      gateway,
		ListenerSets: []gatewayv1.ListenerSet{*listenerSet},
		HTTPRoutes:   []gatewayv1.HTTPRoute{*route},
	})
	require.NoError(t, err)
	require.Len(t, result.HTTPRoutes, 1)
	require.Len(t, result.HTTPRoutes[0].Status.Parents, 1)

	parentStatus := result.HTTPRoutes[0].Status.Parents[0]
	require.Equal(t, gatewayv1.ObjectName("my-listenerset"), parentStatus.ParentRef.Name)
	require.Equal(t, gatewayv1.Kind("ListenerSet"), *parentStatus.ParentRef.Kind)

	var resolvedRefs *metav1.Condition
	for i, condition := range parentStatus.Conditions {
		if condition.Type == string(gatewayv1.RouteConditionResolvedRefs) {
			resolvedRefs = &parentStatus.Conditions[i]
		}
	}
	require.NotNil(t, resolvedRefs, "ListenerSet parent has no ResolvedRefs condition")
	require.Equal(t, metav1.ConditionFalse, resolvedRefs.Status)
	require.Equal(t, string(gatewayv1.RouteReasonBackendNotFound), resolvedRefs.Reason)
}

func TestOverlayExtProcOrderingConflictScopesGatewayParents(t *testing.T) {
	// The conflicting GRPCRoute attaches to both a ListenerSet and a Gateway, but
	// only the ListenerSet listener carries the conflicting aggregate.
	creation := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	gatewayParent := extProcGatewayParent("gateway", "http", 80)
	listenerSetParent := extProcParent("ListenerSet", "listenerset", "http", 80)

	m := &model.Model{HTTP: []model.HTTPListener{{
		Name:    "http",
		Port:    80,
		Sources: []model.FullyQualifiedResource{{Name: "listenerset", Namespace: "default", Kind: "ListenerSet"}},
		Routes: []model.HTTPRoute{
			{ExtensionRefFilters: []model.ExtensionRefFilter{
				extProcStatusFilterKind("alpha", "old-http", "HTTPRoute", creation, 0),
				extProcStatusFilterKind("beta", "old-http", "HTTPRoute", creation, 1),
			}},
			{ExtensionRefFilters: []model.ExtensionRefFilter{
				extProcStatusFilterKind("beta", "new-grpc", "GRPCRoute", creation.Add(time.Hour), 0),
				extProcStatusFilterKind("alpha", "new-grpc", "GRPCRoute", creation.Add(time.Hour), 1),
			}},
		},
	}}}

	grpcRoutes := []gatewayv1.GRPCRoute{{
		ObjectMeta: metav1.ObjectMeta{Name: "new-grpc", Namespace: "default", UID: "new-grpc-uid", Generation: 1},
		Status: gatewayv1.GRPCRouteStatus{RouteStatus: gatewayv1.RouteStatus{Parents: []gatewayv1.RouteParentStatus{
			extProcStatusParent(listenerSetParent, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted),
			extProcStatusParent(gatewayParent, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted),
		}}},
	}}

	foreign := extProcStatusParent(listenerSetParent, metav1.ConditionTrue, gatewayv1.RouteReasonAccepted)
	foreign.ControllerName = "example.com/other-controller"
	grpcRoutes[0].Status.Parents = append(grpcRoutes[0].Status.Parents, *foreign.DeepCopy())

	(&gatewayReconciler{controllerName: defaultControllerName}).overlayExtProcOrderingConflictsInMemory(m, nil, grpcRoutes)

	conditions := grpcRoutes[0].Status.Parents
	require.Len(t, conditions, 3)
	require.Equal(t, foreign, conditions[2])
	require.Equal(t, listenerSetParent.Name, conditions[0].ParentRef.Name)
	require.Equal(t, metav1.ConditionFalse, conditions[0].Conditions[0].Status)
	require.Equal(t, string(routeReasonOrderingConflict), conditions[0].Conditions[0].Reason)
	require.Equal(t, gatewayParent.Name, conditions[1].ParentRef.Name)
	require.Equal(t, metav1.ConditionTrue, conditions[1].Conditions[0].Status)
	require.Equal(t, string(gatewayv1.RouteReasonAccepted), conditions[1].Conditions[0].Reason)
	require.NotNil(t, m.HTTP[0].Routes[1].DirectResponse)
	require.Equal(t, 500, m.HTTP[0].Routes[1].DirectResponse.StatusCode)
	require.Nil(t, m.HTTP[0].Routes[1].Backends)
	require.Nil(t, m.HTTP[0].Routes[1].ExternalAuth)
	require.Empty(t, m.HTTP[0].Routes[1].ExtensionRefFilters)
}

func extProcStatusFilter(name, routeName string, creation time.Time, filterIndex int) model.ExtensionRefFilter {
	return extProcStatusFilterKind(name, routeName, "HTTPRoute", creation, filterIndex)
}

func extProcStatusFilterKind(name, routeName, kind string, creation time.Time, filterIndex int) model.ExtensionRefFilter {
	return model.ExtensionRefFilter{
		Name:                         name,
		SourceRouteCreationTimestamp: creation,
		SourceRouteRule: &model.HTTPRouteRule{Source: model.FullyQualifiedResource{
			Name: routeName, Namespace: "default", Kind: kind, UID: routeName + "-uid",
		}},
	}
}

func extProcStatusParent(parent gatewayv1.ParentReference, status metav1.ConditionStatus, reason gatewayv1.RouteConditionReason) gatewayv1.RouteParentStatus {
	return gatewayv1.RouteParentStatus{
		ParentRef:      parent,
		ControllerName: defaultControllerName,
		Conditions: []metav1.Condition{{
			Type: string(gatewayv1.RouteConditionAccepted), Status: status, Reason: string(reason),
		}},
	}
}

func extProcGatewayParent(name, section string, port gatewayv1.PortNumber) gatewayv1.ParentReference {
	return extProcParent("Gateway", name, section, port)
}

func extProcParent(kind, name, section string, port gatewayv1.PortNumber) gatewayv1.ParentReference {
	return gatewayv1.ParentReference{
		Group:       ptr.To(gatewayv1.Group(gatewayv1.GroupName)),
		Kind:        ptr.To(gatewayv1.Kind(kind)),
		Name:        gatewayv1.ObjectName(name),
		SectionName: ptr.To(gatewayv1.SectionName(section)),
		Port:        ptr.To(port),
	}
}

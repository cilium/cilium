// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_config_route_v3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers/testhelpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
	"github.com/cilium/cilium/operator/pkg/gateway-api/resource"
	"github.com/cilium/cilium/operator/pkg/model/translation"
	gatewayApiTranslation "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

const extProcTestErrorMessage = "Matches for invalid ext_proc rules return HTTP 500: rule 0: "

func TestSetRouteStatusesSeparatesStaticExtProcErrorsFromResolvedRefs(t *testing.T) {
	gw, class, backend := extProcStatusTestObjects()
	parent := extProcStatusParentRef(gw.Name, "Gateway", "http", 80)
	httpRoute := extProcStatusHTTPRoute(parent)
	grpcRoute := extProcStatusGRPCRoute(parent)
	c := fake.NewClientBuilder().
		WithScheme(testhelpers.TestScheme(nil, helpers.RegisterGatewayAPITypesToScheme)).
		WithObjects(gw, class, backend, httpRoute, grpcRoute).
		WithStatusSubresource(httpRoute, grpcRoute).
		Build()
	logger := hivetest.Logger(t)
	manager := NewRouteStatusManager(c, logger, defaultControllerName, helpers.ResourceConfig{IncludeExtProcFilters: true}, nil)
	result, err := manager.SetRouteStatuses(t.Context(), logger, RouteStatusInputs{
		Gateway: gw, HTTPRoutes: []gatewayv1.HTTPRoute{*httpRoute}, GRPCRoutes: []gatewayv1.GRPCRoute{*grpcRoute},
	})
	require.NoError(t, err)
	httpKey, grpcKey := client.ObjectKeyFromObject(httpRoute), client.ObjectKeyFromObject(grpcRoute)
	require.Equal(t, []gatewayv1.ParentReference{parent}, result.httpErrorRoutes[httpKey].Spec.ParentRefs)
	require.Equal(t, []gatewayv1.ParentReference{parent}, result.grpcErrorRoutes[grpcKey].Spec.ParentRefs)
	require.NoError(t, c.Get(t.Context(), httpKey, httpRoute))
	require.NoError(t, c.Get(t.Context(), grpcKey, grpcRoute))

	for _, route := range []struct {
		name       string
		generation int64
		parents    []gatewayv1.RouteParentStatus
	}{
		{"HTTPRoute", httpRoute.Generation, httpRoute.Status.Parents},
		{"GRPCRoute", grpcRoute.Generation, grpcRoute.Status.Parents},
	} {
		t.Run(route.name, func(t *testing.T) {
			require.Len(t, route.parents, 1)
			conditions := route.parents[0].Conditions
			accepted := requireExtProcStatusCondition(t, conditions, gatewayv1.RouteConditionAccepted,
				metav1.ConditionFalse, gatewayv1.RouteReasonIncompatibleFilters, route.generation)
			require.Contains(t, accepted.Message, extProcTestErrorMessage+"references more than one ext_proc filter")
			require.Nil(t, meta.FindStatusCondition(conditions, string(gatewayv1.RouteConditionPartiallyInvalid)))
			requireExtProcStatusCondition(t, conditions, gatewayv1.RouteConditionResolvedRefs,
				metav1.ConditionFalse, gatewayv1.RouteReasonBackendNotFound, route.generation)
		})
	}
}

func TestSetExtProcRuleStatusPreservesOtherConditions(t *testing.T) {
	const generation = 2
	parents := []gatewayv1.RouteParentStatus{
		extProcStatusAcceptedParent(gatewayv1.ParentReference{Name: "foreign"}, generation),
		extProcStatusAcceptedParent(gatewayv1.ParentReference{Name: "stale"}, generation-1),
		extProcStatusAcceptedParent(gatewayv1.ParentReference{Name: "unchecked"}, generation),
		extProcStatusAcceptedParent(gatewayv1.ParentReference{Name: "checked"}, generation),
	}
	parents[0].ControllerName = "example.com/other-controller"
	checked := &parents[3]
	unrelated := metav1.Condition{
		Type: string(gatewayv1.RouteConditionPartiallyInvalid), Status: metav1.ConditionTrue,
		Reason: string(gatewayv1.RouteReasonIncompatibleFilters), Message: "Unrelated incompatible filters",
		ObservedGeneration: generation,
	}
	checked.Conditions = append(checked.Conditions, unrelated)
	unchanged := []gatewayv1.RouteParentStatus{*parents[0].DeepCopy(), *parents[1].DeepCopy(), *parents[2].DeepCopy()}
	checkedRefs := []gatewayv1.ParentReference{parents[0].ParentRef, parents[1].ParentRef, checked.ParentRef}
	manager := &RouteStatusManager{controllerName: defaultControllerName}

	admitted := manager.setExtProcRuleStatus(parents, checkedRefs, generation, 2, []string{"rule 0: invalid"})
	require.Equal(t, []gatewayv1.ParentReference{checked.ParentRef}, admitted)
	require.Equal(t, unchanged, parents[:3])
	require.Equal(t, &unrelated, meta.FindStatusCondition(checked.Conditions, unrelated.Type))
	accepted := requireExtProcStatusCondition(t, checked.Conditions, gatewayv1.RouteConditionAccepted,
		metav1.ConditionTrue, gatewayv1.RouteReasonAccepted, generation)
	require.Equal(t, extProcTestErrorMessage+"invalid", accepted.Message)

	manager.setExtProcRuleStatus(parents, checkedRefs, generation, 2, nil)
	require.Equal(t, &unrelated, meta.FindStatusCondition(checked.Conditions, unrelated.Type))
}

func TestGatewayReconcileScopesStaticExtProcErrors(t *testing.T) {
	gw, class, backend := extProcStatusTestObjects()
	other := gw.DeepCopy()
	other.Name = "other-gateway"
	gw.Spec.AllowedListeners = &gatewayv1.AllowedListeners{
		Namespaces: &gatewayv1.ListenerNamespaces{From: ptr.To(gatewayv1.NamespacesFromSame)},
	}
	gw.Spec.Listeners = append(gw.Spec.Listeners, gatewayv1.Listener{
		Name: "grpc-only", Port: 8082, Protocol: gatewayv1.HTTPProtocolType,
		AllowedRoutes: &gatewayv1.AllowedRoutes{Kinds: helpers.GatewayRouteGroupKinds(helpers.KindGRPCRoute)},
	})
	ls := &gatewayv1.ListenerSet{
		ObjectMeta: metav1.ObjectMeta{Name: "listener-set", Namespace: gw.Namespace},
		Spec: gatewayv1.ListenerSetSpec{
			ParentRef: gatewayv1.ParentGatewayReference{Name: gatewayv1.ObjectName(gw.Name)},
			Listeners: []gatewayv1.ListenerEntry{{Name: "http-alt", Port: 8081, Protocol: gatewayv1.HTTPProtocolType}},
		},
	}
	gatewayParent := extProcStatusParentRef(gw.Name, "Gateway", "http", 80)
	listenerSetParent := extProcStatusParentRef(ls.Name, "ListenerSet", "http-alt", 8081)
	denied := extProcStatusParentRef(gw.Name, "Gateway", "grpc-only", 8082)
	unchecked := extProcStatusParentRef(other.Name, "Gateway", "http", 80)
	httpRoute := extProcStatusHTTPRoute(gatewayParent, listenerSetParent, denied, unchecked)
	httpRoute.Spec.Rules = append(httpRoute.Spec.Rules, gatewayv1.HTTPRouteRule{
		Matches: extProcStatusExactPath("/valid"), BackendRefs: httpRoute.Spec.Rules[0].BackendRefs,
	})
	uncheckedStatus := extProcStatusAcceptedParent(unchecked, httpRoute.Generation)
	httpRoute.Status.Parents = []gatewayv1.RouteParentStatus{uncheckedStatus}
	grpcRoute := extProcStatusGRPCRoute(gatewayParent)

	logger := hivetest.Logger(t)
	scheme := testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)
	// The static error requires no filter objects or ext_proc loader support.
	resourceConfig := helpers.ResourceConfig{IncludeListenerSets: true}
	registry := resource.NewGatewayRegistry(resourceConfig)
	builder := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(gw, other, class, ls, backend, httpRoute, grpcRoute).
		WithStatusSubresource(gw).
		WithInterceptorFuncs(typeMetaInterceptor(scheme))
	addStatusAndIndexersToClient(logger, builder, registry)
	c := builder.Build()
	config := translation.Config{}
	r := &gatewayReconciler{
		client: c, scheme: scheme, logger: logger, controllerName: defaultControllerName,
		inputLoader:                   loading.NewTranslationInputLoader(c, logger, defaultControllerName, resourceConfig),
		translator:                    gatewayApiTranslation.NewTranslator(translation.NewCECTranslator(config), config),
		gatewayStatusManager:          NewGatewayStatusManager(c, logger),
		listenerStatusManager:         NewListenerStatusManager(c, logger, defaultControllerName, resourceConfig),
		routeStatusManager:            NewRouteStatusManager(c, logger, defaultControllerName, resourceConfig, nil),
		backendTLSPolicyStatusManager: NewBackendTLSPolicyStatusManager(c, defaultControllerName),
		resourceRegistry:              registry,
	}

	for _, recovered := range []bool{false, true} {
		if recovered {
			httpRoute.Spec.Rules[0].Filters = nil
			httpRoute.Generation++
			require.NoError(t, c.Update(t.Context(), httpRoute))
		}
		result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
		require.NoError(t, err)
		require.Equal(t, ctrl.Result{}, result)
		require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(httpRoute), httpRoute))
		require.Contains(t, httpRoute.Status.Parents, uncheckedStatus)
		deniedConditions := extProcStatusParentConditions(t, httpRoute.Status.Parents, denied)
		requireExtProcStatusCondition(t, deniedConditions, gatewayv1.RouteConditionAccepted,
			metav1.ConditionFalse, gatewayv1.RouteReasonNotAllowedByListeners, httpRoute.Generation)
		require.Nil(t, meta.FindStatusCondition(deniedConditions, string(gatewayv1.RouteConditionPartiallyInvalid)))

		for _, parent := range []gatewayv1.ParentReference{gatewayParent, listenerSetParent} {
			conditions := extProcStatusParentConditions(t, httpRoute.Status.Parents, parent)
			accepted := requireExtProcStatusCondition(t, conditions, gatewayv1.RouteConditionAccepted,
				metav1.ConditionTrue, gatewayv1.RouteReasonAccepted, httpRoute.Generation)
			if recovered {
				require.NotContains(t, accepted.Message, extProcTestErrorMessage)
				require.Nil(t, meta.FindStatusCondition(conditions, string(gatewayv1.RouteConditionPartiallyInvalid)))
				requireExtProcStatusCondition(t, conditions, gatewayv1.RouteConditionResolvedRefs,
					metav1.ConditionTrue, gatewayv1.RouteReasonResolvedRefs, httpRoute.Generation)
			} else {
				partial := requireExtProcStatusCondition(t, conditions, gatewayv1.RouteConditionPartiallyInvalid,
					metav1.ConditionTrue, gatewayv1.RouteReasonIncompatibleFilters, httpRoute.Generation)
				require.Contains(t, partial.Message, extProcTestErrorMessage)
			}
		}

		routes := extProcStatusCECRoutes(t, c, gw)
		for _, listener := range []string{"listener-80-insecure", "listener-8081-insecure"} {
			require.NotNil(t, routes[listener]["/valid"].GetRoute(), listener)
			invalid := routes[listener]["/invalid"]
			if recovered {
				require.NotNil(t, invalid.GetRoute(), listener)
			} else {
				require.Equal(t, uint32(500), invalid.GetDirectResponse().GetStatus(), listener)
			}
		}
		require.Equal(t, uint32(500), routes["listener-80-insecure"]["/test.Echo/Invalid"].GetDirectResponse().GetStatus())
		require.Contains(t, routes, "listener-8082-insecure")
		require.Empty(t, routes["listener-8082-insecure"])

		require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(gw), gw))
		status := findListenerStatus(gw.Status.Listeners, "http")
		require.NotNil(t, status)
		require.Equal(t, int32(1), status.AttachedRoutes, "the all-invalid GRPCRoute is not counted")
		status = findListenerStatus(gw.Status.Listeners, "grpc-only")
		require.NotNil(t, status)
		require.Zero(t, status.AttachedRoutes)
		require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(ls), ls))
		require.Len(t, ls.Status.Listeners, 1)
		require.Equal(t, int32(1), ls.Status.Listeners[0].AttachedRoutes)
	}
}

func TestGatewayReconcileExtProcActivation(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		name := "disabled"
		if enabled {
			name = "enabled"
		}
		t.Run(name, func(t *testing.T) {
			gw, class, backend := extProcStatusTestObjects()
			parent := extProcStatusParentRef(gw.Name, "Gateway", "http", 80)
			httpRoute := extProcStatusHTTPRoute(parent)
			httpRoute.Spec.Rules[0].Matches = extProcStatusExactPath("/filtered")
			httpRoute.Spec.Rules[0].Filters = httpRoute.Spec.Rules[0].Filters[:1]
			grpcRoute := extProcStatusGRPCRoute(parent)
			grpcRoute.Spec.Rules[0].Matches[0].Method.Method = ptr.To("Filtered")
			grpcRoute.Spec.Rules[0].Filters = grpcRoute.Spec.Rules[0].Filters[:1]
			processor := backend.DeepCopy()
			processor.Name = "processor"
			processor.Spec.ClusterIP = "10.0.0.12"
			processor.Spec.Ports[0].Port = 9000
			filter := &v2alpha1.CiliumEnvoyExtProcFilter{
				ObjectMeta: metav1.ObjectMeta{Name: "alpha", Namespace: gw.Namespace},
				Spec: v2alpha1.CiliumEnvoyExtProcFilterSpec{
					BackendRef: v2alpha1.ExtProcBackendRef{Name: processor.Name, Port: 9000},
				},
			}
			filterName := translation.ExtProcFilterName(client.ObjectKeyFromObject(filter).String())

			logger := hivetest.Logger(t)
			scheme := testhelpers.TestScheme(helpers.AllOptionalKinds, helpers.RegisterGatewayAPITypesToScheme)
			resourceConfig := helpers.ResourceConfig{IncludeExtProcFilters: enabled}
			registry := resource.NewGatewayRegistry(resourceConfig)
			builder := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(gw, class, backend, processor, httpRoute, grpcRoute).
				WithStatusSubresource(gw).
				WithInterceptorFuncs(typeMetaInterceptor(scheme))
			if !enabled {
				builder.WithObjects(filter)
			}
			addStatusAndIndexersToClient(logger, builder, registry)
			c := builder.Build()
			config := translation.Config{}
			r := &gatewayReconciler{
				client: c, scheme: scheme, logger: logger, controllerName: defaultControllerName,
				inputLoader:                   loading.NewTranslationInputLoader(c, logger, defaultControllerName, resourceConfig),
				translator:                    gatewayApiTranslation.NewTranslator(translation.NewCECTranslator(config), config),
				gatewayStatusManager:          NewGatewayStatusManager(c, logger),
				listenerStatusManager:         NewListenerStatusManager(c, logger, defaultControllerName, resourceConfig),
				routeStatusManager:            NewRouteStatusManager(c, logger, defaultControllerName, resourceConfig, nil),
				backendTLSPolicyStatusManager: NewBackendTLSPolicyStatusManager(c, defaultControllerName),
				resourceRegistry:              registry,
				enableExtensionRefFilters:     enabled,
			}
			check := func(status metav1.ConditionStatus, reason gatewayv1.RouteConditionReason) {
				t.Helper()
				result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
				require.NoError(t, err)
				require.Equal(t, ctrl.Result{}, result)
				require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(httpRoute), httpRoute))
				require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(grpcRoute), grpcRoute))
				requireExtProcStatusCondition(t, extProcStatusParentConditions(t, httpRoute.Status.Parents, parent), gatewayv1.RouteConditionResolvedRefs, status, reason, httpRoute.Generation)
				requireExtProcStatusCondition(t, extProcStatusParentConditions(t, grpcRoute.Status.Parents, parent), gatewayv1.RouteConditionResolvedRefs, status, reason, grpcRoute.Generation)

				routes := extProcStatusCECRoutes(t, c, gw)["listener-insecure"]
				for _, path := range []string{"/filtered", "/test.Echo/Filtered"} {
					route := routes[path]
					require.NotNil(t, route, path)
					perRoute := route.GetTypedPerFilterConfig()[filterName]
					if status == metav1.ConditionFalse {
						require.Equal(t, uint32(500), route.GetDirectResponse().GetStatus(), path)
						require.Nil(t, perRoute, path)
					} else {
						require.NotNil(t, route.GetRoute(), path)
						var optIn envoy_config_route_v3.FilterConfig
						require.NotNil(t, perRoute, path)
						require.NoError(t, perRoute.UnmarshalTo(&optIn), path)
						require.NotNil(t, optIn.GetConfig(), path)
						require.False(t, optIn.GetDisabled(), path)
					}
				}
			}

			if !enabled {
				check(metav1.ConditionFalse, gatewayv1.RouteReasonInvalidKind)
				return
			}
			check(metav1.ConditionFalse, gatewayv1.RouteReasonBackendNotFound)
			require.NoError(t, c.Create(t.Context(), filter))
			check(metav1.ConditionTrue, gatewayv1.RouteReasonResolvedRefs)
		})
	}
}

func requireExtProcStatusCondition(t *testing.T, conditions []metav1.Condition, kind gatewayv1.RouteConditionType, status metav1.ConditionStatus, reason gatewayv1.RouteConditionReason, generation int64) *metav1.Condition {
	t.Helper()
	condition := meta.FindStatusCondition(conditions, string(kind))
	require.NotNil(t, condition, "missing %s", kind)
	require.Equal(t, status, condition.Status, "%s: %s", kind, condition.Message)
	require.Equal(t, string(reason), condition.Reason, "%s", kind)
	require.Equal(t, generation, condition.ObservedGeneration, "%s", kind)
	return condition
}

func extProcStatusParentConditions(t *testing.T, parents []gatewayv1.RouteParentStatus, ref gatewayv1.ParentReference) []metav1.Condition {
	t.Helper()
	for _, parent := range parents {
		if parent.ControllerName == defaultControllerName && cmp.Equal(parent.ParentRef, ref) {
			return parent.Conditions
		}
	}
	t.Fatalf("no status for parent %v", ref)
	return nil
}

func extProcStatusCECRoutes(t *testing.T, c client.Client, gw *gatewayv1.Gateway) map[string]map[string]*envoy_config_route_v3.Route {
	t.Helper()
	var cec ciliumv2.CiliumEnvoyConfig
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Namespace: gw.Namespace, Name: gatewayApiTranslation.CiliumGatewayPrefix + gw.Name}, &cec))
	configs := make(map[string]map[string]*envoy_config_route_v3.Route)
	rdsByListener := make(map[string]string)
	for _, resource := range cec.Spec.Resources {
		if resource.Any == nil {
			continue
		}
		switch {
		case resource.Any.MessageIs(&listenerv3.Listener{}):
			var listener listenerv3.Listener
			require.NoError(t, resource.Any.UnmarshalTo(&listener))
			for _, chain := range listener.GetFilterChains() {
				for _, filter := range chain.GetFilters() {
					cfg := filter.GetTypedConfig()
					if cfg == nil || !cfg.MessageIs(&hcmv3.HttpConnectionManager{}) {
						continue
					}
					var hcm hcmv3.HttpConnectionManager
					require.NoError(t, cfg.UnmarshalTo(&hcm))
					rdsByListener[hcm.GetStatPrefix()] = hcm.GetRds().GetRouteConfigName()
				}
			}
		case resource.Any.MessageIs(&envoy_config_route_v3.RouteConfiguration{}):
			var config envoy_config_route_v3.RouteConfiguration
			require.NoError(t, resource.Any.UnmarshalTo(&config))
			byPath := make(map[string]*envoy_config_route_v3.Route)
			for _, host := range config.GetVirtualHosts() {
				for _, route := range host.GetRoutes() {
					path := route.GetMatch().GetPath()
					if _, matched := byPath[path]; !matched {
						byPath[path] = route
					}
				}
			}
			configs[config.GetName()] = byPath
		}
	}
	routes := make(map[string]map[string]*envoy_config_route_v3.Route, len(rdsByListener))
	for listener, name := range rdsByListener {
		require.Contains(t, configs, name, "RDS target for %s", listener)
		routes[listener] = configs[name]
	}
	return routes
}

func extProcStatusAcceptedParent(ref gatewayv1.ParentReference, generation int64) gatewayv1.RouteParentStatus {
	return gatewayv1.RouteParentStatus{
		ParentRef: ref, ControllerName: defaultControllerName,
		Conditions: []metav1.Condition{{
			Type: string(gatewayv1.RouteConditionAccepted), Status: metav1.ConditionTrue,
			Reason: string(gatewayv1.RouteReasonAccepted), Message: "Accepted route",
			ObservedGeneration: generation, LastTransitionTime: metav1.Unix(1, 0),
		}},
	}
}

func extProcStatusParentRef(name string, kind gatewayv1.Kind, section gatewayv1.SectionName, port gatewayv1.PortNumber) gatewayv1.ParentReference {
	return gatewayv1.ParentReference{
		Group: ptr.To[gatewayv1.Group](gatewayv1.GroupName), Kind: &kind, Name: gatewayv1.ObjectName(name), SectionName: &section, Port: &port,
	}
}

func extProcStatusTestObjects() (*gatewayv1.Gateway, *gatewayv1.GatewayClass, *corev1.Service) {
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "default"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "cilium",
			Listeners:        []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
		},
	}
	class := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: string(gw.Spec.GatewayClassName)},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: defaultControllerName},
	}
	backend := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: gw.Namespace},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.11", Ports: []corev1.ServicePort{{Port: 8080}}},
	}
	return gw, class, backend
}

func extProcStatusHTTPRoute(parents ...gatewayv1.ParentReference) *gatewayv1.HTTPRoute {
	return &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "http", Namespace: "default", UID: "http-uid", Generation: 1},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: parents},
			Rules: []gatewayv1.HTTPRouteRule{{
				Matches: extProcStatusExactPath("/invalid"),
				Filters: []gatewayv1.HTTPRouteFilter{
					{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: extProcStatusFilterRef("alpha")},
					{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: extProcStatusFilterRef("beta")},
				},
				BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: extProcStatusBackendRef()}},
			}},
		},
	}
}

func extProcStatusGRPCRoute(parent gatewayv1.ParentReference) *gatewayv1.GRPCRoute {
	return &gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "grpc", Namespace: "default", UID: "grpc-uid", Generation: 1},
		Spec: gatewayv1.GRPCRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{parent}},
			Rules: []gatewayv1.GRPCRouteRule{{
				Matches: []gatewayv1.GRPCRouteMatch{{Method: &gatewayv1.GRPCMethodMatch{Service: ptr.To("test.Echo"), Method: ptr.To("Invalid")}}},
				Filters: []gatewayv1.GRPCRouteFilter{
					{Type: gatewayv1.GRPCRouteFilterExtensionRef, ExtensionRef: extProcStatusFilterRef("alpha")},
					{Type: gatewayv1.GRPCRouteFilterExtensionRef, ExtensionRef: extProcStatusFilterRef("beta")},
				},
				BackendRefs: []gatewayv1.GRPCBackendRef{{BackendRef: extProcStatusBackendRef()}},
			}},
		},
	}
}

func extProcStatusExactPath(path string) []gatewayv1.HTTPRouteMatch {
	return []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: ptr.To(gatewayv1.PathMatchExact), Value: &path}}}
}

func extProcStatusFilterRef(name gatewayv1.ObjectName) *gatewayv1.LocalObjectReference {
	return &gatewayv1.LocalObjectReference{Group: v2alpha1.CustomResourceDefinitionGroup, Kind: v2alpha1.CEEPFKindDefinition, Name: name}
}

func extProcStatusBackendRef() gatewayv1.BackendRef {
	return gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: ptr.To[gatewayv1.PortNumber](8080)}}
}

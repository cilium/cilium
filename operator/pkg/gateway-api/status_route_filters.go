// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routechecks"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routefilters"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"
)

func applyRouteFilterStatus(
	controllerName string, service *corev1.Service,
	input routechecks.Input, route metav1.Object, parents []gatewayv1.RouteParentStatus,
	results routefilters.ExtensionFilterResults,
) {
	routeKey := helpers.NewRouteKey(gatewayv1.Kind(input.GetGVK().Kind), route.GetNamespace(), route.GetName())
	rules := results.ForRoute(routeKey)
	var rejection *routefilters.RejectedReference
	var messages []routefilters.ListenerMessage
	for _, rule := range slices.Sorted(maps.Keys(rules)) {
		for _, result := range rules[rule] {
			if result.Rejection != nil && rejection == nil {
				rejection = result.Rejection
			}
			for _, message := range result.ListenerMessages {
				if message.Message != "" {
					messages = append(messages, message)
				}
			}
		}
	}
	if rejection == nil && len(messages) == 0 {
		return
	}

	resolved := string(gatewayv1.RouteConditionResolvedRefs)
	for index := range parents {
		parent := &parents[index]
		if string(parent.ControllerName) != controllerName ||
			!apimeta.IsStatusConditionTrue(parent.Conditions, string(gatewayv1.RouteConditionAccepted)) {
			continue
		}
		if service == nil {
			if !helpers.IsGateway(parent.ParentRef) && !helpers.IsListenerSet(parent.ParentRef) {
				continue
			}
		} else if !helpers.IsGammaServiceEqual(parent.ParentRef, service, route.GetNamespace()) {
			continue
		}
		if rejection != nil && apimeta.IsStatusConditionTrue(parent.Conditions, resolved) {
			input.SetParentCondition(parent.ParentRef, metav1.Condition{
				Type: resolved, Status: metav1.ConditionFalse,
				Reason: string(rejection.Reason), Message: rejection.Message,
			})
		}
		for _, effect := range messages {
			if effect.Protocol == "" || matchesRouteFilterListener(input, route, parent.ParentRef, effect.Protocol) {
				accepted := apimeta.FindStatusCondition(parent.Conditions, string(gatewayv1.RouteConditionAccepted))
				accepted.Message = effect.Message
				break
			}
		}
	}
}

func matchesRouteFilterListener(
	input routechecks.Input, route metav1.Object, parent gatewayv1.ParentReference, protocol gatewayv1.ProtocolType,
) bool {
	owner, err := input.GetListenerOwner(parent)
	if err != nil {
		return false
	}
	source := model.FullyQualifiedResource{Kind: "Gateway", Name: string(parent.Name), Namespace: owner.GetNamespace()}
	if helpers.IsListenerSet(parent) {
		source.Kind = "ListenerSet"
	}

	listeners := owner.GetListeners()
	hostnamesByPort := make(map[gatewayv1.PortNumber][]string)
	for _, listener := range listeners {
		if listener.Protocol == protocol && listener.Hostname != nil {
			hostnamesByPort[listener.Port] = append(hostnamesByPort[listener.Port], string(*listener.Hostname))
		}
	}

	var namespaceLabels helpers.NamespaceLabelIndex
	if slices.ContainsFunc(listeners, func(listener gatewayv1.Listener) bool {
		return listener.Protocol == protocol &&
			listener.AllowedRoutes != nil && listener.AllowedRoutes.Namespaces != nil &&
			listener.AllowedRoutes.Namespaces.From != nil &&
			*listener.AllowedRoutes.Namespaces.From == gatewayv1.NamespacesFromSelector
	}) {
		var namespace corev1.Namespace
		key := client.ObjectKey{Name: route.GetNamespace()}
		if err := input.GetClient().Get(input.GetContext(), key, &namespace); err == nil {
			namespaceLabels = helpers.NewNamespaceLabelIndex([]corev1.Namespace{namespace})
		}
	}

	for _, listener := range listeners {
		if listener.Protocol != protocol {
			continue
		}
		candidate := ingestion.ListenerWithContext{Listener: listener, Source: source, NamespaceLabels: namespaceLabels}
		if candidate.SelectsRouteParent(route, parent, input.GetHostnames(), hostnamesByPort[listener.Port]) {
			return true
		}
	}
	return false
}

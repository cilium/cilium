// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/model/ingestion"
)

const extProcRuleErrorPrefix = "Matches for invalid ext_proc rules return HTTP 500: "

func extProcRuleErrors[Rule any](rules []Rule, check func(Rule) string) []string {
	var invalidRules []string
	for i, rule := range rules {
		if reason := check(rule); reason != "" {
			invalidRules = append(invalidRules, fmt.Sprintf("rule %d: %s", i, reason))
		}
	}
	return invalidRules
}

// setExtProcRuleStatus returns the otherwise accepted parents of a route with
// static ext_proc errors. A non-nil empty slice means none can receive a 500.
// Only consider parents checked in this pass, not cached acceptance from status.
func (m *RouteStatusManager) setExtProcRuleStatus(parents []gatewayv1.RouteParentStatus, checkedParents []gatewayv1.ParentReference, generation int64, ruleCount int, invalidRules []string) []gatewayv1.ParentReference {
	const partialType = string(gatewayv1.RouteConditionPartiallyInvalid)
	const incompatible = string(gatewayv1.RouteReasonIncompatibleFilters)

	var errorParents []gatewayv1.ParentReference
	var message string
	if len(invalidRules) > 0 {
		errorParents = []gatewayv1.ParentReference{}
		message = extProcRuleErrorPrefix + strings.Join(invalidRules, "; ")
	}
	for i := range parents {
		parent := &parents[i]
		if string(parent.ControllerName) != m.controllerName || !slices.ContainsFunc(checkedParents, func(ref gatewayv1.ParentReference) bool {
			return reflect.DeepEqual(ref, parent.ParentRef)
		}) {
			continue
		}

		accepted := meta.FindStatusCondition(parent.Conditions, string(gatewayv1.RouteConditionAccepted))
		eligible := accepted != nil && accepted.Status == metav1.ConditionTrue && accepted.ObservedGeneration == generation
		allInvalid := len(invalidRules) == ruleCount
		if eligible && errorParents != nil {
			errorParents = append(errorParents, parent.ParentRef)
			condition := *accepted
			condition.Message = message
			if allInvalid {
				condition.Status = metav1.ConditionFalse
				condition.Reason = incompatible
				condition.LastTransitionTime = metav1.Time{}
			}
			meta.SetStatusCondition(&parent.Conditions, condition)
		}

		partial := meta.FindStatusCondition(parent.Conditions, partialType)
		owned := isExtProcPartialCondition(partial)
		if eligible && errorParents != nil && !allInvalid {
			// A parent has only one condition of this type. Keep another
			// feature's condition; Accepted still carries the ext_proc error.
			if partial == nil || owned {
				meta.SetStatusCondition(&parent.Conditions, metav1.Condition{
					Type:               partialType,
					Status:             metav1.ConditionTrue,
					Reason:             incompatible,
					Message:            message,
					ObservedGeneration: generation,
				})
			}
		} else if owned {
			meta.RemoveStatusCondition(&parent.Conditions, partialType)
		}
	}
	return errorParents
}

func isExtProcPartialCondition(condition *metav1.Condition) bool {
	if condition == nil {
		return false
	}
	const incompatible = string(gatewayv1.RouteReasonIncompatibleFilters)
	return condition.Reason == incompatible && strings.HasPrefix(condition.Message, extProcRuleErrorPrefix)
}

// Bind each ref to a listener of the same source, section and port. Ingestion
// evaluates the listener policy and hostname, but checks source and port in
// separate steps; refs from a different source must not satisfy the port check.
func (m *ListenerStatusManager) extProcIngestionParentRefs(gw *gatewayv1.Gateway, listeners []ingestion.ListenerWithContext, namespace string, parents []gatewayv1.ParentReference) []gatewayv1.ParentReference {
	var refs []gatewayv1.ParentReference
	for _, listener := range listeners {
		if !m.parentRefMatched(gw, &listener.Listener, &listener.Source, namespace, parents) {
			continue
		}
		refs = append(refs, gatewayv1.ParentReference{
			Group:       new(gatewayv1.Group(listener.Source.Group)),
			Kind:        new(gatewayv1.Kind(listener.Source.Kind)),
			Namespace:   new(gatewayv1.Namespace(listener.Source.Namespace)),
			Name:        gatewayv1.ObjectName(listener.Source.Name),
			SectionName: new(listener.Name),
			Port:        new(listener.Port),
		})
	}
	return refs
}

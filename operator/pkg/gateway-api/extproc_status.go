// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/model"
)

// Route status for rejected ext_proc filter declarations.
//
// operator/pkg/model/extproc_order.go resolves one ext_proc filter order per CEC
// and reports the rules it could not satisfy. This file maps those onto Route
// conditions. Because the order is per aggregate, a rule rejected for one parent
// may be valid for another, so every condition here is scoped to the parent whose
// CEC produced the conflict.

const (
	routeReasonOrderingConflict  = gatewayv1.RouteConditionReason("OrderingConflict")
	routeOrderingConflictMessage = "Declared ExtensionRef filter order conflicts with a higher-precedence Route rule"
)

// extProcOrderingTarget identifies one Route rule rejected for one parent
// aggregate. A CEC carries a single aggregate ext_proc filter order, so
// rejection is always scoped to the listener that produced the conflict and
// never leaks to the same Route's other parents.
type extProcOrderingTarget struct {
	route     model.FullyQualifiedResource
	parent    model.FullyQualifiedResource
	listener  string
	port      uint32
	ruleIndex int
	reason    string
	message   string
}

// extProcOrderingTargets reports Route rules whose declared ExtensionRef order
// cannot be satisfied by the aggregate order the parent's CEC must use.
func extProcOrderingTargets(m *model.Model) []extProcOrderingTarget {
	if m == nil {
		return nil
	}
	analysis := model.AnalyzeExtProcOrder(m)
	if len(analysis.ConflictedRules) == 0 {
		return nil
	}
	conflictRules := make(map[model.HTTPRouteRule]struct{}, len(analysis.ConflictedRules))
	for _, rule := range analysis.ConflictedRules {
		conflictRules[rule] = struct{}{}
	}

	seen := map[extProcOrderingTarget]struct{}{}
	var targets []extProcOrderingTarget
	for _, listener := range m.HTTP {
		if len(listener.Sources) == 0 {
			continue
		}
		parent := listener.Sources[0]
		for _, route := range listener.Routes {
			for _, filter := range route.ExtensionRefFilters {
				rule := filter.SourceRouteRule
				if rule == nil {
					continue
				}
				if _, ok := conflictRules[model.HTTPRouteRule{Source: rule.Source, RuleIndex: rule.RuleIndex}]; !ok {
					continue
				}
				target := extProcOrderingTarget{
					route: rule.Source, parent: parent, listener: listener.Name, port: listener.Port,
					ruleIndex: rule.RuleIndex, reason: string(routeReasonOrderingConflict),
					message: routeOrderingConflictMessage,
				}
				if _, ok := seen[target]; ok {
					continue
				}
				seen[target] = struct{}{}
				targets = append(targets, target)
			}
		}
	}
	return targets
}

// extProcInvalidityTargets reports Route rules that ingestion already rejected
// for a static reason, such as a repeated ext_proc reference or an unsupported
// external-callout declaration order.
func extProcInvalidityTargets(m *model.Model) []extProcOrderingTarget {
	if m == nil {
		return nil
	}
	seen := map[extProcOrderingTarget]struct{}{}
	var targets []extProcOrderingTarget
	for _, listener := range m.HTTP {
		if len(listener.Sources) == 0 {
			continue
		}
		for _, route := range listener.Routes {
			if route.ExtProcInvalidReason == "" || route.SourceRoute == nil || route.SourceRule == nil {
				continue
			}
			target := extProcOrderingTarget{
				route: *route.SourceRoute, parent: listener.Sources[0], listener: listener.Name,
				port: listener.Port, ruleIndex: route.SourceRule.RuleIndex,
				reason: route.ExtProcInvalidReason, message: route.ExtProcInvalidMessage,
			}
			if _, ok := seen[target]; ok {
				continue
			}
			seen[target] = struct{}{}
			targets = append(targets, target)
		}
	}
	return targets
}

func extProcFilterSource(filter model.ExtensionRefFilter) (model.FullyQualifiedResource, bool) {
	if filter.SourceRouteRule == nil {
		return model.FullyQualifiedResource{}, false
	}
	return filter.SourceRouteRule.Source, true
}

// extProcInvalidityKey is the aggregate domain a rejection applies to: one Route
// as seen through one listener of one parent.
type extProcInvalidityKey struct {
	route    model.FullyQualifiedResource
	parent   model.FullyQualifiedResource
	listener string
	port     uint32
}

func groupExtProcInvalidityTargets(targets []extProcOrderingTarget) map[extProcInvalidityKey][]extProcOrderingTarget {
	grouped := make(map[extProcInvalidityKey][]extProcOrderingTarget)
	for _, target := range targets {
		key := extProcInvalidityKey{route: target.route, parent: target.parent, listener: target.listener, port: target.port}
		grouped[key] = append(grouped[key], target)
	}
	return grouped
}

// modelRouteSource identifies the Kubernetes Route a model route came from.
// Provenance is recorded in whichever field survived ingestion, so all three
// are consulted before giving up.
func modelRouteSource(route model.HTTPRoute) (model.FullyQualifiedResource, bool) {
	if route.SourceRoute != nil {
		return *route.SourceRoute, true
	}
	if route.SourceRule != nil {
		return route.SourceRule.Source, true
	}
	for _, filter := range route.ExtensionRefFilters {
		if source, ok := extProcFilterSource(filter); ok {
			return source, true
		}
	}
	return model.FullyQualifiedResource{}, false
}

// extProcInvalidityState collapses every rejection recorded for one aggregate
// into a single reason and message. OrderingConflict wins over
// IncompatibleFilters so a mixed cause is reported by its aggregate-level
// reason rather than a static one.
//
// It also decides whether the Route is only partially invalid. If the aggregate
// still serves at least one rule from this Route, the Route stays accepted and
// the dropped rules are reported through PartiallyInvalid; only when every rule
// is invalid is the whole attachment rejected.
func extProcInvalidityState(m *model.Model, key extProcInvalidityKey, targets []extProcOrderingTarget) (reason, message string, partial bool, ok bool) {
	invalidRules := map[int]extProcOrderingTarget{}
	for _, target := range targets {
		if target.reason == string(routeReasonOrderingConflict) {
			reason = string(routeReasonOrderingConflict)
		} else if reason == "" {
			reason = string(gatewayv1.RouteReasonIncompatibleFilters)
		}
		if target.message == "" {
			target.message = fmt.Sprintf("rule %d is invalid", target.ruleIndex)
		}
		if previous, exists := invalidRules[target.ruleIndex]; !exists || target.message < previous.message {
			invalidRules[target.ruleIndex] = target
		}
	}
	if len(invalidRules) == 0 {
		return "", "", false, false
	}

	hasValidSibling := false
	for _, listener := range m.HTTP {
		if listener.Name != key.listener || listener.Port != key.port || len(listener.Sources) == 0 || listener.Sources[0] != key.parent {
			continue
		}
		for _, route := range listener.Routes {
			source, sourceOK := modelRouteSource(route)
			if !sourceOK || source != key.route {
				continue
			}
			if slices.ContainsFunc(targets, func(target extProcOrderingTarget) bool {
				return modelRouteMatchesOrderingTarget(route, target)
			}) {
				continue
			}
			if route.ExtProcInvalidReason != "" || route.DirectResponse != nil {
				continue
			}
			hasValidSibling = true
		}
	}

	ruleIndexes := make([]int, 0, len(invalidRules))
	for ruleIndex := range invalidRules {
		ruleIndexes = append(ruleIndexes, ruleIndex)
	}
	sort.Ints(ruleIndexes)
	var dropped, rejected []string
	for _, ruleIndex := range ruleIndexes {
		target := invalidRules[ruleIndex]
		detail := fmt.Sprintf("rule %d: %s", ruleIndex, target.message)
		if dropExtProcRule(hasValidSibling, target.reason) {
			dropped = append(dropped, detail)
		} else {
			rejected = append(rejected, detail)
		}
	}
	if len(dropped) > 0 {
		message = "Dropped Rule: " + helpers.ExtProcConditionMessagePrefix + strings.Join(dropped, "; ")
		if len(rejected) > 0 {
			message += "; HTTP 500: " + strings.Join(rejected, "; ")
		}
	} else if hasValidSibling {
		message = helpers.ExtProcConditionMessagePrefix + "HTTP 500: " + strings.Join(rejected, "; ")
	} else {
		message = "Rejected Rule: " + helpers.ExtProcConditionMessagePrefix + strings.Join(rejected, "; ")
	}
	return reason, message, hasValidSibling, true
}

func mergeExtProcInvalidityConditions(conditions []metav1.Condition, generation int64, reason, message string, partial bool) []metav1.Condition {
	if !canOverlayExtProcInvalidity(conditions) {
		return conditions
	}
	acceptedStatus := metav1.ConditionFalse
	acceptedReason := reason
	if partial {
		acceptedStatus = metav1.ConditionTrue
		acceptedReason = string(gatewayv1.RouteReasonAccepted)
	}
	accepted := metav1.Condition{
		Type: string(gatewayv1.RouteConditionAccepted), Status: acceptedStatus,
		Reason: acceptedReason, Message: message, ObservedGeneration: generation,
		LastTransitionTime: metav1.NewTime(time.Now()),
	}
	conditions = helpers.MergeConditions(conditions, accepted)
	conditions = removeRouteCondition(conditions, gatewayv1.RouteConditionPartiallyInvalid)
	if dropExtProcRule(partial, reason) {
		conditions = append(conditions, metav1.Condition{
			Type: string(gatewayv1.RouteConditionPartiallyInvalid), Status: metav1.ConditionTrue,
			Reason: reason, Message: message, ObservedGeneration: generation,
			LastTransitionTime: metav1.NewTime(time.Now()),
		})
	}
	return conditions
}

// canOverlayExtProcInvalidity allows this controller to reject an accepted
// parent, or to refresh a rejection it set itself, without overwriting a
// rejection that another check produced for an unrelated reason.
func canOverlayExtProcInvalidity(conditions []metav1.Condition) bool {
	for _, condition := range conditions {
		if condition.Type != string(gatewayv1.RouteConditionAccepted) {
			continue
		}
		return condition.Status == metav1.ConditionTrue || helpers.IsExtProcInvalidCondition(condition)
	}
	return false
}

func removeRouteCondition(conditions []metav1.Condition, conditionType gatewayv1.RouteConditionType) []metav1.Condition {
	return slices.DeleteFunc(conditions, func(condition metav1.Condition) bool {
		return condition.Type == string(conditionType)
	})
}

// clearExtProcPartiallyInvalidConditions drops this controller's stale
// PartiallyInvalid conditions before status is recomputed, so a Route that
// became fully valid or fully invalid does not keep advertising dropped rules.
// Conditions owned by another controller or another feature are left alone.
func clearExtProcPartiallyInvalidConditions(parents []gatewayv1.RouteParentStatus, controllerName string, ownsParent func(gatewayv1.ParentReference) bool) {
	for index := range parents {
		if string(parents[index].ControllerName) != controllerName || !ownsParent(parents[index].ParentRef) {
			continue
		}
		parents[index].Conditions = slices.DeleteFunc(parents[index].Conditions, func(condition metav1.Condition) bool {
			return condition.Type == string(gatewayv1.RouteConditionPartiallyInvalid) && helpers.IsExtProcInvalidCondition(condition)
		})
	}
}

func (r *gatewayReconciler) ownsExtProcTargetParent(status *gatewayv1.RouteParentStatus, routeNamespace string, target extProcOrderingTarget) bool {
	if string(status.ControllerName) != r.controllerName {
		return false
	}
	parent := status.ParentRef
	if target.parent.Kind == "Gateway" {
		if !helpers.IsGateway(parent) {
			return false
		}
	} else if target.parent.Kind == "ListenerSet" {
		if !helpers.IsListenerSet(parent) {
			return false
		}
	} else {
		return false
	}
	if helpers.NamespaceDerefOr(parent.Namespace, routeNamespace) != target.parent.Namespace || string(parent.Name) != target.parent.Name {
		return false
	}
	if parent.SectionName != nil && string(*parent.SectionName) != target.listener {
		return false
	}
	return parent.Port == nil || uint32(*parent.Port) == target.port
}

// modelRouteMatchesOrderingTarget matches the model routes produced by the
// rejected source rule. Matching is rule-precise so a Route's valid sibling
// rules keep serving traffic while only the offending rule fails closed.
func modelRouteMatchesOrderingTarget(route model.HTTPRoute, target extProcOrderingTarget) bool {
	if route.SourceRule != nil && route.SourceRule.Source == target.route && route.SourceRule.RuleIndex == target.ruleIndex {
		return true
	}

	for _, filter := range route.ExtensionRefFilters {
		if filter.SourceRouteRule == nil || filter.SourceRouteRule.Source != target.route {
			continue
		}
		if filter.SourceRouteRule.RuleIndex == target.ruleIndex {
			return true
		}
	}

	return false
}

func dropExtProcRule(hasValidSibling bool, reason string) bool {
	return hasValidSibling && reason == string(routeReasonOrderingConflict)
}

// A partially invalid attachment drops its resolved ordering conflicts so a
// lower-precedence match can serve. Other rejections retain their error response.
func applyExtProcRuleRejections(m *model.Model, targets []extProcOrderingTarget, partial bool) {
	for _, target := range targets {
		for listenerIndex := range m.HTTP {
			listener := &m.HTTP[listenerIndex]
			if listener.Name != target.listener || listener.Port != target.port || len(listener.Sources) == 0 || listener.Sources[0] != target.parent {
				continue
			}

			if dropExtProcRule(partial, target.reason) {
				listener.Routes = slices.DeleteFunc(listener.Routes, func(route model.HTTPRoute) bool {
					return modelRouteMatchesOrderingTarget(route, target)
				})
				continue
			}

			for routeIndex := range listener.Routes {
				route := &listener.Routes[routeIndex]
				if !modelRouteMatchesOrderingTarget(*route, target) {
					continue
				}

				route.DirectResponse = &model.DirectResponse{StatusCode: 500}
				route.Backends = nil
				route.ExternalAuth = nil
				route.ExtensionRefFilters = nil
			}
		}
	}
}

// Apply ext_proc rejections to the model and computed parent status before
// either is published.
func (r *gatewayReconciler) overlayExtProcOrderingConflictsInMemory(m *model.Model, httpRoutes []gatewayv1.HTTPRoute, grpcRoutes []gatewayv1.GRPCRoute) {
	targets := append(extProcOrderingTargets(m), extProcInvalidityTargets(m)...)
	for key, group := range groupExtProcInvalidityTargets(targets) {
		reason, message, partial, ok := extProcInvalidityState(m, key, group)
		if !ok {
			continue
		}
		applyExtProcRuleRejections(m, group, partial)
		updateParents := func(route metav1.Object, parents []gatewayv1.RouteParentStatus) {
			if route.GetNamespace() != key.route.Namespace || route.GetName() != key.route.Name {
				return
			}
			if uid := string(route.GetUID()); uid != "" && key.route.UID != "" && uid != key.route.UID {
				return
			}
			for i := range parents {
				parent := &parents[i]
				if r.ownsExtProcTargetParent(parent, route.GetNamespace(), group[0]) {
					parent.Conditions = mergeExtProcInvalidityConditions(parent.Conditions, route.GetGeneration(), reason, message, partial)
				}
			}
		}
		switch key.route.Kind {
		case "HTTPRoute":
			for i := range httpRoutes {
				updateParents(&httpRoutes[i], httpRoutes[i].Status.Parents)
			}
		case "GRPCRoute":
			for i := range grpcRoutes {
				updateParents(&grpcRoutes[i], grpcRoutes[i].Status.Parents)
			}
		}
	}
}

func (m *RouteStatusManager) persistExtProcRouteStatuses(ctx context.Context, log *slog.Logger, originalHTTPRoutes, desiredHTTPRoutes []gatewayv1.HTTPRoute, originalGRPCRoutes, desiredGRPCRoutes []gatewayv1.GRPCRoute) error {
	for index := range desiredHTTPRoutes {
		if !helpers.HTTPRouteUsesExtProc(&desiredHTTPRoutes[index]) {
			continue
		}
		if err := m.updateHTTPRouteStatus(ctx, log, &originalHTTPRoutes[index], &desiredHTTPRoutes[index]); err != nil {
			return err
		}
	}
	for index := range desiredGRPCRoutes {
		if !helpers.GRPCRouteUsesExtProc(&desiredGRPCRoutes[index]) {
			continue
		}
		if err := m.updateGRPCRouteStatus(ctx, log, &originalGRPCRoutes[index], &desiredGRPCRoutes[index]); err != nil {
			return err
		}
	}
	return nil
}

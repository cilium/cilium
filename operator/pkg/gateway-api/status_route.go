// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"slices"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routechecks"
	v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

func pruneRouteParentStatuses(parents []gatewayv1.RouteParentStatus, currentParentRefs []gatewayv1.ParentReference, controllerName string) []gatewayv1.RouteParentStatus {
	filtered := parents[:0]

	for _, parentStatus := range parents {
		if string(parentStatus.ControllerName) != controllerName || slices.ContainsFunc(currentParentRefs, func(ref gatewayv1.ParentReference) bool {
			return reflect.DeepEqual(ref, parentStatus.ParentRef)
		}) {
			filtered = append(filtered, parentStatus)
		}
	}

	return filtered
}

type RouteStatusManager struct {
	client           client.Client
	logger           *slog.Logger
	controllerName   string
	resourceConfig   helpers.ResourceConfig
	backendValidator routechecks.BackendValidator
}

type RouteStatusInputs struct {
	// Gateway and its ListenerSets scope HTTPRoute and GRPCRoute status updates.
	Gateway      *gatewayv1.Gateway
	ListenerSets []gatewayv1.ListenerSet

	HTTPRoutes          []gatewayv1.HTTPRoute
	TLSRoutes           []gatewayv1.TLSRoute
	GRPCRoutes          []gatewayv1.GRPCRoute
	TCPRoutes           []gatewayv1.TCPRoute
	UDPRoutes           []gatewayv1.UDPRoute
	ReferenceGrants     []gatewayv1.ReferenceGrant
	ExtensionRefFilters []v2alpha1.CiliumEnvoyExtProcFilter
}

func (i RouteStatusInputs) ownsParent(namespace string, parent gatewayv1.ParentReference) bool {
	if i.Gateway == nil {
		return helpers.IsGateway(parent) || helpers.IsListenerSet(parent)
	}
	parentNamespace := helpers.NamespaceDerefOr(parent.Namespace, namespace)
	if helpers.IsGateway(parent) {
		return parentNamespace == i.Gateway.Namespace && string(parent.Name) == i.Gateway.Name
	}
	if helpers.IsListenerSet(parent) {
		return slices.ContainsFunc(i.ListenerSets, func(listenerSet gatewayv1.ListenerSet) bool {
			return parentNamespace == listenerSet.Namespace && string(parent.Name) == listenerSet.Name
		})
	}
	return false
}

func (i RouteStatusInputs) scopedParentRefs(namespace string, refs []gatewayv1.ParentReference) []gatewayv1.ParentReference {
	if i.Gateway == nil {
		return refs
	}
	var scoped []gatewayv1.ParentReference
	for _, ref := range refs {
		if i.ownsParent(namespace, ref) {
			scoped = append(scoped, ref)
		}
	}
	return scoped
}

func NewRouteStatusManager(client client.Client, logger *slog.Logger, controllerName string, cfg helpers.ResourceConfig, backendValidator routechecks.BackendValidator) *RouteStatusManager {
	return &RouteStatusManager{
		client:           client,
		logger:           logger,
		controllerName:   controllerName,
		resourceConfig:   cfg,
		backendValidator: backendValidator,
	}
}

// RouteStatusResult contains ingestion-only copies of routes with static ext_proc
// errors, with ParentRefs restricted to parents otherwise accepted in this pass.
// A route with no such parents still has an entry, but must not be ingested.
type RouteStatusResult struct {
	httpErrorRoutes map[types.NamespacedName]gatewayv1.HTTPRoute
	grpcErrorRoutes map[types.NamespacedName]gatewayv1.GRPCRoute
}

func (m *RouteStatusManager) SetRouteStatuses(ctx context.Context, scopedLog *slog.Logger, inputs RouteStatusInputs) (RouteStatusResult, error) {
	var result RouteStatusResult
	var err error
	result.httpErrorRoutes, err = m.setHTTPRouteStatuses(ctx, scopedLog, inputs)
	if err != nil {
		return RouteStatusResult{}, err
	}
	if err := m.setTLSRouteStatuses(ctx, scopedLog, inputs.TLSRoutes, inputs.ReferenceGrants); err != nil {
		return RouteStatusResult{}, err
	}
	if m.resourceConfig.IncludeTCPRoutes {
		if err := m.setTCPRouteStatuses(ctx, scopedLog, inputs.TCPRoutes, inputs.ReferenceGrants); err != nil {
			return RouteStatusResult{}, err
		}
	}
	if m.resourceConfig.IncludeUDPRoutes {
		if err := m.setUDPRouteStatuses(ctx, scopedLog, inputs.UDPRoutes, inputs.ReferenceGrants); err != nil {
			return RouteStatusResult{}, err
		}
	}
	result.grpcErrorRoutes, err = m.setGRPCRouteStatuses(ctx, scopedLog, inputs)
	if err != nil {
		return RouteStatusResult{}, err
	}

	return result, nil
}

// runCommonRouteChecks runs all the checks that are common across all supported Route types.
//
// Uses the routechecks.Input interface to ensure that this still applies as new types are added.
func (m *RouteStatusManager) runCommonRouteChecks(ctx context.Context, input routechecks.Input, parentRefs []gatewayv1.ParentReference, objNamespace string) ([]gatewayv1.ParentReference, error) {
	if m.backendValidator != nil {
		wrapped := backendValidatorInput{Input: input, validator: m.backendValidator}
		if extRefs, ok := input.(routechecks.ExtensionRefInput); ok {
			input = backendValidatorExtensionRefInput{wrapped, extRefs}
		} else {
			input = wrapped
		}
	}
	var checked []gatewayv1.ParentReference
	for _, parent := range parentRefs {
		var listenerCheck, backendCheck string
		switch {
		case helpers.IsGateway(parent) && m.parentIsMatchingGateway(ctx, parent, objNamespace):
			listenerCheck, backendCheck = "Gateway", "Backend"
		case helpers.IsListenerSet(parent) && m.parentIsMatchingListenerSet(ctx, parent, objNamespace):
			listenerCheck, backendCheck = "Gateway for ListenerSet", "Backend for ListenerSet"
		default:
			continue
		}
		if !m.checkRouteSupported(input, parent) {
			continue
		}
		setInitialRouteConditions(input, parent)
		if err := runCheckFuncs(input, parent, gatewayCheckFuncs, listenerCheck); err != nil {
			return nil, err
		}
		if err := runCheckFuncs(input, parent, backendCheckFuncs, backendCheck); err != nil {
			return nil, err
		}
		checked = append(checked, parent)
	}

	return checked, nil
}

// checkRouteSupported returns false when route validation should stop for this input.
func (m *RouteStatusManager) checkRouteSupported(input routechecks.Input, parent gatewayv1.ParentReference) bool {
	switch k := input.GetGVK().Kind; gatewayv1.Kind(k) {
	case helpers.KindTCPRoute, helpers.KindUDPRoute:
		if !m.resourceConfig.TCPRouteUDPRouteSupport {
			input.SetParentCondition(parent, metav1.Condition{
				Type:    string(gatewayv1.RouteConditionAccepted),
				Status:  metav1.ConditionFalse,
				Reason:  string(gatewayv1.RouteReasonUnsupportedValue),
				Message: fmt.Sprintf("%s is not supported: %s", k, m.resourceConfig.TCPUDPUnsupportedReason),
			})
			input.SetParentCondition(parent, metav1.Condition{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Status:  metav1.ConditionUnknown,
				Reason:  string(gatewayv1.RouteReasonPending),
				Message: fmt.Sprintf("Backend references were not evaluated because this route type is not supported: %s", m.resourceConfig.TCPUDPUnsupportedReason),
			})
			return false
		}
	}

	return true
}

var gatewayCheckFuncs = []routechecks.CheckWithParentFunc{
	routechecks.CheckGatewayMatchingProtocol,
	routechecks.CheckGatewayRouteKindAllowed,
	routechecks.CheckGatewayMatchingPorts,
	routechecks.CheckGatewayMatchingHostnames,
	routechecks.CheckGatewayMatchingSection,
	routechecks.CheckGatewayAllowedForNamespace,
}

var backendCheckFuncs = []routechecks.CheckWithParentFunc{
	routechecks.CheckSessionPersistence,
	routechecks.CheckAgainstCrossNamespaceBackendReferences,
	routechecks.CheckBackend,
	routechecks.CheckHasServiceImportSupport,
	routechecks.CheckHasInferencePoolSupport,
	routechecks.CheckBackendIsExistingInferencePool,
	routechecks.CheckBackendIsExistingService,
	routechecks.CheckExtensionRefs,
}

func runCheckFuncs(
	input routechecks.Input,
	parent gatewayv1.ParentReference,
	fns []routechecks.CheckWithParentFunc,
	errPrefix string,
) error {
	for _, fn := range fns {
		continueCheck, err := fn(input, parent)
		if err != nil {
			return fmt.Errorf("failed to apply %s check: %w", errPrefix, err)
		}
		if !continueCheck {
			break
		}
	}
	return nil
}

func setInitialRouteConditions(input routechecks.Input, parent gatewayv1.ParentReference) {
	input.SetParentCondition(parent, metav1.Condition{
		Type:    string(gatewayv1.RouteConditionAccepted),
		Status:  metav1.ConditionTrue,
		Reason:  string(gatewayv1.RouteReasonAccepted),
		Message: fmt.Sprintf("Accepted %s", input.GetGVK().Kind),
	})
	input.SetParentCondition(parent, metav1.Condition{
		Type:    string(gatewayv1.RouteConditionResolvedRefs),
		Status:  metav1.ConditionTrue,
		Reason:  string(gatewayv1.RouteReasonResolvedRefs),
		Message: "Service reference is valid",
	})
}

func (m *RouteStatusManager) parentIsMatchingListenerSet(ctx context.Context, parent gatewayv1.ParentReference, objNamespace string) bool {
	ns := helpers.NamespaceDerefOr(parent.Namespace, objNamespace)
	ls := &gatewayv1.ListenerSet{}
	if err := m.client.Get(ctx, types.NamespacedName{
		Namespace: ns,
		Name:      string(parent.Name),
	}, ls); err != nil {
		return false
	}

	gwNN := helpers.ListenerSetParentGateway(ls)
	gw := &gatewayv1.Gateway{}
	if err := m.client.Get(ctx, *gwNN, gw); err != nil {
		return false
	}

	hasMatchingControllerFn := helpers.GatewayHasMatchingControllerFn(ctx, m.client, m.controllerName, m.logger)
	return hasMatchingControllerFn(gw)
}

func (m *RouteStatusManager) parentIsMatchingGateway(ctx context.Context, parent gatewayv1.ParentReference, namespace string) bool {
	hasMatchingControllerFn := helpers.GatewayHasMatchingControllerFn(ctx, m.client, m.controllerName, m.logger)
	if !helpers.IsGateway(parent) {
		return false
	}
	gw := &gatewayv1.Gateway{}
	if err := m.client.Get(ctx, types.NamespacedName{
		Namespace: helpers.NamespaceDerefOr(parent.Namespace, namespace),
		Name:      string(parent.Name),
	}, gw); err != nil {
		return false
	}
	return hasMatchingControllerFn(gw)
}

func (m *RouteStatusManager) setHTTPRouteStatuses(ctx context.Context, scopedLog *slog.Logger, inputs RouteStatusInputs) (map[types.NamespacedName]gatewayv1.HTTPRoute, error) {
	var errorRoutes map[types.NamespacedName]gatewayv1.HTTPRoute
	scopedLog.DebugContext(ctx, "Updating HTTPRoute statuses for Gateway", numRoutes, len(inputs.HTTPRoutes))
	for httpRouteIndex, original := range inputs.HTTPRoutes {
		hr := original.DeepCopy()
		hr.Status.Parents = pruneRouteParentStatuses(hr.Status.Parents, hr.Spec.ParentRefs, m.controllerName)

		i := &routechecks.HTTPRouteInput{
			Ctx:                        ctx,
			Logger:                     scopedLog.With(logfields.HTTPRoute, hr),
			ResourceConfig:             m.resourceConfig,
			Client:                     m.client,
			Grants:                     inputs.ReferenceGrants,
			ExtensionRefFilters:        inputs.ExtensionRefFilters,
			ExtensionRefFiltersEnabled: m.resourceConfig.IncludeExtProcFilters,
			HTTPRoute:                  hr,
			ControllerName:             m.controllerName,
		}

		checkedParents, err := m.runCommonRouteChecks(ctx, i, inputs.scopedParentRefs(hr.Namespace, hr.Spec.ParentRefs), hr.Namespace)
		if err != nil {
			return nil, fmt.Errorf("failure during HTTPRoute checks: %w", err)
		}

		for _, validate := range []func() (metav1.Condition, bool){
			i.ValidateHeaderModifier,
			i.ValidateMatchRegexps,
		} {
			if cond, invalid := validate(); invalid {
				for _, parent := range checkedParents {
					i.SetParentCondition(parent, cond)
				}
			}
		}

		errorParents := m.setExtProcRuleStatus(hr.Status.Parents, checkedParents, hr.Generation, len(hr.Spec.Rules),
			extProcRuleErrors(hr.Spec.Rules, helpers.HTTPRouteRuleExtProcError))

		if err := m.updateHTTPRouteStatus(ctx, scopedLog, &original, hr); err != nil {
			return nil, fmt.Errorf("failed to update HTTPRoute status: %w", err)
		}
		// Carry forward status only: the API response may replace type metadata.
		inputs.HTTPRoutes[httpRouteIndex].Status = hr.Status
		if errorParents != nil {
			if errorRoutes == nil {
				errorRoutes = make(map[types.NamespacedName]gatewayv1.HTTPRoute)
			}
			original.Spec.ParentRefs = errorParents
			errorRoutes[client.ObjectKeyFromObject(&original)] = original
		}
	}

	return errorRoutes, nil
}

func (m *RouteStatusManager) setTLSRouteStatuses(ctx context.Context, scopedLog *slog.Logger, tlsRoutes []gatewayv1.TLSRoute, grants []gatewayv1.ReferenceGrant) error {
	scopedLog.Debug("Updating TLSRoute statuses for Gateway", numRoutes, len(tlsRoutes))
	for tlsRouteIndex, original := range tlsRoutes {
		tlsr := original.DeepCopy()
		tlsr.Status.Parents = pruneRouteParentStatuses(tlsr.Status.Parents, tlsr.Spec.ParentRefs, m.controllerName)

		i := &routechecks.TLSRouteInput{
			Ctx:            ctx,
			Logger:         scopedLog.With(logfields.TLSRoute, tlsr),
			Client:         m.client,
			Grants:         grants,
			TLSRoute:       tlsr,
			ControllerName: m.controllerName,
			ResourceConfig: m.resourceConfig,
		}

		if _, err := m.runCommonRouteChecks(ctx, i, tlsr.Spec.ParentRefs, tlsr.Namespace); err != nil {
			return fmt.Errorf("failure during TLSRoute checks: %w", err)
		}

		if err := m.updateTLSRouteStatus(ctx, scopedLog, &original, tlsr); err != nil {
			return fmt.Errorf("failed to update TLSRoute status: %w", err)
		}

		tlsRoutes[tlsRouteIndex].Status = tlsr.Status
	}

	return nil
}

func (m *RouteStatusManager) setGRPCRouteStatuses(ctx context.Context, scopedLog *slog.Logger, inputs RouteStatusInputs) (map[types.NamespacedName]gatewayv1.GRPCRoute, error) {
	var errorRoutes map[types.NamespacedName]gatewayv1.GRPCRoute
	scopedLog.Debug("Updating GRPCRoute statuses for Gateway", numRoutes, len(inputs.GRPCRoutes))
	for grpcRouteIndex, original := range inputs.GRPCRoutes {
		grpcr := original.DeepCopy()
		grpcr.Status.Parents = pruneRouteParentStatuses(grpcr.Status.Parents, grpcr.Spec.ParentRefs, m.controllerName)

		i := &routechecks.GRPCRouteInput{
			Ctx:                        ctx,
			Logger:                     scopedLog.With(logfields.GRPCRoute, grpcr),
			ResourceConfig:             m.resourceConfig,
			Client:                     m.client,
			Grants:                     inputs.ReferenceGrants,
			ExtensionRefFilters:        inputs.ExtensionRefFilters,
			ExtensionRefFiltersEnabled: m.resourceConfig.IncludeExtProcFilters,
			GRPCRoute:                  grpcr,
			ControllerName:             m.controllerName,
		}

		checkedParents, err := m.runCommonRouteChecks(ctx, i, inputs.scopedParentRefs(grpcr.Namespace, grpcr.Spec.ParentRefs), grpcr.Namespace)
		if err != nil {
			return nil, fmt.Errorf("failure during GRPCRoute checks: %w", err)
		}

		for _, validate := range []func() (metav1.Condition, bool){
			i.ValidateHeaderModifier,
			i.ValidateMatchRegexps,
		} {
			if cond, invalid := validate(); invalid {
				for _, parent := range checkedParents {
					i.SetParentCondition(parent, cond)
				}
			}
		}

		errorParents := m.setExtProcRuleStatus(grpcr.Status.Parents, checkedParents, grpcr.Generation, len(grpcr.Spec.Rules),
			extProcRuleErrors(grpcr.Spec.Rules, helpers.GRPCRouteRuleExtProcError))

		if err := m.updateGRPCRouteStatus(ctx, scopedLog, &original, grpcr); err != nil {
			return nil, fmt.Errorf("failed to update GRPCRoute status: %w", err)
		}
		// Carry forward status only: the API response may replace type metadata.
		inputs.GRPCRoutes[grpcRouteIndex].Status = grpcr.Status
		if errorParents != nil {
			if errorRoutes == nil {
				errorRoutes = make(map[types.NamespacedName]gatewayv1.GRPCRoute)
			}
			original.Spec.ParentRefs = errorParents
			errorRoutes[client.ObjectKeyFromObject(&original)] = original
		}
	}

	return errorRoutes, nil
}

func (m *RouteStatusManager) setTCPRouteStatuses(ctx context.Context, scopedLog *slog.Logger, tcpRoutes []gatewayv1.TCPRoute, grants []gatewayv1.ReferenceGrant) error {
	scopedLog.Debug("Updating TCPRoute statuses for Gateway", numRoutes, len(tcpRoutes))
	for tcpRouteIndex, original := range tcpRoutes {
		tcpr := original.DeepCopy()
		tcpr.Status.Parents = pruneRouteParentStatuses(tcpr.Status.Parents, tcpr.Spec.ParentRefs, m.controllerName)

		i := &routechecks.TCPRouteInput{
			Ctx:            ctx,
			Logger:         scopedLog.With(logfields.TCPRoute, tcpr),
			Client:         m.client,
			Grants:         grants,
			TCPRoute:       tcpr,
			ControllerName: m.controllerName,
			ResourceConfig: m.resourceConfig,
		}

		if _, err := m.runCommonRouteChecks(ctx, i, tcpr.Spec.ParentRefs, tcpr.Namespace); err != nil {
			return fmt.Errorf("failure during TCPRoute checks: %w", err)
		}

		if err := m.updateTCPRouteStatus(ctx, scopedLog, &original, tcpr); err != nil {
			return fmt.Errorf("failed to update TCPRoute status: %w", err)
		}

		tcpRoutes[tcpRouteIndex].Status = tcpr.Status
	}

	return nil
}

func (m *RouteStatusManager) setUDPRouteStatuses(ctx context.Context, scopedLog *slog.Logger, udpRoutes []gatewayv1.UDPRoute, grants []gatewayv1.ReferenceGrant) error {
	scopedLog.Debug("Updating UDPRoute statuses for Gateway", numRoutes, len(udpRoutes))
	for udpRouteIndex, original := range udpRoutes {
		udpr := original.DeepCopy()
		udpr.Status.Parents = pruneRouteParentStatuses(udpr.Status.Parents, udpr.Spec.ParentRefs, m.controllerName)

		i := &routechecks.UDPRouteInput{
			Ctx:            ctx,
			Logger:         scopedLog.With(logfields.UDPRoute, udpr),
			Client:         m.client,
			Grants:         grants,
			UDPRoute:       udpr,
			ControllerName: m.controllerName,
			ResourceConfig: m.resourceConfig,
		}

		if _, err := m.runCommonRouteChecks(ctx, i, udpr.Spec.ParentRefs, udpr.Namespace); err != nil {
			return fmt.Errorf("failure during UDPRoute checks: %w", err)
		}

		if err := m.updateUDPRouteStatus(ctx, scopedLog, &original, udpr); err != nil {
			return fmt.Errorf("failed to update UDPRoute status: %w", err)
		}

		udpRoutes[udpRouteIndex].Status = udpr.Status
	}

	return nil
}

func (m *RouteStatusManager) updateHTTPRouteStatus(ctx context.Context, scopedLog *slog.Logger, original *gatewayv1.HTTPRoute, new *gatewayv1.HTTPRoute) error {
	oldStatus := original.Status.DeepCopy()
	newStatus := new.Status.DeepCopy()

	if cmp.Equal(oldStatus, newStatus, cmpopts.IgnoreFields(metav1.Condition{}, lastTransitionTime)) {
		return nil
	}
	scopedLog.DebugContext(ctx, "Updating HTTPRoute status", httpRoute, types.NamespacedName{Name: original.Name, Namespace: original.Namespace})
	return m.client.Status().Update(ctx, new)
}

func (m *RouteStatusManager) updateTLSRouteStatus(ctx context.Context, scopedLog *slog.Logger, original *gatewayv1.TLSRoute, new *gatewayv1.TLSRoute) error {
	oldStatus := original.Status.DeepCopy()
	newStatus := new.Status.DeepCopy()

	if cmp.Equal(oldStatus, newStatus, cmpopts.IgnoreFields(metav1.Condition{}, lastTransitionTime)) {
		return nil
	}
	scopedLog.Debug("Updating TLSRoute status", tlsRoute, types.NamespacedName{Name: original.Name, Namespace: original.Namespace})
	return m.client.Status().Update(ctx, new)
}

func (m *RouteStatusManager) updateTCPRouteStatus(ctx context.Context, scopedLog *slog.Logger, original *gatewayv1.TCPRoute, new *gatewayv1.TCPRoute) error {
	oldStatus := original.Status.DeepCopy()
	newStatus := new.Status.DeepCopy()

	if cmp.Equal(oldStatus, newStatus, cmpopts.IgnoreFields(metav1.Condition{}, lastTransitionTime)) {
		return nil
	}
	scopedLog.Debug("Updating TCPRoute status", tcpRoute, types.NamespacedName{Name: original.Name, Namespace: original.Namespace})
	return m.client.Status().Update(ctx, new)
}

func (m *RouteStatusManager) updateUDPRouteStatus(ctx context.Context, scopedLog *slog.Logger, original *gatewayv1.UDPRoute, new *gatewayv1.UDPRoute) error {
	oldStatus := original.Status.DeepCopy()
	newStatus := new.Status.DeepCopy()

	if cmp.Equal(oldStatus, newStatus, cmpopts.IgnoreFields(metav1.Condition{}, lastTransitionTime)) {
		return nil
	}
	scopedLog.Debug("Updating UDPRoute status", udpRoute, types.NamespacedName{Name: original.Name, Namespace: original.Namespace})
	return m.client.Status().Update(ctx, new)
}

func (m *RouteStatusManager) updateGRPCRouteStatus(ctx context.Context, scopedLog *slog.Logger, original *gatewayv1.GRPCRoute, new *gatewayv1.GRPCRoute) error {
	oldStatus := original.Status.DeepCopy()
	newStatus := new.Status.DeepCopy()

	if cmp.Equal(oldStatus, newStatus, cmpopts.IgnoreFields(metav1.Condition{}, lastTransitionTime)) {
		return nil
	}
	scopedLog.Debug("Updating GRPCRoute status", grpcRoute, types.NamespacedName{Name: original.Name, Namespace: original.Namespace})
	return m.client.Status().Update(ctx, new)
}

// Keep the base Input interface unchanged for controllers without extensions.
type backendValidatorInput struct {
	routechecks.Input
	validator routechecks.BackendValidator
}

func (i backendValidatorInput) BackendValidator() routechecks.BackendValidator { return i.validator }

type backendValidatorExtensionRefInput struct {
	backendValidatorInput
	routechecks.ExtensionRefInput
}

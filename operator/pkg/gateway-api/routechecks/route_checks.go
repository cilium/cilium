// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package routechecks

import (
	"fmt"
	"net/http"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gateway_inf_ext "sigs.k8s.io/gateway-api-inference-extension/api/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1alpha2 "sigs.k8s.io/gateway-api/apis/v1alpha2"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

type sessionPersistenceRule interface {
	GetSessionPersistence() *gatewayv1.SessionPersistence
}

func CheckAgainstCrossNamespaceBackendReferences(input Input, parentRef gatewayv1.ParentReference) (bool, error) {
	continueChecks := true

	for _, rule := range input.GetRules() {
		for _, be := range rule.GetBackendRefs() {
			ns := helpers.NamespaceDerefOr(be.Namespace, input.GetNamespace())

			if ns != input.GetNamespace() && !helpers.IsBackendReferenceAllowed(input.GetNamespace(), be, input.GetGVK(), input.GetGrants()) {
				// no reference grants, update the status for all the parents
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonRefNotPermitted),
					Message: "Cross namespace references are not allowed",
				})

				continueChecks = false
			}
		}
	}
	return continueChecks, nil
}

func CheckBackend(input Input, parentRef gatewayv1.ParentReference) (bool, error) {
	continueChecks := true

	for _, rule := range input.GetRules() {
		for _, be := range rule.GetBackendRefs() {
			if !helpers.IsService(be.BackendObjectReference) && !helpers.IsServiceImport(be.BackendObjectReference) && !helpers.IsInferencePool(be.BackendObjectReference) && backendValidator(input, be.BackendObjectReference) == nil {
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonInvalidKind),
					Message: "Unsupported backend kind " + string(*be.Kind),
				})

				continueChecks = false
				continue
			}
			if be.BackendObjectReference.Port == nil && !helpers.IsInferencePool(be.BackendObjectReference) && backendValidator(input, be.BackendObjectReference) == nil {
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1alpha2.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonInvalidKind),
					Message: "Must have port for backend object reference",
				})

				continueChecks = false
				continue
			}
		}
	}

	return continueChecks, nil
}

func CheckExtensionRefs(input Input, parentRef gatewayv1.ParentReference) (bool, error) {
	extRefInput, ok := input.(ExtensionRefInput)
	if !ok {
		return true, nil
	}

	continueChecks := true
	for _, rule := range input.GetRules() {
		ruleWithExtensionRefs, ok := rule.(extensionRefRule)
		if !ok {
			continue
		}

		for _, ref := range ruleWithExtensionRefs.GetExtensionRefs() {
			if !extRefInput.GetExtensionRefFiltersEnabled() {
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonInvalidKind),
					Message: "ExtensionRef filters are disabled",
				})
				continueChecks = false
				continue
			}

			if !helpers.IsExtProcExtensionRef(&ref) {
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonInvalidKind),
					Message: fmt.Sprintf("Unsupported ExtensionRef group/kind %s/%s", ref.Group, ref.Kind),
				})
				continueChecks = false
				continue
			}

			filter := helpers.FindExtProcFilter(extRefInput.GetExtensionRefFilters(), input.GetNamespace(), string(ref.Name))
			if filter == nil {
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonBackendNotFound),
					Message: fmt.Sprintf("Referenced CiliumEnvoyExtProcFilter %s/%s does not exist", input.GetNamespace(), ref.Name),
				})
				continueChecks = false
				continue
			}

			resolved, err := checkExtProcBackendService(input, parentRef, filter)
			if err != nil {
				return false, err
			}
			if !resolved {
				continueChecks = false
			}
		}
	}

	return continueChecks, nil
}

func checkExtProcBackendService(input Input, parentRef gatewayv1.ParentReference, filter *v2alpha1.CiliumEnvoyExtProcFilter) (bool, error) {
	backendNamespace := helpers.NamespaceDerefOr(
		helpers.ExtProcBackendRefNamespace(filter.Spec.BackendRef),
		filter.Namespace,
	)
	if !helpers.IsReferenceAllowed(
		filter.Namespace,
		filter.Spec.BackendRef.Name,
		helpers.ExtProcBackendRefNamespace(filter.Spec.BackendRef),
		v2alpha1.SchemeGroupVersion.WithKind(v2alpha1.CEEPFKindDefinition),
		corev1.SchemeGroupVersion.WithKind("Service"),
		input.GetGrants(),
	) {
		input.SetParentCondition(parentRef, metav1.Condition{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Status:  metav1.ConditionFalse,
			Reason:  string(gatewayv1.RouteReasonRefNotPermitted),
			Message: "CiliumEnvoyExtProcFilter backendRef is not permitted",
		})
		return false, nil
	}

	service := &corev1.Service{}
	if err := input.GetClient().Get(input.GetContext(), client.ObjectKey{Namespace: backendNamespace, Name: filter.Spec.BackendRef.Name}, service); err != nil {
		if !k8serrors.IsNotFound(err) {
			input.Log().Error("Failed to get ext_proc backend Service", logfields.Error, err)
			return false, err
		}
		input.SetParentCondition(parentRef, metav1.Condition{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Status:  metav1.ConditionFalse,
			Reason:  string(gatewayv1.RouteReasonBackendNotFound),
			Message: fmt.Sprintf("CiliumEnvoyExtProcFilter backend Service %s/%s does not exist", backendNamespace, filter.Spec.BackendRef.Name),
		})
		return false, nil
	}

	if service.Spec.Type == corev1.ServiceTypeExternalName {
		input.SetParentCondition(parentRef, metav1.Condition{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Status:  metav1.ConditionFalse,
			Reason:  string(gatewayv1.RouteReasonInvalidKind),
			Message: fmt.Sprintf("CiliumEnvoyExtProcFilter backend Service %s/%s is of unsupported type ExternalName", service.Namespace, service.Name),
		})
		return false, nil
	}

	port := filter.Spec.BackendRef.Port
	if helpers.MatchServicePort(service.Spec.Ports, uint16(port), corev1.ProtocolTCP) == nil {
		input.SetParentCondition(parentRef, metav1.Condition{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Status:  metav1.ConditionFalse,
			Reason:  string(gatewayv1.RouteReasonBackendNotFound),
			Message: fmt.Sprintf("TCP Service port %d could not be resolved for backend %s/%s", port, service.Namespace, service.Name),
		})
		return false, nil
	}

	return true, nil
}

func CheckHasServiceImportSupport(input Input, parentRef gatewayv1.ParentReference) (bool, error) {
	for _, rule := range input.GetRules() {
		for _, be := range rule.GetBackendRefs() {
			if !helpers.IsServiceImport(be.BackendObjectReference) {
				continue
			}

			if !helpers.HasServiceImportSupport(input.GetClient().Scheme()) {
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:   string(gatewayv1.RouteConditionResolvedRefs),
					Status: metav1.ConditionFalse,
					Reason: string(gatewayv1.RouteReasonBackendNotFound),
					Message: "Attempt to reference a ServiceImport backend while " +
						"the corresponding CRD is not installed, " +
						"please restart the cilium-operator if the CRD is already installed",
				})
				return false, nil
			}
			return true, nil
		}
	}

	return true, nil
}

func CheckHasInferencePoolSupport(input Input, parentRef gatewayv1.ParentReference) (bool, error) {
	for _, rule := range input.GetRules() {
		for _, be := range rule.GetBackendRefs() {
			if !helpers.IsInferencePool(be.BackendObjectReference) {
				continue
			}

			if !helpers.HasInferencePoolSupport(input.GetClient().Scheme()) {
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:   string(gatewayv1.RouteConditionResolvedRefs),
					Status: metav1.ConditionFalse,
					Reason: string(gatewayv1.RouteReasonBackendNotFound),
					Message: "Attempt to reference an InferencePool backend while " +
						"the corresponding CRD is not installed, " +
						"please restart the cilium-operator if the CRD is already installed",
				})
				return false, nil
			}
			return true, nil
		}
	}

	return true, nil
}

func CheckBackendIsExistingInferencePool(input Input, parentRef gatewayv1.ParentReference) (bool, error) {
	for _, rule := range input.GetRules() {
		for _, be := range rule.GetBackendRefs() {
			if !helpers.IsInferencePool(be.BackendObjectReference) {
				continue
			}
			ns := helpers.NamespaceDerefOr(be.Namespace, input.GetNamespace())
			infPool := &gateway_inf_ext.InferencePool{}
			if err := input.GetClient().Get(input.GetContext(),
				client.ObjectKey{Name: string(be.Name), Namespace: ns}, infPool); err != nil {
				if !k8serrors.IsNotFound(err) {
					input.Log().Error("Failed to get InferencePool", logfields.Error, err)
					return false, err
				}
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonBackendNotFound),
					Message: err.Error(),
				})
			}
		}
	}
	return true, nil
}

func CheckBackendIsExistingService(input Input, parentRef gatewayv1.ParentReference) (bool, error) {
	for _, rule := range input.GetRules() {
		for _, be := range rule.GetBackendRefs() {
			if helpers.IsInferencePool(be.BackendObjectReference) {
				continue
			}
			ns := helpers.NamespaceDerefOr(be.Namespace, input.GetNamespace())
			if validator := backendValidator(input, be.BackendObjectReference); validator != nil {
				failure, err := validator.Validate(input.GetContext(), ns, be.BackendObjectReference)
				if err != nil {
					if !k8serrors.IsNotFound(err) {
						return false, err
					}
					failure = &BackendValidationFailure{Reason: gatewayv1.RouteReasonBackendNotFound, Message: err.Error()}
				}
				if failure != nil {
					input.SetParentCondition(parentRef, metav1.Condition{
						Type:   string(gatewayv1.RouteConditionResolvedRefs),
						Status: metav1.ConditionFalse, Reason: string(failure.Reason), Message: failure.Message,
					})
				}
				continue
			}
			svcName, found := helpers.GetBackendServiceName(ns, be.BackendObjectReference, input.GetResourceConfig())
			if !found {
				// Service Import does not exist, update the status for all the parents
				// The `Accepted` condition on a route only describes whether
				// the route attached successfully to its parent, so no error
				// is returned here, so that the next validation can be run.
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonBackendNotFound),
					Message: fmt.Sprintf("unsupported backend kind %s", *be.Kind),
				})
				continue
			}
			svc := &corev1.Service{}
			if err := input.GetClient().Get(input.GetContext(), client.ObjectKey{Name: svcName, Namespace: ns}, svc); err != nil {
				if !k8serrors.IsNotFound(err) {
					input.Log().Error("Failed to get Service", logfields.Error, err)
					return false, err
				}
				// Service does not exist, update the status for all the parents
				// The `Accepted` condition on a route only describes whether
				// the route attached successfully to its parent, so no error
				// is returned here, so that the next validation can be run.
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonBackendNotFound),
					Message: err.Error(),
				})
				continue
			}

			if err := checkBackendServicePort(svc, be); err != nil {
				input.SetParentCondition(parentRef, metav1.Condition{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Status:  metav1.ConditionFalse,
					Reason:  string(gatewayv1.RouteReasonBackendNotFound),
					Message: err.Error(),
				})
			}
		}
	}

	return true, nil
}

func checkBackendServicePort(svc *corev1.Service, be gatewayv1.BackendRef) error {
	if be.Port == nil {
		return nil
	}

	for _, p := range svc.Spec.Ports {
		if gatewayv1.PortNumber(p.Port) == *be.Port {
			return nil
		}
	}

	return fmt.Errorf("Service port %d could not be resolved for backend %s/%s", *be.Port, svc.Namespace, svc.Name)
}

func CheckSessionPersistence(input Input, parentRef gatewayv1.ParentReference) (bool, error) {
	continueChecks := true
	for _, rule := range input.GetRules() {
		sessionRule, ok := rule.(sessionPersistenceRule)
		if !ok {
			continue
		}

		sp := sessionRule.GetSessionPersistence()
		if sp == nil {
			continue
		}

		if helpers.IsGammaService(parentRef) {
			setUnsupportedValue(input, parentRef, "Cilium does not support session persistence for GAMMA routes")
			return false, nil
		}

		if sp.Type != nil && *sp.Type != gatewayv1.CookieBasedSessionPersistence {
			setUnsupportedValue(input, parentRef, "Cilium only supports cookie-based session persistence")
			continueChecks = false
			continue
		}

		if sp.Cookie != nil && sp.Cookie.Name != nil && *sp.Cookie.Name == "" {
			setUnsupportedValue(input, parentRef, "Session name cannot be explicitly empty")
			continueChecks = false
			continue
		}

		if sp.Cookie != nil && sp.Cookie.Name != nil && !isValidCookieName(string(*sp.Cookie.Name)) {
			setUnsupportedValue(input, parentRef, "Session name must be a valid HTTP cookie name")
			continueChecks = false
			continue
		}

		if sp.AbsoluteTimeout != nil {
			setUnsupportedValue(input, parentRef, "Unsupported session persistence field AbsoluteTimeout")
			continueChecks = false
			continue
		}

		if cc := sp.Cookie; cc != nil {
			if cc.LifetimeType != nil && *cc.LifetimeType != gatewayv1.SessionCookieLifetimeType {
				setUnsupportedValue(input, parentRef, "Cilium only supports session cookie persistence")
				continueChecks = false
			}
		}
	}

	return continueChecks, nil
}

func isValidCookieName(name string) bool {
	return (&http.Cookie{Name: name}).Valid() == nil
}

func setUnsupportedValue(input Input, parentRef gatewayv1.ParentReference, message string) {
	input.SetParentCondition(parentRef, metav1.Condition{
		Type:    string(gatewayv1.RouteConditionAccepted),
		Status:  metav1.ConditionFalse,
		Reason:  string(gatewayv1.RouteReasonUnsupportedValue),
		Message: message,
	})
}

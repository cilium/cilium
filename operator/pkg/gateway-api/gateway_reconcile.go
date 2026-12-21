// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	gateway_inf_ext "sigs.k8s.io/gateway-api-inference-extension/api/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	controllerruntime "github.com/cilium/cilium/operator/pkg/controller-runtime"
	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/predicates"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"
	gatewayApiTranslation "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/shortener"
)

const translationExtensionRequeueAfter = 5 * time.Second

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.12.2/pkg/reconcile
func (r *gatewayReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	scopedLog := r.logger.With(
		logfields.Resource, req.NamespacedName,
	)
	scopedLog.InfoContext(ctx, "Reconciling Gateway")

	// Step 1: Retrieve the Gateway
	original := &gatewayv1.Gateway{}
	if err := r.client.Get(ctx, req.NamespacedName, original); err != nil {
		if k8serrors.IsNotFound(err) {
			return controllerruntime.Success()
		}
		return controllerruntime.Fail(fmt.Errorf("failed to get Gateway: %w", err))
	}

	// Ignore deleting Gateway, this can happen when foregroundDeletion is enabled
	// The reconciliation loop will automatically kick off for related Gateway resources.
	if original.GetDeletionTimestamp() != nil {
		scopedLog.InfoContext(ctx, "Gateway is being deleted, doing nothing")
		return controllerruntime.Success()
	}

	gw := original.DeepCopy()

	// Step 2: Gather all required information for the ingestion model
	gwc := &gatewayv1.GatewayClass{}
	if err := r.client.Get(ctx, client.ObjectKey{Name: string(gw.Spec.GatewayClassName)}, gwc); err != nil {
		if k8serrors.IsNotFound(err) {
			scopedLog.InfoContext(ctx, "GatewayClass no longer exists, cleaning up previously managed resources",
				gatewayClass, gw.Spec.GatewayClassName)

			if err := r.cleanupOwnedResources(ctx, gw); err != nil {
				return controllerruntime.Fail(fmt.Errorf("failed to cleanup managed Gateway resources: %w", err))
			}

			return controllerruntime.Success()
		}
		return controllerruntime.Fail(fmt.Errorf("failed to get GatewayClass %q: %w", gw.Spec.GatewayClassName, err))
	}

	if string(gwc.Spec.ControllerName) != r.controllerName {
		scopedLog.InfoContext(ctx, "GatewayClass does not have matching controller name, cleaning up previously managed resources",
			gatewayClass, gw.Spec.GatewayClassName,
			logfields.Controller, gwc.Spec.ControllerName)
		if err := r.cleanupOwnedResources(ctx, gw); err != nil {
			return controllerruntime.Fail(fmt.Errorf("failed to cleanup managed Gateway resources: %w", err))
		}
		return controllerruntime.Success()
	}

	// At this point, the GatewayClass is managed by Cilium, so Gateway-level validations are safe to run.
	if !r.gatewayStatusManager.ValidateGateway(gw) {
		return r.updateStatusAndSuccess(ctx, original, gw)
	}

	if ref := gwc.Spec.ParametersRef; ref != nil {
		if !isParameterRefSupported(ref) {
			setGatewayAccepted(gw, false, "Invalid GatewayClass parameters: spec.parametersRef.kind must be CiliumGatewayClassConfig", gatewayv1.GatewayReasonInvalidParameters)
			setGatewayProgrammed(gw, metav1.ConditionUnknown, "Waiting for Accepted condition to be True", gatewayv1.GatewayReasonPending)
			return r.updateStatusAndSuccess(ctx, original, gw)
		}

		if !hasNamespacedName(ref) {
			setGatewayAccepted(gw, false, "Invalid GatewayClass parametersRef: both name and namespace are required", gatewayv1.GatewayReasonInvalidParameters)
			setGatewayProgrammed(gw, metav1.ConditionUnknown, "Waiting for Accepted condition to be True", gatewayv1.GatewayReasonPending)
			return r.updateStatusAndSuccess(ctx, original, gw)
		}
	}

	inputs, err := r.inputLoader.Load(ctx, scopedLog, gw, gwc)
	if err != nil {
		return controllerruntime.Fail(fmt.Errorf("failed to load translation inputs: %w", err))
	}

	if err := r.routeStatusManager.SetRouteStatuses(ctx, scopedLog, RouteStatusInputs{
		HTTPRoutes:      inputs.HTTPRoutes,
		TLSRoutes:       inputs.TLSRoutes,
		GRPCRoutes:      inputs.GRPCRoutes,
		TCPRoutes:       inputs.TCPRoutes,
		UDPRoutes:       inputs.UDPRoutes,
		ReferenceGrants: inputs.ReferenceGrants,
	}); err != nil {
		return controllerruntime.Fail(fmt.Errorf("failed to update route status: %w", err))
	}

	// Attached*Routes() relies on route status parents populated by the status
	// update helpers above, so it must only be used after route status has been
	// computed for this reconciliation.

	attachedTLSRoutes := inputs.AttachedTLSRoutes(gw)
	btlspStatusMap, err := r.backendTLSPolicyStatusManager.SetBackendTLSPolicyStatuses(
		ctx,
		scopedLog,
		req.NamespacedName,
		inputs.BackendTLSPolicies,
		inputs.AttachedHTTPRoutes(gw),
		inputs.AttachedGRPCRoutes(gw),
		inputs.AttachedTerminatingTLSRoutes(attachedTLSRoutes),
	)
	if err != nil {
		return controllerruntime.Fail(fmt.Errorf("failed to update BackendTLSPolicy status: %w", err))
	}

	// Inferencepool status
	if r.gatewayAPIInferenceExtensionEnabled {
		if err := r.inferencePoolStatusManager.SetInferencePoolStatuses(ctx, scopedLog, req.NamespacedName, inputs.InferencePools, inputs.AttachedHTTPRoutes(gw)); err != nil {
			return controllerruntime.Fail(fmt.Errorf("failed to update InferencePool status: %w", err))
		}
	}

	listenerStatusResult, err := r.listenerStatusManager.SetListenerStatuses(ctx, gw, ListenerStatusInputs{
		MergedListeners:        inputs.MergedListeners,
		NamespaceLabels:        inputs.NamespaceLabels,
		AttachedListenerSets:   inputs.AttachedListenerSets,
		DisallowedListenerSets: inputs.DisallowedListenerSets,
		HTTPRoutes:             inputs.HTTPRoutes,
		TLSRoutes:              inputs.TLSRoutes,
		GRPCRoutes:             inputs.GRPCRoutes,
		TCPRoutes:              inputs.TCPRoutes,
		UDPRoutes:              inputs.UDPRoutes,
		ReferenceGrants:        inputs.ReferenceGrants,
	})
	if err != nil {
		setGatewayAccepted(gw, false, "Unable to set listener status", gatewayv1.GatewayReasonNoResources)
		setGatewayProgrammed(gw, metav1.ConditionFalse, "Unable to set listener status", gatewayv1.GatewayReasonListenersNotValid)
		return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("failed to set listener status: %w", err), original, gw)
	}

	switch listenerStatusResult.GatewayStatus {
	case ListenersStatusNoneValid:
		setGatewayAccepted(gw, false, "No Accepted Listeners", gatewayv1.GatewayReasonListenersNotValid)
		setGatewayProgrammed(gw, metav1.ConditionFalse, "No Accepted Listeners", gatewayv1.GatewayReasonListenersNotValid)
		if err := r.ensureOwnedEnvoyConfigDeleted(ctx, gw); err != nil {
			return controllerruntime.Fail(fmt.Errorf("failed to cleanup managed Gateway Envoy config: %w", err))
		}
		return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("no Accepted Listeners for Gateway"), original, gw)
	case ListenersStatusValidWithUnsupportedProtocol:
		setGatewayAccepted(gw, true, "Gateway has unsupported listeners", gatewayv1.GatewayReasonListenersNotValid)
	case ListenersStatusSomeInvalid, ListenersStatusAllValid:
		setGatewayAccepted(gw, true, "Gateway successfully scheduled", gatewayv1.GatewayReasonAccepted)
	}

	// if there are inferencepools, create the shadow service for them
	if r.gatewayAPIInferenceExtensionEnabled && len(inputs.InferencePools) > 0 {
		referencedInferecePools := referencedInferencePools(inputs.AttachedHTTPRoutes(gw), inputs.InferencePools)
		for _, infPool := range referencedInferecePools {
			// get the shadow service for that inference pool
			infPoolSvc := helpers.DesiredShadowService(infPool)

			// check that there is no existing service of the same name
			existingSvc := &corev1.Service{}
			key := types.NamespacedName{Namespace: infPoolSvc.Namespace, Name: infPoolSvc.Name}
			switch err := r.client.Get(ctx, key, existingSvc); {
			case k8serrors.IsNotFound(err):
				// No existing Service; safe to create below.
			case err != nil:
				return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("failed to check for an existing shadow Service %s: %w", key, err), original, gw)
			case !isOwnedByInferencePool(existingSvc, infPool):
				return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("a Service %s already exists and is not owned by InferencePool %s/%s; refusing to overwrite it", key, infPool.Namespace, infPool.Name), original, gw)
			}

			if err := r.ensureService(ctx, infPoolSvc); err != nil {
				// update the inference pool status
				return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("failed to create the inference pool Service resource: %w", err), original, gw)
			}

		}
	}

	// Step 3: Ingest loaded and validated resources into internal model
	m := ingestion.GatewayAPI(scopedLog, ingestion.Input{
		GatewayClass:        *gwc,
		GatewayClassConfig:  inputs.GatewayClassConfig,
		Gateway:             *gw,
		HTTPRoutes:          inputs.AttachedHTTPRoutes(gw),
		TLSRoutes:           attachedTLSRoutes,
		GRPCRoutes:          inputs.AttachedGRPCRoutes(gw),
		TCPRoutes:           inputs.AttachedTCPRoutes(gw),
		UDPRoutes:           inputs.AttachedUDPRoutes(gw),
		Services:            inputs.Services,
		ServiceImports:      inputs.ServiceImports,
		ReferenceGrants:     inputs.ReferenceGrants,
		BackendTLSPolicyMap: btlspStatusMap,
		MergedListeners:     listenerStatusResult.MergedAndValidListeners,
		InferencePools:      inputs.InferencePools,
	})

	// Step 4: Translate the listeners into Cilium model
	cec, svc, eps, err := r.translator.Translate(m)
	if err != nil {
		setGatewayAccepted(gw, false, "Unable to translate resources", gatewayv1.GatewayReasonNoResources)
		setGatewayProgrammed(gw, metav1.ConditionFalse, "Unable to translate resources", gatewayv1.GatewayReasonListenersNotValid)
		return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("failed to translate resources: %w", err), original, gw)
	}

	deferReconcile, err := r.applyTranslationExtensions(ctx, gw, cec)
	if err != nil {
		setGatewayProgrammed(gw, metav1.ConditionFalse, "Unable to apply translation extensions", gatewayv1.GatewayReasonNoResources)
		return r.handleReconcileErrorWithStatus(ctx, err, original, gw)
	}
	if deferReconcile {
		scopedLog.InfoContext(ctx, "Gateway reconciliation deferred by translation extension")
		return ctrl.Result{RequeueAfter: translationExtensionRequeueAfter}, nil
	}

	if err = r.ensureService(ctx, svc); err != nil {
		setGatewayAccepted(gw, false, "Unable to create Service resource", gatewayv1.GatewayReasonNoResources)
		setGatewayProgrammed(gw, metav1.ConditionFalse, "Unable to create Service resource", gatewayv1.GatewayReasonNoResources)
		return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("failed to create Service resource: %w", err), original, gw)
	}

	eps = r.filterEndpointSlicesByBackendFamilies(ctx, eps)
	if err = r.reconcileEndpointSlices(ctx, gw, svc, eps); err != nil {
		setGatewayAccepted(gw, false, "Unable to reconcile EndpointSlices", gatewayv1.GatewayReasonNoResources)
		setGatewayProgrammed(gw, metav1.ConditionFalse, "Unable to reconcile EndpointSlices", gatewayv1.GatewayReasonNoResources)
		return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("failed to reconcile EndpointSlices: %w", err), original, gw)
	}

	if err = r.ensureEnvoyConfig(ctx, gw, cec); err != nil {
		setGatewayAccepted(gw, false, "Unable to ensure CEC resource", gatewayv1.GatewayReasonNoResources)
		setGatewayProgrammed(gw, metav1.ConditionFalse, "Unable to create CEC resource", gatewayv1.GatewayReasonNoResources)
		return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("failed to ensure CEC resource: %w", err), original, gw)
	}

	// Step 5: Update the status of the Gateway
	pendingL4Ports, err := r.pendingL4EndpointSlices(ctx, svc, eps)
	if err != nil {
		setGatewayProgrammed(gw, metav1.ConditionFalse, "Unable to check L4 EndpointSlice status", gatewayv1.GatewayReasonPending)
		return r.handleReconcileErrorWithStatus(ctx, err, original, gw)
	}
	if err = r.gatewayStatusManager.SetAddressStatus(ctx, gw, pendingL4Ports); err != nil {
		return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("failed to set address status: %w", err), original, gw)
	}

	if err = r.gatewayStatusManager.SetStaticAddressStatus(ctx, gw); err != nil {
		return r.handleReconcileErrorWithStatus(ctx, fmt.Errorf("failed to set static address status: %w", err), original, gw)
	}

	if err := r.updateStatus(ctx, original, gw); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to update Gateway status: %w", err)
	}

	if len(pendingL4Ports) > 0 {
		// Owned slice writes normally trigger reconciliation. Retry as well in
		// case the backend changes back to match without a frontend write.
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	scopedLog.InfoContext(ctx, "Successfully reconciled Gateway")
	return controllerruntime.Success()
}

func (r *gatewayReconciler) ensureService(ctx context.Context, desired *corev1.Service) error {
	svc := desired.DeepCopy()
	_, err := controllerutil.CreateOrPatch(ctx, r.client, svc, func() error {
		// Save and restore loadBalancerClass
		// e.g. if a mutating webhook writes this field
		lbClass := svc.Spec.LoadBalancerClass
		svc.Spec = desired.Spec
		svc.OwnerReferences = desired.OwnerReferences
		setMergedLabelsAndAnnotations(svc, desired)

		// Ignore the loadBalancerClass if it was set by a mutating webhook
		svc.Spec.LoadBalancerClass = lbClass
		return nil
	})
	return err
}

// ensureEndpointSlice creates or updates a managed frontend EndpointSlice.
// Endpoints and the numeric Ports[0].Port are owned by endpointSliceReconciler
// once it has populated Endpoints; this avoids a write-fight between the two.
func (r *gatewayReconciler) ensureEndpointSlice(ctx context.Context, desired *discoveryv1.EndpointSlice) error {
	eps := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      desired.Name,
			Namespace: desired.Namespace,
		},
	}
	_, err := controllerutil.CreateOrPatch(ctx, r.client, eps, func() error {
		if eps.ResourceVersion == "" {
			eps.AddressType = desired.AddressType
			eps.Endpoints = desired.Endpoints
			eps.Ports = desired.Ports
		} else {
			resolved := len(eps.Endpoints) > 0
			eps.Ports = mergeEndpointPorts(eps.Ports, desired.Ports, resolved)
		}
		eps.OwnerReferences = desired.OwnerReferences
		setMergedLabelsAndAnnotations(eps, desired)
		return nil
	})
	return err
}

// mergeEndpointPorts takes Name and Protocol from desired; the numeric Port
// is kept from existing when preservePort is true (owned by
// endpointSliceReconciler), otherwise taken from desired.
func mergeEndpointPorts(existing, desired []discoveryv1.EndpointPort, preservePort bool) []discoveryv1.EndpointPort {
	if len(existing) != len(desired) {
		return desired
	}
	out := make([]discoveryv1.EndpointPort, len(desired))
	for i := range desired {
		out[i] = desired[i]
		if preservePort && existing[i].Port != nil {
			out[i].Port = existing[i].Port
		}
	}
	return out
}

func (r *gatewayReconciler) ensureEnvoyConfig(ctx context.Context, gw *gatewayv1.Gateway, desired *ciliumv2.CiliumEnvoyConfig) error {
	if desired == nil {
		// No Envoy config is needed (e.g. the Gateway only has L4 TCP/UDP
		// Routes attached). Delete any CiliumEnvoyConfig left over from a
		// previous state where HTTP/TLS listeners were configured.
		return r.ensureOwnedEnvoyConfigDeleted(ctx, gw)
	}
	cec := desired.DeepCopy()
	_, err := controllerutil.CreateOrPatch(ctx, r.client, cec, func() error {
		cec.Spec = desired.Spec
		setMergedLabelsAndAnnotations(cec, desired)
		return nil
	})
	return err
}

// reconcileEndpointSlices applies the desired EndpointSlices and deletes
// stale ones owned by the Gateway. Endpoints are populated later by
// endpointSliceReconciler from the backend Service's own EndpointSlices.
func (r *gatewayReconciler) reconcileEndpointSlices(ctx context.Context, gw *gatewayv1.Gateway, svc *corev1.Service, desired []*discoveryv1.EndpointSlice) error {
	desiredByName := make(map[string]*discoveryv1.EndpointSlice, len(desired))
	for _, d := range desired {
		desiredByName[d.Name] = d
		if err := r.ensureEndpointSlice(ctx, d); err != nil {
			return err
		}
	}

	if svc == nil {
		return nil
	}

	existing := &discoveryv1.EndpointSliceList{}
	if err := r.client.List(
		ctx, existing,
		client.InNamespace(gw.Namespace),
		client.MatchingLabels{
			gatewayApiTranslation.EndpointSliceServiceNameLabel: svc.Name,
			gatewayApiTranslation.EndpointSliceManagedByLabel:   gatewayApiTranslation.EndpointSliceManagedByValue,
		},
	); err != nil {
		return fmt.Errorf("failed to list managed EndpointSlices: %w", err)
	}

	for i := range existing.Items {
		eps := existing.Items[i]
		if !metav1.IsControlledBy(&eps, gw) {
			continue
		}
		if _, ok := desiredByName[eps.Name]; ok {
			continue
		}
		if err := client.IgnoreNotFound(r.client.Delete(ctx, &eps)); err != nil {
			return fmt.Errorf("failed to delete stale EndpointSlice %s/%s: %w", eps.Namespace, eps.Name, err)
		}
	}

	return nil
}

type l4ListenerPort struct {
	protocol gatewayv1.ProtocolType
	port     gatewayv1.PortNumber
}

// pendingL4EndpointSlices returns the listener ports whose frontend slices
// have not caught up with their backend slices. The EndpointSlice controller
// remains responsible for writing the endpoints and resolved target ports.
func (r *gatewayReconciler) pendingL4EndpointSlices(ctx context.Context, svc *corev1.Service, desired []*discoveryv1.EndpointSlice) (map[l4ListenerPort]struct{}, error) {
	if svc == nil {
		return nil, nil
	}
	pending := make(map[l4ListenerPort]struct{})
	for _, slice := range desired {
		// The dummy slice for HTTP and TLS has no backend to mirror.
		if !predicates.IsManagedFrontendEndpointSlice(slice) {
			continue
		}
		protocol := portProtocol(slice.Ports)
		synced, err := r.l4EndpointSliceSynced(ctx, slice)
		if err != nil {
			return nil, err
		}
		if synced {
			continue
		}
		for _, svcPort := range svc.Spec.Ports {
			if svcPort.Protocol != protocol {
				continue
			}
			for _, port := range slice.Ports {
				if port.Name != nil && *port.Name == svcPort.Name {
					pending[l4ListenerPort{protocol: gatewayv1.ProtocolType(protocol), port: gatewayv1.PortNumber(svcPort.Port)}] = struct{}{}
				}
			}
		}
	}
	return pending, nil
}

func (r *gatewayReconciler) l4EndpointSliceSynced(ctx context.Context, desired *discoveryv1.EndpointSlice) (bool, error) {
	key := client.ObjectKeyFromObject(desired)
	var current discoveryv1.EndpointSlice
	if err := r.client.Get(ctx, key, &current); err != nil {
		return false, client.IgnoreNotFound(err)
	}

	backendRef := desired.Annotations[gatewayApiTranslation.BackendServiceAnnotation]
	ns, name, ok := strings.Cut(backendRef, "/")
	if !ok || ns == "" || name == "" {
		return false, fmt.Errorf("invalid backend reference %q on EndpointSlice %s", backendRef, key)
	}
	port, endpoints, err := resolveFrontendEndpoints(ctx, r.client, desired, types.NamespacedName{Namespace: ns, Name: name})
	if err != nil {
		return false, fmt.Errorf("resolve endpoints for EndpointSlice %s: %w", key, err)
	}
	if !equality.Semantic.DeepEqual(current.Endpoints, endpoints) {
		return false, nil
	}
	// An empty backend sends no traffic regardless of the stored target port.
	if len(endpoints) != 0 {
		for _, endpointPort := range current.Ports {
			if !equality.Semantic.DeepEqual(endpointPort.Port, port) {
				return false, nil
			}
		}
	}
	return true, nil
}

// filterEndpointSlicesByBackendFamilies drops slices whose AddressType is not
// in the referenced backend Service's IPFamilies, mirroring how
// kube-controller-manager only emits slices for supported families. Slices
// are kept when the backend Service is missing or its IPFamilies is unset so
// the next reconcile can correct them.
func (r *gatewayReconciler) filterEndpointSlicesByBackendFamilies(ctx context.Context, desired []*discoveryv1.EndpointSlice) []*discoveryv1.EndpointSlice {
	type backendKey struct{ ns, name string }
	cache := map[backendKey]map[corev1.IPFamily]struct{}{}

	out := make([]*discoveryv1.EndpointSlice, 0, len(desired))
	for _, s := range desired {
		ref := s.Annotations[gatewayApiTranslation.BackendServiceAnnotation]
		ns, name, ok := strings.Cut(ref, "/")
		if !ok || ns == "" || name == "" {
			out = append(out, s)
			continue
		}
		key := backendKey{ns, name}
		fams, cached := cache[key]
		if !cached {
			be := &corev1.Service{}
			if err := r.client.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, be); err != nil {
				cache[key] = nil
				out = append(out, s)
				continue
			}
			fams = make(map[corev1.IPFamily]struct{}, len(be.Spec.IPFamilies))
			for _, f := range be.Spec.IPFamilies {
				fams[f] = struct{}{}
			}
			cache[key] = fams
		}
		if len(fams) == 0 {
			out = append(out, s)
			continue
		}
		var want corev1.IPFamily
		switch s.AddressType {
		case discoveryv1.AddressTypeIPv4:
			want = corev1.IPv4Protocol
		case discoveryv1.AddressTypeIPv6:
			want = corev1.IPv6Protocol
		default:
			out = append(out, s)
			continue
		}
		if _, ok := fams[want]; ok {
			out = append(out, s)
		}
	}
	return out
}

func (r *gatewayReconciler) cleanupOwnedResources(ctx context.Context, gw *gatewayv1.Gateway) error {
	if err := r.ensureOwnedServiceDeleted(ctx, gw); err != nil {
		return err
	}
	if err := r.ensureOwnedEndpointSlicesDeleted(ctx, gw); err != nil {
		return err
	}
	if err := r.ensureOwnedEnvoyConfigDeleted(ctx, gw); err != nil {
		return err
	}
	return nil
}

func (r *gatewayReconciler) ensureOwnedServiceDeleted(ctx context.Context, gw *gatewayv1.Gateway) error {
	svc := &corev1.Service{}
	key := types.NamespacedName{
		Namespace: gw.Namespace,
		Name:      shortener.ShortenDNSLabelK8sName(gatewayApiTranslation.CiliumGatewayPrefix + gw.Name),
	}

	if err := r.client.Get(ctx, key, svc); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(svc, gw) {
		return nil
	}

	return client.IgnoreNotFound(r.client.Delete(ctx, svc))
}

func (r *gatewayReconciler) ensureOwnedEndpointSlicesDeleted(ctx context.Context, gw *gatewayv1.Gateway) error {
	eps := &discoveryv1.EndpointSliceList{}
	matchingLabels := client.MatchingLabels{
		gatewayApiTranslation.EndpointSliceServiceNameLabel: shortener.ShortenDNSLabelK8sName(
			gatewayApiTranslation.CiliumGatewayPrefix + gw.Name,
		),
	}

	if err := r.client.List(ctx, eps, client.InNamespace(gw.Namespace), matchingLabels); err != nil {
		return client.IgnoreNotFound(err)
	}

	for _, ep := range eps.Items {
		if !metav1.IsControlledBy(&ep, gw) {
			continue
		}
		if err := client.IgnoreNotFound(r.client.Delete(ctx, &ep)); err != nil {
			return err
		}
	}

	return nil
}

func (r *gatewayReconciler) ensureOwnedEnvoyConfigDeleted(ctx context.Context, gw *gatewayv1.Gateway) error {
	cec := &ciliumv2.CiliumEnvoyConfig{}
	key := types.NamespacedName{
		Namespace: gw.Namespace,
		Name:      shortener.ShortenDNSLabelK8sName(gatewayApiTranslation.CiliumGatewayPrefix + gw.Name),
	}

	if err := r.client.Get(ctx, key, cec); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(cec, gw) {
		return nil
	}

	return client.IgnoreNotFound(r.client.Delete(ctx, cec))
}

func (r *gatewayReconciler) updateStatus(ctx context.Context, original *gatewayv1.Gateway, new *gatewayv1.Gateway) error {
	oldStatus := original.Status.DeepCopy()
	newStatus := new.Status.DeepCopy()

	if cmp.Equal(oldStatus, newStatus, cmpopts.IgnoreFields(metav1.Condition{}, lastTransitionTime)) {
		return nil
	}
	return r.client.Status().Update(ctx, new)
}

func (r *gatewayReconciler) handleReconcileErrorWithStatus(ctx context.Context, reconcileErr error, original *gatewayv1.Gateway, modified *gatewayv1.Gateway) (ctrl.Result, error) {
	if err := r.updateStatus(ctx, original, modified); err != nil {
		return controllerruntime.Fail(fmt.Errorf("failed to update Gateway status while handling the reconcile error: %w: %w", reconcileErr, err))
	}

	return controllerruntime.Fail(reconcileErr)
}

// updateStatusAndSuccess persists status for terminal validation failures where
// progress requires a user or config change rather than a controller retry.
// Use this for rejected Gateway states that should be surfaced via status
// conditions and then wait for a resource update to trigger reconciliation.
func (r *gatewayReconciler) updateStatusAndSuccess(ctx context.Context, original *gatewayv1.Gateway, modified *gatewayv1.Gateway) (ctrl.Result, error) {
	if err := r.updateStatus(ctx, original, modified); err != nil {
		return controllerruntime.Fail(fmt.Errorf("failed to update Gateway status: %w", err))
	}

	return controllerruntime.Success()
}

// referencedInferencePools returns the []InferencePools that are referenced in the backendRef of
// at least one of the HTTPRoutes for the given gateway that is getting reconciled
func referencedInferencePools(httpRoutes []gatewayv1.HTTPRoute, infPools []gateway_inf_ext.InferencePool) []*gateway_inf_ext.InferencePool {
	poolsByKey := make(map[types.NamespacedName]*gateway_inf_ext.InferencePool, len(infPools))

	for _, pool := range infPools {
		poolsByKey[types.NamespacedName{Namespace: pool.Namespace, Name: pool.Name}] = &pool
	}

	seen := make(map[types.NamespacedName]struct{})
	var referencedInfPools []*gateway_inf_ext.InferencePool
	for _, hr := range httpRoutes {
		for _, rule := range hr.Spec.Rules {
			for _, br := range rule.BackendRefs {
				if !helpers.IsInferencePool(br.BackendObjectReference) {
					continue
				}
				key := types.NamespacedName{
					Namespace: helpers.NamespaceDerefOr(br.Namespace, hr.Namespace),
					Name:      string(br.Name),
				}
				if _, ok := seen[key]; ok {
					continue
				}
				if pool, ok := poolsByKey[key]; ok {
					seen[key] = struct{}{}
					referencedInfPools = append(referencedInfPools, pool)
				}
			}
		}
	}
	return referencedInfPools
}

// isOwnedByInferencePool reports whether svc carries the owner reference that
// helpers.DesiredShadowService stamps for the given InferencePool. The shadow
// Service name is derived from the pool name, so matching on kind+name identifies
// a Service we own versus a pre-existing, unrelated one.
func isOwnedByInferencePool(svc *corev1.Service, pool *gateway_inf_ext.InferencePool) bool {
	for _, ref := range svc.OwnerReferences {
		if ref.Kind == "InferencePool" && ref.Name == pool.Name {
			return true
		}
	}
	return false
}

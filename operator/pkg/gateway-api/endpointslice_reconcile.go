// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	controllerruntime "github.com/cilium/cilium/operator/pkg/controller-runtime"
	"github.com/cilium/cilium/operator/pkg/gateway-api/predicates"
	watchhandlers "github.com/cilium/cilium/operator/pkg/gateway-api/watch-handlers"
	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/shortener"
)

// endpointSliceReconciler keeps the Endpoints and resolved target port of
// operator-managed frontend EndpointSlices in sync with the referenced backend
// Service.
//
// Ownership split with the gatewayReconciler:
//   - gatewayReconciler owns slice identity (Ports name/protocol, labels,
//     annotations, OwnerReferences, stale-slice deletion) and seeds new slices
//     with empty Endpoints.
//   - endpointSliceReconciler owns the data-plane fields: Endpoints and the
//     resolved numeric value applied uniformly across every Ports[].Port entry.
//     When backend pods use several pod ports, it also creates and deletes one
//     extra slice per extra port. Those are controlled by their seed slice, not
//     the Gateway. gatewayReconciler deletes them together with their seed so
//     their backends leave the datapath without waiting for Kubernetes GC.
//
// Splitting writes between the two reconcilers prevents update loops.
type endpointSliceReconciler struct {
	client.Client
	logger *slog.Logger
}

func newEndpointSliceReconciler(mgr ctrl.Manager, logger *slog.Logger) *endpointSliceReconciler {
	return &endpointSliceReconciler{
		Client: mgr.GetClient(),
		logger: logger.With(logfields.Controller, endpointSlice),
	}
}

// SetupWithManager wires the reconciler into the controller-runtime manager.
func (r *endpointSliceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named(endpointSlice).
		For(&discoveryv1.EndpointSlice{},
			builder.WithPredicates(predicates.ManagedFrontendEndpointSlice())).
		Watches(&discoveryv1.EndpointSlice{},
			watchhandlers.EnqueueFrontendsForBackendEndpointSlice(r.Client, r.logger),
			builder.WithPredicates(predicates.NonManagedEndpointSlice())).
		Watches(&corev1.Service{},
			watchhandlers.EnqueueFrontendsForBackendService(r.Client, r.logger)).
		Owns(&discoveryv1.EndpointSlice{}).
		Complete(r)
}

func perPortSliceName(seedName string, port int32) string {
	return shortener.ShortenDNSLabelK8sName(fmt.Sprintf("%s-%d", seedName, port))
}

// Reconcile populates the endpoints and target port of a managed frontend
// EndpointSlice from the backend Service and its own EndpointSlices.
func (r *endpointSliceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	scopedLog := r.logger.With(logfields.Resource, req.NamespacedName)

	frontend := &discoveryv1.EndpointSlice{}
	if err := r.Client.Get(ctx, req.NamespacedName, frontend); err != nil {
		if k8serrors.IsNotFound(err) {
			return controllerruntime.Success()
		}
		return controllerruntime.Fail(err)
	}
	if !predicates.IsManagedFrontendEndpointSlice(frontend) {
		return controllerruntime.Success()
	}
	if predicates.IsPerPortFrontendEndpointSlice(frontend) {
		// A per-port slice; its seed slice's reconcile writes it.
		return controllerruntime.Success()
	}
	if frontend.DeletionTimestamp != nil {
		return controllerruntime.Success()
	}

	backendRef := frontend.Annotations[gwModel.BackendServiceAnnotation]
	if backendRef == "" {
		scopedLog.WarnContext(ctx, "Managed EndpointSlice missing backend-service annotation, skipping")
		return controllerruntime.Success()
	}
	backendNs, backendName, ok := strings.Cut(backendRef, "/")
	if !ok || backendNs == "" || backendName == "" {
		scopedLog.WarnContext(ctx, "Invalid backend-service annotation",
			logfields.Annotation, backendRef)
		return controllerruntime.Success()
	}

	servicePort, err := strconv.ParseUint(frontend.Annotations[gwModel.BackendPortAnnotation], 10, 16)
	if err != nil {
		return controllerruntime.Fail(fmt.Errorf("invalid backend-port annotation %q: %w",
			frontend.Annotations[gwModel.BackendPortAnnotation], err))
	}

	backendSvc := &corev1.Service{}
	if err := r.Client.Get(ctx, types.NamespacedName{Namespace: backendNs, Name: backendName}, backendSvc); err != nil {
		if k8serrors.IsNotFound(err) {
			scopedLog.DebugContext(ctx, "Backend Service not found, clearing endpoints",
				logfields.Backend, backendRef)
			return r.patchFrontend(ctx, frontend, nil)
		}
		return controllerruntime.Fail(fmt.Errorf("failed to get backend Service %s: %w", backendRef, err))
	}

	matchedPort := matchServicePort(backendSvc.Spec.Ports, uint16(servicePort), portProtocol(frontend.Ports))
	if matchedPort == nil {
		scopedLog.WarnContext(ctx, "Backend Service does not expose requested port; clearing endpoints",
			logfields.Backend, backendRef,
			logfields.Port, servicePort,
		)
		return r.patchFrontend(ctx, frontend, nil)
	}

	groups, err := r.resolveBackendEndpoints(ctx, backendNs, backendName, frontend.AddressType, *matchedPort)
	if err != nil {
		return controllerruntime.Fail(err)
	}
	return r.patchFrontend(ctx, frontend, groups)
}

// patchFrontend writes each pod port group to either frontend (the seed slice)
// or a per-port slice controlled by frontend, and deletes child slices of pod
// ports no longer in groups.
//
// Once a port is placed on a slice it stays there until its endpoints disappear:
//   - a port that already has a child slice stays in that child slice;
//   - if frontend already holds endpoints for a port still in groups, frontend
//     keeps that port;
//   - otherwise, the lowest unassigned port (if any) goes to frontend, and any
//     remaining ports get their own child slices.
//
// Keeping port-to-slice assignment sticky avoids duplicating or migrating an
// endpoint across two EndpointSlices of the same Service. Cilium's loadbalancer
// reflector diffs orphans per EndpointSlice independently, so updating or
// deleting the old slice in a later batch would drop a backend still present in
// the other slice. With no groups, frontend keeps its Ports and loses its
// Endpoints.
func (r *endpointSliceReconciler) patchFrontend(ctx context.Context, frontend *discoveryv1.EndpointSlice, groups map[int32][]discoveryv1.Endpoint) (ctrl.Result, error) {
	// Per-port slices copy the seed's labels, so the seed's service-name label
	// narrows the list to the slices of the same Gateway Service.
	selector := client.MatchingLabels{gwModel.EndpointSliceManagedByLabel: gwModel.EndpointSliceManagedByValue}
	if svcName := frontend.Labels[gwModel.EndpointSliceServiceNameLabel]; svcName != "" {
		selector[gwModel.EndpointSliceServiceNameLabel] = svcName
	}
	list := &discoveryv1.EndpointSliceList{}
	if err := r.Client.List(ctx, list, client.InNamespace(frontend.Namespace), selector); err != nil {
		return controllerruntime.Fail(fmt.Errorf("failed to list managed EndpointSlices: %w", err))
	}

	existingChildren := make(map[string]*discoveryv1.EndpointSlice)
	for i := range list.Items {
		s := &list.Items[i]
		if metav1.IsControlledBy(s, frontend) {
			existingChildren[s.Name] = s
		}
	}

	inChild := make(map[int32]bool)
	for p := range groups {
		if _, ok := existingChildren[perPortSliceName(frontend.Name, p)]; ok {
			inChild[p] = true
		}
	}

	var seedPort *int32
	if len(frontend.Endpoints) > 0 && len(frontend.Ports) > 0 && frontend.Ports[0].Port != nil {
		cur := *frontend.Ports[0].Port
		if _, ok := groups[cur]; ok && !inChild[cur] {
			seedPort = ptr.To(cur)
		}
	}

	var unassigned []int32
	for p := range groups {
		if !inChild[p] && (seedPort == nil || p != *seedPort) {
			unassigned = append(unassigned, p)
		}
	}
	slices.Sort(unassigned)
	if seedPort == nil && len(unassigned) > 0 {
		seedPort = ptr.To(unassigned[0])
		unassigned = unassigned[1:]
	}

	childPorts := make([]int32, 0, len(inChild)+len(unassigned))
	for p := range inChild {
		childPorts = append(childPorts, p)
	}
	childPorts = append(childPorts, unassigned...)
	slices.Sort(childPorts)

	written := make(map[string]struct{}, len(childPorts))
	for _, p := range childPorts {
		s := &discoveryv1.EndpointSlice{}
		s.Name = perPortSliceName(frontend.Name, p)
		s.Namespace = frontend.Namespace
		_, err := controllerutil.CreateOrPatch(ctx, r.Client, s, func() error {
			annotations := maps.Clone(frontend.Annotations)
			delete(annotations, gwModel.BackendServiceAnnotation)
			delete(annotations, gwModel.BackendPortAnnotation)
			if len(annotations) == 0 {
				annotations = nil
			}
			setMergedLabelsAndAnnotations(s, &discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      maps.Clone(frontend.Labels),
					Annotations: annotations,
				},
			})
			// No BlockOwnerDeletion: setting it needs extra RBAC on clusters
			// with OwnerReferencesPermissionEnforcement.
			s.OwnerReferences = []metav1.OwnerReference{{
				APIVersion: discoveryv1.SchemeGroupVersion.String(),
				Kind:       "EndpointSlice",
				Name:       frontend.Name,
				UID:        frontend.UID,
				Controller: ptr.To(true),
			}}
			s.AddressType = frontend.AddressType
			s.Ports = make([]discoveryv1.EndpointPort, len(frontend.Ports))
			for i := range frontend.Ports {
				frontend.Ports[i].DeepCopyInto(&s.Ports[i])
				s.Ports[i].Port = ptr.To(p)
			}
			s.Endpoints = groups[p]
			return nil
		})
		if k8serrors.IsAlreadyExists(err) {
			// The cache has not seen a child slice created by an earlier
			// reconcile yet. Its create event re-enqueues this seed through
			// Owns() once the cache catches up, so stop here rather than
			// assign ports from a stale view of the children.
			r.logger.DebugContext(ctx, "Per-port EndpointSlice not in cache yet, waiting for its event",
				logfields.Resource, client.ObjectKeyFromObject(s))
			return controllerruntime.Success()
		}
		if err != nil {
			return controllerruntime.Fail(fmt.Errorf("failed to patch EndpointSlice %s: %w", s.Name, err))
		}
		written[s.Name] = struct{}{}
	}

	var seedEndpoints []discoveryv1.Endpoint
	if seedPort != nil {
		seedEndpoints = groups[*seedPort]
	}

	updated := &discoveryv1.EndpointSlice{}
	updated.Name = frontend.Name
	updated.Namespace = frontend.Namespace

	_, err := controllerutil.CreateOrPatch(ctx, r.Client, updated, func() error {
		updated.Endpoints = seedEndpoints
		if seedPort != nil {
			// All EndpointPort entries in a managed frontend slice share the
			// same backend Service port (see desiredL4EndpointSlices), so they
			// all resolve to the same target pod port. Apply the resolved port
			// uniformly so per-listener name lookups in the LB reflector see
			// matching numeric ports.
			for i := range updated.Ports {
				updated.Ports[i].Port = seedPort
			}
		}
		return nil
	})
	if err != nil {
		return controllerruntime.Fail(fmt.Errorf("failed to patch frontend EndpointSlice: %w", err))
	}

	for _, name := range slices.Sorted(maps.Keys(existingChildren)) {
		if _, ok := written[name]; ok {
			continue
		}
		if err := client.IgnoreNotFound(r.Client.Delete(ctx, existingChildren[name])); err != nil {
			return controllerruntime.Fail(fmt.Errorf("failed to delete stale EndpointSlice %s: %w", name, err))
		}
	}
	return controllerruntime.Success()
}

// matchServicePort returns the ServicePort matching the requested port number
// and protocol, or nil when not found.
func matchServicePort(ports []corev1.ServicePort, want uint16, proto corev1.Protocol) *corev1.ServicePort {
	for i := range ports {
		p := ports[i]
		if uint16(p.Port) != want {
			continue
		}
		if p.Protocol != "" && p.Protocol != proto {
			continue
		}
		return &p
	}
	return nil
}

// resolveBackendEndpoints returns the endpoints of the given backend Service's
// ServicePort, grouped by pod port. Each backend EndpointSlice's pod port is
// determined by matching its ports by name (preferred) or by port number.
func (r *endpointSliceReconciler) resolveBackendEndpoints(ctx context.Context, ns, svcName string, family discoveryv1.AddressType, svcPort corev1.ServicePort) (map[int32][]discoveryv1.Endpoint, error) {
	list := &discoveryv1.EndpointSliceList{}
	if err := r.Client.List(ctx, list,
		client.InNamespace(ns),
		client.MatchingLabels{gwModel.EndpointSliceServiceNameLabel: svcName},
	); err != nil {
		return nil, fmt.Errorf("failed to list backend EndpointSlices for %s/%s: %w", ns, svcName, err)
	}

	type seenKey struct {
		port  int32
		addrs string
	}
	seen := make(map[seenKey]struct{})
	groups := make(map[int32][]discoveryv1.Endpoint)
	for i := range list.Items {
		be := list.Items[i]
		if be.AddressType != family {
			continue
		}
		if predicates.IsManagedFrontendEndpointSlice(&be) {
			continue
		}
		bePort := matchEndpointSlicePort(be.Ports, svcPort)
		if bePort == nil {
			continue
		}
		for _, ep := range be.Endpoints {
			if len(ep.Addresses) == 0 {
				continue
			}
			key := seenKey{*bePort, strings.Join(ep.Addresses, ",")}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			groups[*bePort] = append(groups[*bePort], discoveryv1.Endpoint{
				Addresses:  append([]string(nil), ep.Addresses...),
				Conditions: ep.Conditions,
				Hostname:   ep.Hostname,
				TargetRef:  ep.TargetRef,
				NodeName:   ep.NodeName,
				Zone:       ep.Zone,
				Hints:      ep.Hints,
			})
		}
	}

	for _, endpoints := range groups {
		sort.SliceStable(endpoints, func(i, j int) bool {
			return strings.Join(endpoints[i].Addresses, ",") < strings.Join(endpoints[j].Addresses, ",")
		})
	}
	return groups, nil
}

// matchEndpointSlicePort returns the EPS port number whose name matches the
// ServicePort name, or whose numeric port matches the ServicePort targetPort.
func matchEndpointSlicePort(ports []discoveryv1.EndpointPort, svcPort corev1.ServicePort) *int32 {
	wantProto := svcPort.Protocol
	wantName := svcPort.Name
	wantNumeric := int32(0)
	if svcPort.TargetPort.Type == 0 { // intstr.Int
		wantNumeric = svcPort.TargetPort.IntVal
	}

	for _, p := range ports {
		if p.Port == nil {
			continue
		}
		if p.Protocol != nil && wantProto != "" && *p.Protocol != wantProto {
			continue
		}
		// Prefer name match.
		if p.Name != nil && wantName != "" && *p.Name == wantName {
			return p.Port
		}
		// Fall back to numeric targetPort match.
		if wantNumeric != 0 && *p.Port == wantNumeric {
			return p.Port
		}
	}
	// If the Service has only one port and no name match was found, use the first EPS port.
	if len(ports) == 1 && ports[0].Port != nil {
		return ports[0].Port
	}
	return nil
}

func portProtocol(ports []discoveryv1.EndpointPort) corev1.Protocol {
	for _, p := range ports {
		if p.Protocol != nil {
			return *p.Protocol
		}
	}
	return corev1.ProtocolTCP
}

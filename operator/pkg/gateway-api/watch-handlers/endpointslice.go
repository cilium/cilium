// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package watchhandlers

import (
	"context"
	"log/slog"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/predicates"
	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

const FrontendEndpointSliceBackendIndex = "frontendEndpointSliceBackend"

// IndexFrontendEndpointSliceByBackend indexes managed slices by backend namespace/name.
func IndexFrontendEndpointSliceByBackend(obj client.Object) []string {
	if backend := obj.GetAnnotations()[gwModel.BackendServiceAnnotation]; backend != "" && predicates.IsManagedFrontendEndpointSlice(obj) {
		return []string{backend}
	}
	return nil
}

// EnqueueGatewaysForBackendEndpointSlice queues Gateways that mirror a backend slice.
func EnqueueGatewaysForBackendEndpointSlice(c client.Client, logger *slog.Logger) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		slice, ok := o.(*discoveryv1.EndpointSlice)
		if !ok || predicates.IsManagedFrontendEndpointSlice(slice) {
			return nil
		}
		svcName := slice.Labels[gwModel.EndpointSliceServiceNameLabel]
		if svcName == "" {
			return nil
		}
		return gatewaysMirroringBackend(ctx, c, logger, types.NamespacedName{Namespace: slice.Namespace, Name: svcName})
	})
}

// EnqueueGatewaysForMirroredService also handles changes to the resolved Service
// behind a route reference, such as the derived Service for a ServiceImport.
func EnqueueGatewaysForMirroredService(c client.Client, logger *slog.Logger) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		svc, ok := o.(*corev1.Service)
		if !ok {
			return nil
		}
		return gatewaysMirroringBackend(ctx, c, logger, client.ObjectKeyFromObject(svc))
	})
}

func gatewaysMirroringBackend(ctx context.Context, c client.Client, logger *slog.Logger, backend types.NamespacedName) []reconcile.Request {
	var slices discoveryv1.EndpointSliceList
	if err := c.List(ctx, &slices, client.MatchingFields{FrontendEndpointSliceBackendIndex: backend.String()}); err != nil {
		logger.WarnContext(ctx, "Failed to list frontend EndpointSlices for backend",
			logfields.Backend, backend,
			logfields.Error, err,
		)
		return nil
	}

	gateways := sets.New[types.NamespacedName]()
	var reqs []reconcile.Request
	for i := range slices.Items {
		slice := &slices.Items[i]
		owner := metav1.GetControllerOfNoCopy(slice)
		if owner == nil || owner.Kind != "Gateway" || schema.FromAPIVersionAndKind(owner.APIVersion, owner.Kind).Group != gatewayv1.GroupVersion.Group {
			continue
		}
		gateway := types.NamespacedName{Namespace: slice.Namespace, Name: owner.Name}
		if !gateways.Has(gateway) {
			gateways.Insert(gateway)
			reqs = append(reqs, reconcile.Request{NamespacedName: gateway})
		}
	}
	return reqs
}

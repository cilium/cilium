// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package watchhandlers

import (
	"context"
	"log/slog"
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

// EnqueueRequestForFrontendTLSConfigMap returns reconcile requests for Cilium
// Gateways that reference the changed ConfigMap in frontend TLS validation.
func EnqueueRequestForFrontendTLSConfigMap(c client.Client, logger *slog.Logger, controllerName string) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		cfgMap, ok := o.(*corev1.ConfigMap)
		if !ok {
			return nil
		}

		scopedLog := logger.With(logfields.LogSubsys, "queue-gw-from-frontend-tls-configmap")

		gateways, err := ListGatewaysForController(ctx, c, controllerName, metav1.NamespaceAll)
		if err != nil {
			scopedLog.ErrorContext(ctx, "Failed to list Gateways", logfields.Error, err)
			return nil
		}

		cfgMapKey := client.ObjectKeyFromObject(cfgMap)
		reconcileRequests := make(map[reconcile.Request]struct{})
		for i := range gateways {
			gw := &gateways[i]
			refs := helpers.FrontendTLSConfigMapRefSet(gw)
			if _, ok := refs[cfgMapKey]; !ok {
				continue
			}

			reconcileRequests[reconcile.Request{
				NamespacedName: client.ObjectKeyFromObject(gw),
			}] = struct{}{}
		}

		recs := slices.Collect(maps.Keys(reconcileRequests))
		if len(recs) > 0 {
			scopedLog.DebugContext(ctx, "Frontend TLS ConfigMap relevant to Gateways",
				logfields.Resource, client.ObjectKeyFromObject(o).String(),
				logfields.Gateway, recs)
		}
		return recs
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package watchhandlers

import (
	"context"
	"fmt"
	"log/slog"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

func hasMatchingController(ctx context.Context, c client.Client, controllerName string, logger *slog.Logger) func(object client.Object) bool {
	return func(obj client.Object) bool {
		scopedLog := logger.With(
			logfields.Resource, obj.GetName(),
		)
		gw, ok := obj.(*gatewayv1.Gateway)
		if !ok {
			return false
		}

		gwc := &gatewayv1.GatewayClass{}
		key := types.NamespacedName{Name: string(gw.Spec.GatewayClassName)}
		if err := c.Get(ctx, key, gwc); err != nil {
			if k8serrors.IsNotFound(err) {
				return false
			}
			scopedLog.ErrorContext(ctx, "Unable to get GatewayClass", logfields.Error, err)
			return false
		}

		return string(gwc.Spec.ControllerName) == controllerName
	}
}

func getGatewayReconcileRequestsForRoute(ctx context.Context, c client.Client, object metav1.Object, route gatewayv1.CommonRouteSpec, logger *slog.Logger, controllerName string) []reconcile.Request {
	var reqs []reconcile.Request

	scopedLog := logger.With(
		logfields.Resource, types.NamespacedName{
			Namespace: object.GetNamespace(),
			Name:      object.GetName(),
		},
	)

	for _, parent := range route.ParentRefs {
		var gwNN types.NamespacedName

		switch {
		case helpers.IsGateway(parent):
			gwNN = types.NamespacedName{
				Namespace: helpers.NamespaceDerefOr(parent.Namespace, object.GetNamespace()),
				Name:      string(parent.Name),
			}
		case helpers.IsListenerSet(parent):
			resolved := helpers.ResolveListenerSetToGateway(ctx, c, string(parent.Name), helpers.NamespaceDerefOr(parent.Namespace, object.GetNamespace()))
			if resolved == nil {
				continue
			}
			gwNN = *resolved
		default:
			continue
		}

		gw := &gatewayv1.Gateway{}
		if err := c.Get(ctx, gwNN, gw); err != nil {
			if !k8serrors.IsNotFound(err) {
				scopedLog.ErrorContext(ctx, "Failed to get Gateway", logfields.Error, err)
			}
			continue
		}

		if !hasMatchingController(ctx, c, controllerName, logger)(gw) {
			scopedLog.DebugContext(ctx, "Gateway does not have matching controller, skipping")
			continue
		}

		scopedLog.InfoContext(ctx,
			"Enqueued gateway for Route",
			logfields.K8sNamespace, gwNN.Namespace,
			logfields.ParentResource, gwNN.Name,
			logfields.Route, object.GetName())

		reqs = append(reqs, reconcile.Request{
			NamespacedName: gwNN,
		})
	}

	return reqs
}

// ListGatewaysForController resolves ownership from the current GatewayClasses
// and lists their Gateways in namespace. Use metav1.NamespaceAll to list across
// all namespaces. The reader's cache must register indexers.GatewayClassNameIndex.
func ListGatewaysForController(ctx context.Context, c client.Reader, controllerName, namespace string) ([]gatewayv1.Gateway, error) {
	var classes gatewayv1.GatewayClassList
	if err := c.List(ctx, &classes); err != nil {
		return nil, fmt.Errorf("list GatewayClasses: %w", err)
	}

	var gateways []gatewayv1.Gateway
	for _, class := range classes.Items {
		if string(class.Spec.ControllerName) != controllerName {
			continue
		}

		var list gatewayv1.GatewayList
		if err := c.List(ctx, &list, client.InNamespace(namespace), client.MatchingFields{indexers.GatewayClassNameIndex: class.Name}); err != nil {
			return nil, fmt.Errorf("list Gateways for GatewayClass %q: %w", class.Name, err)
		}

		gateways = append(gateways, list.Items...)
	}
	return gateways, nil
}

func getAllGatewaysSetForController(ctx context.Context, c client.Client, controllerName string) (map[string]struct{}, error) {
	gateways, err := ListGatewaysForController(ctx, c, controllerName, metav1.NamespaceAll)
	if err != nil {
		return nil, err
	}

	// Build a set of all matching Gateway full names.
	// This makes sure we only add a reconcile.Request once for each Gateway.
	allGatewaysSet := make(map[string]struct{}, len(gateways))

	for _, gw := range gateways {
		gwFullName := types.NamespacedName{
			Name:      gw.GetName(),
			Namespace: gw.GetNamespace(),
		}
		allGatewaysSet[gwFullName.String()] = struct{}{}
	}

	return allGatewaysSet, nil
}

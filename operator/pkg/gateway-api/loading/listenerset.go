// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"
	"fmt"
	"log/slog"
	"sort"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

func LoadListenerSets(ctx context.Context, reader client.Reader, state *LoadState) error {
	var list gatewayv1.ListenerSetList
	key := client.ObjectKeyFromObject(state.Gateway)
	if err := reader.List(ctx, &list, client.MatchingFields{indexers.ListenerSetGatewayIndex: key.String()}); err != nil {
		return fmt.Errorf("failed to list ListenerSets: %w", err)
	}

	sortListenerSets(list.Items)
	for i := range list.Items {
		ls := &list.Items[i]
		if !isListenerSetAllowed(ctx, reader, state.Gateway, ls, state.Logger) {
			state.Inputs.DisallowedListenerSets = append(state.Inputs.DisallowedListenerSets, *ls)
			continue
		}

		state.Inputs.AttachedListenerSets = append(state.Inputs.AttachedListenerSets, *ls)
		source := listenerSetFQR(ls)
		for _, entry := range ls.Spec.Listeners {
			state.Inputs.MergedListeners = append(state.Inputs.MergedListeners, ingestion.ListenerWithContext{
				Listener:         helpers.ListenerEntryToListener(entry),
				Source:           source,
				SourceGeneration: ls.Generation,
				NamespaceLabels:  state.Inputs.NamespaceLabels,
			})
		}
	}

	return nil
}

func isListenerSetAllowed(
	ctx context.Context,
	reader client.Reader,
	gw *gatewayv1.Gateway,
	ls *gatewayv1.ListenerSet,
	logger *slog.Logger,
) bool {
	if gw.Spec.AllowedListeners == nil {
		return false
	}
	ns := gw.Spec.AllowedListeners.Namespaces
	if ns == nil || ns.From == nil {
		return false
	}
	switch *ns.From {
	case gatewayv1.NamespacesFromNone:
		return false
	case gatewayv1.NamespacesFromAll:
		return true
	case gatewayv1.NamespacesFromSame:
		return ls.GetNamespace() == gw.GetNamespace()
	case gatewayv1.NamespacesFromSelector:
		selector, err := metav1.LabelSelectorAsSelector(ns.Selector)
		if err != nil {
			logger.ErrorContext(ctx, "Unable to parse namespace selector", logfields.Error, err)
			return false
		}
		var list corev1.NamespaceList
		if err := reader.List(ctx, &list, client.MatchingLabelsSelector{Selector: selector}); err != nil {
			logger.ErrorContext(ctx, "Unable to list namespaces", logfields.Error, err)
			return false
		}
		for _, n := range list.Items {
			if n.Name == ls.GetNamespace() {
				return true
			}
		}
	}

	return false
}

func listenerSetFQR(ls *gatewayv1.ListenerSet) model.FullyQualifiedResource {
	return model.FullyQualifiedResource{
		Name:      ls.GetName(),
		Namespace: ls.GetNamespace(),
		Group:     gatewayv1.SchemeGroupVersion.Group,
		Version:   gatewayv1.SchemeGroupVersion.Version,
		Kind:      "ListenerSet",
		UID:       string(ls.GetUID()),
	}
}

func sortListenerSets(sets []gatewayv1.ListenerSet) {
	sort.Slice(sets, func(i, j int) bool {
		return helpers.CompareCreationTimeThenNamespacedName(sets[i].ObjectMeta, sets[j].ObjectMeta) < 0
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/util/sets"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func listRoutesForParents[T any, Route interface {
	*T
	client.Object
}](state *LoadState, list func(client.Object) ([]T, error)) ([]T, error) {
	routes, err := list(state.Gateway)
	if err != nil {
		return nil, err
	}
	listenerSets := state.Inputs.AttachedListenerSets
	if len(listenerSets) == 0 {
		return routes, nil
	}

	// A route can reference the Gateway and multiple ListenerSets.
	seen := make(sets.Set[client.ObjectKey], len(routes))
	for i := range routes {
		seen.Insert(client.ObjectKeyFromObject(Route(&routes[i])))
	}
	for i := range listenerSets {
		attached, err := list(&listenerSets[i])
		if err != nil {
			return nil, err
		}
		for j := range attached {
			key := client.ObjectKeyFromObject(Route(&attached[j]))
			if seen.Has(key) {
				continue
			}
			seen.Insert(key)
			routes = append(routes, attached[j])
		}
	}

	return routes, nil
}

func listRoutesForParent(ctx context.Context, reader client.Reader, parent client.Object, list client.ObjectList, gatewayIndex, listenerSetIndex, kind string) error {
	var index string
	switch parent.(type) {
	case *gatewayv1.Gateway:
		index = gatewayIndex
	case *gatewayv1.ListenerSet:
		index = listenerSetIndex
	default:
		return fmt.Errorf("unsupported parent type %T for %s", parent, kind)
	}

	key := client.ObjectKeyFromObject(parent)
	if err := reader.List(ctx, list, client.MatchingFields{index: key.String()}); err != nil {
		if index == listenerSetIndex {
			return fmt.Errorf("failed to list %s for ListenerSet %s/%s: %w", kind, key.Namespace, key.Name, err)
		}
		return fmt.Errorf("failed to list %s: %w", kind, err)
	}

	return nil
}

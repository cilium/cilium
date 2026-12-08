// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"
	"fmt"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// Loadable contributes translation inputs for a load request.
type Loadable interface {
	ShouldLoad(req LoadRequest) bool
	Load(ctx context.Context, reader client.Reader, req LoadRequest, out *LoadResults) error
}

type LoadPhase uint8

const (
	LoadGatewayClassConfig LoadPhase = iota
	LoadParentRoutes
	LoadListenerSets
	LoadListenerSetNamespaces
	LoadServiceImports
	LoadServices
	LoadGatewayInputs
)

type LoadRequest struct {
	Phase        LoadPhase
	GatewayClass *gatewayv1.GatewayClass
	Parent       client.Object
	BackendKeys  []client.ObjectKey

	NamespaceSelector   labels.Selector
	NeedNamespaceLabels bool
}

type LoadResults struct {
	values map[*resultKeyID]any
}

type resultKeyID byte

type ResultKey[T any] struct {
	id *resultKeyID
}

func NewResultKey[T any]() ResultKey[T] {
	return ResultKey[T]{id: new(resultKeyID)}
}

type resultValue[T any] struct {
	value T
}

func (key ResultKey[T]) Set(out *LoadResults, value T) {
	if key.id == nil {
		panic("result key must be initialized with NewResultKey")
	}
	if out.values == nil {
		out.values = make(map[*resultKeyID]any)
	}
	out.values[key.id] = resultValue[T]{value: value}
}

func (key ResultKey[T]) Get(out *LoadResults) (T, bool) {
	stored, ok := out.values[key.id].(resultValue[T])
	return stored.value, ok
}

// GetOrZero returns the result or the zero value of T.
func (key ResultKey[T]) GetOrZero(out *LoadResults) T {
	value, _ := key.Get(out)
	return value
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

func loadReferencedBackends(keys []client.ObjectKey, load func(client.ObjectKey) error) error {
	for _, key := range keys {
		if err := load(key); err != nil && !k8serrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

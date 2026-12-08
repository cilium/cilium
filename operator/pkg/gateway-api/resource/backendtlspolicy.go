// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"
	"fmt"
	"log/slog"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	watchhandlers "github.com/cilium/cilium/operator/pkg/gateway-api/watch-handlers"
)

type BackendTLSPolicyResource struct {
	ResourceType   *gatewayv1.BackendTLSPolicy
	registryConfig helpers.ResourceConfig
}

func NewBackendTLSPolicyResource(r helpers.ResourceConfig) *BackendTLSPolicyResource {
	return &BackendTLSPolicyResource{
		ResourceType:   &gatewayv1.BackendTLSPolicy{},
		registryConfig: r,
	}
}

// ShouldIndex - BackendTLSPolicies should always be indexed.
func (btlsp *BackendTLSPolicyResource) ShouldIndex() bool {
	return true
}

func (btlsp *BackendTLSPolicyResource) GetIndexers(logger *slog.Logger) IndexerFuncMap {
	returnMap := make(IndexerFuncMap)

	// First, set up the simple indexers
	returnMap[indexers.BackendTLSPolicyConfigMapIndex] = indexers.IndexBTLSPolicyByConfigMap

	return returnMap
}

func (btlsp *BackendTLSPolicyResource) GetResource() client.Object {
	return btlsp.ResourceType
}

// ShouldWatch - BackendTLSPolicys should always be watched.
func (btlsp *BackendTLSPolicyResource) ShouldWatch() bool {
	return true
}

func (btlsp *BackendTLSPolicyResource) GetWatchHandlers(c client.Client, logger *slog.Logger, scheme *runtime.Scheme, controllerName string) []handler.TypedEventHandler[client.Object, reconcile.Request] {
	return []handler.TypedEventHandler[client.Object, reconcile.Request]{watchhandlers.EnqueueRequestForBackendTLSPolicy(c, logger, controllerName)}
}

func (btlsp *BackendTLSPolicyResource) HasStatusSubresource() bool {
	return true
}

var BackendTLSPoliciesResult = NewResultKey[[]gatewayv1.BackendTLSPolicy]()

var _ Loadable = (*BackendTLSPolicyResource)(nil)

func (r *BackendTLSPolicyResource) ShouldLoad(req LoadRequest) bool {
	return req.Phase == LoadGatewayInputs
}

func (r *BackendTLSPolicyResource) Load(ctx context.Context, reader client.Reader, _ LoadRequest, out *LoadResults) error {
	var list gatewayv1.BackendTLSPolicyList
	if err := reader.List(ctx, &list); err != nil {
		return fmt.Errorf("failed to list BackendTLSPolicies: %w", err)
	}
	BackendTLSPoliciesResult.Set(out, list.Items)
	return nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"
	"log/slog"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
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

var _ Loadable = (*BackendTLSPolicyResource)(nil)

func (btlsp *BackendTLSPolicyResource) Priority() int {
	return priorityBackendTLSPolicy
}

func (btlsp *BackendTLSPolicyResource) ShouldLoad(*loading.LoadState) bool {
	return true
}

func (btlsp *BackendTLSPolicyResource) Load(ctx context.Context, reader client.Reader, state *loading.LoadState) error {
	return loading.LoadBackendTLSPolicies(ctx, reader, state)
}

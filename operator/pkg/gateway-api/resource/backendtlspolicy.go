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

// Ensure the Loadable interface is implemented.
var _ Loadable = (*BackendTLSPolicyResource)(nil)

func (btlsp *BackendTLSPolicyResource) Get(ctx context.Context, reader client.Reader, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return reader.Get(ctx, key, obj, opts...)
}

func (btlsp *BackendTLSPolicyResource) List(ctx context.Context, reader client.Reader, list client.ObjectList, opts ...client.ListOption) error {
	return reader.List(ctx, list, opts...)
}

// ShouldLoad - BackendTLSPolicies should always be loaded.
func (btlsp *BackendTLSPolicyResource) ShouldLoad() bool {
	return true
}

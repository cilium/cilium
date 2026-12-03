// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"
	"log/slog"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	watchhandlers "github.com/cilium/cilium/operator/pkg/gateway-api/watch-handlers"
)

type ReferenceGrantResource struct {
	ResourceType   *gatewayv1.ReferenceGrant
	registryConfig helpers.ResourceConfig
}

func NewReferenceGrantResource(r helpers.ResourceConfig) *ReferenceGrantResource {
	return &ReferenceGrantResource{
		ResourceType:   &gatewayv1.ReferenceGrant{},
		registryConfig: r,
	}
}

// ShouldIndex - ReferenceGrants should never be indexed.
func (rg *ReferenceGrantResource) ShouldIndex() bool {
	return false
}

func (rg *ReferenceGrantResource) GetIndexers(logger *slog.Logger) IndexerFuncMap {
	returnMap := make(IndexerFuncMap)
	return returnMap
}

func (rg *ReferenceGrantResource) GetResource() client.Object {
	return rg.ResourceType
}

// ShouldWatch - ReferenceGrants should always be watched.
func (rg *ReferenceGrantResource) ShouldWatch() bool {
	return true
}

func (rg *ReferenceGrantResource) GetWatchHandlers(c client.Client, logger *slog.Logger, scheme *runtime.Scheme, controllerName string) []handler.EventHandler {
	return []handler.EventHandler{watchhandlers.EnqueueRequestForReferenceGrant(c, logger)}
}

func (rg *ReferenceGrantResource) HasStatusSubresource() bool {
	return true
}

// Ensure the Loadable interface is implemented.
var _ Loadable = (*ReferenceGrantResource)(nil)

func (rg *ReferenceGrantResource) Get(ctx context.Context, reader client.Reader, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return reader.Get(ctx, key, obj, opts...)
}

func (rg *ReferenceGrantResource) List(ctx context.Context, reader client.Reader, list client.ObjectList, opts ...client.ListOption) error {
	return reader.List(ctx, list, opts...)
}

// ShouldLoad - ReferenceGrants should always be loaded.
func (rg *ReferenceGrantResource) ShouldLoad() bool {
	return true
}

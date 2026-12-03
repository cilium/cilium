// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"log/slog"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	watchhandlers "github.com/cilium/cilium/operator/pkg/gateway-api/watch-handlers"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

type ExtProcFilterResource struct {
	ResourceType   *v2alpha1.CiliumEnvoyExtProcFilter
	registryConfig helpers.ResourceConfig
}

func NewExtProcFilterResource(r helpers.ResourceConfig) *ExtProcFilterResource {
	return &ExtProcFilterResource{
		ResourceType:   &v2alpha1.CiliumEnvoyExtProcFilter{},
		registryConfig: r,
	}
}

func (ep *ExtProcFilterResource) GetResource() client.Object {
	return ep.ResourceType
}

func (*ExtProcFilterResource) ShouldIndex() bool {
	// IndexField resolves the REST mapping during setup, before the operator installs the CRD.
	return false
}

func (*ExtProcFilterResource) GetIndexers(*slog.Logger) IndexerFuncMap {
	return nil
}

func (*ExtProcFilterResource) ShouldWatch() bool {
	return true
}

func (*ExtProcFilterResource) GetWatchHandlers(c client.Client, logger *slog.Logger, _ *runtime.Scheme, controllerName string) []handler.EventHandler {
	return []handler.EventHandler{watchhandlers.EnqueueRequestForExtProcFilter(c, logger, controllerName)}
}

func (*ExtProcFilterResource) HasStatusSubresource() bool {
	return false
}

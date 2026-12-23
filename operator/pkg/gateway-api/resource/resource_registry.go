// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"context"
	"log/slog"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
)

// IndexerFuncMap allows iterating over all the required indexers, and adding them
// individually. The indexer add call requires the indexer name (the key) and an indexer
// func, the value.
type IndexerFuncMap map[string]client.IndexerFunc

type Indexable interface {
	ShouldIndex() bool
	GetIndexers(*slog.Logger) IndexerFuncMap
}

type Watchable interface {
	ShouldWatch() bool
	GetWatchHandlers(client.Client, *slog.Logger, *runtime.Scheme, string) []handler.EventHandler
}

// Loadable interface defines whether a resource that implements it
// should be loaded during reconiliation. Each resource get a priority
// and the lowest one would load fisrt.
type Loadable interface {
	Priority() int
	ShouldLoad(state *loading.LoadState) bool
	Load(ctx context.Context, reader client.Reader, state *loading.LoadState) error
}

type TrackStatus interface {
	HasStatusSubresource() bool
}
type Resource interface {
	// GetResource gets the concrete type as a client.Object, which is required
	// by many controller-runtime things.
	GetResource() client.Object
	Indexable
	Watchable
	TrackStatus
}

type Registry interface {
	AddResource(Resource)
	GetResources() []Resource
	GetLoaders() []Loadable
}

type GatewayRegistry struct {
	resources      []Resource
	registryConfig helpers.ResourceConfig
}

// NewGatewayRegistry creates a new registry for Gateway API Resources.
// Note that it's expected that this registry will only contain Resources
// that are either required, or optional and available.
//
// So, addition of Resources must be gated by if the resource is present
// in the cluster. Use the registryConfig to determine this.
func NewGatewayRegistry(r helpers.ResourceConfig, additionalResources ...Resource) *GatewayRegistry {
	gr := &GatewayRegistry{
		registryConfig: r,
	}

	gr.AddResource(NewHTTPRouteResource(gr.registryConfig))
	gr.AddResource(NewGRPCRouteResource(gr.registryConfig))
	gr.AddResource(NewTLSRouteResource(gr.registryConfig))
	gr.AddResource(NewBackendTLSPolicyResource(gr.registryConfig))
	gr.AddResource(NewReferenceGrantResource(gr.registryConfig))
	gr.AddResource(NewConfigMapResource(gr.registryConfig))
	gr.AddResource(NewSecretResource(gr.registryConfig))
	gr.AddResource(NewNamespaceResource(gr.registryConfig))
	gr.AddResource(NewServiceResource(gr.registryConfig))
	gr.AddResource(NewNodeResource(gr.registryConfig))

	if r.IncludeListenerSets {
		gr.AddResource(NewListenerSetResource(gr.registryConfig))
	}

	if r.IncludeTCPRoutes {
		gr.AddResource(NewTCPRouteResource(gr.registryConfig))
	}

	if r.IncludeUDPRoutes {
		gr.AddResource(NewUDPRouteResource(gr.registryConfig))
	}

	if r.IncludeServiceImports {
		gr.AddResource(NewServiceImportResource(gr.registryConfig))
	}

	if r.IncludeInferencePools {
		gr.AddResource(NewInferencePoolResource(gr.registryConfig))
		gr.AddResource(NewEndpointSliceResource(gr.registryConfig))
	}

	for i := range additionalResources {
		gr.AddResource(additionalResources[i])
	}
	return gr
}

func (gr *GatewayRegistry) AddResource(r Resource) {
	gr.resources = append(gr.resources, r)
}

func (gr *GatewayRegistry) GetResources() []Resource {
	return gr.resources
}

func (gr *GatewayRegistry) GetLoaders() []Loadable {
	loaders := []Loadable{&GatewayResource{}, &GatewayClassConfigResource{}}
	for _, r := range gr.resources {
		if loader, ok := r.(Loadable); ok {
			loaders = append(loaders, loader)
		}
	}
	return loaders
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package clustermesh

import (
	"context"
	"errors"
	"log/slog"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/tools/cache"

	operatorK8s "github.com/cilium/cilium/operator/k8s"
	"github.com/cilium/cilium/pkg/annotation"
	cmnamespace "github.com/cilium/cilium/pkg/clustermesh/namespace"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	clusterEndpointSlice "github.com/cilium/cilium/pkg/clustermesh/types/endpointslice"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_discovery_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/discovery/v1"
	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/kvstore/store"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

type EndpointSliceSyncConfig struct {
	// Enabled if true enables the k8s EndpointSlices to kvstore synchronization.
	Enabled bool

	// Synced if given is called when synchronization here is done. This is
	// used by clustermesh-apiserver to further wait for its resources to be
	// processed.
	Synced func(context.Context)
}

// EndpointSliceSyncCell implements synchronization of Kubernetes EndpointSlices
// backing global services to kvstore.
var EndpointSliceSyncCell = cell.Module(
	"endpointslice-sync",
	"Synchronizes Kubernetes EndpointSlices to KVStore",

	cell.Invoke(registerEndpointSliceSync),
	cell.Provide(newClusterEndpointSliceConverter),
)

type ClusterEndpointSliceConverter interface {
	Convert(event resource.Event[*slim_discovery_v1.EndpointSlice], getService func(namespace, name string) (*slim_corev1.Service, bool, error)) (upsert *clusterEndpointSlice.ClusterEndpointSlice, delete *clusterEndpointSlice.ClusterEndpointSlice, err error)
}

type EndpointSliceSyncParams struct {
	cell.In

	Config         EndpointSliceSyncConfig
	Log            *slog.Logger
	ClusterInfo    cmtypes.ClusterInfo
	Clientset      k8sClient.Clientset
	KVStoreClient  kvstore.Client
	Services       resource.Resource[*slim_corev1.Service]
	EndpointSlices resource.Resource[*slim_discovery_v1.EndpointSlice]
	StoreFactory   store.Factory

	ClusterEndpointSliceConverter ClusterEndpointSliceConverter
	Namespaces                    resource.Resource[*slim_corev1.Namespace]
}

type endpointSliceSync struct {
	EndpointSliceSyncParams
	store store.SyncStore
}

func registerEndpointSliceSync(jg job.Group, p EndpointSliceSyncParams) {
	if !p.Config.Enabled || !p.Clientset.IsEnabled() || !p.KVStoreClient.IsEnabled() {
		return
	}

	s := &endpointSliceSync{
		EndpointSliceSyncParams: p,
		store: p.StoreFactory.NewSyncStore(
			p.ClusterInfo.Name,
			p.KVStoreClient,
			clusterEndpointSlice.EndpointSliceStorePrefix,
		),
	}

	jg.Add(
		job.OneShot(
			"sync",
			s.loop,
		),
		job.OneShot(
			"run-store",
			func(ctx context.Context, _ cell.Health) error {
				s.store.Run(ctx)
				return nil
			},
		),
	)
}

func (s *endpointSliceSync) loop(ctx context.Context, health cell.Health) error {
	converter := s.ClusterEndpointSliceConverter

	services, err := s.Services.Store(ctx)
	if err != nil {
		return err
	}

	endpointSlices, err := s.EndpointSlices.Store(ctx)
	if err != nil {
		return err
	}

	serviceEvents := s.Services.Events(ctx)
	endpointSliceEvents := s.EndpointSlices.Events(ctx)
	namespaceEvents := s.Namespaces.Events(ctx)

	// seenEndpointSlices and seenServices track the keys of the objects that
	// have been emitted as upsert events by the respective subscribers, and not
	// yet emitted as delete events.
	seenEndpointSlices := sets.New[resource.Key]()
	seenServices := sets.New[resource.Key]()
	track := func(seen sets.Set[resource.Key], kind resource.EventKind, key resource.Key) {
		switch kind {
		case resource.Upsert:
			seen.Insert(key)
		case resource.Delete:
			seen.Delete(key)
		}
	}

	// Given that endpoint slices are only propagated once both the endpoint
	// slice and the corresponding service have been emitted, the store can be
	// marked as synchronized only after both subscribers are synchronized.
	endpointSlicesSynced, servicesSynced := false, false
	markSynced := func() {
		if !endpointSlicesSynced || !servicesSynced {
			return
		}
		if s.Config.Synced != nil {
			s.store.Synced(ctx, s.Config.Synced)
		} else {
			s.store.Synced(ctx)
		}
	}

	getService := func(namespace, name string) (*slim_corev1.Service, bool, error) {
		key := resource.Key{Namespace: namespace, Name: name}
		if !seenServices.Has(key) {
			// The service has not been emitted by the subscriber yet. The endpoint
			// slice will be propagated when the corresponding upsert event is
			// received, if it still exists at that point.
			return nil, false, nil
		}
		return services.GetByKey(key)
	}
	upsert := func(eps *clusterEndpointSlice.ClusterEndpointSlice) {
		if err := s.store.UpsertKey(ctx, eps); err != nil {
			// An error is triggered only in case it concerns endpoint slice marshaling,
			// as kvstore operations are automatically re-tried in case of error.
			s.Log.Warn(
				"Failed synchronizing endpoint slice",
				logfields.Error, err,
				logfields.Name, eps.Name,
				logfields.K8sNamespace, eps.Namespace,
			)
		}
	}

	for serviceEvents != nil || endpointSliceEvents != nil || namespaceEvents != nil {
		select {
		case ev, ok := <-endpointSliceEvents:
			if !ok {
				endpointSliceEvents = nil
				continue
			}

			if ev.Kind == resource.Sync {
				s.Log.Info("Initial list of endpoint slices successfully received from Kubernetes")
				endpointSlicesSynced = true
				markSynced()
				ev.Done(nil)
				continue
			}

			track(seenEndpointSlices, ev.Kind, ev.Key)
			toUpsert, toDelete, err := converter.Convert(ev, getService)
			if err != nil {
				s.Log.Warn(
					"Failed to convert endpoint slice, will retry",
					logfields.Error, err,
					logfields.K8sSvcName, ev.Key.Name,
					logfields.K8sNamespace, ev.Key.Namespace,
				)
				ev.Done(err)
				continue
			}
			if toUpsert != nil {
				upsert(toUpsert)
			}
			if toDelete != nil {
				s.store.DeleteKey(ctx, toDelete)
			}
			ev.Done(nil)

		case ev, ok := <-serviceEvents:
			if !ok {
				serviceEvents = nil
				continue
			}
			if ev.Kind == resource.Sync {
				servicesSynced = true
				markSynced()
				ev.Done(nil)
				continue
			}

			track(seenServices, ev.Kind, ev.Key)

			var errs []error
			epsList, err := endpointSlices.ByIndex(operatorK8s.ServiceIndex, ev.Key.String())
			if err != nil {
				s.Log.Warn(
					"Failed to list endpoint slices for service update",
					logfields.Error, err,
					logfields.K8sNamespace, ev.Key.Name,
				)
				ev.Done(err)
				continue
			}

			for _, eps := range epsList {
				if !seenEndpointSlices.Has(resource.NewKey(eps)) {
					// The endpoint slice has not been emitted by the subscriber yet.
					// It will be processed when the corresponding upsert event is
					// received, if it still exists at that point.
					continue
				}
				toUpsert, toDelete, err := converter.Convert(
					resource.Event[*slim_discovery_v1.EndpointSlice]{
						Kind: ev.Kind, Key: resource.NewKey(eps), Object: eps,
					}, func(namespace, name string) (*slim_corev1.Service, bool, error) {
						return ev.Object, true, nil
					},
				)
				if err != nil {
					s.Log.Warn(
						"Failed to convert endpoint slice, will retry",
						logfields.Error, err,
						logfields.K8sSvcName, eps.Name,
						logfields.K8sNamespace, eps.Namespace,
					)
					errs = append(errs, err)
					continue
				}
				if toUpsert != nil {
					upsert(toUpsert)
				}
				if toDelete != nil {
					s.store.DeleteKey(ctx, toDelete)
				}
			}
			ev.Done(errors.Join(errs...))

		case ev, ok := <-namespaceEvents:
			if !ok {
				namespaceEvents = nil
				continue
			}

			if ev.Kind == resource.Sync {
				ev.Done(nil)
				continue
			}

			epsList, err := endpointSlices.ByIndex(cache.NamespaceIndex, ev.Key.Name)
			if err != nil {
				s.Log.Warn(
					"Failed to list endpoint slices for namespace update",
					logfields.Error, err,
					logfields.K8sNamespace, ev.Key.Name,
				)
				ev.Done(err)
				continue
			}

			var errs []error
			for _, eps := range epsList {
				if !seenEndpointSlices.Has(resource.NewKey(eps)) {
					// The endpoint slice has not been emitted by the subscriber yet.
					continue
				}
				toUpsert, toDelete, err := converter.Convert(
					resource.Event[*slim_discovery_v1.EndpointSlice]{
						Kind: ev.Kind, Key: resource.NewKey(eps), Object: eps,
					}, getService,
				)
				if err != nil {
					s.Log.Warn(
						"Failed to convert endpoint slice, will retry",
						logfields.Error, err,
						logfields.K8sSvcName, eps.Name,
						logfields.K8sNamespace, eps.Namespace,
					)
					errs = append(errs, err)
					continue
				}
				if toUpsert != nil {
					upsert(toUpsert)
				}
				if toDelete != nil {
					s.store.DeleteKey(ctx, toDelete)
				}
			}
			ev.Done(errors.Join(errs...))
		}
	}

	return nil
}

type DefaultClusterEndpointSliceConverter struct {
	cinfo            cmtypes.ClusterInfo
	namespaceManager cmnamespace.Manager
}

// Convert implements ClusterEndpointSliceConverter.
func (d DefaultClusterEndpointSliceConverter) Convert(event resource.Event[*slim_discovery_v1.EndpointSlice], getService func(namespace, name string) (*slim_corev1.Service, bool, error)) (upsert *clusterEndpointSlice.ClusterEndpointSlice, delete *clusterEndpointSlice.ClusterEndpointSlice, err error) {
	eps := event.Object
	if event.Kind == resource.Delete {
		return nil, d.forDeletion(eps), nil
	}

	svcName := eps.Labels[slim_discovery_v1.LabelServiceName]
	svc, exists, err := getService(eps.Namespace, svcName)
	if err != nil {
		return nil, nil, err
	}
	if !exists || !annotation.GetAnnotationShared(svc) {
		return nil, d.forDeletion(eps), nil
	}

	// Check if namespace is global.
	isGlobal, err := d.namespaceManager.IsGlobalNamespaceByName(svc.Namespace)
	if err != nil {
		return nil, nil, err
	}
	if !isGlobal {
		return nil, d.forDeletion(eps), nil
	}

	return &clusterEndpointSlice.ClusterEndpointSlice{
		Cluster:     d.cinfo.Name,
		ClusterID:   d.cinfo.ID,
		Namespace:   eps.Namespace,
		Name:        eps.Name,
		Labels:      eps.Labels,
		Annotations: eps.Annotations,
		AddressType: eps.AddressType,
		Endpoints:   eps.Endpoints,
		Ports:       eps.Ports,
	}, nil, nil
}

func (d DefaultClusterEndpointSliceConverter) forDeletion(eps *slim_discovery_v1.EndpointSlice) *clusterEndpointSlice.ClusterEndpointSlice {
	return &clusterEndpointSlice.ClusterEndpointSlice{
		Cluster:   d.cinfo.Name,
		ClusterID: d.cinfo.ID,
		Namespace: eps.Namespace,
		Name:      eps.Name,
	}
}

var _ ClusterEndpointSliceConverter = DefaultClusterEndpointSliceConverter{}

func newClusterEndpointSliceConverter(cinfo cmtypes.ClusterInfo, nsMgr cmnamespace.Manager) ClusterEndpointSliceConverter {
	return DefaultClusterEndpointSliceConverter{cinfo, nsMgr}
}

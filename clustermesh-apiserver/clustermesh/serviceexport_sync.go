// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package clustermesh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/tools/cache"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"

	mcsapitypes "github.com/cilium/cilium/pkg/clustermesh/mcsapi/types"
	cmnamespace "github.com/cilium/cilium/pkg/clustermesh/namespace"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/kvstore/store"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

// ServiceExportSyncCallback represents a callback that, if provided, is executed
// when the first synchronization is completed.
type ServiceExportSyncCallback func(context.Context)

var ServiceExportSyncCell = cell.Module(
	"service-export-sync",
	"Synchronizes Kubernetes ServiceExports to KVStore",

	cell.Invoke(registerServiceExportSync),
)

type ServiceExportSyncParameters struct {
	cell.In

	Logger      *slog.Logger
	Config      mcsapitypes.MCSAPIConfig
	ClusterInfo cmtypes.ClusterInfo

	Clientset     client.Clientset
	KVStoreClient kvstore.Client
	StoreFactory  store.Factory

	ServiceExports resource.Resource[*mcsapiv1beta1.ServiceExport]
	Services       resource.Resource[*slim_corev1.Service]

	SyncCallback ServiceExportSyncCallback `optional:"true"`

	NamespaceManager cmnamespace.Manager
	Namespaces       resource.Resource[*slim_corev1.Namespace]
}

func registerServiceExportSync(jg job.Group, cfg ServiceExportSyncParameters) {
	if !cfg.Clientset.IsEnabled() || !cfg.KVStoreClient.IsEnabled() {
		return
	}

	store := cfg.StoreFactory.NewSyncStore(
		cfg.ClusterInfo.Name,
		cfg.KVStoreClient,
		mcsapitypes.ServiceExportStorePrefix,
	)

	jg.Add(
		job.OneShot(
			"serviceexport-sync",
			func(ctx context.Context, _ cell.Health) error {
				return (&serviceExportSync{
					logger:      cfg.Logger,
					enabled:     cfg.Config.EnableMCSAPI,
					clusterName: cfg.ClusterInfo.Name,

					clientset:      cfg.Clientset,
					serviceExports: cfg.ServiceExports,
					services:       cfg.Services,

					store:        store,
					syncCallback: cfg.SyncCallback,

					namespaceManager: cfg.NamespaceManager,
					namespaces:       cfg.Namespaces,
				}).loop(ctx)
			},
			job.WithRetry(-1, &job.ExponentialBackoff{
				Min: time.Second,
				Max: time.Minute,
			}),
		),
		job.OneShot(
			"run-serviceexport-store",
			func(ctx context.Context, _ cell.Health) error {
				store.Run(ctx)
				return nil
			},
		),
	)
}

type serviceExportSync struct {
	logger      *slog.Logger
	enabled     bool
	clusterName string

	clientset      client.Clientset
	serviceExports resource.Resource[*mcsapiv1beta1.ServiceExport]
	services       resource.Resource[*slim_corev1.Service]

	store        store.SyncStore
	syncCallback ServiceExportSyncCallback

	namespaceManager cmnamespace.Manager
	namespaces       resource.Resource[*slim_corev1.Namespace]

	// seenServices and seenServiceExports track the keys of the objects that
	// have been emitted as upsert events by the respective subscribers, and not
	// yet emitted as delete events.
	seenServices       sets.Set[resource.Key]
	seenServiceExports sets.Set[resource.Key]
}

func (s *serviceExportSync) loop(ctx context.Context) error {
	if s.syncCallback == nil {
		s.syncCallback = func(ctx context.Context) {}
	}

	if !s.enabled {
		// We pretend that service exports are synced even if the feature is
		// disabled to simplify consumers logic so that they don't have to do any
		// special handling/checks if a remote cluster has this feature disabled
		// as it's the only cluster mesh type that can be disabled separately.
		// This is especially useful in the case of the kvstoremesh.
		s.store.Synced(ctx, s.syncCallback)
		return nil
	}

	if s.clientset != nil /* clientset is nil in tests */ {
		err := client.CheckCRD(ctx, s.clientset, mcsapiv1beta1.SchemeGroupVersion.WithKind("serviceexports"))
		if err != nil {
			return fmt.Errorf("required ServiceExport CRD is not installed: %w", err)
		}
	}

	serviceEvents := s.services.Events(ctx)
	serviceStore, err := s.services.Store(ctx)
	if err != nil {
		return fmt.Errorf("can't init service store: %w", err)
	}
	serviceExportsEvents := s.serviceExports.Events(ctx)
	serviceExportStore, err := s.serviceExports.Store(ctx)
	if err != nil {
		return fmt.Errorf("can't init service export store: %w", err)
	}

	namespaceEvents := s.namespaces.Events(ctx)

	s.seenServices = sets.New[resource.Key]()
	s.seenServiceExports = sets.New[resource.Key]()
	track := func(seen sets.Set[resource.Key], kind resource.EventKind, key resource.Key) {
		switch kind {
		case resource.Upsert:
			seen.Insert(key)
		case resource.Delete:
			seen.Delete(key)
		}
	}

	servicesSynced, serviceExportsSynced := false, false
	for serviceEvents != nil || serviceExportsEvents != nil || namespaceEvents != nil {
		select {
		case ev, ok := <-serviceEvents:
			if !ok {
				serviceEvents = nil
				continue
			}

			if ev.Kind == resource.Sync {
				servicesSynced = true
				if servicesSynced && serviceExportsSynced {
					s.store.Synced(ctx, s.syncCallback)
				}
				ev.Done(nil)
				continue
			}

			track(s.seenServices, ev.Kind, ev.Key)
			ev.Done(s.syncMCSAPIServiceSpec(ctx, serviceStore, serviceExportStore, ev.Key))

		case ev, ok := <-serviceExportsEvents:
			if !ok {
				serviceExportsEvents = nil
				continue
			}

			if ev.Kind == resource.Sync {
				serviceExportsSynced = true
				if servicesSynced && serviceExportsSynced {
					s.store.Synced(ctx, s.syncCallback)
				}
				ev.Done(nil)
				continue
			}

			track(s.seenServiceExports, ev.Kind, ev.Key)
			ev.Done(s.syncMCSAPIServiceSpec(ctx, serviceStore, serviceExportStore, ev.Key))

		case ev, ok := <-namespaceEvents:
			if !ok {
				namespaceEvents = nil
				continue
			}

			if ev.Kind == resource.Sync {
				ev.Done(nil)
				continue
			}

			nsName := ev.Key.Name

			// Get all service exports in this namespace and resync them
			svcExports, err := serviceExportStore.ByIndex(cache.NamespaceIndex, nsName)
			if err != nil {
				s.logger.Warn("Failed to list service exports for namespace update",
					logfields.Error, err,
					logfields.K8sNamespace, nsName,
				)
				ev.Done(err)
				continue
			}

			var errs []error
			for _, svcExport := range svcExports {
				key := resource.NewKey(svcExport)
				// syncMCSAPIServiceSpec handles both global and non-global namespaces
				if err := s.syncMCSAPIServiceSpec(ctx, serviceStore, serviceExportStore, key); err != nil {
					errs = append(errs, err)
				}
			}
			ev.Done(errors.Join(errs...))
		}
	}

	return nil
}

func (s *serviceExportSync) syncMCSAPIServiceSpec(
	ctx context.Context,
	serviceStore resource.Store[*slim_corev1.Service],
	serviceExportStore resource.Store[*mcsapiv1beta1.ServiceExport],
	key resource.Key,
) error {
	isGlobal, err := s.namespaceManager.IsGlobalNamespaceByName(key.Namespace)
	if err != nil {
		return err
	}
	if !isGlobal {
		return s.store.DeleteKey(ctx, mcsapitypes.NewEmptyMCSAPIServiceSpec(s.clusterName, key.Namespace, key.Name))
	}

	svc, exist, err := serviceStore.GetByKey(key)
	if err != nil {
		return err
	}
	// Objects not yet emitted by the subscribers are treated as non-existing.
	// The service spec will be propagated once both of them are emitted.
	if !exist || !s.seenServices.Has(key) {
		return s.store.DeleteKey(ctx, mcsapitypes.NewEmptyMCSAPIServiceSpec(s.clusterName, key.Namespace, key.Name))
	}
	svcExport, exist, err := serviceExportStore.GetByKey(key)
	if err != nil {
		return err
	}
	if !exist || !s.seenServiceExports.Has(key) {
		return s.store.DeleteKey(ctx, mcsapitypes.NewEmptyMCSAPIServiceSpec(s.clusterName, key.Namespace, key.Name))
	}
	if !mcsapitypes.CheckLocalSlimSvcValidForExport(svc) {
		return s.store.DeleteKey(ctx, mcsapitypes.NewEmptyMCSAPIServiceSpec(s.clusterName, key.Namespace, key.Name))
	}

	mcsAPISvcSpec := mcsapitypes.FromCiliumServiceToMCSAPIServiceSpec(s.clusterName, svc, svcExport)
	return s.store.UpsertKey(ctx, mcsAPISvcSpec)
}

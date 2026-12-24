// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package reconciler

import (
	"context"
	"fmt"
	"iter"
	"log/slog"

	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/endpointstate"
	"github.com/cilium/cilium/pkg/k8s"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/k8s/resource"
	"github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/ztunnel/config"
	"github.com/cilium/cilium/pkg/ztunnel/table"
	"github.com/cilium/cilium/pkg/ztunnel/xds"
	"github.com/cilium/cilium/pkg/ztunnel/zds"

	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
)

type params struct {
	cell.In

	Config                      config.Config
	DB                          *statedb.DB
	EnrolledNamespaceTable      statedb.RWTable[*table.EnrolledNamespace]
	Logger                      *slog.Logger
	Lifecycle                   cell.Lifecycle
	EndpointManager             endpointmanager.EndpointManager
	EndpointEnroller            zds.EndpointEnroller
	RestorerPromise             promise.Promise[endpointstate.Restorer]
	EndpointEventChannel        chan *xds.EndpointEvent
	CiliumEndpointResource      resource.Resource[*types.CiliumEndpoint]
	CiliumEndpointSliceResource resource.Resource[*v2alpha1.CiliumEndpointSlice]
}

type EnrollmentReconciler struct {
	db                          *statedb.DB
	logger                      *slog.Logger
	enrolledNamespaceTable      statedb.RWTable[*table.EnrolledNamespace]
	endpointManager             endpointmanager.EndpointManager
	endpointEnroller            zds.EndpointEnroller
	restorerPromise             promise.Promise[endpointstate.Restorer]
	endpointEventCh             chan *xds.EndpointEvent
	ciliumEndpointResource      resource.Resource[*types.CiliumEndpoint]
	ciliumEndpointSliceResource resource.Resource[*v2alpha1.CiliumEndpointSlice]
}

func NewEnrollmentReconciler(cfg params) reconciler.Operations[*table.EnrolledNamespace] {
	if !cfg.Config.EnableZTunnel {
		return nil
	}

	ops := &EnrollmentReconciler{
		logger:                      cfg.Logger,
		db:                          cfg.DB,
		enrolledNamespaceTable:      cfg.EnrolledNamespaceTable,
		endpointManager:             cfg.EndpointManager,
		endpointEnroller:            cfg.EndpointEnroller,
		restorerPromise:             cfg.RestorerPromise,
		endpointEventCh:             cfg.EndpointEventChannel,
		ciliumEndpointResource:      cfg.CiliumEndpointResource,
		ciliumEndpointSliceResource: cfg.CiliumEndpointSliceResource,
	}
	cfg.Lifecycle.Append(ops)
	return ops
}

// emitEndpointEvents sends endpoint events for selected CiliumEndpoints/CiliumEndpointSlices to the xDS server with the specified event type.
func (ops *EnrollmentReconciler) emitEndpointEvents(ctx context.Context, scope *table.EnrolledNamespace, eventType xds.EndpointEventType) error {
	if scope.PodUID != "" && eventType == xds.REMOVED {
		select {
		case ops.endpointEventCh <- xds.RemovePod(scope.PodUID):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	namespace := scope.Name
	txn := ops.db.ReadTxn()
	include := func(cep *types.CiliumEndpoint) bool {
		if scope.PodUID != "" {
			return cep.GetPodUID() == scope.PodUID
		}
		return eventType != xds.REMOVED || !table.PodIsEnrolled(txn, ops.enrolledNamespaceTable, namespace, cep.GetPodUID())
	}
	if option.Config.EnableCiliumEndpointSlice {
		cesStore, err := ops.ciliumEndpointSliceResource.Store(ctx)
		if err != nil {
			return fmt.Errorf("failed to get CiliumEndpointSlice store: %w", err)
		}
		slices, err := cesStore.ByIndex(k8s.NamespaceIndex, namespace)
		if err != nil {
			return fmt.Errorf("failed to get CiliumEndpointSlices by namespace index: %w", err)
		}

		for _, ces := range slices {
			for _, coreCep := range ces.Endpoints {
				cep := k8s.ConvertCoreCiliumEndpointToTypesCiliumEndpoint(&coreCep, ces.Namespace)
				if !include(cep) {
					continue
				}
				select {
				case ops.endpointEventCh <- &xds.EndpointEvent{
					Type:           eventType,
					CiliumEndpoint: cep,
				}:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		return nil
	}

	cepStore, err := ops.ciliumEndpointResource.Store(ctx)
	if err != nil {
		return fmt.Errorf("failed to get CiliumEndpoint store from K8sCiliumEndpointsWatcher: %w", err)
	}
	ceps, err := cepStore.ByIndex(k8s.NamespaceIndex, namespace)
	if err != nil {
		return fmt.Errorf("failed to get CiliumEndpoints by namespace index: %w", err)
	}
	for _, cep := range ceps {
		if !include(cep) {
			continue
		}
		select {
		case ops.endpointEventCh <- &xds.EndpointEvent{
			Type:           eventType,
			CiliumEndpoint: cep,
		}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (ops *EnrollmentReconciler) Update(ctx context.Context, txn statedb.ReadTxn, rev statedb.Revision, ns *table.EnrolledNamespace) error {
	if err := ops.emitEndpointEvents(ctx, ns, xds.CREATE); err != nil {
		return err
	}

	endpoints := ops.endpointsForEnrollment(ns)
	for _, ep := range endpoints {
		if ep.GetContainerNetnsPath() == "" || isZtunnelPod(ep) {
			continue
		}
		err := ops.endpointEnroller.EnrollEndpoint(ep)
		if err != nil {
			ops.logger.Error("Failed to enroll endpoint to ztunnel",
				logfields.K8sNamespace, ns.Name,
				logfields.Pod, ep.K8sPodName,
				logfields.Error, err,
			)
			return err
		}
	}
	ops.logger.Info("Reconciled ztunnel enrollment", logfields.K8sNamespace, ns.Name, logfields.Pod, ns.PodName)
	return nil
}

func (ops *EnrollmentReconciler) Delete(ctx context.Context, txn statedb.ReadTxn, rev statedb.Revision, ns *table.EnrolledNamespace) error {
	if ns.PodUID != "" {
		if _, _, enrolled := ops.enrolledNamespaceTable.Get(txn, table.EnrolledNamespaceByName(ns.Name)); enrolled {
			return nil
		}
	}
	var removed xds.EndpointEventCollection
	for _, ep := range ops.endpointsForEnrollment(ns) {
		if ns.PodUID == "" && table.PodIsEnrolled(txn, ops.enrolledNamespaceTable, ns.Name, ep.GetK8sPodUID()) {
			continue
		}
		if ep.GetContainerNetnsPath() == "" || isZtunnelPod(ep) {
			continue
		}
		err := ops.endpointEnroller.DisenrollEndpoint(ep)
		if err != nil {
			ops.logger.Error("Failed to disenroll endpoint from ztunnel",
				logfields.K8sNamespace, ns.Name,
				logfields.Pod, ep.K8sPodName,
				logfields.Error, err,
			)
			return err
		}
		if uid := ep.GetK8sPodUID(); ns.PodUID == "" && uid != "" {
			removed = append(removed, xds.RemovePod(uid))
		}
	}

	removed.EmitTo(ctx, ops.endpointEventCh)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ops.emitEndpointEvents(ctx, ns, xds.REMOVED); err != nil {
		return err
	}

	ops.logger.Info("Removed ztunnel enrollment", logfields.K8sNamespace, ns.Name, logfields.Pod, ns.PodName)
	return nil
}

func (ops *EnrollmentReconciler) endpointsForEnrollment(scope *table.EnrolledNamespace) []*endpoint.Endpoint {
	if scope.PodUID == "" {
		return ops.endpointManager.GetEndpointsByNamespace(scope.Name)
	}
	var endpoints []*endpoint.Endpoint
	for _, ep := range ops.endpointManager.GetEndpointsByPodName(scope.Name + "/" + scope.PodName) {
		if ep.GetK8sPodUID() == scope.PodUID {
			endpoints = append(endpoints, ep)
		}
	}
	return endpoints
}

// Prune unexpected entries.
func (ops *EnrollmentReconciler) Prune(ctx context.Context, txn statedb.ReadTxn, objects iter.Seq2[*table.EnrolledNamespace, statedb.Revision]) error {
	return nil
}

var _ reconciler.Operations[*table.EnrolledNamespace] = &EnrollmentReconciler{}

// isZtunnelPod returns true if the endpoint is a ztunnel pod.
// This checks for the "app=ztunnel-cilium" label that is set on ztunnel pods.
func isZtunnelPod(ep *endpoint.Endpoint) bool {
	labels := ep.GetLabels()
	if label, ok := labels["k8s:app"]; ok {
		return label.Value == "ztunnel-cilium"
	}
	return false
}

func (ops *EnrollmentReconciler) Start(ctx cell.HookContext) error {
	_, initialized := ops.enrolledNamespaceTable.Initialized(ops.db.ReadTxn())
	select {
	case <-ctx.Done():
		ops.logger.Info("Stopping reconciler")
		return nil
	case <-initialized:
	}
	ops.logger.Info("EnrolledNamespace table initialized")

	restorer, err := ops.restorerPromise.Await(ctx)
	if err != nil {
		return fmt.Errorf("failed to await restorer: %w", err)
	}
	// Wait for endpoint restore to complete before getting endpoints.
	// This is to ensure that we don't miss any endpoints that are restored from disk.
	if err := restorer.WaitForEndpointRestore(ctx); err != nil {
		return fmt.Errorf("failed to wait for endpoint restore: %w", err)
	}

	ops.endpointManager.Subscribe(ops)
	// Get endpoints for initial snapshot
	endpoints := ops.endpointManager.GetEndpoints()
	endpointsToEnroll := make([]*endpoint.Endpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		epNamespace := ep.GetK8sNamespace()
		// If namespace is not enrolled or endpoint has no netns path or is ztunnel itself, skip
		if epNamespace == "" || ep.GetContainerNetnsPath() == "" || isZtunnelPod(ep) {
			continue
		}
		// Check if namespace is enrolled
		txn := ops.db.ReadTxn()
		_, _, found := ops.enrolledNamespaceTable.Get(txn, table.EnrolledNamespaceByName(epNamespace))
		if !found && !table.PodIsEnrolled(txn, ops.enrolledNamespaceTable, epNamespace, ep.GetK8sPodUID()) {
			ops.logger.Info("Skipping enrollment of endpoint without opt-in",
				logfields.K8sNamespace, epNamespace,
				logfields.Pod, ep.K8sPodName,
			)
			continue
		}
		endpointsToEnroll = append(endpointsToEnroll, ep)
	}
	ops.endpointEnroller.SeedInitialSnapshot(endpointsToEnroll...)
	ops.logger.Info("Enrollment reconciler initialized")
	return nil
}

func (ops *EnrollmentReconciler) Stop(cell.HookContext) error {
	ops.endpointManager.Unsubscribe(ops)
	ops.logger.Info("Stopping reconciler")
	return nil
}

func (ops *EnrollmentReconciler) EndpointCreated(ep *endpoint.Endpoint) {
	epNamespace := ep.GetK8sNamespace()
	// If namespace is not enrolled or endpoint has no netns path or is ztunnel itself, skip
	if epNamespace == "" || ep.GetContainerNetnsPath() == "" || isZtunnelPod(ep) {
		return
	}
	// Check if namespace is enrolled
	txn := ops.db.ReadTxn()
	_, _, found := ops.enrolledNamespaceTable.Get(txn, table.EnrolledNamespaceByName(epNamespace))
	if !found && !table.PodIsEnrolled(txn, ops.enrolledNamespaceTable, epNamespace, ep.GetK8sPodUID()) {
		ops.logger.Debug("Skipping enrollment of endpoint without opt-in",
			logfields.K8sNamespace, epNamespace,
			logfields.Pod, ep.K8sPodName,
		)
		return
	}
	err := ops.endpointEnroller.EnrollEndpoint(ep)
	if err != nil {
		ops.logger.Error("Failed to enroll endpoint to ztunnel",
			logfields.K8sNamespace, epNamespace,
			logfields.Pod, ep.K8sPodName,
			logfields.Error, err,
		)
	}
}

func (ops *EnrollmentReconciler) EndpointDeleted(ep *endpoint.Endpoint, _ endpoint.DeleteConfig) {
	epNamespace := ep.GetK8sNamespace()
	// If namespace is not enrolled or endpoint has no netns path or is ztunnel itself, skip
	if epNamespace == "" || ep.GetContainerNetnsPath() == "" || isZtunnelPod(ep) {
		return
	}
	// Check if namespace is enrolled
	txn := ops.db.ReadTxn()
	_, _, found := ops.enrolledNamespaceTable.Get(txn, table.EnrolledNamespaceByName(epNamespace))
	// The Pod watch may have removed the desired enrollment before CNI deletes
	// the endpoint. Still remove workloads present in the local ztunnel state.
	if !found && !table.PodIsEnrolled(txn, ops.enrolledNamespaceTable, epNamespace, ep.GetK8sPodUID()) &&
		!ops.endpointEnroller.IsEndpointEnrolled(ep) {
		ops.logger.Debug("Skipping disenrollment of endpoint without opt-in",
			logfields.K8sNamespace, epNamespace,
			logfields.Pod, ep.K8sPodName,
		)
		return
	}
	err := ops.endpointEnroller.DisenrollEndpoint(ep)
	if err != nil {
		ops.logger.Error("Failed to disenroll endpoint from ztunnel",
			logfields.K8sNamespace, epNamespace,
			logfields.Pod, ep.K8sPodName,
			logfields.Error, err,
		)
	}
}

func (ops *EnrollmentReconciler) EndpointRestored(ep *endpoint.Endpoint) {}

var _ cell.HookInterface = &EnrollmentReconciler{}
var _ endpointmanager.Subscriber = &EnrollmentReconciler{}

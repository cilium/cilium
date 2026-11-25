// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumenvoyconfig

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"strings"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	cilium "github.com/cilium/proxy/go/cilium/api"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	"github.com/cilium/cilium/pkg/envoy"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/loadbalancer"
	lbreconciler "github.com/cilium/cilium/pkg/loadbalancer/reconciler"
	"github.com/cilium/cilium/pkg/loadbalancer/writer"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/time"
)

type envoyOps struct {
	config        CECConfig
	log           *slog.Logger
	xds           resourceMutator
	policyTrigger policyTrigger
	writer        *writer.Writer
	portAllocator PortAllocator

	resourceTable statedb.RWTable[*EnvoyResource]
}

// envoyReconcileTable hands the reconciler the change iterator opened before
// xDS initialization so it can observe deletions made while xDS was starting.
type envoyReconcileTable struct {
	statedb.RWTable[*EnvoyResource]
	startupChanges <-chan statedb.ChangeIterator[*EnvoyResource]
}

func (t *envoyReconcileTable) Changes(statedb.WriteTxn) (statedb.ChangeIterator[*EnvoyResource], error) {
	if changes, ok := <-t.startupChanges; ok {
		return changes, nil
	}
	// Startup ended before handing over the iterator.
	return nil, context.Canceled
}

// Initializer initializes xDS resources and starts per-resource reconciliation
// once xDS is serving.
func (ops *envoyOps) Initializer(
	params reconciler.Params,
	serving envoy.XDSServing,
	initDone chan<- struct{},
	restoredProxyPorts func() map[loadbalancer.L3n4Addr]uint16,
) job.OneShotFunc {
	return func(ctx context.Context, _ cell.Health) error {
		// Wait for EnvoyResources table to be initialized by CEC controller.
		initialized, tableReady := ops.resourceTable.Initialized(params.DB.ReadTxn())
		for !initialized {
			select {
			case <-ctx.Done():
				close(initDone)
				return ctx.Err()
			case <-tableReady:
				initialized = true
			case <-time.After(time.Second):
				pending := ops.resourceTable.PendingInitializers(params.DB.ReadTxn())
				ops.log.Info("Waiting for envoy resources initializers",
					logfields.PendingInitializers, pending)
			}
		}

		// Track deletions before submitting the initial resources, in the same
		// transaction that records what was submitted.
		txn := ops.writer.WriteTxn(ops.resourceTable)
		changes, err := ops.resourceTable.Changes(txn)
		if err != nil {
			txn.Abort()
			close(initDone)
			return fmt.Errorf("tracking Envoy resource changes: %w", err)
		}
		// An empty initial update still starts embedded Envoy on demand.
		if err := ops.initializeResources(ctx, txn, restoredProxyPorts()); err != nil {
			ops.log.Error("Failed to initialize envoy resource xDS cache", logfields.Error, err)
		}
		txn.Commit()
		// xDS waits for initial endpoint policy, which needs the startup gates released.
		close(initDone)

		startupChanges := make(chan statedb.ChangeIterator[*EnvoyResource])
		table := &envoyReconcileTable{
			RWTable:        ops.resourceTable,
			startupChanges: startupChanges,
		}
		defer func() {
			// Changes can hold the table write lock while waiting for the
			// handoff. Unblock it before closing an iterator we still own,
			// since Close takes the same lock.
			close(startupChanges)
			if changes != nil {
				changes.Close()
			}
		}()

		select {
		case <-ctx.Done():
			return ctx.Err()
		// Wait for xDS to start serving before processing changes that need Envoy ACKs.
		case <-serving:
		}
		_, err = reconciler.Register(
			params,
			table,
			(*EnvoyResource).Clone,
			(*EnvoyResource).SetStatus,
			(*EnvoyResource).GetStatus,
			ops,
			nil,
			reconciler.WithoutPruning(),
			reconciler.WithRetry(ops.config.EnvoyConfigRetryInterval, ops.config.EnvoyConfigRetryInterval),
		)
		if err != nil {
			return err
		}

		// Register starts the reconciler asynchronously. Sending the iterator
		// transfers ownership to the reconciler.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case startupChanges <- changes:
			changes = nil
			return nil
		}
	}
}

// initializeResources installs the initial xDS resources without waiting for
// Envoy ACKs, then recovers matching redirects before endpoint policy and BPF
// frontend reconciliation.
func (ops *envoyOps) initializeResources(ctx context.Context, txn writer.WriteTxn, restoredPorts map[loadbalancer.L3n4Addr]uint16) error {
	initCtx, cancel := context.WithTimeout(ctx, maxSyncWaitTime)
	defer cancel()

	// Record the initial xDS resources and restored service redirects in the
	// same rows so later updates and deletions can act on what was submitted.
	merged := xds.NewResources()
	for res := range ops.resourceTable.All(txn) {
		maps.Copy(merged.Listeners, res.Resources.Listeners)
		maps.Copy(merged.Routes, res.Resources.Routes)
		maps.Copy(merged.Clusters, res.Resources.Clusters)
		maps.Copy(merged.Endpoints, res.Resources.Endpoints)
		maps.Copy(merged.Secrets, res.Resources.Secrets)
	}
	if err := ops.xds.UpdateEnvoyResources(initCtx, xds.NewResources(), merged, nil); err != nil {
		return err
	}

	for res := range ops.resourceTable.All(txn) {
		// Let the port allocator reuse matching restored ports for redirects.
		for name := range res.AllocatedListeners.Members() {
			port := res.Resources.Listeners[name].GetAddress().GetSocketAddress().GetPortValue()
			ops.portAllocator.RestoreCRDProxyPort(name, uint16(port))
		}
		res = res.Clone()
		res.ReconciledResources = &res.Resources
		// Preserve matching service redirects through the first BPF frontend
		// rewrite so L7 load balancing keeps the same proxy ports on restart.
		if len(restoredPorts) > 0 {
			ops.restoreServiceRedirects(txn, res, restoredPorts)
		}
		ops.resourceTable.Insert(txn, res)
	}
	return nil
}

func (ops *envoyOps) restoreServiceRedirects(txn writer.WriteTxn, res *EnvoyResource, ports map[loadbalancer.L3n4Addr]uint16) {
	for name, targets := range res.Redirects.All() {
		svc, _, found := ops.writer.Services().Get(txn, loadbalancer.ServiceByName(name))
		if !found {
			continue
		}
		desired := targets.resolve(&res.Resources)
		var unavailable set.Set[uint16]
		for _, target := range targets {
			if res.AllocatedListeners.Has(target.Listener) {
				want := uint16(res.Resources.Listeners[target.Listener].GetAddress().GetSocketAddress().GetPortValue())
				if port, err := ops.portAllocator.GetRedirectPort(target.Listener); err != nil || port != want {
					unavailable.Insert(want)
				}
			}
		}
		var restored loadbalancer.ProxyRedirects
		var seen set.Set[uint16]
		for fe := range ops.writer.Frontends().List(txn, loadbalancer.FrontendByServiceName(name)) {
			redirect := desired.ForPort(fe.ServicePort)
			if redirect == nil || ports[fe.Address] != redirect.ProxyPort || seen.Has(fe.ServicePort) || unavailable.Has(redirect.ProxyPort) {
				continue
			}
			seen.Insert(fe.ServicePort)
			restored = append(restored, loadbalancer.ProxyRedirect{
				ProxyPort: redirect.ProxyPort,
				Ports:     []uint16{fe.ServicePort},
			})
		}
		if len(restored) > 0 {
			svc = svc.Clone()
			svc.ProxyRedirects = restored
			ops.writer.UpsertService(txn, svc)
			res.ReconciledRedirects = res.ReconciledRedirects.Set(name)
		}
	}
}

// Delete implements reconciler.Operations.
// The controller releases CRD listener ports when removing the resource from
// StateDB and triggers policy updates after commit if any ports were released.
// Delete handles service redirects and reconciled xDS cleanup, which may be
// retried without repeating port release or policy notification.
func (ops *envoyOps) Delete(ctx context.Context, _ statedb.ReadTxn, _ statedb.Revision, res *EnvoyResource) error {
	// A pending update may already have removed the desired redirects.
	if res.ReconciledRedirects.Len() > 0 {
		wtxn := ops.writer.WriteTxn()
		defer wtxn.Abort()
		for name := range res.ReconciledRedirects.All() {
			svc, _, found := ops.writer.Services().Get(wtxn, loadbalancer.ServiceByName(name))
			if found {
				svc = svc.Clone()
				svc.ProxyRedirects = nil
				ops.writer.UpsertService(wtxn, svc)
			}
		}
		wtxn.Commit()
	}

	if prev := res.ReconciledResources; prev != nil {
		// Delete the resources that were actually submitted to xDS.
		if err := ops.xds.DeleteEnvoyResources(ctx, *prev, nil); err != nil {
			return err
		}
	}
	return nil
}

// Prune implements reconciler.Operations.
func (ops *envoyOps) Prune(ctx context.Context, txn statedb.ReadTxn, objects iter.Seq2[*EnvoyResource, statedb.Revision]) error {
	return nil
}

// isPortBindingError checks if the error is related to port binding failure.
// It checks both ProxyError.Detail and the error message string for common
// port binding failure indicators.
func isPortBindingError(err error) bool {
	if err == nil {
		return false
	}

	if proxyErr, ok := errors.AsType[*xds.ProxyError](err); ok {
		// Check ProxyError.Detail field which contains the actual Envoy error message
		detail := strings.ToLower(proxyErr.Detail)
		if isPortBindingErrorMessage(detail) {
			return true
		}
	}

	// Fallback to checking the error message itself
	errStr := strings.ToLower(err.Error())
	return isPortBindingErrorMessage(errStr)
}

// isPortBindingErrorMessage matches the error strings Envoy emits when a
// listener cannot claim its address. "has duplicate address" is the N/ACK
// rejection Envoy returns when another listener already owns the port, which
// is how a dynamic port allocation collision surfaces outside the agent.
func isPortBindingErrorMessage(errStr string) bool {
	return strings.Contains(errStr, "cannot bind") ||
		strings.Contains(errStr, "address already in use") ||
		strings.Contains(errStr, "eaddrinuse") ||
		strings.Contains(errStr, "has duplicate address")
}

func (ops *envoyOps) updateEnvoyResources(ctx context.Context, prevResources, resources xds.Resources, allocationsToAck map[string]uint16) error {
	if len(allocationsToAck) == 0 {
		return ops.xds.UpdateEnvoyResources(ctx, prevResources, resources, nil)
	}

	// ADS completes the caller's group asynchronously. Confirm a new allocation
	// only after its listener and supplied clusters are accepted, and observe
	// bind failures so reconciliation can retry with another port.
	wg := completion.NewWaitGroup(ctx)
	err := ops.xds.UpdateEnvoyResources(ctx, prevResources, resources, wg)
	if err != nil {
		wg.Cancel()
		return err
	}
	return wg.Wait()
}

// setListenerPort updates the addresses and policy identity of a caller-owned listener.
func setListenerPort(listener *envoy_config_listener.Listener, port uint16) error {
	listener.Address, listener.AdditionalAddresses = envoy.GetLocalListenerAddresses(port, option.Config.IPv4Enabled(), option.Config.IPv6Enabled())
	// Policy rules identify CRD listeners by their proxy port.
	for _, filter := range listener.ListenerFilters {
		if filter.Name != ciliumBPFMetadataListenerFilterName {
			continue
		}
		var metadata cilium.BpfMetadata
		if err := filter.GetTypedConfig().UnmarshalTo(&metadata); err != nil {
			return fmt.Errorf("reading BPF metadata for listener %s: %w", listener.Name, err)
		}
		metadata.ProxyId = uint32(port)
		if err := filter.GetTypedConfig().MarshalFrom(&metadata); err != nil {
			return fmt.Errorf("updating BPF metadata for listener %s: %w", listener.Name, err)
		}
	}
	return nil
}

// retryWithNewPorts reallocates unconfirmed listener ports and retries UpdateEnvoyResources.
func (ops *envoyOps) retryWithNewPorts(ctx context.Context, prevResources, resources xds.Resources, allocationsToAck map[string]uint16) (xds.Resources, error) {
	newListeners := make(map[string]*envoy_config_listener.Listener, 0)

	for _, listener := range resources.Listeners {
		if listener.GetInternalListener() != nil {
			newListeners[listener.Name] = listener
			continue
		}

		listenerName := listener.Name

		if port, ok := allocationsToAck[listenerName]; ok {
			newPort, err := ops.portAllocator.ReallocateCRDProxyPort(listenerName, port)
			if err != nil || newPort == 0 {
				return resources, fmt.Errorf("failed to reallocate proxy port for listener %s: %w", listenerName, err)
			}

			allocationsToAck[listenerName] = newPort
			clonedListener := proto.Clone(listener).(*envoy_config_listener.Listener)
			if err := setListenerPort(clonedListener, newPort); err != nil {
				return resources, err
			}

			ops.log.Info("Reallocated proxy port due to binding failure",
				logfields.Listener, listenerName,
				logfields.ProxyPort, newPort)

			newListeners[clonedListener.Name] = clonedListener
		} else {
			newListeners[listener.Name] = listener
		}
	}

	resources.Listeners = newListeners
	err := ops.updateEnvoyResources(ctx, prevResources, resources, allocationsToAck)
	return resources, err
}

// Update implements reconciler.Operations.
func (ops *envoyOps) Update(ctx context.Context, _ statedb.ReadTxn, _ statedb.Revision, res *EnvoyResource) error {
	resources := res.Resources

	ctx, cancel := context.WithTimeout(ctx, ops.config.EnvoyConfigTimeout)
	defer cancel()

	var prevResources xds.Resources
	if res.ReconciledResources != nil {
		prevResources = *res.ReconciledResources
	}

	var allocationsToAck map[string]uint16
	var updatedListeners map[string]*envoy_config_listener.Listener
	for name := range res.AllocatedListeners.Members() {
		listener := resources.Listeners[name]
		if listener == nil {
			continue
		}
		// The controller owns port reservation. A bind retry may have changed
		// the port since the controller prepared this listener.
		port, acknowledged := ops.portAllocator.AllocatedCRDProxyPort(name)
		if port == 0 {
			return fmt.Errorf("proxy port for listener %q was released", name)
		}
		previous := prevResources.Listeners[name].GetAddress().GetSocketAddress()
		// Reconciliation history can survive a concurrent withdrawal. Readiness
		// belongs to the current allocation, even when its numeric port is unchanged.
		if !acknowledged || !res.ReconciledAllocatedListeners.Has(name) || previous == nil || previous.GetPortValue() != uint32(port) {
			if allocationsToAck == nil {
				allocationsToAck = make(map[string]uint16)
			}
			allocationsToAck[name] = port
		}
		if listener.GetAddress().GetSocketAddress().GetPortValue() != uint32(port) {
			if updatedListeners == nil {
				updatedListeners = maps.Clone(resources.Listeners)
			}
			listener = proto.Clone(listener).(*envoy_config_listener.Listener)
			if err := setListenerPort(listener, port); err != nil {
				return err
			}
			updatedListeners[name] = listener
		}
	}
	if updatedListeners != nil {
		resources.Listeners = updatedListeners
	}

	err := ops.updateEnvoyResources(ctx, prevResources, resources, allocationsToAck)

	if err != nil && isPortBindingError(err) && len(allocationsToAck) > 0 {
		ops.log.Warn("Port binding failed, attempting to reallocate ports and retry",
			logfields.Error, err)

		updatedResources, retryErr := ops.retryWithNewPorts(ctx, prevResources, resources, allocationsToAck)
		if retryErr != nil {
			return fmt.Errorf("failed to reallocate ports after binding failure: %w (original error: %w)", retryErr, err)
		}
		resources = updatedResources
		err = nil
	}

	if err == nil {
		portsChanged := false
		// The update and its required waits have succeeded, including any listener
		// recreation retries. Only now make the new ports available to redirects.
		for name, port := range allocationsToAck {
			if ackErr := ops.portAllocator.AckCRDProxyPort(ctx, name, port); ackErr != nil {
				err = errors.Join(err, fmt.Errorf("acknowledging proxy port %q: %w", name, ackErr))
				continue
			}
			portsChanged = true
		}
		if err != nil {
			if portsChanged {
				ops.policyTrigger.TriggerPolicyUpdates()
			}
			return err
		}
		// Serialize port release with the controller so an older ACK cannot
		// withdraw a listener whose allocation a newer update still needs.
		var wtxn writer.WriteTxn
		var current *EnvoyResource
		for name := range res.ReconciledAllocatedListeners.Members() {
			if res.AllocatedListeners.Has(name) {
				continue
			}
			if wtxn.WriteTxn == nil {
				wtxn = ops.writer.WriteTxn(ops.resourceTable)
				current, _, _ = ops.resourceTable.Get(wtxn, EnvoyResourceByName(res.Name))
			}
			if current != nil && current.AllocatedListeners.Has(name) {
				continue
			}
			if err := ops.portAllocator.ReleaseCRDProxyPort(name); err != nil {
				ops.log.Warn("Failed to release proxy port", logfields.Listener, name, logfields.Error, err)
			} else {
				portsChanged = true
			}
		}

		if res.Redirects.Len() > 0 || res.ReconciledRedirects.Len() > 0 {
			services := ops.writer.Services()
			// Service refreshes preserve redirects, so use a read
			// snapshot until a Service needs a change.
			var snapshot statedb.ReadTxn
			if wtxn.WriteTxn == nil {
				snapshot = ops.writer.ReadTxn()
			}

			applyRedirects := func(name loadbalancer.ServiceName, redirects loadbalancer.ProxyRedirects) {
				txn := snapshot
				if wtxn.WriteTxn != nil {
					txn = wtxn.WriteTxn
				}
				query := loadbalancer.ServiceByName(name)
				svc, _, found := services.Get(txn, query)
				if !found || svc.ProxyRedirects.Equal(redirects) {
					return
				}
				if wtxn.WriteTxn == nil {
					wtxn = ops.writer.WriteTxn()
					// Re-read before modifying the Service. The reflector
					// may have updated it since the read snapshot.
					svc, _, found = services.Get(wtxn.WriteTxn, query)
					if !found || svc.ProxyRedirects.Equal(redirects) {
						return
					}
				}
				svc = svc.Clone()
				svc.ProxyRedirects = redirects
				ops.writer.UpsertService(wtxn, svc)
			}

			applied := res.ReconciledRedirects
			for name, targets := range res.Redirects.All() {
				applyRedirects(name, targets.resolve(&resources))
				if !applied.Has(name) {
					applied = applied.Set(name)
				}
			}
			for name := range res.ReconciledRedirects.All() {
				if _, targeted := res.Redirects.Get(name); !targeted {
					applyRedirects(name, nil)
					applied = applied.Delete(name)
				}
			}
			if wtxn.WriteTxn != nil {
				wtxn.Commit()
			}
			res.ReconciledRedirects = applied
		} else if wtxn.WriteTxn != nil {
			wtxn.Abort()
		}

		if portsChanged || prevResources.ListenersAddedOrDeleted(&resources) {
			ops.policyTrigger.TriggerPolicyUpdates()
		}

		res.ReconciledResources = &resources
		res.ReconciledAllocatedListeners = res.AllocatedListeners
	}
	return err
}

var _ reconciler.Operations[*EnvoyResource] = &envoyOps{}

func registerEnvoyReconciler(
	log *slog.Logger,
	config CECConfig,
	xds resourceMutator,
	pt policyTrigger,
	params reconciler.Params,
	writer *writer.Writer,
	envoyResources statedb.RWTable[*EnvoyResource],
	portAllocator PortAllocator,
	fence regeneration.Fence,
	serving envoy.XDSServing,
	dcfg *option.DaemonConfig,
	bpfOps *lbreconciler.BPFOps,
) {
	if !dcfg.EnableL7Proxy || !dcfg.EnableEnvoyConfig {
		return
	}

	ops := &envoyOps{
		config:        config,
		log:           log,
		xds:           xds,
		writer:        writer,
		policyTrigger: pt,
		portAllocator: portAllocator,

		resourceTable: envoyResources,
	}
	initDone := make(chan struct{})
	bpfOps.RegisterFrontendRestore(initDone)

	// Register initializer to block endpoint regeneration before Envoy cache is initialized.
	fence.Add("ciliumenvoyconfig", func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, maxSyncWaitTime)
		defer cancel()

		select {
		case <-ctx.Done():
			log.Error("Failed waiting on CiliumEnvoyConfig reconciler initialization", logfields.Error, ctx.Err())
		case <-initDone:
		}
		return nil
	})
	params.JobGroup.Add(job.OneShot("envoy-reconciler", ops.Initializer(params, serving, initDone, bpfOps.RestoredProxyPorts)))
}

type policyTriggerWrapper struct{ updater *policy.Updater }

func (p policyTriggerWrapper) TriggerPolicyUpdates() {
	p.updater.TriggerPolicyUpdates("Envoy Listeners changed")
}

func newPolicyTrigger(log *slog.Logger, updater *policy.Updater) policyTrigger {
	return policyTriggerWrapper{updater}
}

type resourceMutator interface {
	DeleteEnvoyResources(ctx context.Context, resources xds.Resources, waitGroup *completion.WaitGroup) error
	UpdateEnvoyResources(ctx context.Context, old xds.Resources, new xds.Resources, waitGroup *completion.WaitGroup) error
}

type policyTrigger interface {
	TriggerPolicyUpdates()
}

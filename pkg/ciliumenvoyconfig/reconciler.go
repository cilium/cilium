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
	"sync"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	cilium "github.com/cilium/proxy/go/cilium/api"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/part"
	"github.com/cilium/statedb/reconciler"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	"github.com/cilium/cilium/pkg/envoy"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/loadbalancer"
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

	// submitted tracks xDS resources pushed per EnvoyResourceName so concurrent
	// StateDB deletions or revision conflicts cannot lose ReconciledResources
	// before Delete runs.
	submittedMu sync.Mutex
	submitted   map[EnvoyResourceName]xds.Resources
}

func mergeXDSResources(dst *xds.Resources, src xds.Resources) {
	maps.Copy(dst.Listeners, src.Listeners)
	maps.Copy(dst.Routes, src.Routes)
	maps.Copy(dst.Clusters, src.Clusters)
	maps.Copy(dst.Endpoints, src.Endpoints)
	maps.Copy(dst.Secrets, src.Secrets)
}

func hasXDSResources(r xds.Resources) bool {
	return len(r.Listeners) > 0 || len(r.Routes) > 0 || len(r.Clusters) > 0 || len(r.Endpoints) > 0 || len(r.Secrets) > 0
}

func (ops *envoyOps) recordSubmitted(name EnvoyResourceName, resources xds.Resources) {
	clone := xds.NewResources()
	mergeXDSResources(&clone, resources)

	ops.submittedMu.Lock()
	defer ops.submittedMu.Unlock()
	if ops.submitted == nil {
		ops.submitted = make(map[EnvoyResourceName]xds.Resources)
	}
	ops.submitted[name] = clone
}

func (ops *envoyOps) getSubmitted(name EnvoyResourceName) (xds.Resources, bool) {
	ops.submittedMu.Lock()
	defer ops.submittedMu.Unlock()
	res, ok := ops.submitted[name]
	return res, ok
}

func (ops *envoyOps) deleteSubmitted(name EnvoyResourceName) {
	ops.submittedMu.Lock()
	defer ops.submittedMu.Unlock()
	delete(ops.submitted, name)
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
		txn := params.DB.WriteTxn(ops.resourceTable)
		changes, err := ops.resourceTable.Changes(txn)
		if err != nil {
			txn.Abort()
			close(initDone)
			return fmt.Errorf("tracking Envoy resource changes: %w", err)
		}
		// An empty initial update still starts embedded Envoy on demand.
		if err := ops.initializeResources(ctx, txn); err != nil {
			ops.log.Error("Failed to initialize envoy resource xDS cache", logfields.Error, err)
		}
		txn.Commit()
		// xDS waits for endpoint policy restoration, so release the fence before waiting for xDS.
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
// Envoy ACKs and records which resources were submitted.
func (ops *envoyOps) initializeResources(ctx context.Context, txn statedb.WriteTxn) error {
	initCtx, cancel := context.WithTimeout(ctx, maxSyncWaitTime)
	defer cancel()

	merged := xds.NewResources()
	for res := range ops.resourceTable.All(txn) {
		mergeXDSResources(&merged, res.Resources)
	}
	if err := ops.xds.UpdateEnvoyResources(initCtx, xds.NewResources(), merged, nil); err != nil {
		return err
	}

	for res := range ops.resourceTable.All(txn) {
		ops.recordSubmitted(res.Name, res.Resources)
		res = res.Clone()
		res.ReconciledResources = &res.Resources
		ops.resourceTable.Insert(txn, res)
	}
	return nil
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

	toDelete := xds.NewResources()
	if prev := res.ReconciledResources; prev != nil {
		mergeXDSResources(&toDelete, *prev)
	}
	if sub, ok := ops.getSubmitted(res.Name); ok {
		mergeXDSResources(&toDelete, sub)
	}
	if hasXDSResources(toDelete) {
		// Delete the resources that were actually submitted to xDS.
		if err := ops.xds.DeleteEnvoyResources(ctx, toDelete, nil); err != nil {
			return err
		}
		ops.deleteSubmitted(res.Name)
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
	} else if sub, ok := ops.getSubmitted(res.Name); ok {
		prevResources = sub
	}

	var allocationsToAck map[string]uint16
	var updatedListeners map[string]*envoy_config_listener.Listener
	for name := range res.AllocatedListeners.Members() {
		listener := resources.Listeners[name]
		if listener == nil {
			continue
		}
		// The parsed address may predate a bind retry, including a failed retry.
		port, err := ops.portAllocator.AllocateCRDProxyPort(name)
		if err != nil || port == 0 {
			return fmt.Errorf("listener port allocation for %q failed: %w", name, err)
		}
		previous := prevResources.Listeners[name].GetAddress().GetSocketAddress()
		// Reconciliation history can survive a concurrent withdrawal. Readiness
		// belongs to the current allocation, even when its numeric port is unchanged.
		readyPort, _, readyErr := ops.portAllocator.GetProxyPort(name)
		if readyErr != nil || readyPort != port || !res.ReconciledAllocatedListeners.Has(name) || previous == nil || previous.GetPortValue() != uint32(port) {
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
		ops.recordSubmitted(res.Name, resources)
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
		for name := range res.ReconciledAllocatedListeners.Members() {
			if !res.AllocatedListeners.Has(name) {
				if err := ops.portAllocator.ReleaseCRDProxyPort(name); err != nil {
					ops.log.Warn("Failed to release proxy port",
						logfields.Listener, name,
						logfields.Error, err)
				} else {
					portsChanged = true
				}
			}
		}

		if portsChanged || prevResources.ListenersAddedOrDeleted(&resources) {
			ops.policyTrigger.TriggerPolicyUpdates()
		}

		res.ReconciledResources = &resources
		res.ReconciledAllocatedListeners = res.AllocatedListeners

		// With the envoy resources successfully pushed to Envoy, set the proxy redirections
		// for the associated services.
		if res.Redirects.Len() > 0 || res.ReconciledRedirects.Len() > 0 {
			wtxn := ops.writer.WriteTxn()
			var applied part.Set[loadbalancer.ServiceName]
			for name, targets := range res.Redirects.All() {
				redirects := targets.resolve(&resources)
				svc, _, found := ops.writer.Services().Get(wtxn, loadbalancer.ServiceByName(name))
				if found && !svc.ProxyRedirects.Equal(redirects) {
					svc = svc.Clone()
					svc.ProxyRedirects = redirects
					ops.writer.UpsertService(wtxn, svc)
				}
				applied = applied.Set(name)
			}
			for name := range res.ReconciledRedirects.All() {
				if applied.Has(name) {
					continue
				}
				svc, _, found := ops.writer.Services().Get(wtxn, loadbalancer.ServiceByName(name))
				if found {
					svc = svc.Clone()
					svc.ProxyRedirects = nil
					ops.writer.UpsertService(wtxn, svc)
				}
			}
			wtxn.Commit()
			res.ReconciledRedirects = applied
		}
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
	params.JobGroup.Add(job.OneShot("envoy-reconciler", ops.Initializer(params, serving, initDone)))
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

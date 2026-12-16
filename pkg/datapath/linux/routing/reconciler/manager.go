// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package reconciler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	statedbReconciler "github.com/cilium/statedb/reconciler"

	"github.com/cilium/cilium/pkg/endpoint"
	endpointTypes "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/endpointstate"
	ipamOption "github.com/cilium/cilium/pkg/ipam/option"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/time"
)

const internalEndpointOwner = "internal"

type endpointRulesManager struct {
	enabled         bool
	ipamMode        string
	localEgressCIDR netip.Prefix

	logger          *slog.Logger
	db              *statedb.DB
	table           statedb.RWTable[*EndpointRules]
	endpointManager endpointmanager.EndpointManager
	restorer        promise.Promise[endpointstate.Restorer]
	initDone        func(statedb.WriteTxn)

	mu lock.Mutex
	// pending holds the latest owner-aware operation for each address while
	// endpoint restoration is in progress.
	pending map[netip.Addr]pendingEndpointRules
}

type pendingEndpointRules struct {
	owner   string
	deleted bool
}

var _ endpointmanager.Subscriber = (*endpointRulesManager)(nil)
var _ endpointmanager.EndpointRoutingWaiter = (*endpointRulesManager)(nil)

type endpointRulesManagerParams struct {
	cell.In

	Logger          *slog.Logger
	Lifecycle       cell.Lifecycle
	JobGroup        job.Group
	DB              *statedb.DB
	Table           statedb.RWTable[*EndpointRules]
	DaemonConfig    *option.DaemonConfig
	EndpointManager endpointmanager.EndpointManager
	Restorer        promise.Promise[endpointstate.Restorer]
}

func newEndpointRulesManager(p endpointRulesManagerParams) *endpointRulesManager {
	manager := &endpointRulesManager{
		ipamMode:        p.DaemonConfig.IPAMMode(),
		localEgressCIDR: p.DaemonConfig.IPv4EgressLocalCIDR,
		logger:          p.Logger,
		db:              p.DB,
		table:           p.Table,
		endpointManager: p.EndpointManager,
		restorer:        p.Restorer,
		pending:         map[netip.Addr]pendingEndpointRules{},
	}

	if p.DaemonConfig.DryMode || !isCloudIPAMMode(p.DaemonConfig.IPAMMode()) {
		return manager
	}

	if p.DaemonConfig.IPAMMode() == ipamOption.IPAMAlibabaCloud && p.DaemonConfig.EnableIPv6 {
		// AlibabaCloud only supplies IPv4 routing metadata. Keep the manager
		// enabled to reconcile IPv4, while rejecting actual IPv6 endpoints.
		p.Logger.Error("AlibabaCloud IPv6 endpoint routing reconciliation is not supported",
			logfields.Error, errors.New("routing metadata for IPv6 is not supported by AlibabaCloud IPAM"),
		)
	}

	manager.enabled = true

	txn := p.DB.WriteTxn(p.Table)
	manager.initDone = p.Table.RegisterInitializer(txn, "endpoint-restoration")
	txn.Commit()

	// Subscribe during cell registration so no restored endpoint event is lost.
	manager.endpointManager.Subscribe(manager)
	p.Lifecycle.Append(cell.Hook{
		OnStop: func(ctx cell.HookContext) error {
			manager.endpointManager.Unsubscribe(manager)
			return nil
		},
	})

	p.JobGroup.Add(job.OneShot(
		"initialize-cloud-endpoint-routing-rules",
		manager.initialize,
		job.WithRetry(-1, &job.ExponentialBackoff{
			Min: time.Second,
			Max: time.Minute,
		}),
	))

	return manager
}

func isCloudIPAMMode(ipamMode string) bool {
	return ipamMode == ipamOption.IPAMENI ||
		ipamMode == ipamOption.IPAMAzure ||
		ipamMode == ipamOption.IPAMAlibabaCloud
}

func (mgr *endpointRulesManager) initialize(ctx context.Context, health cell.Health) error {
	restorer, err := mgr.restorer.Await(ctx)
	if err != nil {
		return fmt.Errorf("wait for endpoint restorer: %w", err)
	}
	// Wait until every restored endpoint event is queued before enabling pruning.
	if err := restorer.WaitForEndpointRestoreWithoutRegeneration(ctx); err != nil {
		return fmt.Errorf("wait for endpoint restoration: %w", err)
	}

	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	txn := mgr.db.WriteTxn(mgr.table)
	defer txn.Abort()

	for address, pending := range mgr.pending {
		var err error
		if pending.deleted {
			err = mgr.handleEndpointDeletion(txn, []netip.Addr{address}, pending.owner)
		} else {
			err = mgr.handleEndpointCreation(txn, []netip.Addr{address}, pending.owner)
		}
		if err != nil {
			return err
		}
	}
	mgr.initDone(txn)
	txn.Commit()

	mgr.pending = nil

	health.OK(fmt.Sprintf("Published desired routing rules for %d endpoint addresses", mgr.table.NumObjects(mgr.db.ReadTxn())))

	return nil
}

func (mgr *endpointRulesManager) EndpointCreated(ep *endpoint.Endpoint) {
	if !endpointRulesRequired(ep) {
		return
	}

	mgr.handleEvent(endpointAddrs(ep), endpointRulesOwner(ep), false)
}

func (mgr *endpointRulesManager) EndpointDeleted(ep *endpoint.Endpoint, _ endpoint.DeleteConfig) {
	if !endpointRulesRequired(ep) {
		return
	}

	mgr.handleEvent(endpointAddrs(ep), endpointRulesOwner(ep), true)
}

func (mgr *endpointRulesManager) EndpointRestored(ep *endpoint.Endpoint) {
	if !endpointRulesRequired(ep) {
		return
	}
	mgr.handleEvent(endpointAddrs(ep), endpointRulesOwner(ep), false)
}

// WaitForEndpointRouting blocks endpoint creation until all desired routing
// objects for the endpoint have reached a terminal status in the reconciler.
func (mgr *endpointRulesManager) WaitForEndpointRouting(ctx context.Context, ep *endpoint.Endpoint) error {
	if !mgr.enabled || !endpointRulesRequired(ep) {
		return nil
	}

	owner := endpointRulesOwner(ep)
	for _, address := range endpointAddrs(ep) {
		if mgr.localEgressCIDR.Contains(address) {
			continue
		}
		if mgr.ipamMode == ipamOption.IPAMAlibabaCloud && address.Is6() {
			return fmt.Errorf("AlibabaCloud IPAM does not support IPv6 endpoint routing for %s", address)
		}
		if err := mgr.waitForRules(ctx, address, owner); err != nil {
			return err
		}
	}
	return nil
}

func (mgr *endpointRulesManager) waitForRules(
	ctx context.Context,
	address netip.Addr,
	owner string,
) error {
	var lastErr error

	for {
		rules, _, watch, found := mgr.table.GetWatch(
			mgr.db.ReadTxn(), endpointRulesAddressIndex.Query(address),
		)
		if found {
			if rules.Owner != owner {
				return fmt.Errorf("endpoint routing rules for %s belong to owner %q, not owner %q",
					address, rules.Owner, owner)
			}

			switch rules.Status.Kind {
			case statedbReconciler.StatusKindDone:
				return nil
			case statedbReconciler.StatusKindError:
				lastErr = errors.New(rules.Status.GetError())
			}
		}

		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("wait for endpoint routing rules for %s timed out: %w; last reconciliation error: %w",
					address, ctx.Err(), lastErr)
			}
			return fmt.Errorf("wait for endpoint routing rules %s timed out: %w", address, ctx.Err())
		case <-watch:
		}
	}
}

func (mgr *endpointRulesManager) handleEvent(
	addresses []netip.Addr,
	owner string,
	deleted bool,
) {
	if mgr.ipamMode == ipamOption.IPAMAlibabaCloud {
		filtered := make([]netip.Addr, 0, len(addresses))
		for _, address := range addresses {
			if address.Is4() {
				filtered = append(filtered, address)
			}
		}
		addresses = filtered
	}

	// Node-local IPv4 uses the host routes, independent of the pod's IPv6 ENI.
	if mgr.localEgressCIDR.IsValid() {
		filtered := make([]netip.Addr, 0, len(addresses))
		for _, address := range addresses {
			if !mgr.localEgressCIDR.Contains(address) {
				filtered = append(filtered, address)
			}
		}
		addresses = filtered
	}

	if len(addresses) == 0 {
		return
	}

	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	if initialized, _ := mgr.table.Initialized(mgr.db.ReadTxn()); !initialized {
		mgr.queuePending(addresses, owner, deleted)
		return
	}

	txn := mgr.db.WriteTxn(mgr.table)
	defer txn.Abort()

	var err error
	if deleted {
		err = mgr.handleEndpointDeletion(txn, addresses, owner)
	} else {
		err = mgr.handleEndpointCreation(txn, addresses, owner)
	}
	if err != nil {
		mgr.logger.Error("Failed to handle endpoint event",
			logfields.Error, err,
			logfields.Addresses, addresses,
		)
		return
	}

	txn.Commit()
}

// queuePending records the latest desired endpoint owner for each address
// while the initial state is being restored.
func (mgr *endpointRulesManager) queuePending(
	addresses []netip.Addr,
	owner string,
	deleted bool,
) {
	for _, address := range addresses {
		current, found := mgr.pending[address]
		// A different owner means that a replacement endpoint now owns
		// this address, so ignore the delayed deletion for the old one.
		if deleted && found && current.owner != owner {
			continue
		}
		mgr.pending[address] = pendingEndpointRules{
			owner:   owner,
			deleted: deleted,
		}
	}
}

func (mgr *endpointRulesManager) handleEndpointCreation(txn statedb.WriteTxn, addresses []netip.Addr, owner string) error {
	for _, address := range addresses {
		current, _, found := mgr.table.Get(txn, endpointRulesAddressIndex.Query(address))
		if found && current.Owner == owner {
			// This endpoint already owns the desired state.
			continue
		}

		if _, _, err := mgr.table.Insert(txn, &EndpointRules{
			Address: address,
			Owner:   owner,
			Status:  statedbReconciler.StatusPending(),
		}); err != nil {
			return fmt.Errorf("failed to insert desired endpoint routing rules for %s: %w", address, err)
		}
	}
	return nil
}

func (mgr *endpointRulesManager) handleEndpointDeletion(
	txn statedb.WriteTxn,
	addresses []netip.Addr,
	owner string,
) error {
	for _, address := range addresses {
		current, _, found := mgr.table.Get(txn, endpointRulesAddressIndex.Query(address))
		if !found {
			continue
		}
		// A different owner means that a replacement endpoint
		// now owns this address, so ignore the delayed deletion for the old one.
		if current.Owner != owner {
			continue
		}
		if _, _, err := mgr.table.Delete(txn, current); err != nil {
			return fmt.Errorf("failed to delete desired endpoint routing rules for %s: %w", address, err)
		}
	}
	return nil
}

func endpointRulesRequired(ep *endpoint.Endpoint) bool {
	if ep.IsHost() {
		return false
	}

	if ep.IsProperty(endpointTypes.PropertyFakeEndpoint) {
		return false
	}

	if ep.DatapathConfiguration.ExternalIpam {
		return false
	}

	return true
}

func endpointAddrs(ep *endpoint.Endpoint) []netip.Addr {
	addrs := make([]netip.Addr, 0, 2)
	if addr := ep.IPv4Address(); addr.IsValid() {
		addrs = append(addrs, addr)
	}
	if addr := ep.IPv6Address(); addr.IsValid() {
		addrs = append(addrs, addr)
	}
	return addrs
}

func endpointRulesOwner(ep *endpoint.Endpoint) string {
	if cniAttachmentID := ep.GetCNIAttachmentID(); cniAttachmentID != "" {
		return cniAttachmentID
	}
	return internalEndpointOwner
}

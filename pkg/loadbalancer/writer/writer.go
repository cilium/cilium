// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package writer

import (
	"context"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/node"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/source"
	"github.com/cilium/cilium/pkg/time"
)

// Writer provides validated write access to the service load-balancing state.
type Writer struct {
	config loadbalancer.Config
	log    *slog.Logger

	nodeName string

	db        *statedb.DB
	nodeAddrs statedb.Table[tables.NodeAddress]
	svcs      statedb.RWTable[*loadbalancer.Service]
	fes       statedb.RWTable[*loadbalancer.Frontend]
	bes       statedb.RWTable[*loadbalancer.Backend]
	nodes     statedb.Table[*node.LocalNode]

	sourcePriorities map[source.Source]uint8 // The smaller the int, the more preferred the source. Use via sourcePriority().

	selectBackendsFunc         SelectBackendsFunc
	isServiceHealthCheckedFunc IsServiceHealthCheckedFunc
	frontendSourceRangesFunc   FrontendSourceRangesFunc
}

type SelectBackendsFunc = func(statedb.ReadTxn, iter.Seq2[*loadbalancer.Backend, statedb.Revision], *loadbalancer.Service, *loadbalancer.Frontend) iter.Seq2[*loadbalancer.Backend, statedb.Revision]

type IsServiceHealthCheckedFunc = func(*loadbalancer.Service) bool

type FrontendSourceRangesFunc = func(*loadbalancer.Service, *loadbalancer.Frontend) (loadbalancer.SVCSourceRangesPolicy, []netip.Prefix, bool)

// Backends for the local cluster are associated with ID 0, regardless of the real cluster id.
const LocalClusterID = 0

type writerParams struct {
	cell.In

	Log           *slog.Logger
	Config        loadbalancer.Config
	DB            *statedb.DB
	NodeAddresses statedb.Table[tables.NodeAddress]
	Services      statedb.RWTable[*loadbalancer.Service]
	Frontends     statedb.RWTable[*loadbalancer.Frontend]
	Backends      statedb.RWTable[*loadbalancer.Backend]
	Nodes         statedb.Table[*node.LocalNode]

	SourcePriorities source.Sources
}

func NewWriter(p writerParams) (*Writer, error) {
	w := &Writer{
		config:           p.Config,
		log:              p.Log,
		nodeName:         nodeTypes.GetName(),
		db:               p.DB,
		bes:              p.Backends,
		fes:              p.Frontends,
		svcs:             p.Services,
		nodes:            p.Nodes,
		nodeAddrs:        p.NodeAddresses,
		sourcePriorities: priorityMapFromSlice(p.SourcePriorities),
	}
	w.selectBackendsFunc = w.DefaultSelectBackends
	return w, nil
}

func (w *Writer) SetSelectBackendsFunc(fn SelectBackendsFunc) {
	w.selectBackendsFunc = fn
}

func (w *Writer) SetIsServiceHealthCheckedFunc(fn IsServiceHealthCheckedFunc) {
	w.isServiceHealthCheckedFunc = fn
}

func (w *Writer) SetFrontendSourceRangesFunc(fn FrontendSourceRangesFunc) {
	w.frontendSourceRangesFunc = fn
}

// SelectBackends filters backends associated with [svc]. If [optionalFrontend] is non-nil, then backends are further filtered
// by frontend IP family, protocol and port name.
func (w *Writer) SelectBackends(txn statedb.ReadTxn, bes iter.Seq2[*loadbalancer.Backend, statedb.Revision], svc *loadbalancer.Service, optionalFrontend *loadbalancer.Frontend) iter.Seq2[*loadbalancer.Backend, statedb.Revision] {
	selectedBackends := w.selectBackendsFunc(txn, bes, svc, optionalFrontend)

	// return all selected backends for services that should not be health checked
	if w.isServiceHealthCheckedFunc == nil || !w.isServiceHealthCheckedFunc(svc) {
		return selectedBackends
	}

	return func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {
		for be, rev := range selectedBackends {

			// filter backends that haven't been health checked yet
			if be.State == loadbalancer.BackendStateActive && be.UnhealthyUpdatedAt == nil {
				continue
			}

			if !yield(be, rev) {
				return
			}
		}
	}
}

// SelectBackendsForHealthChecking filters backends associated with [svc]. If [optionalFrontend] is non-nil, then backends are further filtered
// by frontend IP family, protocol and port name.
func (w *Writer) SelectBackendsForHealthChecking(txn statedb.ReadTxn, bes iter.Seq2[*loadbalancer.Backend, statedb.Revision], svc *loadbalancer.Service, optionalFrontend *loadbalancer.Frontend) iter.Seq2[*loadbalancer.Backend, statedb.Revision] {
	return w.selectBackendsFunc(txn, bes, svc, optionalFrontend)
}

// BackendsForService returns all backends associated with a given service without any filtering.
func (w *Writer) BackendsForService(txn statedb.ReadTxn, svc loadbalancer.ServiceName) (iter.Seq2[*loadbalancer.Backend, statedb.Revision], <-chan struct{}) {
	bes, watch := loadbalancer.ListBackendsByServiceName(txn, w.bes, svc)
	return loadbalancer.PreferredBackendsByAddress(bes), watch
}

func priorityMapFromSlice(s source.Sources) map[source.Source]uint8 {
	ans := make(map[source.Source]uint8)
	for i, src := range s {
		ans[src] = uint8(i)
	}
	return ans
}

func (w *Writer) sourcePriority(s source.Source) uint8 {
	p, ok := w.sourcePriorities[s]
	if !ok {
		return uint8(len(w.sourcePriorities))
	}
	return p
}

func (w *Writer) IsEnabled() bool {
	return w != nil
}

// RegisterInitializer registers a component as an initializer to the load-balancing
// tables. This blocks pruning of data until this and all other registered initializers
// have called the returned 'complete' function.
func (w *Writer) RegisterInitializer(name string) (complete func(*WriteTxn)) {
	txn := w.WriteTxn()
	compFE := w.fes.RegisterInitializer(txn, name)
	compBE := w.bes.RegisterInitializer(txn, name)
	compSVC := w.svcs.RegisterInitializer(txn, name)
	txn.Commit()
	return func(wtxn *WriteTxn) {
		compFE(wtxn.WriteTxn)
		compBE(wtxn.WriteTxn)
		compSVC(wtxn.WriteTxn)
	}
}

// WaitForInitializers blocks until either the context is cancelled or all load
// balancing tables(Services, Backends, Frontends) are initialized.
func (w *Writer) WaitForInitializers(ctx context.Context) (err error) {
	tbls := []statedb.TableMeta{w.Frontends(), w.Backends(), w.Services()}
	wg := sync.WaitGroup{}

	for _, tbl := range tbls {
		wg.Go(func() {
			_, initDone := tbl.Initialized(w.ReadTxn())
			select {
			case <-ctx.Done():
			case <-initDone:
			}
		})
	}

	wg.Wait()
	return ctx.Err()
}

// Services returns the service table for reading.
// Convenience method for reducing dependencies.
func (w *Writer) Services() statedb.Table[*loadbalancer.Service] {
	return w.svcs
}

// Frontends returns the frontend table for reading.
// Convenience method for reducing dependencies.
func (w *Writer) Frontends() statedb.Table[*loadbalancer.Frontend] {
	return w.fes
}

// Backends returns the backend table for reading.
// Convenience method for reducing dependencies.
func (w *Writer) Backends() statedb.Table[*loadbalancer.Backend] {
	return w.bes
}

// ReadTxn returns a StateDB read transaction. Convenience method to
// be used with the above table getters.
func (w *Writer) ReadTxn() statedb.ReadTxn {
	return w.db.ReadTxn()
}

type WriteTxn struct {
	statedb.WriteTxn
}

// WriteTxn returns a write transaction against services & backends and other additional
// tables to be used with the methods of [Writer]. The returned transaction MUST be
// Abort()'ed or Commit()'ed.
func (w *Writer) WriteTxn(extraTables ...statedb.TableMeta) *WriteTxn {
	if len(extraTables) == 0 {
		return &WriteTxn{w.db.WriteTxn(w.svcs, w.bes, w.fes)}
	}
	return &WriteTxn{
		w.db.WriteTxn(append(extraTables, w.svcs, w.bes, w.fes)...),
	}
}

func (w *Writer) UpsertService(txn *WriteTxn, svc *loadbalancer.Service) (old *loadbalancer.Service, err error) {
	old, _, found := w.svcs.Get(txn, loadbalancer.ServiceByName(svc.Name))
	if found && old.DeepEqual(svc) {
		return old, nil
	}

	old, _, err = w.svcs.Insert(txn, svc)
	if err == nil {
		err = w.updateServiceReferences(txn, svc)
	}
	return old, err
}

func (w *Writer) UpsertFrontend(txn *WriteTxn, params loadbalancer.FrontendParams) (old *loadbalancer.Frontend, err error) {
	if err := w.validateFrontends(txn, params); err != nil {
		return nil, err
	}

	// Lookup the service associated with the frontend. A frontend cannot be added
	// without the service already existing.
	svc, _, found := w.svcs.Get(txn, loadbalancer.ServiceByName(params.ServiceName))
	if !found {
		return nil, loadbalancer.ErrServiceNotFound
	}
	return w.upsertFrontendParams(txn, params, svc)
}

func (w *Writer) DeleteFrontend(txn *WriteTxn, addr loadbalancer.L3n4Addr) {
	fe, _, found := w.fes.Get(txn, loadbalancer.FrontendByAddress(addr))
	if found {
		w.fes.Delete(txn, fe)
	}
}

func (w *Writer) UpdateBackendHealth(txn *WriteTxn, serviceName loadbalancer.ServiceName, backend loadbalancer.L3n4Addr, healthy bool) (bool, error) {
	found := false
	changed := false
	now := time.Now()
	bes, _ := loadbalancer.ListBackendsByServiceNameAndAddress(txn, w.bes, serviceName, backend)
	for be := range bes {
		found = true
		// Keep existing timestamp when no state change is needed.
		if be.Unhealthy == !healthy && be.UnhealthyUpdatedAt != nil {
			continue
		}
		changed = true
		be := be.Clone()
		be.Unhealthy = !healthy
		be.UnhealthyUpdatedAt = &now
		if _, _, err := w.bes.Insert(txn, be); err != nil {
			return false, err
		}
	}
	if !found {
		return changed, loadbalancer.ErrServiceNotFound
	}
	if !changed {
		return false, nil
	}
	return true, w.RefreshFrontends(txn, serviceName)
}

func (w *Writer) upsertFrontendParams(txn *WriteTxn, params loadbalancer.FrontendParams, svc *loadbalancer.Service) (old *loadbalancer.Frontend, err error) {
	if params.ServicePort == 0 {
		params.ServicePort = params.Address.Port()
	}
	old, _, found := w.fes.Get(txn, loadbalancer.FrontendByAddress(params.Address))
	if found && !loadbalancer.IsFrontendUpdated(old, params, svc) {
		return old, nil
	}

	fe := &loadbalancer.Frontend{
		FrontendParams: params,
		Service:        svc,
	}
	if found {
		fe.ID = old.ID
		fe.RedirectTo = old.RedirectTo
	}

	w.refreshFrontendSourceRanges(fe)
	w.refreshFrontend(txn, fe)
	_, _, err = w.fes.Insert(txn, fe)
	return old, err
}

// isNodePortConflict reports whether addr is a NodePort-eligible node address within the NodePort range.
// Such a frontend would suppress NodePort expansion and cause a gap after deletion. See #44730.
func (w *Writer) isNodePortConflict(txn statedb.ReadTxn, addr loadbalancer.L3n4Addr) bool {
	port := addr.Port()
	if port < w.config.NodePortMin || port > w.config.NodePortMax {
		return false
	}
	ip := addr.AddrCluster().Addr()
	for na := range w.nodeAddrs.List(txn, tables.NodeAddressesByNodePort(true)) {
		if na.Addr == ip {
			return true
		}
	}
	return false
}

// validateFrontends checks that the frontends being added are not already owned by other
// services.
func (w *Writer) validateFrontends(txn *WriteTxn, fes ...loadbalancer.FrontendParams) error {
	return w.validateFrontendsForService(txn, nil, fes...)
}

// canKubernetesServiceReplaceLocalRedirect reports whether an incoming frontend for a
// Kubernetes service can replace an existing LocalRedirect frontend. This is desirable
// where an addressMatcher has been configured on an IP address assigned to a Service.
func canKubernetesServiceReplaceLocalRedirect(
	svc *loadbalancer.Service,
	incoming loadbalancer.SVCType,
	existing loadbalancer.SVCType,
) bool {
	if svc == nil || svc.Source != source.Kubernetes {
		return false
	}

	switch incoming {
	case loadbalancer.SVCTypeClusterIP,
		loadbalancer.SVCTypeLoadBalancer,
		loadbalancer.SVCTypeExternalIPs,
		loadbalancer.SVCTypeHostPort,
		loadbalancer.SVCTypeNodePort:
		// Only addressMatcher LRPs create frontends of type LocalRedirect.
		return existing == loadbalancer.SVCTypeLocalRedirect
	default:
		return false
	}
}

func (w *Writer) validateFrontendsForService(txn *WriteTxn, svc *loadbalancer.Service, fes ...loadbalancer.FrontendParams) error {
	// Validate that the frontends are not owned by other services.
	for _, params := range fes {
		fe, _, found := w.fes.Get(txn, loadbalancer.FrontendByAddress(params.Address))
		if found && !fe.ServiceName.Equal(params.ServiceName) {
			if canKubernetesServiceReplaceLocalRedirect(svc, params.Type, fe.Type) {
				continue
			}
			return fmt.Errorf("%w: %s is owned by %s", loadbalancer.ErrFrontendConflict, params.Address.StringWithProtocol(), fe.ServiceName)
		}
	}
	return nil
}

// UpsertServiceAndFrontends upserts the service and updates the set of associated frontends.
// Any frontends that do not exist in the new set are deleted.
func (w *Writer) UpsertServiceAndFrontends(txn *WriteTxn, svc *loadbalancer.Service, fes ...loadbalancer.FrontendParams) error {
	// Filter out LB/ExternalIP frontends conflicting with NodePort expansion. See #44730.
	filtered := fes[:0] // reuse the backing array
	for _, fe := range fes {
		if (fe.Type == loadbalancer.SVCTypeLoadBalancer || fe.Type == loadbalancer.SVCTypeExternalIPs) &&
			w.isNodePortConflict(txn, fe.Address) {
			w.log.Warn("Skipping LB/ExternalIP frontend conflicting with NodePort",
				logfields.Address, fe.Address,
				logfields.ServiceName, svc.Name,
				logfields.NodePortMin, w.config.NodePortMin,
				logfields.NodePortMax, w.config.NodePortMax,
			)
			continue
		}
		filtered = append(filtered, fe)
	}
	fes = filtered

	if err := w.validateFrontendsForService(txn, svc, fes...); err != nil {
		return err
	}

	old, _, found := w.svcs.Get(txn, loadbalancer.ServiceByName(svc.Name))
	if found && old.DeepEqual(svc) {
		// Service has not changed, skip the insert and use the old pointer
		svc = old
	} else {
		_, _, err := w.svcs.Insert(txn, svc)
		if err != nil {
			return err
		}
	}

	addrs := sets.New[loadbalancer.L3n4Addr]()

	// Upsert the new frontends
	for _, params := range fes {
		params.ServiceName = svc.Name
		if _, err := w.upsertFrontendParams(txn, params, svc); err != nil {
			return err
		}
		addrs.Insert(params.Address)
	}

	// Delete orphan frontends
	for fe := range w.fes.List(txn, loadbalancer.FrontendByServiceName(svc.Name)) {
		if !addrs.Has(fe.Address) {
			if _, _, err := w.fes.Delete(txn, fe); err != nil {
				return err
			}
		}
	}

	return nil
}

func (w *Writer) updateServiceReferences(txn *WriteTxn, svc *loadbalancer.Service) error {
	for fe := range w.fes.List(txn, loadbalancer.FrontendByServiceName(svc.Name)) {
		fe = fe.Clone()
		fe.Status = reconciler.StatusPending()
		fe.Service = svc
		w.refreshFrontendSourceRanges(fe)
		if _, _, err := w.fes.Insert(txn, fe); err != nil {
			return err
		}
	}
	return nil
}

func (w *Writer) refreshFrontend(txn statedb.ReadTxn, fe *loadbalancer.Frontend) {
	fe.Status = reconciler.StatusPending()
	svc := fe.Service
	if fe.RedirectTo != nil {
		var found bool
		svc, _, found = w.svcs.Get(txn, loadbalancer.ServiceByName(*fe.RedirectTo))
		if !found {
			return
		}
	}
	bes, _ := w.BackendsForService(txn, svc.Name)
	fe.Backends = loadbalancer.BackendsSeq2(w.SelectBackends(txn, bes, svc, fe))
	fe.HealthCheckBackends = loadbalancer.BackendsSeq2(w.SelectBackendsForHealthChecking(txn, bes, svc, fe))
}

func (w *Writer) refreshFrontendSourceRanges(fe *loadbalancer.Frontend) {
	if w.frontendSourceRangesFunc != nil {
		// frontendSourceRangesFunc can override sourceRanges enforcement per frontend
		policy, sourceRanges, ok := w.frontendSourceRangesFunc(fe.Service, fe)
		if ok {
			fe.SourceRangesPolicy = policy
			fe.SourceRanges = slices.Clone(sourceRanges)
			return
		}
	}

	fe.SourceRangesPolicy = fe.Service.GetSourceRangesPolicy()
	fe.SourceRanges = slices.Clone(fe.Service.SourceRanges)
}

func (w *Writer) RefreshFrontends(txn *WriteTxn, name loadbalancer.ServiceName) error {
	for fe := range w.fes.List(txn, loadbalancer.FrontendByServiceName(name)) {
		fe = fe.Clone()
		w.refreshFrontend(txn, fe)
		if _, _, err := w.fes.Insert(txn, fe); err != nil {
			return err
		}
	}
	return nil
}

func matchesFrontend(be *loadbalancer.Backend, fe *loadbalancer.Frontend) bool {
	if fe == nil {
		return true
	}
	if !be.Address.Compatible(fe.Address) {
		return false
	}
	if fe.PortName != "" && len(be.PortNames) > 0 {
		if !slices.Contains(be.PortNames, string(fe.PortName)) {
			return false
		}
	}
	return true
}

// topologyPreferenceCandidate reports whether a backend should participate in
// same-node and same-zone preference decisions. This mirrors kube-proxy's
// behaviour where topology hint validation considers Ready endpoints only.
func (w *Writer) topologyPreferenceCandidate(svc *loadbalancer.Service, be *loadbalancer.Backend) bool {
	// Only backends that are actively serving may drive topology preference.
	// This excludes terminating, not-yet-serving and quarantined backends so
	// that a same-node backend which is starting up (or draining) does not win
	// the preference and pin traffic to a backend that cannot serve, instead
	// of falling back to ready remote backends. Mirrors kube-proxy, which only
	// considers Ready endpoints for topology hints.
	if be.State != loadbalancer.BackendStateActive {
		return false
	}

	if w.isServiceHealthCheckedFunc == nil || !w.isServiceHealthCheckedFunc(svc) {
		return true
	}

	// Health-checked services should only prefer backends that are currently
	// usable. Otherwise a quarantined or not-yet-checked local backend would
	// suppress fallback to healthy remote backends.
	return !be.Unhealthy && be.UnhealthyUpdatedAt != nil
}

// backendTerminating reports whether the backend is in a terminating state.
func backendTerminating(be *loadbalancer.Backend) bool {
	return be.State == loadbalancer.BackendStateTerminating ||
		be.State == loadbalancer.BackendStateTerminatingNotServing
}

func (w *Writer) DefaultSelectBackends(txn statedb.ReadTxn, bes iter.Seq2[*loadbalancer.Backend, statedb.Revision], svc *loadbalancer.Service, fe *loadbalancer.Frontend) iter.Seq2[*loadbalancer.Backend, statedb.Revision] {
	onlyLocal := false
	isLocalProxyDelegation := func(loadbalancer.L3n4Addr) bool { return true }
	if fe != nil {
		onlyLocal = shouldUseLocalBackends(fe)
	} else {
		onlyLocal = svc.ExtTrafficPolicy == loadbalancer.SVCTrafficPolicyLocal

		// For proxy delegation we will consider backends that have a node IP as their
		// address as "local" when external traffic policy is set to local.
		if svc.GetProxyDelegation() != loadbalancer.SVCProxyDelegationNone {
			if node, _, found := w.nodes.Get(txn, node.LocalNodeQuery); found {
				isLocalProxyDelegation = func(addr loadbalancer.L3n4Addr) bool {
					return node.IsNodeIP(addr.Addr()) != ""
				}
			}
		}
	}

	// Check for preferSameNode first
	if w.config.EnableServiceTopology && fe != nil && fe.Service.TrafficDistribution == loadbalancer.TrafficDistributionPreferSameNode {
		candidatesFound := false
		for be := range bes {
			if be.NodeName != w.nodeName {
				continue
			}
			if !matchesFrontend(be, fe) {
				continue
			}
			if !w.topologyPreferenceCandidate(svc, be) {
				continue
			}
			candidatesFound = true
			break
		}

		if candidatesFound {
			return func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {
				for be, rev := range bes {
					if !matchesFrontend(be, fe) {
						continue
					}
					// Keep terminating backends selected regardless of the
					// same-node preference so that their established
					// connections can drain.
					if !backendTerminating(be) {
						if be.NodeName != w.nodeName {
							continue
						}
						if !w.topologyPreferenceCandidate(svc, be) {
							continue
						}
					}
					if !yield(be, rev) {
						return
					}
				}
			}
		}
	}

	// Check whether the [Backend.ForZones] hints should be consulted when
	// selecting a backend. PreferSameNode falls back to the zone hints when
	// no same-node backend was found above, as specified in KEP-3015.
	checkZoneHints := false
	var thisZone *string
	if node, _, found := w.nodes.Get(txn, node.LocalNodeQuery); found {
		if zone := node.Labels[corev1.LabelTopologyZone]; zone != "" {
			thisZone = &zone
		}
	}
	if w.config.EnableServiceTopology &&
		thisZone != nil &&
		fe != nil && fe.RedirectTo == nil &&
		(fe.Service.TrafficDistribution == loadbalancer.TrafficDistributionPreferClose ||
			fe.Service.TrafficDistribution == loadbalancer.TrafficDistributionPreferSameZone ||
			fe.Service.TrafficDistribution == loadbalancer.TrafficDistributionPreferSameNode) {
		// Topology-aware routing enabled. See if we can find any backends fitting
		// for our zone. If we don't find any we fall back to default behaviour.
		// https://kubernetes.io/docs/concepts/services-networking/topology-aware-routing/#safeguards
		candidatesFound, missingHints := false, false
		for be := range bes {
			if !matchesFrontend(be, fe) {
				continue
			}
			if onlyLocal {
				if len(be.NodeName) != 0 && be.NodeName != w.nodeName {
					continue
				}
				if !isLocalProxyDelegation(be.Address) {
					continue
				}
			}
			if !w.topologyPreferenceCandidate(svc, be) {
				continue
			}

			if be.Zone != nil && len(be.Zone.ForZones) > 0 {
				if !candidatesFound && slices.Contains(be.Zone.ForZones, *thisZone) {
					candidatesFound = true
				}
			} else {
				missingHints = true
				break
			}
		}
		checkZoneHints = candidatesFound && !missingHints
	}

	return func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {
		// NOTE: [txn] is no longer valid here. Use it outside this closure.

		for be, rev := range bes {
			if !matchesFrontend(be, fe) {
				continue
			}
			if onlyLocal {
				if len(be.NodeName) != 0 && be.NodeName != w.nodeName {
					continue
				}
				if !isLocalProxyDelegation(be.Address) {
					continue
				}
			}
			if checkZoneHints {
				if be.Zone == nil ||
					!slices.Contains(be.Zone.ForZones, *thisZone) {
					// A terminating backend has no zone hints. Keep it
					// selected so that it stays in the datapath maps and
					// its established connections can drain.
					if !backendTerminating(be) {
						continue
					}
				}
			}
			if !yield(be, rev) {
				return
			}
		}
	}
}

func (w *Writer) DeleteServiceAndFrontends(txn *WriteTxn, name loadbalancer.ServiceName) (*loadbalancer.Service, error) {
	svc, _, found := w.svcs.Get(txn, loadbalancer.ServiceByName(name))
	if !found {
		return nil, statedb.ErrObjectNotFound
	}
	return svc, w.deleteService(txn, svc)
}

func (w *Writer) deleteService(txn *WriteTxn, svc *loadbalancer.Service) error {
	// Delete the frontends
	for fe := range w.fes.List(txn, loadbalancer.FrontendByServiceName(svc.Name)) {
		if _, _, err := w.fes.Delete(txn, fe); err != nil {
			return err
		}
	}

	// And finally delete the service itself.
	_, _, err := w.svcs.Delete(txn, svc)
	return err
}

// DeleteServicesBySource deletes all services from the specific source. This is used to
// implement "resynchronization", for example with K8s when the Watch() call fails and we need
// to start over with a List().
func (w *Writer) DeleteServicesBySource(txn *WriteTxn, source source.Source) error {
	// Iterating over all as this is a rare operation and it would be costly
	// to always index by source.
	for svc := range w.svcs.All(txn) {
		if svc.Source == source {
			if err := w.deleteService(txn, svc); err != nil {
				return err
			}
		}
	}
	return nil
}

// DeletesBackendsBySource deletes all backends from the specific source.
func (w *Writer) DeleteBackendsBySource(txn *WriteTxn, source source.Source) error {
	// Iterating over all as this is a rare operation and it would be costly
	// to always index by source.
	refs := sets.New[loadbalancer.ServiceName]()
	for be := range w.bes.All(txn) {
		if be.Source == source {
			refs.Insert(be.ServiceName)
			if _, _, err := w.bes.Delete(txn, be); err != nil {
				return err
			}
		}
	}
	for svc := range refs {
		if err := w.RefreshFrontends(txn, svc); err != nil {
			return err
		}
	}
	return nil
}

// UpsertBackends adds/updates backends for the given service.
func (w *Writer) UpsertBackends(txn *WriteTxn, serviceName loadbalancer.ServiceName, source source.Source, clusterID uint32, bes iter.Seq[loadbalancer.Backend]) error {
	changed, err := w.updateBackends(txn, serviceName, source, clusterID, bes)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	return w.RefreshFrontends(txn, serviceName)
}

func (w *Writer) UpsertAndReleaseBackends(txn *WriteTxn, serviceName loadbalancer.ServiceName, source source.Source, clusterID uint32, new iter.Seq[loadbalancer.Backend], orphans iter.Seq[loadbalancer.L3n4Addr]) error {
	// Remove orphaned backends first since [new] might again add them back.
	hadOrphan := false
	srcPrio := w.sourcePriority(source)

	deleteKey := loadbalancer.Backend{
		ServiceName: serviceName,
	}
	deleteKey.SetSourcePriority(srcPrio)
	for addr := range orphans {
		deleteKey.Address = addr
		_, found, err := w.bes.Delete(txn, &deleteKey)
		if err != nil {
			return err
		}
		hadOrphan = hadOrphan || found
	}

	changed, err := w.updateBackends(txn, serviceName, source, clusterID, new)
	if err != nil {
		return err
	}

	if hadOrphan || changed {
		return w.RefreshFrontends(txn, serviceName)
	}
	return nil
}

// SetBackends sets the backends associated with a service. Existing backends from this source that
// are associated with the service but are not given are released.
func (w *Writer) SetBackends(txn *WriteTxn, name loadbalancer.ServiceName, source source.Source, bes ...loadbalancer.Backend) error {
	return w.SetBackendsOfCluster(txn, name, source, LocalClusterID, bes...)
}

// SetBackendsOfCluster sets the backends associated with a service from the specified cluster. It will
// not affect the backends from other clusters associated with the service.
func (w *Writer) SetBackendsOfCluster(txn *WriteTxn, name loadbalancer.ServiceName, source source.Source, clusterID uint32, bes ...loadbalancer.Backend) error {
	addrs := sets.New[loadbalancer.L3n4Addr]()
	for _, be := range bes {
		addrs.Insert(be.Address)
	}

	_, err := w.updateBackends(txn, name, source, clusterID, slices.Values(bes))
	if err != nil {
		return err
	}

	// Release orphaned backends, e.g. all backends from this source referencing this
	// service that were not updated, i.e. have old revision.
	serviceBackends, _ := loadbalancer.ListBackendsByServiceName(txn, w.bes, name)
	for be := range serviceBackends {
		if addrs.Has(be.Address) {
			continue
		}
		if be.Source != source || be.ClusterID != clusterID {
			continue
		}
		if _, _, err := w.bes.Delete(txn, be); err != nil {
			return err
		}
	}

	// Recompute the backends associated with each frontend.
	return w.RefreshFrontends(txn, name)
}

func (w *Writer) updateBackends(txn *WriteTxn, serviceName loadbalancer.ServiceName, source source.Source, clusterID uint32, bes iter.Seq[loadbalancer.Backend]) (bool, error) {
	changed := false
	srcPrio := w.sourcePriority(source)
	for be := range bes {
		be.Source = source
		be.ClusterID = clusterID
		be.SetSourcePriority(srcPrio)
		be.ServiceName = serviceName

		key := loadbalancer.BackendKey{
			ServiceName:    serviceName,
			Address:        be.Address,
			SourcePriority: srcPrio,
		}

		if old, _, ok := w.bes.Get(txn, loadbalancer.BackendByKey(key)); ok {
			// Preserve health information.
			be.Unhealthy = old.Unhealthy
			be.UnhealthyUpdatedAt = old.UnhealthyUpdatedAt
			if old.DeepEqual(&be) {
				// None of the parameters have changed. Skip the update.
				continue
			}
		}

		changed = true
		// Clone the backend right before inserting it to avoid making be escape
		// to the heap on every backend, even if it doesn't end up being inserted.
		beCopy := be
		if _, _, err := w.bes.Insert(txn, &beCopy); err != nil {
			return false, err
		}
	}
	return changed, nil
}

func (w *Writer) DeleteBackendsOfService(txn *WriteTxn, name loadbalancer.ServiceName, src source.Source) error {
	return w.DeleteBackendsOfServiceFromCluster(txn, name, src, LocalClusterID)
}

func (w *Writer) DeleteBackendsOfServiceFromCluster(txn *WriteTxn, name loadbalancer.ServiceName, src source.Source, clusterID uint32) error {
	var toDelete []*loadbalancer.Backend
	bes, _ := loadbalancer.ListBackendsByServiceName(txn, w.bes, name)
	for be := range bes {
		if be.Source == src && be.ClusterID == clusterID {
			toDelete = append(toDelete, be)
		}
	}
	for _, be := range toDelete {
		if _, _, err := w.bes.Delete(txn, be); err != nil {
			return err
		}
	}
	return w.RefreshFrontends(txn, name)
}

func (w *Writer) DeleteBackendsByAddress(txn *WriteTxn, name loadbalancer.ServiceName, src source.Source, clusterID uint32, addrs iter.Seq[loadbalancer.L3n4Addr]) error {
	changed := false
	for addr := range addrs {
		bes := w.bes.List(txn, loadbalancer.BackendByAddress(addr))
		for be := range bes {
			if be.ServiceName == name && be.Source == src && be.ClusterID == clusterID {
				if _, _, err := w.bes.Delete(txn, be); err != nil {
					return err
				}
			}
			changed = true
		}
	}
	if changed {
		return w.RefreshFrontends(txn, name)
	}
	return nil
}

func (w *Writer) SetRedirectTo(txn *WriteTxn, fe *loadbalancer.Frontend, to *loadbalancer.ServiceName) {
	if to == nil && fe.RedirectTo == nil {
		return
	}

	if to != nil && fe.RedirectTo != nil && to.Equal(*fe.RedirectTo) {
		return
	}

	fe = fe.Clone()
	fe.RedirectTo = to
	w.refreshFrontend(txn, fe)
	w.fes.Insert(txn, fe)
}

func (w *Writer) DebugDump(txn statedb.ReadTxn, to io.Writer) {
	tw := tabwriter.NewWriter(to, 5, 0, 3, ' ', 0)

	fmt.Fprintln(tw, "--- Services ---")
	fmt.Fprintln(tw, strings.Join((*loadbalancer.Service)(nil).TableHeader(), "\t"))
	for svc := range w.svcs.All(txn) {
		fmt.Fprintln(tw, strings.Join(svc.TableRow(), "\t"))
	}

	fmt.Fprintln(tw, "\n--- Frontends ---")
	fmt.Fprintln(tw, strings.Join((*loadbalancer.Frontend)(nil).TableHeader(), "\t"))
	for fe := range w.fes.All(txn) {
		fmt.Fprintln(tw, strings.Join(fe.TableRow(), "\t"))
	}

	fmt.Fprintln(tw, "\n--- Backends ---")
	fmt.Fprintln(tw, strings.Join((*loadbalancer.Backend)(nil).TableHeader(), "\t"))
	for be := range w.bes.All(txn) {
		fmt.Fprintln(tw, strings.Join(be.TableRow(), "\t"))
	}

	tw.Flush()
}

func isExtLocal(fe *loadbalancer.Frontend) bool {
	switch fe.Type {
	case loadbalancer.SVCTypeNodePort, loadbalancer.SVCTypeLoadBalancer, loadbalancer.SVCTypeExternalIPs:
		return fe.Service.ExtTrafficPolicy == loadbalancer.SVCTrafficPolicyLocal
	default:
		return false
	}
}

func isIntLocal(fe *loadbalancer.Frontend) bool {
	switch fe.Type {
	case loadbalancer.SVCTypeClusterIP, loadbalancer.SVCTypeNodePort, loadbalancer.SVCTypeLoadBalancer, loadbalancer.SVCTypeExternalIPs:
		return fe.Service.IntTrafficPolicy == loadbalancer.SVCTrafficPolicyLocal
	default:
		return false
	}
}

func shouldUseLocalBackends(fe *loadbalancer.Frontend) bool {
	// When both traffic policies are Local, there is only the external scope, which
	// should contain node-local backends only. Checking isExtLocal is still enough.
	switch fe.Address.Scope() {
	case loadbalancer.ScopeExternal:
		if fe.Type == loadbalancer.SVCTypeClusterIP {
			// ClusterIP doesn't support externalTrafficPolicy and has only the
			// external scope, which contains only node-local backends when
			// internalTrafficPolicy=Local.
			return isIntLocal(fe)
		}
		return isExtLocal(fe)
	case loadbalancer.ScopeInternal:
		return isIntLocal(fe)
	default:
		return false
	}
}

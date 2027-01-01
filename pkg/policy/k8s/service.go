// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package k8s

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"sync"

	"github.com/cilium/statedb"
	"github.com/cilium/stream"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/annotation"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	fqdnconfig "github.com/cilium/cilium/pkg/fqdn/config"
	k8sConst "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/policy/api"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/rate"
	"github.com/cilium/cilium/pkg/source"
	"github.com/cilium/cilium/pkg/time"
)

// Cilium network policy can refer to Kubernetes services via 'ToServices'.
// The service and backend information is available in the agent via the
// Table[*loadbalancer.Service] and Table[*loadbalancer.Backend] StateDB
// tables. On changes to these tables we'll need to recompute rules of
// CNPs that refer to them conversily we need to query the tables for matches
// when CNP is added or changed.
//
// To keep things fairly simple this is implemented constructing a stream
// of service changes (including associated backend changes) that is used
// to trigger the recomputation of a rule.

// serviceEvent captures the relevant description of a change to a service.
// This is used to find matching CNPs and trigger recomputation if needed.
type serviceEvent struct {
	deleted  bool
	name     loadbalancer.ServiceName
	source   source.Source
	labels   labels.Labels
	selector map[string]string
	// portNames maps the service port names to the service ports. A change to the
	// service ports can change the DNS server rules without changing the backends.
	portNames map[string]uint16
	// includeExternal tracks whether the service is a ClusterMesh global service.
	includeExternal  bool
	backendRevisions []statedb.Revision
	previous         *serviceEvent
}

func (s serviceEvent) Equal(other serviceEvent) bool {
	return s.deleted == other.deleted &&
		s.name.Equal(other.name) &&
		s.source == other.source &&
		s.labels.Equals(other.labels) &&
		slices.Equal(s.backendRevisions, other.backendRevisions) &&
		maps.Equal(s.selector, other.selector) &&
		maps.Equal(s.portNames, other.portNames) &&
		s.includeExternal == other.includeExternal
}

func (s serviceEvent) getLabels() labels.Labels { return s.labels }
func (s serviceEvent) getName() string          { return s.name.Name() }
func (s serviceEvent) getNamespace() string     { return s.name.Namespace() }

var _ serviceDetailer = serviceEvent{}

// serviceEventStream constructs stream of [serviceEvent]. An event is only emitted if it differs from a previous event
// emitted for the same service name.
func serviceEventStream(db *statedb.DB, services statedb.Table[*loadbalancer.Service], backends statedb.Table[*loadbalancer.Backend]) stream.Observable[serviceEvent] {
	return stream.FuncObservable[serviceEvent](func(ctx context.Context, emit func(serviceEvent), complete func(error)) {
		go func() {
			limiter := rate.NewLimiter(50*time.Millisecond, 1)
			defer limiter.Stop()

			previousEvents := map[loadbalancer.ServiceName]serviceEvent{}

			wtxn := db.WriteTxn(services, backends)
			defer wtxn.Abort()
			serviceChanges, err := services.Changes(wtxn)
			if err != nil {
				complete(err)
				return
			}
			backendChanges, err := backends.Changes(wtxn)
			if err != nil {
				complete(err)
				return
			}
			wtxn.Commit()
			defer complete(nil)

			for {
				txn := db.ReadTxn()

				// Collect the names of all changed services. Both a change to a service or to the
				// set of backends associated with a service is worthy of a notification.
				changed := sets.Set[loadbalancer.ServiceName]{}

				servicesIter, watchServices := serviceChanges.Next(txn)
				for ev := range servicesIter {
					changed.Insert(ev.Object.Name)
				}

				backendsIter, watchBackends := backendChanges.Next(txn)
				for ev := range backendsIter {
					changed.Insert(ev.Object.ServiceName)
				}

				// For each changed service look it up along with the associated backends and
				// emit a notification for it.
				for name := range changed {
					// Look up the service and the previous notification we sent for it.
					prevEvent, prevFound := previousEvents[name]
					svc, _, found := services.Get(txn, loadbalancer.ServiceByName(name))

					// If no previously sent notification is found then no need to emit anything
					// for the deletion.
					if !found && !prevFound {
						continue
					}

					var newEvent serviceEvent
					if found {
						newEvent.name = svc.Name
						newEvent.source = svc.Source
						newEvent.labels = svc.Labels
						newEvent.selector = svc.Selector
						newEvent.portNames = svc.PortNames
						newEvent.includeExternal = annotation.GetAnnotationIncludeExternal(svc)
						bes, _ := loadbalancer.ListBackendsByServiceName(txn, backends, name)
						preferred := loadbalancer.PreferredBackendsByAddress(bes)
						for _, rev := range preferred {
							newEvent.backendRevisions = append(newEvent.backendRevisions, rev)
						}
						if prevFound {
							prevEvent.previous = nil
							newEvent.previous = &prevEvent
						}
						previousEvents[name] = newEvent
					} else {
						newEvent = prevEvent
						newEvent.deleted = true
						delete(previousEvents, name)
					}

					if prevFound && newEvent.Equal(prevEvent) {
						// Nothing relevant changed, skip.
						continue
					}

					emit(newEvent)
				}

				select {
				case <-watchServices:
				case <-watchBackends:
				case <-ctx.Done():
					return
				}
				if limiter.Wait(ctx) != nil {
					return
				}
			}
		}()
	})
}

// onServiceEvent processes a ServiceNotification and (if necessary)
// recalculates all policies affected by this change.
func (p *policyWatcher) onServiceEvent(event serviceEvent) {
	p.updateToServicesPolicies(event)
	if err := p.updateDNSServerServicePolicies(event); err != nil {
		p.log.Warn(
			"Failed to recalculate policy rules after service event",
			logfields.Error, err,
			logfields.Event, event,
		)
	}
}

// serviceResolver returns the backends of the given service. servicePorts are
// translated to backend ports by matching service port names against the backend
// port names, in the same way the load-balancer selects backends for a frontend.
//
// Only alive backends of the local cluster are considered, unless the service is
// a ClusterMesh global service. Backends without a port are skipped, since an
// empty port would allow all ports.
func (p *policyWatcher) serviceResolver(namespace, name string, servicePorts []uint16) fqdnconfig.ServiceBackends {
	var out fqdnconfig.ServiceBackends
	if p.db == nil {
		return out
	}
	txn := p.db.ReadTxn()
	svcName := loadbalancer.NewServiceName(namespace, name)
	svc, _, found := p.services.Get(txn, loadbalancer.ServiceByName(svcName))
	if !found || svc.Source != source.Kubernetes {
		return out
	}

	portNames := sets.New[string]()
	for portName, port := range svc.PortNames {
		if slices.Contains(servicePorts, port) {
			portNames.Insert(portName)
		}
	}
	if portNames.Len() == 0 {
		return out
	}

	includeExternal := annotation.GetAnnotationIncludeExternal(svc)
	ports := sets.New[api.PortProtocol]()
	ips := sets.New[string]()
	bes, _ := loadbalancer.ListBackendsByServiceName(txn, p.backends, svc.Name)
	for be := range loadbalancer.PreferredBackendsByAddress(bes) {
		if !includeExternal && (be.ClusterID != 0 || be.Source == source.ClusterMesh) {
			continue
		}
		if !be.IsAlive() {
			continue
		}
		if be.Address.Port() == 0 {
			continue
		}
		if len(be.PortNames) == 0 {
			// Only match unnamed backend ports when the configured service port is unnamed.
			if !portNames.Has("") {
				continue
			}
		} else if !slices.ContainsFunc(be.PortNames, portNames.Has) {
			continue
		}
		var proto api.L4Proto
		switch be.Address.Protocol() {
		case loadbalancer.UDP:
			proto = api.ProtoUDP
		case loadbalancer.TCP:
			proto = api.ProtoTCP
		default:
			continue
		}
		ports.Insert(api.PortProtocol{Port: strconv.FormatUint(uint64(be.Address.Port()), 10), Protocol: proto})
		ips.Insert(be.Address.Addr().String())
	}
	if ports.Len() == 0 {
		return out
	}

	// Sort for stable output, so that changes can be detected with Equal.
	out.Ports = slices.SortedFunc(maps.Keys(ports), func(a, b api.PortProtocol) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol))
	})
	if len(svc.Selector) > 0 {
		out.PodSelector = maps.Clone(svc.Selector)
		out.Global = includeExternal
	} else {
		out.IPs = slices.Sorted(maps.Keys(ips))
	}
	return out
}

func matchesServiceRef(svcName loadbalancer.ServiceName, targetNs, targetName string) bool {
	return svcName.Name() == targetName && svcName.Namespace() == targetNs
}

// updateDNSServerServicePolicies recomputes the ClusterNetworkPolicies with
// domainNames peers when the resolved backends of the DNS server service change.
func (p *policyWatcher) updateDNSServerServicePolicies(ev serviceEvent) error {
	svc := p.fqdnPolicyDNSServerConfig.Service()
	if svc == "" {
		return nil
	}

	ns, name, err := fqdnconfig.ParseServiceRef(svc)
	if err != nil {
		return err
	}
	if !matchesServiceRef(ev.name, ns, name) && (ev.previous == nil || !matchesServiceRef(ev.previous.name, ns, name)) {
		return nil
	}

	// Only recompute policies if the resolved selector, IPs or ports changed.
	// Backend churn without such changes, e.g. DNS pod restarts, does not affect policy.
	ports, err := p.fqdnPolicyDNSServerConfig.Ports()
	if err != nil {
		return err
	}
	backends := p.serviceResolver(ns, name, ports)
	if p.dnsServerBackends != nil && p.dnsServerBackends.Equal(backends) {
		return nil
	}

	clusterName := cmtypes.LocalClusterNameForPolicies(p.clusterMeshPolicyConfig, p.clusterInfo.Name)
	var errs []error
	for _, kcnp := range p.fqdnKCNPs {
		errs = append(errs, p.addK8sClusterNetworkPolicy(kcnp, k8sAPIGroupPolicyNetworkingV1Beta1, nil, clusterName))
	}
	if err := errors.Join(errs...); err != nil {
		// Leave the cache unset, so that the next event retries.
		p.dnsServerBackends = nil
		return err
	}
	p.dnsServerBackends = &backends
	return nil
}

// updateToServicesPolicies is to be invoked when a service has changed (i.e. it was
// added, removed, its endpoints have changed, or its labels have changed).
// This function then checks if any of the known CNP/CCNPs are affected by this
// change, and recomputes them by calling resolveCiliumNetworkPolicyRefs.
func (p *policyWatcher) updateToServicesPolicies(ev serviceEvent) {
	// candidatePolicyKeys contains the set of policy names we need to process
	// for this service update. By default, we consider all policies with
	// a ToServices selector as candidates.
	candidatePolicyKeys := p.toServicesPolicies

	if ev.previous != nil && ev.labels.Equals(ev.previous.labels) {
		// If the service definition itself has not changed, and it's not the
		// first time we process this service, we only need to check the
		// policies which are known to select the old version of the service
		candidatePolicyKeys = p.cnpByServiceID[ev.name]
	}

	// Iterate over all policies potentially affected by this service update,
	// and re-resolve the policy refs for each.
	for key := range candidatePolicyKeys {
		cnp, ok := p.cnpCache[key]
		if !ok {
			p.log.Error(
				"BUG: Candidate policy for service update not found. Please report this bug to Cilium developers.",
				logfields.Key, key,
				logfields.ServiceID, ev.name,
			)
			continue
		}

		// Skip policies which are not affected by this service update
		if !(p.cnpMatchesService(cnp, ev) ||
			(ev.previous != nil && p.cnpMatchesService(cnp, *ev.previous))) {
			continue
		}

		if p.config.Debug {
			p.log.Debug(
				"Service updated or deleted, recalculating CiliumNetworkPolicy rules",
				logfields.CiliumNetworkPolicyName, cnp.Name,
				logfields.K8sAPIVersion, cnp.APIVersion,
				logfields.K8sNamespace, cnp.Namespace,
				logfields.ServiceID, ev.name,
			)
		}

		initialRecvTime := time.Now()
		resourceID := resourceIDForCiliumNetworkPolicy(key, cnp)

		// CNP retrieved from cnpCache is already validated.
		p.upsertCiliumNetworkPolicyV2(cnp, key, initialRecvTime, resourceID, nil)
	}
}

// resolveToServices translates all ToServices rules found in the provided CNP
// and to corresponding ToCIDRSet rules. Mutates the passed in cnp in place.
func (p *policyWatcher) resolveToServices(key resource.Key, cnp *types.SlimCNP) {
	txn := p.db.ReadTxn()

	for svc := range p.services.All(txn) {
		svcEndpoints := newServiceEndpoints(svc, txn, p.backends)

		// This extracts the selected service endpoints from the rule
		// and translates it to a ToCIDRSet/ToEndpoints
		numMatches := svcEndpoints.processRule(cnp.Spec)
		for _, spec := range cnp.Specs {
			numMatches += svcEndpoints.processRule(spec)
		}

		// Mark the policy as selecting the service svcID. This allows us to
		// reduce the number of policy candidates in updateToServicesPolicies
		if numMatches > 0 {
			p.markCNPForService(key, svc.Name)
		} else {
			p.clearCNPForService(key, svc.Name)
		}
	}
}

// ResolveToServices translates all ToServices rules found in the provided
// CNP to CIDR rules. Mutates the supplied CNP. Used by other policy consumers.
func ResolveToServices(txn statedb.ReadTxn, services statedb.Table[*loadbalancer.Service], backends statedb.Table[*loadbalancer.Backend], cnp *v2.CiliumNetworkPolicy) {
	for svc := range services.All(txn) {
		svcEndpoints := newServiceEndpoints(svc, txn, backends)

		// This extracts the selected service endpoints from the rule
		// and translates it to a ToCIDRSet/ToEndpoints
		svcEndpoints.processRule(cnp.Spec)
		for _, spec := range cnp.Specs {
			svcEndpoints.processRule(spec)
		}
	}
}

type backendPrefixes = []api.CIDR

// cnpMatchesService returns true if the cnp contains a ToServices rule which
// matches the provided service svcID/svc
func (p *policyWatcher) cnpMatchesService(cnp *types.SlimCNP, ev serviceEvent) bool {
	if hasMatchingToServices(cnp.Spec, ev) {
		return true
	}

	for _, spec := range cnp.Specs {
		if hasMatchingToServices(spec, ev) {
			return true
		}
	}

	return false
}

// markCNPForService marks that a policy (referred to by 'key') contains a
// ToServices selector selecting the service svcID
func (p *policyWatcher) markCNPForService(key resource.Key, svcID loadbalancer.ServiceName) {
	svcMap, ok := p.cnpByServiceID[svcID]
	if !ok {
		svcMap = make(map[resource.Key]struct{}, 1)
		p.cnpByServiceID[svcID] = svcMap
	}

	svcMap[key] = struct{}{}
}

// clearCNPForService indicates that a policy (referred to by 'key') no longer
// selects the service svcID via a ToServices rule
func (p *policyWatcher) clearCNPForService(key resource.Key, svcID loadbalancer.ServiceName) {
	delete(p.cnpByServiceID[svcID], key)
	if len(p.cnpByServiceID[svcID]) == 0 {
		delete(p.cnpByServiceID, svcID)
	}
}

// specHasMatchingToServices returns true if the rule contains a ToServices rule which
// matches the provided service svcID/svc
func hasMatchingToServices(spec *api.Rule, ev serviceEvent) bool {
	if spec == nil {
		return false
	}
	for _, egress := range spec.Egress {
		for _, toService := range egress.ToServices {
			if sel := toService.K8sServiceSelector; sel != nil {
				if serviceSelectorMatches(sel, ev) {
					return true
				}
			} else if ref := toService.K8sService; ref != nil {
				if serviceRefMatches(ref, ev.name) {
					return true
				}
			}
		}
	}

	return false
}

// hasToServices returns true if the CNP contains a ToServices rule
func hasToServices(cnp *types.SlimCNP) bool {
	if specHasToServices(cnp.Spec) {
		return true
	}
	return slices.ContainsFunc(cnp.Specs, specHasToServices)
}

// specHasToServices returns true if the rule contains a ToServices rule
func specHasToServices(spec *api.Rule) bool {
	if spec == nil {
		return false
	}
	for _, egress := range spec.Egress {
		if len(egress.ToServices) > 0 {
			return true
		}
	}

	return false
}

type serviceDetailer interface {
	getNamespace() string
	getName() string
	getLabels() labels.Labels
}

// serviceSelectorMatches returns true if the ToServices k8sServiceSelector
// matches the labels of the provided service svc.
//
// NOTE: This method assumes that the selector is validated beforehand.
func serviceSelectorMatches(sel *api.K8sServiceSelectorNamespace, svc serviceDetailer) bool {
	if !(sel.Namespace == svc.getNamespace() || sel.Namespace == "") {
		return false
	}
	ls := policytypes.NewLabelSelector(api.EndpointSelector(sel.Selector))
	r := policytypes.Matches(ls, labelsMatcher(svc.getLabels()))
	return r
}

type labelsMatcher labels.Labels

// Lookup implements labels.LabelMatcher
func (l labelsMatcher) LookupLabel(label *labels.Label) (value string, exists bool) {
	v, ok := l[label.Key]
	if ok && (label.IsAnySource() || v.Source == label.Source) {
		return v.Value, true
	}
	return "", false
}

var _ labels.LabelMatcher = labelsMatcher{}

// serviceRefMatches returns true if the ToServices k8sService reference
// matches the name/namespace of the provided service svc
func serviceRefMatches(ref *api.K8sServiceNamespace, svcID loadbalancer.ServiceName) bool {
	return (ref.Namespace == svcID.Namespace() || ref.Namespace == "") &&
		ref.ServiceName == svcID.Name()
}

// serviceEndpoints stores the endpoints associated with a service
type serviceEndpoints struct {
	svc             *loadbalancer.Service
	backendPrefixes func() backendPrefixes
}

func (s serviceEndpoints) getLabels() labels.Labels { return s.svc.Labels }
func (s serviceEndpoints) getName() string          { return s.svc.Name.Name() }
func (s serviceEndpoints) getNamespace() string     { return s.svc.Name.Namespace() }

var _ serviceDetailer = serviceEndpoints{}

// newServiceEndpoints returns an initialized serviceEndpoints struct
func newServiceEndpoints(svc *loadbalancer.Service, txn statedb.ReadTxn, backends statedb.Table[*loadbalancer.Backend]) serviceEndpoints {
	return serviceEndpoints{
		svc: svc,
		backendPrefixes: sync.OnceValue(func() backendPrefixes {
			prefixes := backendPrefixes{}
			bes, _ := loadbalancer.ListBackendsByServiceName(txn, backends, svc.Name)
			preferred := loadbalancer.PreferredBackendsByAddress(bes)
			for be := range preferred {
				addr := be.Address.Addr()
				prefixes = append(prefixes, api.CIDR(netip.PrefixFrom(addr, addr.BitLen()).String()))
			}
			return prefixes
		}),
	}
}

// appendEndpoints appends all the endpoint as generated CIDRRules into the toCIDRSet
func appendEndpoints(toCIDRSet *api.CIDRRuleSlice, endpoints []api.CIDR) {
	for _, cidr := range endpoints {
		*toCIDRSet = append(*toCIDRSet, api.CIDRRule{
			Cidr:      cidr,
			Generated: true,
		})
	}
}

func newEndpointSelectorForServiceSelector(namespace string, svcSelector map[string]string) api.EndpointSelector {
	selector := maps.Clone(svcSelector)
	selector[k8sConst.PodNamespaceLabel] = namespace

	endpointSelector := api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, &slim_metav1.LabelSelector{MatchLabels: selector})
	endpointSelector.Generated = true

	return endpointSelector
}

// appendSelector appends the service selector as a generated EndpointSelector
func appendSelector(toEndpoints *[]api.EndpointSelector, svcSelector map[string]string, namespace string) {
	*toEndpoints = append(*toEndpoints, newEndpointSelectorForServiceSelector(namespace, svcSelector))
}

// processRule parses the ToServices selectors in the provided rule and translates it to:
// - ToCIDRSet entries for services without selector
// - ToEndpoints entries for services with selector
func (s *serviceEndpoints) processRule(rule *api.Rule) (numMatches int) {
	if rule == nil {
		return
	}
	for i, egress := range rule.Egress {
		for _, toService := range egress.ToServices {
			if sel := toService.K8sServiceSelector; sel != nil {
				if serviceSelectorMatches(sel, s) {
					if len(s.svc.Selector) == 0 {
						appendEndpoints(&rule.Egress[i].ToCIDRSet, s.backendPrefixes())
					} else {
						appendSelector(&rule.Egress[i].ToEndpoints, s.svc.Selector, s.svc.Name.Namespace())
					}
					numMatches++
				}
			} else if ref := toService.K8sService; ref != nil {
				if serviceRefMatches(ref, s.svc.Name) {
					if len(s.svc.Selector) == 0 {
						appendEndpoints(&rule.Egress[i].ToCIDRSet, s.backendPrefixes())
					} else {
						appendSelector(&rule.Egress[i].ToEndpoints, s.svc.Selector, s.svc.Name.Namespace())
					}
					numMatches++
				}
			}
		}
	}
	return numMatches
}

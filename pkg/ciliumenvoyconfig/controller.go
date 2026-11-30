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
	"slices"
	"strconv"
	"sync"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/part"
	"github.com/cilium/statedb/reconciler"
	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_endpoint "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/envoy/xds"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/loadbalancer/writer"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/time"
)

// maxSyncWaitTime is the amount of time to wait for CECs to be synced to Envoy before
// allowing endpoint regeneration to proceed. This is the maximum delay introduced by the
// CEC processing to the initial endpoint generation.
const maxSyncWaitTime = time.Minute

type PortAllocator interface {
	RestoreComplete() <-chan struct{}
	RestoreCRDProxyPort(name string, expectedPort uint16)
	GetRedirectPort(name string) (uint16, error)
	AllocatedCRDProxyPort(name string) (port uint16, acknowledged bool)
	AllocateCRDProxyPort(name string) (uint16, error)
	ReallocateCRDProxyPort(name string, expectedPort uint16) (uint16, error)
	AckCRDProxyPort(ctx context.Context, name string, expectedPort uint16) error
	ReleaseCRDProxyPort(name string) error
}

type cecControllerParams struct {
	cell.In

	DB             *statedb.DB
	Logger         *slog.Logger
	JobGroup       job.Group
	ExpConfig      loadbalancer.Config
	CECConfig      CECConfig
	DaemonConfig   *option.DaemonConfig
	Metrics        Metrics
	CECs           statedb.Table[*CEC]
	EnvoyResources statedb.RWTable[*EnvoyResource]
	Writer         *writer.Writer
	FeatureMetrics FeatureMetrics
	PolicyTrigger  policyTrigger
	PortAllocator  PortAllocator
}

// cecController processes changes to Table[CEC] and populates Table[EnvoyResource]. These
// desired envoy resources are then synced towards Envoy by the reconciler.
//
//	   <kube-apiserver> . . . . .
//	        v                    \
//	   <cecReflector>          <loadbalancer>
//	        v                   /        \
//		  Table[*CEC] Table[*Service] Table[*Backend]
//			    \       |        . . /
//			     <cecController>
//			           v
//			  Table[EnvoyResource]
//			           v
//			<envoyOps>.Update/Delete
//			           v
//			       XDS Server
type cecController struct {
	cecControllerParams

	initialized func(statedb.WriteTxn)
}

func registerCECController(params cecControllerParams) {
	if !params.DaemonConfig.EnableL7Proxy || !params.DaemonConfig.EnableEnvoyConfig {
		return
	}

	// Register an initializer on EnvoyResources table, this is completed once initial
	// CEC resources are processed.
	wtxn := params.DB.WriteTxn(params.EnvoyResources)
	envoyResourcesInitialized := params.EnvoyResources.RegisterInitializer(wtxn, "CECController")
	wtxn.Commit()
	c := &cecController{
		cecControllerParams: params,
		initialized:         envoyResourcesInitialized,
	}

	params.JobGroup.Add(job.OneShot("controller", c.processLoop))
}

// getServiceRedirect returns a serviceRedirect with the qualified listener name.
// For allocator-managed listeners, per-resource reconciliation resolves the
// name to the proxy port acknowledged by Envoy.
func getServiceRedirect(name CECName, listeners map[string]*envoy_config_listener.Listener, svcl *ciliumv2.ServiceListener) *serviceRedirect {
	var listener string
	if svcl.Listener != "" {
		// Listener names are qualified during parsing.
		listener, _ = api.ResourceQualifiedName(
			name.Namespace, name.Name, svcl.Listener, api.ForceNamespace)
	} else {
		// Preserve the lexicographic default for socket listeners.
		for name, resource := range listeners {
			if resource.GetAddress().GetSocketAddress() != nil && (listener == "" || name < listener) {
				listener = name
			}
		}
	}
	if port := listeners[listener].GetAddress().GetSocketAddress().GetPortValue(); uint16(port) == 0 {
		return nil
	}
	return &serviceRedirect{Listener: listener, Ports: svcl.Ports}
}

func (c *cecController) processLoop(ctx context.Context, health cell.Health) error {
	var closedWatches []<-chan struct{}
	backendProcessor := backendProcessor{
		watchSets:      map[loadbalancer.ServiceName]*statedb.WatchSet{},
		envoyResources: c.EnvoyResources,
		writer:         c.Writer,
	}
	cecProcessor := cecProcessor{
		watchSets:      map[CECName]cecWatchSet{},
		orphans:        map[types.NamespacedName]sets.Empty{},
		cecs:           c.CECs,
		writer:         c.Writer,
		envoyResources: c.EnvoyResources,
		featureMetrics: c.FeatureMetrics,
		portAllocator:  c.PortAllocator,
		log:            c.Logger,
	}

	initWg := sync.WaitGroup{}
	waitCtx, waitCancel := context.WithTimeout(ctx, maxSyncWaitTime)
	defer waitCancel()

	initWg.Go(func() {
		// Wait for load balancing tables like services, frontends and backends to be initialized.
		if err := c.Writer.WaitForInitializers(waitCtx); err != nil {
			c.Logger.Warn("Failed to wait for loadbalancing initializers", logfields.Error, err)
		}
	})
	initWg.Go(func() {
		_, initDone := c.CECs.Initialized(c.DB.ReadTxn())
		select {
		case <-waitCtx.Done():
			c.Logger.Warn("Failed to wait for CEC table", logfields.Error, waitCtx.Err())
		case <-initDone:
		}
	})
	initWg.Wait()

	c.Logger.Debug("CEC and loadbalancing tables initialized, starting processing loop")
	for {
		t0 := time.Now()

		// Build up a watch set from all the queries made during the processing in this round
		// so we know when to reprocess.
		allWatches := statedb.NewWatchSet()

		// Compute the new desired envoy resources that we want to sync towards Envoy.
		wtxn := c.DB.WriteTxn(c.EnvoyResources)

		// Process new and changed CECs to compute the "cec" EnvoyResources:
		// for each CEC:
		//   Upsert EnvoyResource{Origin: "cec"}
		//   for each referenced service:
		//     Upsert EnvoyResource{
		//       Origin: "backendsync",
		//       ClusterReferences: ClusterReferences + cec.Name
		//     }
		portsReleased, retry := cecProcessor.process(wtxn, closedWatches, allWatches)

		// Compute the "backendsync" EnvoyResources.
		//
		// for each "backendsync" EnvoyResource:
		//   backends := BackendsForService(res.ClusterServiceName())
		//   Upsert EnvoyResource{
		//     Origin: "backendsync",
		//     Resources.Endpoints: backendsToLoadAssignments(backends),
		//   }
		backendProcessor.process(wtxn, closedWatches, allWatches)

		// Indicate that initial resource processing is complete.
		if c.initialized != nil {
			c.Logger.Debug("CEC envoy resources table initialized")
			c.initialized(wtxn)
			c.initialized = nil
		}

		// Commit the new desired envoy resources. The changes will be picked up by the
		// reconciler and pushed to Envoy.
		wtxn.Commit()

		if portsReleased {
			// Policy must observe the committed removal, independently of xDS cleanup retries.
			c.PolicyTrigger.TriggerPolicyUpdates()
		}

		c.Metrics.ControllerDuration.Observe(float64(time.Since(t0)) / float64(time.Second))

		// The settle time starts after the first watch closes. A socket closure
		// or the last redirect release can free a port without invalidating a
		// StateDB watch, so retry failed allocations on a separate deadline.
		waitCtx, cancel := ctx, func() {}
		if retry && c.CECConfig.EnvoyConfigRetryInterval > 0 {
			waitCtx, cancel = context.WithTimeout(ctx, c.CECConfig.EnvoyConfigRetryInterval)
		}
		var err error
		closedWatches, err = allWatches.Wait(waitCtx, 100*time.Millisecond)
		cancel()
		if err != nil && (!errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil) {
			return err
		}
	}
}

type cecWatchSet struct {
	watches  *statedb.WatchSet
	revision statedb.Revision
}

// cecProcessor computes desired envoy resources from the CECs. It upserts a EnvoyResource
// with Origin=cec for the resources coming from [CEC] and it upserts an EnvoyResource with
// Origin=backendsync for each referenced service for which we want backends synced to Envoy.
//
// The [backendProcessor] will fill in the Endpoints into the Origin=backendsync resources
// afterwards.
type cecProcessor struct {
	watchSets      map[CECName]cecWatchSet
	orphans        sets.Set[CECName]
	cecs           statedb.Table[*CEC]
	writer         *writer.Writer
	envoyResources statedb.RWTable[*EnvoyResource]
	featureMetrics FeatureMetrics
	portAllocator  PortAllocator
	log            *slog.Logger
}

// process releases allocations discarded by CEC updates or removals. The caller must commit wtxn
// and trigger policy updates afterwards if any CRD ports were released.
func (c *cecProcessor) process(wtxn statedb.WriteTxn, closedWatches []<-chan struct{}, allWatches *statedb.WatchSet) (portsReleased, retry bool) {
	cecs, watch := c.cecs.AllWatch(wtxn)
	allWatches.Add(watch)
	existing := sets.New[CECName]()
	for cec, revision := range cecs {
		if !cec.SelectsLocalNode {
			continue
		}

		existing.Insert(cec.Name)
		c.orphans.Delete(cec.Name)

		previous, watched := c.watchSets[cec.Name]
		if watched && !previous.watches.HasAny(closedWatches) {
			// No watch for this CEC was reported closed.
			allWatches.Merge(previous.watches)
			continue
		}
		sameRevision := watched && previous.revision == revision
		watchSet, released, err := c.processCEC(wtxn, cec, sameRevision)
		portsReleased = portsReleased || released
		if err != nil {
			c.log.Warn("Failed to prepare CEC listener ports", logfields.CiliumEnvoyConfigName, cec.Name, logfields.Error, err)
			// Retry failures on the next controller pass even if this CEC is unchanged.
			delete(c.watchSets, cec.Name)
			retry = true
			continue
		}
		allWatches.Merge(watchSet)
		c.watchSets[cec.Name] = cecWatchSet{watches: watchSet, revision: revision}
	}

	// Remove orphaned envoy resources.
	for orphan := range c.orphans {
		old, found, _ := c.envoyResources.Delete(wtxn, &EnvoyResource{
			Name: EnvoyResourceName{Origin: EnvoyResourceOriginCEC, Namespace: orphan.Namespace, Name: orphan.Name},
		})
		if found {
			if orphan.Namespace == "" {
				c.featureMetrics.DelCCEC()
			} else {
				c.featureMetrics.DelCEC()
			}

			var allocated set.Set[string]
			allocated.Merge(old.AllocatedListeners, old.ReconciledAllocatedListeners)
			for name := range allocated.Members() {
				if err := c.portAllocator.ReleaseCRDProxyPort(name); err != nil {
					c.log.Warn("Failed to release proxy port",
						logfields.Listener, name,
						logfields.Error, err)
				} else {
					portsReleased = true
				}
			}
			// Update cluster resource references.
			for svcName := range old.ReferencedServices.All() {
				c.removeClusterReference(wtxn, orphan, svcName)
			}
		}
		delete(c.watchSets, orphan)
	}

	c.orphans = existing
	return
}

func (c *cecProcessor) allocateDynamicListenerPorts(cec *CEC) (resources xds.Resources, allocated set.Set[string], err error) {
	resources = cec.Resources
	var newAllocations set.Set[string]
	defer func() {
		if err != nil {
			for name := range newAllocations.Members() {
				err = errors.Join(err, c.portAllocator.ReleaseCRDProxyPort(name))
			}
		}
	}()
	for name, listener := range cec.Resources.Listeners {
		if listener.GetAddress() != nil || listener.GetInternalListener() != nil {
			continue
		}
		port, _ := c.portAllocator.AllocatedCRDProxyPort(name)
		if port == 0 {
			port, err = c.portAllocator.AllocateCRDProxyPort(name)
			if err != nil {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("allocating port for listener %q: %w", name, err)
			}
			if port == 0 {
				return xds.Resources{}, set.Set[string]{}, fmt.Errorf("no port allocated for listener %q", name)
			}
			newAllocations.Insert(name)
		}
		listener = proto.Clone(listener).(*envoy_config_listener.Listener)
		if err := setListenerPort(listener, port); err != nil {
			return xds.Resources{}, set.Set[string]{}, err
		}
		// Copy the shared listener map on the first write so the parsed CEC resources stay
		// unchanged.
		if allocated.Empty() {
			resources.Listeners = maps.Clone(resources.Listeners)
		}
		resources.Listeners[name] = listener
		allocated.Insert(name)
	}
	return resources, allocated, nil
}

func (c *cecProcessor) processCEC(wtxn statedb.WriteTxn, cec *CEC, sameRevision bool) (*statedb.WatchSet, bool, error) {
	resName := EnvoyResourceName{Origin: EnvoyResourceOriginCEC, Namespace: cec.Name.Namespace, Name: cec.Name.Name}
	old, _, found := c.envoyResources.Get(wtxn, EnvoyResourceByName(resName))
	reusePrepared := sameRevision && found
	if reusePrepared {
		// A Service change leaves the CEC resources intact, but a bind retry
		// can replace a reservation independently of either StateDB entry.
		for name := range old.AllocatedListeners.Members() {
			port, _ := c.portAllocator.AllocatedCRDProxyPort(name)
			if port == 0 || uint32(port) != old.Resources.Listeners[name].GetAddress().GetSocketAddress().GetPortValue() {
				reusePrepared = false
				break
			}
		}
	}

	var resources xds.Resources
	var allocated set.Set[string]
	if reusePrepared {
		resources, allocated = old.Resources, old.AllocatedListeners
	} else {
		var err error
		resources, allocated, err = c.allocateDynamicListenerPorts(cec)
		if err != nil {
			return nil, false, err
		}
	}

	// Release unused allocations once the replacement resources are ready.
	// Confirmed allocations remain in use until the replacement is accepted.
	portsReleased := false
	if found {
		for name := range old.AllocatedListeners.Members() {
			if allocated.Has(name) || old.ReconciledAllocatedListeners.Has(name) {
				continue
			}
			if err := c.portAllocator.ReleaseCRDProxyPort(name); err != nil {
				c.log.Warn("Failed to release proxy port", logfields.Listener, name, logfields.Error, err)
			} else {
				portsReleased = true
			}
		}
	}

	_, _, watch, _ := c.cecs.GetWatch(wtxn, CECByName(cec.Name))
	ws := statedb.NewWatchSet()
	ws.Add(watch)

	var redirects part.Map[loadbalancer.ServiceName, serviceRedirects]
	for _, l := range cec.Spec.Services {
		serviceName := l.ServiceName()
		if redirect := getServiceRedirect(cec.Name, resources.Listeners, l); redirect != nil {
			existing, _ := redirects.Get(serviceName)
			redirects = redirects.Set(serviceName, append(existing, *redirect))
		}

		// Watch changes for each of the referenced services to make sure we reprocess the CEC
		// and set the ProxyRedirects in cases where CEC was created before the Service.
		_, _, watchSvc, _ := c.writer.Services().GetWatch(wtxn, loadbalancer.ServiceByName(serviceName))
		ws.Add(watchSvc)
	}

	// Update/create the "cluster" resources. For each referenced service we'll have an EnvoyResource
	// to which the endpoints are added. This is then reconciled separately from the "listener" resource
	// we create below.
	for svcName, ports := range cec.ServicePorts {
		resName := EnvoyResourceName{
			Origin:    EnvoyResourceOriginBackendSync,
			Cluster:   svcName.Cluster(),
			Namespace: svcName.Namespace(),
			Name:      svcName.Name(),
		}

		res, _, found := c.envoyResources.Get(wtxn, EnvoyResourceByName(resName))
		if found {
			res = res.Clone()
		} else {
			res = &EnvoyResource{Name: resName}
		}
		res.ClusterReferences = res.ClusterReferences.Add(cec.Name, ports)
		c.envoyResources.Insert(wtxn, res)
	}

	// Create or update the "listener" resource.
	new := &EnvoyResource{
		Name:               resName,
		Resources:          resources,
		AllocatedListeners: allocated,
		Redirects:          redirects,
		ReferencedServices: part.NewSet(slices.Collect(maps.Keys(cec.ServicePorts))...),
		Status:             reconciler.StatusPending(),
	}
	if old != nil {
		new.ReconciledResources = old.ReconciledResources
		new.ReconciledAllocatedListeners = old.ReconciledAllocatedListeners
		new.ReconciledRedirects = old.ReconciledRedirects

		for svcName := range old.ReferencedServices.All() {
			if !new.ReferencedServices.Has(svcName) {
				c.removeClusterReference(wtxn, cec.Name, svcName)
			}
		}
	} else {
		// First time we're processing this CEC, increment the feature metrics.
		if cec.Name.Namespace == "" {
			c.featureMetrics.AddCCEC()
		} else {
			c.featureMetrics.AddCEC()
		}
	}
	c.envoyResources.Insert(wtxn, new)

	// Return the watch set. When any of the channels in the set closes we will
	// reprocess this CEC.
	return ws, portsReleased, nil
}

func (c *cecProcessor) removeClusterReference(wtxn statedb.WriteTxn, cecName CECName, svcName loadbalancer.ServiceName) {
	res, _, found := c.envoyResources.Get(wtxn, EnvoyResourceByName(EnvoyResourceName{
		Origin:    EnvoyResourceOriginBackendSync,
		Cluster:   svcName.Cluster(),
		Namespace: svcName.Namespace(),
		Name:      svcName.Name(),
	}))
	if found {
		newRefs := res.ClusterReferences.Remove(cecName)
		if len(newRefs) == 0 {
			c.envoyResources.Delete(wtxn, res)
		} else {
			res = res.Clone()
			res.ClusterReferences = newRefs
			c.envoyResources.Insert(wtxn, res)
		}
	}
}

// backedProcessor fills in the backends into the EnvoyResources with Origin=backendsync that were created by [cecProcessor].
// These will be recomputed if any of the inputs change.
type backendProcessor struct {
	// watchSets per service name. We hold onto the watches returned by queries made when computing the backends to sync
	// per service name so we know when it needs to be recomputed.
	watchSets      map[loadbalancer.ServiceName]*statedb.WatchSet
	envoyResources statedb.RWTable[*EnvoyResource]
	writer         *writer.Writer
}

func (bs *backendProcessor) process(wtxn statedb.WriteTxn, closedWatches []<-chan struct{}, allWatches *statedb.WatchSet) {
	for res := range bs.envoyResources.List(wtxn, EnvoyResourceByOrigin(EnvoyResourceOriginBackendSync)) {
		// Check if any of the inputs have changed. If not we can skip processing it.
		ws, found := bs.watchSets[res.ClusterServiceName()]
		if found {
			if !ws.HasAny(closedWatches) {
				// None of the queries made when processing this service changed, so nothing to do.
				// Add in the prior watches to reprocess it later.
				allWatches.Merge(ws)
				continue
			}

			// Clear the old watches.
			ws.Clear()
		} else {
			// No watch set found, create one.
			ws = statedb.NewWatchSet()
			bs.watchSets[res.ClusterServiceName()] = ws
		}

		if len(res.ClusterReferences) == 0 {
			// No CEC references this cluster resource. We can delete it.
			bs.envoyResources.Delete(wtxn, res)
			delete(bs.watchSets, res.ClusterServiceName())
			continue
		}

		prevEndpoints := res.Resources.Endpoints
		var newEndpoints map[string]*envoy_config_endpoint.ClusterLoadAssignment

		// Look up the referenced service for the port name to port number mappings.
		svc, _, watchSvc, found := bs.writer.Services().GetWatch(wtxn, loadbalancer.ServiceByName(res.ClusterServiceName()))
		ws.Add(watchSvc)
		if found {
			// Look up associated backends and update the load assignments.
			bes, watchBes := bs.writer.BackendsForService(wtxn, svc.Name)
			ws.Add(watchBes)
			newEndpoints = make(map[string]*envoy_config_endpoint.ClusterLoadAssignment)
			for _, assignment := range computeLoadAssignments(
				svc.Name,
				res.ClusterReferences,
				svc.PortNames,
				bs.writer.SelectBackends(wtxn, bes, svc, nil)) {
				newEndpoints[assignment.ClusterName] = assignment
			}
		} else {
			// No service found (yet) and thus there are no endpoints.
			newEndpoints = nil
		}

		claEqual := func(a, b *envoy_config_endpoint.ClusterLoadAssignment) bool {
			return proto.Equal(a, b)
		}
		endpointsEqual := maps.EqualFunc(prevEndpoints, newEndpoints, claEqual)

		if !endpointsEqual || (res.Status.Kind != reconciler.StatusKindDone && res.Status.Kind != reconciler.StatusKindPending) {
			res = res.Clone()
			res.Status = reconciler.StatusPending()
			res.Resources.Endpoints = newEndpoints
			_, _, watchResource, _ := bs.envoyResources.InsertWatch(wtxn, res)
			ws.Add(watchResource)
		} else {
			// Endpoints did not change so no need to update it.
			_, _, watchResource, _ := bs.envoyResources.GetWatch(wtxn, EnvoyResourceByName(res.Name))
			ws.Add(watchResource)
		}

		allWatches.Merge(ws)
	}
}

const anyPort = "*"

func computeLoadAssignments(
	serviceName loadbalancer.ServiceName,
	clusterRefs clusterReferences,
	portNames map[string]uint16,
	backends iter.Seq2[*loadbalancer.Backend, statedb.Revision],
) (assignments []*envoy_config_endpoint.ClusterLoadAssignment) {
	// Partition backends by port name.
	backendMap := map[string]map[string]*loadbalancer.Backend{}

	// Union of all port names from all referencing CECs.
	ports := sets.New[string]()
	for _, ref := range clusterRefs {
		for p := range ref.PortNames {
			ports.Insert(p)
		}
	}

	// Keep track of number of active backends. Terminating backends are included
	// as DRAINING when active backends exist, or as fallbacks when they do not.
	numActive, numTerminating := 0, 0

	for be := range backends {
		bePortNames := []string{anyPort}

		switch be.State {
		case loadbalancer.BackendStateActive:
			numActive++
		case loadbalancer.BackendStateTerminating:
			numTerminating++
		default:
			// Skip backends in quarantine or maintenance.
			continue
		}

		// If ports are specified only pick the backends that match the service port name or number.
		if len(ports) > 0 {
			bePortNames = bePortNames[:0]
			if len(be.PortNames) == 0 {
				// Backend without a port name will match with the
				// nameless port in the service.
				for name, number := range portNames {
					if name != "" {
						continue
					}
					portS := strconv.FormatUint(uint64(number), 10)
					if ports.Has(portS) {
						bePortNames = append(bePortNames, portS)
					}
				}
			} else {
				// Backend has port name(s), try to match them up
				// against the filter ports. We try to match both
				// by name and by port number.
				for _, portName := range be.PortNames {
					if ports.Has(portName) {
						bePortNames = append(bePortNames, portName)
						continue
					}

					// The "name" not found from ports, see if the
					// "number" can be found.
					port, found := portNames[portName]
					if !found {
						continue
					}
					portS := strconv.FormatUint(uint64(port), 10)
					// Try looking up by port number
					if !ports.Has(portS) {
						continue
					}
					bePortNames = append(bePortNames, portS)
				}
			}
		}
		for _, portName := range bePortNames {
			backends := backendMap[portName]
			if backends == nil {
				backends = map[string]*loadbalancer.Backend{}
				backendMap[portName] = backends
			}
			backends[be.Address.String()] = be
		}
	}

	for _, port := range slices.Sorted(maps.Keys(backendMap)) {
		bes := backendMap[port]

		var lbEndpoints []*envoy_config_endpoint.LbEndpoint
		for _, addr := range slices.Sorted(maps.Keys(bes)) {
			be := bes[addr]

			// The below is to make sure that UDP and SCTP are not allowed instead of comparing with lb.TCP
			// The reason is to avoid extra dependencies with ongoing work to differentiate protocols in datapath,
			// which might add more values such as lb.Any, lb.None, etc.
			if be.Address.Protocol() == loadbalancer.UDP || be.Address.Protocol() == loadbalancer.SCTP {
				continue
			}

			lbEp := &envoy_config_endpoint.LbEndpoint{
				HostIdentifier: &envoy_config_endpoint.LbEndpoint_Endpoint{
					Endpoint: &envoy_config_endpoint.Endpoint{
						Address: &envoy_config_core.Address{
							Address: &envoy_config_core.Address_SocketAddress{
								SocketAddress: &envoy_config_core.SocketAddress{
									Address: be.Address.AddrCluster().String(),
									PortSpecifier: &envoy_config_core.SocketAddress_PortValue{
										PortValue: uint32(be.Address.Port()),
									},
								},
							},
						},
					},
				},
			}
			if be.State == loadbalancer.BackendStateTerminating && numActive > 0 {
				// Keep terminating backends in the EDS set as DRAINING so Envoy
				// stops sending new connections while allowing in-flight requests
				// to complete. Hard-removing them causes immediate connection
				// resets on endpoint churn.
				lbEp.HealthStatus = envoy_config_core.HealthStatus_DRAINING
			}
			lbEndpoints = append(lbEndpoints, lbEp)
		}

		endpoints := []*envoy_config_endpoint.LocalityLbEndpoints{{LbEndpoints: lbEndpoints}}
		// for backward compatibility, if any port is allowed, endpoint is published without
		// the trailing colon and asterisk, i.e., having cluster name as service name.
		if port == anyPort {
			assignments = append(assignments,
				&envoy_config_endpoint.ClusterLoadAssignment{
					ClusterName: serviceName.String(),
					Endpoints:   endpoints,
				})
		} else {
			assignments = append(assignments,
				&envoy_config_endpoint.ClusterLoadAssignment{
					ClusterName: fmt.Sprintf("%s:%s", serviceName.String(), port),
					Endpoints:   endpoints,
				})
		}
	}
	return
}

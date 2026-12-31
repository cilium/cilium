// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package reflectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/stream"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/container"
	"github.com/cilium/cilium/pkg/k8s"
	"github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_discoveryv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/discovery/v1"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/k8s/utils"
	k8sUtils "github.com/cilium/cilium/pkg/k8s/utils"
	"github.com/cilium/cilium/pkg/loadbalancer"
	lrpTypes "github.com/cilium/cilium/pkg/loadbalancer/redirectpolicy/types"
	reflectorEndpoints "github.com/cilium/cilium/pkg/loadbalancer/reflectors/endpoints"
	"github.com/cilium/cilium/pkg/loadbalancer/writer"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/source"
	"github.com/cilium/cilium/pkg/time"
)

const (
	// reflectorBufferSize is the maximum size of the event buffer.
	reflectorBufferSize = 500

	// K8sInitializerPrefix is the StateDB initializer prefix used here. This can
	// be used to wait for the tables to be populated just from k8s even when
	// other initializers are present.
	K8sInitializerPrefix = "k8s-"
)

// K8sReflectorCell reflects Kubernetes Service and EndpointSlice objects to the
// load-balancing tables.
var K8sReflectorCell = cell.Module(
	"k8s-reflector",
	"Reflects load-balancing state from Kubernetes",

	cell.Provide(provideK8sReflector),
	cell.ProvidePrivate(newEventStream),
	cell.Invoke(func(_ K8sReflectorRegistered) {}),
)

type reflectorParams struct {
	cell.In

	DB                     *statedb.DB
	Log                    *slog.Logger
	Lifecycle              cell.Lifecycle
	JobGroup               job.Group
	Clientset              client.Clientset
	EventStream            stream.Observable[event]
	Pods                   statedb.Table[k8sTables.LocalPod]
	Writer                 *writer.Writer
	Config                 loadbalancer.Config
	ExtConfig              loadbalancer.ExternalConfig
	HaveNetNSCookieSupport HaveNetNSCookieSupport
	TestConfig             *loadbalancer.TestConfig `optional:"true"`
	Nodes                  statedb.Table[*node.LocalNode]
	SVCMetrics             SVCMetrics `optional:"true"`
}

type K8sReflectorRegistered struct{}

func provideK8sReflector(p reflectorParams) K8sReflectorRegistered {
	RegisterK8sReflector(p)
	return K8sReflectorRegistered{}
}

func (p reflectorParams) waitTime() time.Duration {
	if p.TestConfig != nil {
		// Use a much lower wait time in tests to trigger more edge cases and make them faster.
		return 10 * time.Millisecond
	}
	return p.Config.ReflectorWaitTime
}

func RegisterK8sReflector(p reflectorParams) {
	if !p.Writer.IsEnabled() || !p.Clientset.IsEnabled() {
		return
	}
	if p.SVCMetrics == nil {
		p.SVCMetrics = NewSVCMetricsNoop()
	}

	epsComplete := p.Writer.RegisterInitializer(K8sInitializerPrefix + "endpoints")
	svcComplete := p.Writer.RegisterInitializer(K8sInitializerPrefix + "services")
	p.JobGroup.Add(
		job.OneShot("reflect-services-endpoints", func(ctx context.Context, health cell.Health) error {
			return runServiceEndpointsReflector(ctx, health, p, svcComplete, epsComplete)
		}),
	)

	if p.ExtConfig.KubeProxyReplacement {
		podsComplete := p.Writer.RegisterInitializer(K8sInitializerPrefix + "pods")
		p.JobGroup.Add(
			job.OneShot("reflect-pods", func(ctx context.Context, health cell.Health) error {
				return runPodReflector(ctx, health, p, podsComplete)
			}),
		)
	}
}

func runPodReflector(ctx context.Context, health cell.Health, p reflectorParams, initComplete func(writer.WriteTxn)) error {
	// Wait for pod table to be populated before proceeding.
	health.OK("Waiting for pods to be initialized")
	_, podsInitialized := p.Pods.Initialized(p.DB.ReadTxn())
	select {
	case <-ctx.Done():
		return nil
	case <-podsInitialized:
	}
	txn := p.Writer.WriteTxn()
	initComplete(txn)
	txn.Commit()

	health.OK("Running")

	rh := newReflectorHealth(health, p.Log)

	processBuffer := func(txn writer.WriteTxn, buf iter.Seq2[types.NamespacedName, statedb.Change[k8sTables.LocalPod]]) {
		for _, change := range buf {
			obj := change.Object.Pod

			podName := obj.Namespace + "/" + obj.Name
			if change.Deleted || obj.Spec.HostNetwork {
				rh.update(podName, nil)
				if err := deleteHostPort(p, txn, obj); err != nil {
					p.Log.Error("BUG: Unexpected failure in deleteHostPort",
						logfields.Error, err)
				}
			} else {
				switch obj.Status.Phase {
				case slim_corev1.PodFailed, slim_corev1.PodSucceeded:
					// Pod has been terminated. Clean up the HostPort already even before the Pod object
					// has been removed to free up the HostPort for other pods.
					rh.update(podName, nil)
					if err := deleteHostPort(p, txn, obj); err != nil {
						p.Log.Error("BUG: Unexpected failure in deleteHostPort",
							logfields.Error, err)
					}
				case slim_corev1.PodRunning:
					var err error

					if obj.ObjectMeta.DeletionTimestamp != nil {
						// The pod has been marked for deletion. Stop processing HostPort changes
						// for it.
						continue
					}

					err = upsertHostPort(p.HaveNetNSCookieSupport, p.Config, p.ExtConfig, p.Log, txn, p.Writer, obj)
					rh.update(podName, err)
				}
			}
		}
	}

	podChanges := stream.ToChannel(
		ctx,
		stream.Buffer(
			statedb.Observable(p.DB, p.Pods),
			reflectorBufferSize,
			p.waitTime(),

			func(buf *container.InsertOrderedMap[types.NamespacedName, statedb.Change[k8sTables.LocalPod]], change statedb.Change[k8sTables.LocalPod]) *container.InsertOrderedMap[types.NamespacedName, statedb.Change[k8sTables.LocalPod]] {
				if buf == nil {
					buf = container.NewInsertOrderedMap[types.NamespacedName, statedb.Change[k8sTables.LocalPod]]()
				}
				pod := change.Object
				buf.Insert(types.NamespacedName{Namespace: pod.Namespace, Name: pod.Name}, change)
				return buf
			},
		),
	)

	for buf := range podChanges {
		txn := p.Writer.WriteTxn()
		processBuffer(txn, buf.All())
		txn.Commit()
		rh.report()
	}

	return nil
}

func runServiceEndpointsReflector(ctx context.Context, health cell.Health, p reflectorParams, initServices, initEndpoints func(writer.WriteTxn)) error {
	rh := newReflectorHealth(health, p.Log)

	// A conflicting Service is not inserted into the tables. Watch its first
	// blocking frontend so it can be retried when that frontend is released,
	// including by writers other than the Kubernetes Service reflector.
	type frontendConflict struct {
		service *slim_corev1.Service
		address loadbalancer.L3n4Addr
		owner   loadbalancer.ServiceName
		watch   <-chan struct{}
	}
	conflictingServices := map[loadbalancer.ServiceName]frontendConflict{}
	upsertService := func(txn writer.WriteTxn, obj *slim_corev1.Service) {
		name := loadbalancer.NewServiceName(obj.Namespace, obj.Name)
		delete(conflictingServices, name)
		localNode, _, _ := p.Nodes.Get(txn, node.LocalNodeQuery)
		svc, fes := convertService(p.Config, p.ExtConfig, p.Log, localNode, obj, source.Kubernetes)
		if svc == nil {
			// The service should not be provisioned on this agent. Try to delete if it was previously.
			name := loadbalancer.NewServiceName(obj.Namespace, obj.Name)
			rh.update("svc:"+name.String(), nil)

			oldSvc, err := p.Writer.DeleteServiceAndFrontends(txn, name)
			if err != nil && !errors.Is(err, statedb.ErrObjectNotFound) {
				p.Log.Error("BUG: Unexpected failure in DeleteServiceAndFrontends",
					logfields.Error, err)
			}
			if oldSvc != nil {
				p.SVCMetrics.DelService(oldSvc)
			}
			return
		}
		// CEC owns service redirects. Preserve them across Kubernetes Service updates.
		if old, _, found := p.Writer.Services().Get(txn, loadbalancer.ServiceByName(name)); found && old.Source == source.Kubernetes {
			svc.ProxyRedirects = old.ProxyRedirects
		}
		p.SVCMetrics.AddService(svc)

		// Sort the frontends by address
		slices.SortStableFunc(fes, func(a, b loadbalancer.FrontendParams) int {
			return bytes.Compare(a.Address.Bytes(), b.Address.Bytes())
		})

		err := p.Writer.UpsertServiceAndFrontends(txn, svc, fes...)
		if errors.Is(err, loadbalancer.ErrFrontendConflict) {
			for _, params := range fes {
				fe, _, watch, found := p.Writer.Frontends().GetWatch(txn, loadbalancer.FrontendByAddress(params.Address))
				if found && !fe.ServiceName.Equal(name) {
					conflictingServices[name] = frontendConflict{
						service: obj,
						address: params.Address,
						owner:   fe.ServiceName,
						watch:   watch,
					}
					break
				}
			}
		}
		rh.update("svc:"+svc.Name.String(), err)
	}

	isSyntheticKubernetesService := func(svc *loadbalancer.Service) bool {
		switch svc.Source {
		case source.Kubernetes:
			svcName := svc.Name.Name()
			return strings.Contains(svcName, hostPortServiceNameInfix) ||
				strings.Contains(svcName, lrpTypes.LRPServiceNameSuffix)
		default:
			return false
		}
	}

	processServiceEvent := func(txn writer.WriteTxn, val bufferValue) {
		switch val.kind {
		case resource.Sync:
			// A replacement is authoritative, including for failed upserts that
			// never made it into the service table.
			for name := range conflictingServices {
				rh.update("svc:"+name.String(), nil)
			}
			clear(conflictingServices)

			orphans := sets.New[loadbalancer.ServiceName]()
			for svc := range p.Writer.Services().All(txn) {
				// Only non-synthetic Kubernetes Services can be orphans of this sync.
				if svc.Source == source.Kubernetes && !isSyntheticKubernetesService(svc) {
					orphans.Insert(svc.Name)
				}
			}
			for _, svc := range val.servicesReplace {
				orphans.Delete(loadbalancer.NewServiceName(svc.Namespace, svc.Name))
				upsertService(txn, svc)
			}
			for name := range orphans {
				_, err := p.Writer.DeleteServiceAndFrontends(txn, name)
				if err != nil && !errors.Is(err, statedb.ErrObjectNotFound) {
					p.Log.Error("BUG: Unexpected failure in DeleteServiceAndFrontends",
						logfields.Error, err)
				}
			}
			initServices(txn)

		case resource.Upsert:
			upsertService(txn, val.svc)

		case resource.Delete:
			obj := val.svc
			name := loadbalancer.NewServiceName(obj.Namespace, obj.Name)
			delete(conflictingServices, name)
			rh.update("svc:"+name.String(), nil)

			svc, err := p.Writer.DeleteServiceAndFrontends(txn, name)
			if err != nil && !errors.Is(err, statedb.ErrObjectNotFound) {
				p.Log.Error("BUG: Unexpected failure in DeleteServiceAndFrontends",
					logfields.Error, err)
			}
			if svc != nil {
				p.SVCMetrics.DelService(svc)
			}
		}
	}

	currentEndpoints := reflectorEndpoints.Cache{}
	processEndpointsEvent := func(txn writer.WriteTxn, key bufferKey, val bufferValue) {
		switch val.kind {
		case resource.Sync:
			// Gather known service names to refresh frontends since DeleteBackendsBySource
			// does not refresh.
			servicesToRefresh := sets.New[loadbalancer.ServiceName]()
			for svc := range p.Writer.Services().All(txn) {
				servicesToRefresh.Insert(svc.Name)
			}

			// Delete all previous endpoints
			for name, addrs := range currentEndpoints.All() {
				if err := p.Writer.DeleteBackendsByAddress(txn, name, source.Kubernetes, writer.LocalClusterID, addrs); err != nil {
					p.Log.Error("BUG: Unexpected failure to delete backends", logfields.Error, err)
				}
			}
			clear(currentEndpoints)

			// Insert the replacements
			for _, eps := range val.endpointsReplace {
				name := eps.ServiceName

				// UpsertBackend refreshes the frontends already.
				servicesToRefresh.Delete(name)

				// Convert [k8s.Endpoints] to [loadbalancer.Backend]
				backends := reflectorEndpoints.Convert(p.Log, p.ExtConfig, name, maps.All(eps.Backends))

				err := p.Writer.UpsertBackends(txn, name, source.Kubernetes, writer.LocalClusterID, backends)
				rh.update("eps:"+name.String(), err)
				if err != nil {
					continue
				}
				currentEndpoints.Update(reflectorEndpoints.Endpoints{
					Name:        eps.EndpointSliceName,
					ServiceName: name,
					Backends:    eps.Backends,
				})
			}

			// Refresh the remaining frontends that now have no backends.
			for name := range servicesToRefresh {
				p.Writer.RefreshFrontends(txn, name)
			}

			// Mark table as initialized (only on first replace)
			initEndpoints(txn)

		case resource.Upsert:
			allEps := val.allEndpoints
			name := loadbalancer.NewServiceName(
				key.key.Namespace,
				key.key.Name,
			)
			var err error

			// Convert [k8s.Endpoints] to [loadbalancer.Backend]
			backends := reflectorEndpoints.Convert(p.Log, p.ExtConfig, name, allEps.Backends())

			err = p.Writer.UpsertAndReleaseBackends(txn, name, source.Kubernetes, writer.LocalClusterID, backends, currentEndpoints.Orphans(allEps.All()))
			if err != nil {
				rh.update("eps:"+name.String(), err)
				return
			}

			currentEndpoints.UpdateMany(allEps.All())

			rh.update("eps:"+name.String(), err)

		case resource.Delete:
			// [bufferInsert] will only emit Sync and Upsert for the merged endpoints.
			panic("BUG: unexpected Delete event")
		}
	}

	// Use a pool for the buffers to avoid reallocs.
	bufferPool := sync.Pool{
		New: func() any {
			return container.NewInsertOrderedMap[bufferKey, bufferValue]()
		},
	}

	// Combine services and endpoint events into a single buffer.
	// Use InsertOrderedMap to retain relative ordering of events with different keys.
	// This highly increases the probability that related services and endpoints are committed
	// in the same transaction and thus reconciled together and reducing overall processing costs.
	events := stream.ToChannel(ctx,
		stream.Buffer(
			p.EventStream,
			reflectorBufferSize,
			p.waitTime(),
			func(buf buffer, ev event) buffer {
				if buf == nil {
					buf = bufferPool.Get().(buffer)
				}
				return bufferInsert(buf, ev)
			},
		),
	)

	processBuffer := func(buf buffer) {
		txn := p.Writer.WriteTxn()
		defer txn.Commit()
		for key, val := range buf.All() {
			if key.isSvc {
				processServiceEvent(txn, val)
			} else {
				processEndpointsEvent(txn, key, val)
			}
		}
	}

	for {
		// Wait on the event stream and the specific blocking frontends without
		// spawning a goroutine per conflict. All retry state remains local to
		// this goroutine, and watches are replaced on Service updates/deletions.
		// Cancellation closes events through the stream subscription.
		cases := []reflect.SelectCase{
			{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(events)},
		}
		names := make([]loadbalancer.ServiceName, 0, len(conflictingServices))
		for name, conflict := range conflictingServices {
			names = append(names, name)
			cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(conflict.watch)})
		}

		chosen, value, ok := reflect.Select(cases)
		switch chosen {
		case 0:
			if !ok {
				return nil
			}
			buf := value.Interface().(buffer)
			processBuffer(buf)
			buf.Clear()
			bufferPool.Put(buf)
		default:
			name := names[chosen-1]
			conflict := conflictingServices[name]
			txn := p.Writer.WriteTxn()
			fe, _, watch, found := p.Writer.Frontends().GetWatch(txn, loadbalancer.FrontendByAddress(conflict.address))
			if found && fe.ServiceName.Equal(conflict.owner) {
				// Status/backend changes also close the watch. Do not retry
				// unless ownership changed; just watch the latest frontend.
				conflict.watch = watch
				conflictingServices[name] = conflict
			} else {
				// A retry may discover another blocking frontend, in which
				// case upsertService installs a new watch for it.
				upsertService(txn, conflict.service)
			}
			txn.Commit()
		}
		rh.report()
	}
}

type bufferKey struct {
	key   resource.Key
	isSvc bool
}

type bufferValue struct {
	kind             resource.EventKind
	svc              *slim_corev1.Service
	allEndpoints     reflectorEndpoints.AllEndpoints
	endpointsReplace []*k8s.Endpoints
	servicesReplace  []*slim_corev1.Service
}

// buffer for holding a batch of service or endpoint events
type buffer = *container.InsertOrderedMap[bufferKey, bufferValue]

func bufferInsert(buf buffer, ev event) buffer {
	switch ev := ev.(type) {
	case upsertServiceEvent:
		key := bufferKey{
			resource.Key{Name: ev.obj.Name, Namespace: ev.obj.Namespace},
			true,
		}
		buf.Insert(key, bufferValue{kind: resource.Upsert, svc: ev.obj})
	case deleteServiceEvent:
		key := bufferKey{
			resource.Key{Name: ev.obj.Name, Namespace: ev.obj.Namespace},
			true,
		}
		buf.Insert(key, bufferValue{kind: resource.Delete, svc: ev.obj})
	case replaceServicesEvent:
		buf.Insert(bufferKey{isSvc: true}, bufferValue{kind: resource.Sync, servicesReplace: ev.objs})
	case upsertEndpointEvent:
		key := bufferKey{
			resource.Key{Name: ev.obj.ServiceName.Name(), Namespace: ev.obj.ServiceName.Namespace()},
			false,
		}
		var allEps reflectorEndpoints.AllEndpoints
		if old, ok := buf.Get(key); ok {
			allEps = old.allEndpoints
		}
		allEps = allEps.Insert(ev.obj)
		buf.Insert(key, bufferValue{
			kind:         resource.Upsert,
			allEndpoints: allEps,
		})
	case deleteEndpointEvent:
		key := bufferKey{
			resource.Key{Name: ev.id.ServiceName.Name(), Namespace: ev.id.ServiceName.Namespace()},
			false,
		}
		var allEps reflectorEndpoints.AllEndpoints
		if old, ok := buf.Get(key); ok {
			allEps = old.allEndpoints
		}
		// Since we may merge a mixture of Upsert and Delete events together we handle
		// deletion as an Upsert of [endpoints.Endpoints] with nil backends.
		allEps = allEps.Insert(&k8s.Endpoints{EndpointSliceID: ev.id})
		buf.Insert(key, bufferValue{
			kind:         resource.Upsert,
			allEndpoints: allEps,
		})
	case replaceEndpointsEvent:
		buf.Insert(bufferKey{isSvc: false}, bufferValue{kind: resource.Sync, endpointsReplace: ev.objs})
	default:
		panic(fmt.Sprintf("unexpected reflectors.event: %#v", ev))
	}
	return buf
}

type reflectorHealth struct {
	health    cell.Health
	log       *slog.Logger
	prevError error
	allErrors map[string]error
}

func newReflectorHealth(h cell.Health, log *slog.Logger) *reflectorHealth {
	return &reflectorHealth{
		health:    h,
		log:       log,
		prevError: nil,
		allErrors: map[string]error{},
	}
}

func (rh *reflectorHealth) update(key string, err error) {
	if err == nil {
		delete(rh.allErrors, key)
	} else {
		rh.allErrors[key] = err
	}
}

func (rh *reflectorHealth) report() {
	if len(rh.allErrors) == 0 && rh.prevError == nil {
		return
	}

	processingError := errors.Join(slices.Collect(maps.Values(rh.allErrors))...)
	if !errors.Is(processingError, rh.prevError) {
		if processingError == nil {
			rh.health.OK("Running")
			rh.log.Info("Recovered from errors", logfields.Error, rh.prevError)
		} else {
			rh.health.Degraded("Failure processing services", processingError)
			rh.log.Warn("Failure processing services",
				logfields.Error, processingError)
		}
	}
	rh.prevError = processingError
}

// hostPortServiceNameInfix is the separator in the middle of the synthetic
// HostPort service name. It on purpose does not conform to RFC 1123 Label NAmes
// to ensure that a real service name cannot overlap with this.
const hostPortServiceNameInfix = ":host-port:"

// hostPortServiceNamePrefix returns the common prefix for synthetic HostPort services
// for the pod with the given name. This prefix is used as-is when cleaning up existing
// HostPort entries for a pod. This handles the pod recreation where name stays but UID
// changes, which we might see only as an update without any deletion.
func hostPortServiceNamePrefix(pod *slim_corev1.Pod) loadbalancer.ServiceName {
	return loadbalancer.NewServiceName(
		pod.Namespace,
		pod.Name+hostPortServiceNameInfix,
	)
}

func upsertHostPort(netnsCookie HaveNetNSCookieSupport, config loadbalancer.Config, extConfig loadbalancer.ExternalConfig, log *slog.Logger, wtxn writer.WriteTxn, writer *writer.Writer, pod *slim_corev1.Pod) error {
	podIPs := k8sUtils.ValidIPs(pod.Status)
	containers := slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers)
	serviceNamePrefix := hostPortServiceNamePrefix(pod)

	type podServices struct {
		service loadbalancer.Service
		bes     []loadbalancer.Backend
		fes     sets.Set[loadbalancer.FrontendParams]
	}

	servicesForThisPod := make(map[loadbalancer.ServiceName]*podServices)

	updatedServices := sets.New[loadbalancer.ServiceName]()
	for _, c := range containers {
		for _, p := range c.Ports {
			if p.HostPort <= 0 {
				continue
			}

			if uint16(p.HostPort) >= config.NodePortMin &&
				uint16(p.HostPort) <= config.NodePortMax {
				log.Warn("The requested hostPort is colliding with the configured NodePort range. Ignoring.",
					logfields.HostPort, p.HostPort,
					logfields.NodePortMin, config.NodePortMin,
					logfields.NodePortMax, config.NodePortMax,
				)
				continue
			}

			proto, err := loadbalancer.NewL4Type(string(p.Protocol))
			if err != nil {
				continue
			}

			// HostPort service names are of form:
			// <namespace>/<name>:host-port:<port>:<uid>.
			serviceName := serviceNamePrefix.AppendSuffix(
				fmt.Sprintf("%d:%s",
					p.HostPort,
					pod.ObjectMeta.UID),
			)

			svc, ok := servicesForThisPod[serviceName]
			if !ok {
				servicesForThisPod[serviceName] = &podServices{
					service: loadbalancer.Service{
						ExtTrafficPolicy: loadbalancer.SVCTrafficPolicyCluster,
						IntTrafficPolicy: loadbalancer.SVCTrafficPolicyCluster,
						Name:             serviceName,
						LoopbackHostPort: false,
						Source:           source.Kubernetes,
					},
					fes: sets.Set[loadbalancer.FrontendParams]{},
				}
				svc = servicesForThisPod[serviceName]
			}

			var ipv4, ipv6 bool

			// Construct the backends from the pod IPs and container ports.
			for _, podIP := range podIPs {
				addr, err := cmtypes.ParseAddrCluster(podIP)
				if err != nil {
					log.Warn("Invalid Pod IP address. Ignoring.", logfields.IPAddr, podIP)
					continue
				}
				if (!extConfig.EnableIPv6 && addr.Is6()) || (!extConfig.EnableIPv4 && addr.Is4()) {
					continue
				}
				ipv4 = ipv4 || addr.Is4()
				ipv6 = ipv6 || addr.Is6()

				bep := loadbalancer.Backend{
					Address: loadbalancer.NewL3n4Addr(
						proto,
						addr,
						uint16(p.ContainerPort),
						loadbalancer.ScopeExternal,
					),
					Weight: loadbalancer.DefaultBackendWeight,
				}
				svc.bes = append(svc.bes, bep)
			}

			feIP, err := netip.ParseAddr(p.HostIP)
			if err == nil && feIP.IsLoopback() && !netnsCookie() {
				log.Warn("The requested loopback address for hostIP is not supported for kernels which don't provide netns cookies. Ignoring.",
					logfields.HostIP, feIP)
				continue
			}

			feIPs := []netip.Addr{}

			// When HostIP is explicitly set, then we need to expose *only*
			// on this address but not via other addresses. When it's not set,
			// then expose via all local addresses. Same when the user provides
			// an unspecified address (0.0.0.0 / [::]).
			if feIP.IsValid() && !feIP.IsUnspecified() {
				// Migrate the loopback address into a 0.0.0.0 / [::]
				// surrogate, thus internal datapath handling can be
				// streamlined. It's not exposed for traffic from outside.
				if feIP.IsLoopback() {
					if feIP.Is4() {
						feIP = netip.IPv4Unspecified()
					} else {
						feIP = netip.IPv6Unspecified()
					}
					svc.service.LoopbackHostPort = true
				} else if svc.service.LoopbackHostPort {
					// if it's not a loopback but the service was previously marked with LoopbackHostPort, then it's
					// an unsupported combination
					log.Warn("service with LoopbackHostPort not supported for port with non-loopback address")
					continue
				}
				feIPs = append(feIPs, feIP)
			} else if !feIP.IsValid() {
				if ipv4 {
					feIPs = append(feIPs, netip.IPv4Unspecified())
				}
				if ipv6 {
					feIPs = append(feIPs, netip.IPv6Unspecified())
				}
			}

			for _, feIP := range feIPs {
				addr := cmtypes.AddrClusterFrom(feIP, 0)
				fe := loadbalancer.FrontendParams{
					Type:        loadbalancer.SVCTypeHostPort,
					ServiceName: serviceName,
					Address: loadbalancer.NewL3n4Addr(
						proto,
						addr,
						uint16(p.HostPort),
						loadbalancer.ScopeExternal,
					),
					ServicePort: uint16(p.HostPort),
				}

				svc.fes.Insert(fe)
			}

			updatedServices.Insert(serviceName)
		}
	}

	// The pod's services from a previous revision: same pod, but a HostPort
	// that has changed or been unset, or a different pod UID after the pod was
	// recreated under the same name. Their frontends are the pod's to reclaim.
	orphanedServices := sets.New[loadbalancer.ServiceName]()
	for svc := range writer.Services().Prefix(wtxn, loadbalancer.ServiceByName(serviceNamePrefix)) {
		if !updatedServices.Has(svc.Name) {
			orphanedServices.Insert(svc.Name)
		}
	}

	// Check the wanted frontends against the ones already in the table before
	// changing anything, and note the orphans that are holding one. A frontend
	// held by a service that is not one of the orphans belongs to some other
	// pod, and taking it would be wrong. The transaction is committed whether
	// or not this function succeeds, so bailing out after a prune or an upsert
	// would leave the pod's services half applied.
	reclaimedServices := sets.New[loadbalancer.ServiceName]()
	for _, svc := range servicesForThisPod {
		for fe := range svc.fes {
			existing, _, found := writer.Frontends().Get(wtxn, loadbalancer.FrontendByAddress(fe.Address))
			if !found || existing.ServiceName.Equal(fe.ServiceName) {
				continue
			}
			if orphanedServices.Has(existing.ServiceName) {
				reclaimedServices.Insert(existing.ServiceName)
				continue
			}
			return fmt.Errorf("%w: %s wanted by %s is owned by %s",
				loadbalancer.ErrFrontendConflict,
				fe.Address.StringWithProtocol(), fe.ServiceName, existing.ServiceName)
		}
	}

	// Release just the orphans whose frontends are being taken over, so the
	// upsert below can claim them. The rest are left until afterwards: deleting
	// a service drops its backends, and recreating them for the new service
	// would churn their IDs in the datapath maps for no reason.
	for name := range reclaimedServices {
		if err := deleteHostPortService(wtxn, writer, name); err != nil {
			return err
		}
	}

	for serviceName, svc := range servicesForThisPod {
		err := writer.UpsertServiceAndFrontends(wtxn, &svc.service, svc.fes.UnsortedList()...)
		if err != nil {
			return fmt.Errorf("UpsertServiceAndFrontends: %w", err)
		}

		if err := writer.SetBackends(wtxn, serviceName, source.Kubernetes, svc.bes...); err != nil {
			return fmt.Errorf("SetBackends: %w", err)
		}
	}

	// Remove the orphans left over: a HostPort that changed or was unset, or a
	// previous incarnation of the pod whose frontends nothing reclaimed.
	for name := range orphanedServices {
		if reclaimedServices.Has(name) {
			continue
		}
		if err := deleteHostPortService(wtxn, writer, name); err != nil {
			return err
		}
	}

	return nil
}

// deleteHostPortService removes a synthesized HostPort service along with its
// frontends and backends.
func deleteHostPortService(wtxn writer.WriteTxn, writer *writer.Writer, name loadbalancer.ServiceName) error {
	if err := writer.DeleteBackendsOfService(wtxn, name, source.Kubernetes); err != nil {
		return fmt.Errorf("DeleteBackendsOfService: %w", err)
	}

	if _, err := writer.DeleteServiceAndFrontends(wtxn, name); err != nil {
		return fmt.Errorf("DeleteServiceAndFrontends: %w", err)
	}

	return nil
}

func deleteHostPort(params reflectorParams, wtxn writer.WriteTxn, pod *slim_corev1.Pod) error {
	serviceNamePrefix := hostPortServiceNamePrefix(pod)
	for svc := range params.Writer.Services().Prefix(wtxn, loadbalancer.ServiceByName(serviceNamePrefix)) {
		err := params.Writer.DeleteBackendsOfService(wtxn, svc.Name, source.Kubernetes)
		if err != nil {
			return fmt.Errorf("DeleteBackendsOfService: %w", err)
		}
		_, err = params.Writer.DeleteServiceAndFrontends(wtxn, svc.Name)
		if err != nil {
			return fmt.Errorf("DeleteServiceAndFrontends: %w", err)
		}
	}
	return nil
}

type event interface {
	isEvent()
}

type upsertServiceEvent struct {
	obj *slim_corev1.Service
}

func (upsertServiceEvent) isEvent() {}

type deleteServiceEvent struct {
	obj *slim_corev1.Service
}

func (deleteServiceEvent) isEvent() {}

type replaceServicesEvent struct {
	objs []*slim_corev1.Service
}

func (replaceServicesEvent) isEvent() {}

type upsertEndpointEvent struct {
	obj *k8s.Endpoints
}

func (upsertEndpointEvent) isEvent() {}

type deleteEndpointEvent struct {
	id k8s.EndpointSliceID
}

func (deleteEndpointEvent) isEvent() {}

type replaceEndpointsEvent struct {
	objs []*k8s.Endpoints
}

func (replaceEndpointsEvent) isEvent() {}

func endpointsEvents(log *slog.Logger, c client.Clientset, cfg k8s.ConfigParams) (stream.Observable[event], error) {
	optsModifier, err := utils.GetEndpointSliceListOptionsModifier(cfg.Config.K8sServiceProxyName, cfg.WatchConfig.EnableHeadlessServiceWatch)
	if err != nil {
		return nil, err
	}
	lw := k8sUtils.ListerWatcherWithModifiers(
		k8sUtils.ListerWatcherFromTyped(c.Slim().DiscoveryV1().EndpointSlices("")),
		optsModifier,
	)
	return stream.Map(
		k8s.ListerWatcherToObservable(lw),
		func(ev k8s.CacheStoreEvent) event {
			if ev.Kind == k8s.CacheStoreEventReplace {
				raw := ev.Obj.([]any)
				objs := make([]*k8s.Endpoints, len(raw))
				for i := range objs {
					objs[i] = k8s.ParseEndpointSliceV1(log, raw[i].(*slim_discoveryv1.EndpointSlice))
				}
				return replaceEndpointsEvent{objs: objs}
			}
			obj := ev.Obj.(*slim_discoveryv1.EndpointSlice)
			switch ev.Kind {
			case k8s.CacheStoreEventAdd:
				return upsertEndpointEvent{k8s.ParseEndpointSliceV1(log, obj)}
			case k8s.CacheStoreEventUpdate:
				return upsertEndpointEvent{k8s.ParseEndpointSliceV1(log, obj)}
			case k8s.CacheStoreEventDelete:
				return deleteEndpointEvent{k8s.ParseEndpointSliceID(obj)}
			default:
				panic(fmt.Sprintf("unexpected k8s.CacheStoreEventKind: %#v", ev.Kind))
			}
		}), nil
}

func serviceEvents(cs client.Clientset, cfg k8s.ConfigParams) (stream.Observable[event], error) {
	optsModifier, err := utils.GetServiceAndEndpointListOptionsModifier(cfg.Config.K8sServiceProxyName, cfg.WatchConfig.EnableHeadlessServiceWatch)
	if err != nil {
		return nil, err
	}
	lw := utils.ListerWatcherWithModifiers(
		utils.ListerWatcherFromTyped[*slim_corev1.ServiceList](cs.Slim().CoreV1().Services("")),
		optsModifier,
	)

	return stream.Map(
		k8s.ListerWatcherToObservable(lw),
		func(ev k8s.CacheStoreEvent) event {
			if ev.Kind == k8s.CacheStoreEventReplace {
				raw := ev.Obj.([]any)
				objs := make([]*slim_corev1.Service, len(raw))
				for i := range objs {
					objs[i] = raw[i].(*slim_corev1.Service)
				}
				return replaceServicesEvent{objs: objs}
			}
			obj := ev.Obj.(*slim_corev1.Service)
			switch ev.Kind {
			case k8s.CacheStoreEventAdd, k8s.CacheStoreEventUpdate:
				return upsertServiceEvent{obj}
			case k8s.CacheStoreEventDelete:
				return deleteServiceEvent{obj}
			default:
				panic(fmt.Sprintf("unexpected k8s.CacheStoreEventKind: %#v", ev.Kind))
			}
		}), nil
}

func newEventStream(log *slog.Logger, cs client.Clientset, cfg k8s.ConfigParams) (stream.Observable[event], error) {
	if !cs.IsEnabled() {
		return stream.Empty[event](), nil
	}
	svcEvents, err := serviceEvents(cs, cfg)
	if err != nil {
		return nil, err
	}
	epsEvents, err := endpointsEvents(log, cs, cfg)
	if err != nil {
		return nil, err
	}
	return joinObservables(
		svcEvents,
		epsEvents,
	), nil
}

func EventStreamForBenchmark(eps <-chan resource.Event[*k8s.Endpoints], svcs <-chan resource.Event[*slim_corev1.Service]) stream.Observable[event] {
	return joinObservables(
		stream.Concat(
			stream.Just[event](replaceEndpointsEvent{}),
			stream.Map(stream.FromChannel(eps),
				func(ev resource.Event[*k8s.Endpoints]) event {
					if ev.Kind == resource.Delete {
						return deleteEndpointEvent{ev.Object.EndpointSliceID}
					}
					return upsertEndpointEvent{ev.Object}
				})),

		stream.Concat(
			stream.Just[event](replaceServicesEvent{}),
			stream.Map(stream.FromChannel(svcs),
				func(ev resource.Event[*slim_corev1.Service]) event {
					if ev.Kind == resource.Delete {
						return deleteServiceEvent{ev.Object}
					}
					return upsertServiceEvent{ev.Object}
				})),
	)
}

func joinObservables[T any](src stream.Observable[T], srcs ...stream.Observable[T]) stream.Observable[T] {
	return stream.FuncObservable[T](
		func(ctx context.Context, next func(T), complete func(error)) {
			// Use a mutex to serialize the 'next' callbacks
			var mu lock.Mutex

			remainingCompletions := len(srcs)
			emit := func(x T) {
				mu.Lock()
				defer mu.Unlock()
				if remainingCompletions > 0 {
					next(x)
				}
			}

			comp := func(err error) {
				mu.Lock()
				defer mu.Unlock()
				remainingCompletions--
				if remainingCompletions == 0 {
					complete(err)
				}
			}
			src.Observe(ctx, emit, comp)
			for _, src := range srcs {
				src.Observe(ctx, emit, comp)
			}
		})
}

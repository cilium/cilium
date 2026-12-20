// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package qos

import (
	"context"
	"errors"
	"log/slog"
	"maps"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maps/qosmap"
	"github.com/cilium/cilium/pkg/qos/config"
	"github.com/cilium/cilium/pkg/time"
)

// settleTime batches bursts of changes, e.g. while many pods start at once.
const settleTime = 100 * time.Millisecond

// localEndpoint is a local endpoint backing a pod, as far as QoS is concerned.
type localEndpoint struct {
	id                 uint16
	namespace, podName string
}

// endpointSource lists the local endpoints and signals when they change.
type endpointSource interface {
	endpoints() []localEndpoint
	changed() <-chan struct{}
}

type controllerParams struct {
	cell.In

	Config          config.Config
	Log             *slog.Logger
	DB              *statedb.DB
	JobGroup        job.Group
	Mechanisms      statedb.Table[Mechanism]
	Classes         statedb.Table[QoSClass]
	Policies        statedb.Table[Policy]
	Pods            statedb.Table[k8sTables.LocalPod]
	Namespaces      statedb.Table[k8sTables.Namespace]
	QoSEndpoints    statedb.RWTable[qosmap.Endpoint]
	EndpointManager endpointmanager.EndpointManager
}

// controller computes the marking of every local endpoint from the QoS
// resources and writes it to the qos-endpoints table, from which it is
// reconciled to the BPF map.
type controller struct {
	log          *slog.Logger
	db           *statedb.DB
	mechanisms   statedb.Table[Mechanism]
	classes      statedb.Table[QoSClass]
	policies     statedb.Table[Policy]
	pods         statedb.Table[k8sTables.LocalPod]
	namespaces   statedb.Table[k8sTables.Namespace]
	qosEndpoints statedb.RWTable[qosmap.Endpoint]
	eps          endpointSource

	// reported holds the policy errors that have been logged, so that each
	// is logged once rather than on every recomputation.
	reported map[string]struct{}
}

func registerController(p controllerParams) {
	if !p.Config.EnableQoS {
		return
	}

	eps := newEndpointManagerSource(p.EndpointManager)
	c := &controller{
		log:          p.Log,
		db:           p.DB,
		mechanisms:   p.Mechanisms,
		classes:      p.Classes,
		policies:     p.Policies,
		pods:         p.Pods,
		namespaces:   p.Namespaces,
		qosEndpoints: p.QoSEndpoints,
		eps:          eps,
		reported:     map[string]struct{}{},
	}

	// Hold back pruning of the BPF map until the first computation, so that
	// the markings restored from the pinned map survive an agent restart.
	wtxn := p.DB.WriteTxn(p.QoSEndpoints)
	initDone := p.QoSEndpoints.RegisterInitializer(wtxn, "qos-controller")
	wtxn.Commit()

	p.JobGroup.Add(job.OneShot("qos-controller", func(ctx context.Context, health cell.Health) error {
		defer p.EndpointManager.Unsubscribe(eps)
		p.EndpointManager.Subscribe(eps)
		return c.run(ctx, health, initDone)
	}))
}

func (c *controller) run(ctx context.Context, health cell.Health, initDone func(statedb.WriteTxn)) error {
	// Wait for the resources to be listed, so that the first computation
	// does not withdraw markings for want of the policies.
	for _, initialized := range []func(statedb.ReadTxn) (bool, <-chan struct{}){
		c.mechanisms.Initialized, c.classes.Initialized, c.policies.Initialized,
		c.pods.Initialized, c.namespaces.Initialized,
	} {
		if _, watch := initialized(c.db.ReadTxn()); watch != nil {
			select {
			case <-ctx.Done():
				return nil
			case <-watch:
			}
		}
	}

	ws := statedb.NewWatchSet()
	for {
		ws.Clear()
		ws.Add(c.eps.changed())

		wtxn := c.db.WriteTxn(c.qosEndpoints)
		watches := c.reconcile(wtxn)
		if initDone != nil {
			initDone(wtxn)
			initDone = nil
		}
		wtxn.Commit()
		ws.Add(watches...)

		health.OK("Markings up to date")

		if _, err := ws.Wait(ctx, settleTime); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return err
		}
	}
}

// reconcile recomputes the marking of every local endpoint and updates the
// qos-endpoints table. It returns the channels that close when an input
// changes.
func (c *controller) reconcile(wtxn statedb.WriteTxn) []<-chan struct{} {
	mechanismIter, mechanismWatch := c.mechanisms.AllWatch(wtxn)
	classIter, classWatch := c.classes.AllWatch(wtxn)
	policyIter, policyWatch := c.policies.AllWatch(wtxn)
	_, podWatch := c.pods.AllWatch(wtxn)
	_, namespaceWatch := c.namespaces.AllWatch(wtxn)
	watches := []<-chan struct{}{mechanismWatch, classWatch, policyWatch, podWatch, namespaceWatch}

	mechanisms := map[string]*v2alpha1.CiliumQoSMechanism{}
	for m := range mechanismIter {
		mechanisms[m.Name] = m.CiliumQoSMechanism
	}

	errs := map[string]struct{}{}
	report := func(err error) {
		errs[err.Error()] = struct{}{}
	}

	classes := map[string]Class{}
	for cl := range classIter {
		resolved, err := ResolveClass(cl.CiliumQoSClass, mechanisms)
		if err != nil {
			report(err)
			continue
		}
		classes[cl.Name] = resolved
	}

	policiesByNamespace := map[string][]*v2alpha1.CiliumQoSPolicy{}
	for p := range policyIter {
		policiesByNamespace[p.Namespace] = append(policiesByNamespace[p.Namespace], p.CiliumQoSPolicy)
	}

	desired := map[uint16]uint8{}
	for _, ep := range c.eps.endpoints() {
		pod, _, found := c.pods.Get(wtxn, k8sTables.PodByName(ep.namespace, ep.podName))
		if !found {
			continue
		}

		var selected []*v2alpha1.CiliumQoSPolicy
		for _, policy := range policiesByNamespace[ep.namespace] {
			ok, err := SelectsPod(policy, ep.namespace, pod.Labels)
			if err != nil {
				report(err)
				continue
			}
			if ok {
				selected = append(selected, policy)
			}
		}
		if len(selected) == 0 {
			continue
		}

		var nsLabels NamespaceLabels
		if ns, _, found := c.namespaces.Get(wtxn, k8sTables.NamespaceByName(ep.namespace)); found {
			nsLabels = KnownNamespaceLabels(ns.Labels)
		}

		table, tableErrs := NewTable(selected, classes, nsLabels)
		for _, err := range tableErrs {
			report(err)
		}

		if marking := table.Default(); marking.DSCP != nil {
			desired[ep.id] = *marking.DSCP
		}
	}

	for err := range errs {
		if _, ok := c.reported[err]; !ok {
			c.log.Warn("Ignoring invalid part of a QoS resource", logfields.Error, err)
		}
	}
	c.reported = errs

	c.update(wtxn, desired)

	return watches
}

// update makes the qos-endpoints table hold exactly the desired markings.
func (c *controller) update(wtxn statedb.WriteTxn, desired map[uint16]uint8) {
	desired = maps.Clone(desired)
	for e := range c.qosEndpoints.All(wtxn) {
		dscp, ok := desired[e.EndpointID]
		switch {
		case !ok:
			c.qosEndpoints.Delete(wtxn, e)
		case dscp != e.DSCP:
			c.qosEndpoints.Insert(wtxn, qosmap.NewEndpoint(e.EndpointID, dscp))
		}
		delete(desired, e.EndpointID)
	}
	for id, dscp := range desired {
		c.qosEndpoints.Insert(wtxn, qosmap.NewEndpoint(id, dscp))
	}
}

// endpointManagerSource is an endpointSource backed by the EndpointManager.
type endpointManagerSource struct {
	mgr endpointmanager.EndpointManager

	mu lock.Mutex
	// ch is closed, and replaced, on the next endpoint change.
	ch chan struct{}
}

func newEndpointManagerSource(mgr endpointmanager.EndpointManager) *endpointManagerSource {
	return &endpointManagerSource{mgr: mgr, ch: make(chan struct{})}
}

func (s *endpointManagerSource) endpoints() []localEndpoint {
	var out []localEndpoint
	for _, ep := range s.mgr.GetEndpoints() {
		podName := ep.GetK8sPodName()
		if podName == "" {
			continue
		}
		out = append(out, localEndpoint{
			id:        ep.GetID16(),
			namespace: ep.GetK8sNamespace(),
			podName:   podName,
		})
	}
	return out
}

// changed returns a channel that is closed on the next endpoint change after
// the call.
func (s *endpointManagerSource) changed() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ch
}

func (s *endpointManagerSource) notify() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.ch)
	s.ch = make(chan struct{})
}

func (s *endpointManagerSource) EndpointCreated(*endpoint.Endpoint) { s.notify() }

func (s *endpointManagerSource) EndpointDeleted(*endpoint.Endpoint, endpoint.DeleteConfig) {
	s.notify()
}

func (s *endpointManagerSource) EndpointRestored(*endpoint.Endpoint) { s.notify() }

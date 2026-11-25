// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumenvoyconfig

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/statedb"
	"github.com/cilium/statedb/index"
	"github.com/cilium/statedb/part"
	"github.com/cilium/statedb/reconciler"
	k8sTypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/duration"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/envoy/xds"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/labels"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/time"
)

// CEC is the agent model of the parsed Cilium(Clusterwide)EnvoyConfig.
// These are stored in the 'ciliumenvoyconfigs' table that can be inspected
// with "db/show ciliumenvoyconfigs" in "cilium-dbg shell".
type CEC struct {
	Name k8sTypes.NamespacedName
	Spec *ciliumv2.CiliumEnvoyConfigSpec

	Labels           map[string]string
	Selector         labels.Selector `json:"-" yaml:"-"`
	SelectsLocalNode bool

	ServicePorts map[loadbalancer.ServiceName]sets.Set[string] `json:"-" yaml:"-"`

	// Resources holds the parsed xDS resources. The controller assigns dynamic
	// listener ports on copies stored in the EnvoyResources table.
	Resources xds.Resources
}

func (cec *CEC) Clone() *CEC {
	cec2 := *cec
	return &cec2
}

func (*CEC) TableHeader() []string {
	return []string{
		"Name",
		"Selected",
		"Labels",
		"NodeSelector",
		"Services",
		"BackendServices",
		"Listeners",
	}
}

func (cec *CEC) TableRow() []string {
	var services, beServices, listeners, labels []string
	for _, svcl := range cec.Spec.Services {
		services = append(services, svcl.Namespace+"/"+svcl.Name)
	}
	for _, svcl := range cec.Spec.BackendServices {
		beServices = append(beServices, svcl.Namespace+"/"+svcl.Name)
	}
	for name, listener := range cec.Resources.Listeners {
		if socket := listener.GetAddress().GetSocketAddress(); socket != nil {
			listeners = append(listeners, fmt.Sprintf("%s:%d", name, socket.GetPortValue()))
		} else if listener.GetAddress() == nil && listener.GetInternalListener() == nil {
			listeners = append(listeners, name)
		}
	}
	slices.Sort(listeners)
	for k, v := range cec.Labels {
		labels = append(labels, k+"="+v)
	}
	slices.Sort(labels)
	return []string{
		cec.Name.String(),
		strconv.FormatBool(cec.SelectsLocalNode),
		strings.Join(labels, ", "),
		cec.Selector.String(),
		strings.Join(services, ", "),
		strings.Join(beServices, ", "),
		strings.Join(listeners, ", "),
	}
}

type CECName = k8sTypes.NamespacedName

const (
	CECTableName = "ciliumenvoyconfigs"
)

var (
	cecNameIndex = statedb.Index[*CEC, CECName]{
		Name: "name",
		FromObject: func(obj *CEC) index.KeySet {
			return index.NewKeySet(index.String(obj.Name.String()))
		},
		FromKey: index.Stringer[k8sTypes.NamespacedName],
		Unique:  true,
	}

	CECByName = cecNameIndex.Query

	cecServiceIndex = statedb.Index[*CEC, loadbalancer.ServiceName]{
		Name: "service",
		FromObject: func(obj *CEC) index.KeySet {
			if len(obj.Spec.Services) == 0 {
				return index.EmptyKeySet
			}
			keys := make([]index.Key, len(obj.Spec.Services))
			for i, svcl := range obj.Spec.Services {
				keys[i] = loadbalancer.NewServiceName(svcl.Namespace, svcl.Name).Key()
			}
			return index.NewKeySet(keys[0], keys[1:]...)
		},
		FromKey: func(key loadbalancer.ServiceName) index.Key {
			return index.String(key.String())
		},
		Unique: false,
	}

	CECByServiceName = cecServiceIndex.Query
)

func NewCECTable(db *statedb.DB) (statedb.RWTable[*CEC], error) {
	return statedb.NewTable(
		db,
		CECTableName,
		cecNameIndex,
		cecServiceIndex,
	)
}

type EnvoyResourceOrigin string

func (k EnvoyResourceOrigin) String() string {
	return string(k)
}

const (
	EnvoyResourceOriginCEC         = EnvoyResourceOrigin("cec")
	EnvoyResourceOriginBackendSync = EnvoyResourceOrigin("backendsync")
)

// EnvoyResourceName is the unique identifier for [EnvoyResource]. These can be created from
// to origins:
// - cec: derived from the Cilium(Clusterwide)EnvoyConfig. Name is the name of the CiliumEnvoyConfig.
// - backendsync: cluster load assignments derived from backends. Name is the name of the service.
type EnvoyResourceName struct {
	Origin    EnvoyResourceOrigin
	Cluster   string
	Namespace string
	Name      string
}

func (n EnvoyResourceName) String() string {
	var b strings.Builder
	b.WriteString(string(n.Origin))
	b.WriteRune(':')
	if n.Cluster != "" {
		b.WriteString(n.Cluster)
		b.WriteRune('/')
	}
	b.WriteString(n.Namespace)
	b.WriteRune('/')
	b.WriteString(n.Name)
	return b.String()
}

// EnvoyResource is either a "cec" resource created from CEC, or a "backendsync" resource
// created from a service that one ore more CECs refer to.
type EnvoyResource struct {
	Name   EnvoyResourceName
	Status reconciler.Status

	// Resources to reconcile with Envoy
	Resources xds.Resources

	// AllocatedListeners are the listeners with a port reserved by the controller.
	AllocatedListeners set.Set[string] `json:"-" yaml:"-"`

	// ReconciledResources are the last resources submitted to xDS. This
	// includes resources initialized before xDS starts serving.
	ReconciledResources *xds.Resources

	// ReconciledAllocatedListeners identifies allocator-managed listeners in
	// ReconciledResources. It is immutable and carried across desired-resource updates.
	ReconciledAllocatedListeners set.Set[string] `json:"-" yaml:"-"`

	// Resolve redirects against the submitted listeners because a bind retry
	// can change the listener port during reconciliation.
	Redirects part.Map[loadbalancer.ServiceName, serviceRedirects]

	// ReconciledRedirects lists the services whose redirects were reconciled.
	ReconciledRedirects part.Set[loadbalancer.ServiceName]

	ReferencedServices part.Set[loadbalancer.ServiceName]

	// ClusterReferences to CECs. Only applicable for "backendsync" resources. This is
	// used to keep track of how many CECs refer to a "backendsync" resource (via service name).
	// When no references remain the "backendsync" resource is deleted.
	ClusterReferences clusterReferences `json:"-"`
}

// serviceRedirect stores the listener name so it can follow proxy port changes
// after a bind retry. The reconciler resolves the name to a port when building
// loadbalancer.ProxyRedirects.
type serviceRedirect struct {
	Listener string
	Ports    []uint16
}

type serviceRedirects []serviceRedirect

func (r serviceRedirects) resolve(resources *xds.Resources) loadbalancer.ProxyRedirects {
	redirects := make(loadbalancer.ProxyRedirects, 0, len(r))
	for _, redirect := range r {
		port := resources.Listeners[redirect.Listener].GetAddress().GetSocketAddress().GetPortValue()
		if port != 0 {
			redirects = append(redirects, loadbalancer.ProxyRedirect{
				ProxyPort: uint16(port),
				Ports:     redirect.Ports,
			})
		}
	}
	return redirects
}

func (r *EnvoyResource) ClusterServiceName() loadbalancer.ServiceName {
	return loadbalancer.NewServiceNameInCluster(r.Name.Cluster, r.Name.Namespace, r.Name.Name)
}

type clusterReference struct {
	CECName   CECName
	PortNames sets.Set[string]
}

type clusterReferences []clusterReference

func (refs clusterReferences) HasPortName(portName string) bool {
	for _, ref := range refs {
		if ref.PortNames.Has(portName) {
			return true
		}
	}
	return false
}

func (refs clusterReferences) Remove(cec CECName) clusterReferences {
	out := make([]clusterReference, 0, len(refs))
	for _, ref := range refs {
		if ref.CECName != cec {
			out = append(out, ref)
		}
	}
	return clusterReferences(out)
}

func (refs clusterReferences) Add(cec CECName, portNames sets.Set[string]) clusterReferences {
	out := make([]clusterReference, 0, len(refs)+1)
	for _, ref := range refs {
		if ref.CECName != cec {
			out = append(out, ref)
		}
	}
	out = append(out, clusterReference{CECName: cec, PortNames: portNames})
	return clusterReferences(out)
}

func (r *EnvoyResource) Key() index.Key {
	return index.String(r.Name.String())
}

func (r *EnvoyResource) SetStatus(newStatus reconciler.Status) *EnvoyResource {
	r.Status = newStatus
	return r
}

func (r *EnvoyResource) GetStatus() reconciler.Status {
	return r.Status
}

func (r *EnvoyResource) Clone() *EnvoyResource {
	r2 := *r
	return &r2
}

func (*EnvoyResource) TableHeader() []string {
	return []string{
		"Name",
		"Listeners",
		"Endpoints",
		"References",
		"Status",
		"Since",
		"Error",
	}
}

func (r *EnvoyResource) showListeners() string {
	return strings.Join(slices.Sorted(maps.Keys(r.Resources.Listeners)), ", ")
}

func (r *EnvoyResource) showEndpoints() string {
	out := []string{}
	for _, la := range r.Resources.Endpoints {
		addrs := []string{}
		for _, ep := range la.Endpoints {
			for _, lep := range ep.LbEndpoints {
				ep := lep.GetEndpoint()
				if addr := ep.GetAddress(); addr != nil {
					if saddr := addr.GetSocketAddress(); saddr != nil {
						addrs = append(addrs, saddr.Address)
					}
				}
			}
		}
		out = append(out,
			la.ClusterName+": "+strings.Join(addrs, ", "))
	}
	// Endpoints is a map, so sort for a stable rendering.
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func (r *EnvoyResource) showReferences() string {
	out := []string{}
	for _, ref := range r.ClusterReferences {
		out = append(out, ref.CECName.String())
	}
	return strings.Join(out, ", ")
}

func (r *EnvoyResource) TableRow() []string {
	return []string{
		r.Name.String(),
		r.showListeners(),
		r.showEndpoints(),
		r.showReferences(),
		r.Status.Kind.String(),
		duration.HumanDuration(time.Since(r.Status.UpdatedAt)),
		r.Status.GetError(),
	}
}

const (
	EnvoyResourcesTableName = "envoy-resources"
)

var (
	envoyResourceNameIndex = statedb.Index[*EnvoyResource, EnvoyResourceName]{
		Name: "name",
		FromObject: func(obj *EnvoyResource) index.KeySet {
			return index.NewKeySet(obj.Key())
		},
		FromKey:    index.Stringer[EnvoyResourceName],
		FromString: index.FromString,
		Unique:     true,
	}
	EnvoyResourceByName = envoyResourceNameIndex.Query

	envoyResourceOriginIndex = statedb.Index[*EnvoyResource, EnvoyResourceOrigin]{
		Name: "kind",
		FromObject: func(obj *EnvoyResource) index.KeySet {
			return index.NewKeySet(index.String(string(obj.Name.Origin)))
		},
		FromKey:    index.Stringer[EnvoyResourceOrigin],
		FromString: index.FromString,
		Unique:     false,
	}

	EnvoyResourceByOrigin = envoyResourceOriginIndex.Query
)

func NewEnvoyResourcesTable(db *statedb.DB) (statedb.RWTable[*EnvoyResource], error) {
	return statedb.NewTable(
		db,
		EnvoyResourcesTableName,
		envoyResourceNameIndex,
		envoyResourceOriginIndex,
	)
}

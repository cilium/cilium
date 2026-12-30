// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package k8s

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/cilium/stream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	policyv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/cilium/cilium/pkg/annotation"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	fqdnconfig "github.com/cilium/cilium/pkg/fqdn/config"
	k8sConst "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	k8sSynced "github.com/cilium/cilium/pkg/k8s/synced"
	"github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy/api"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/source"
)

type fakePolicyImporter struct {
	OnUpdatePolicy func(upd *policytypes.PolicyUpdate)
}

func (f *fakePolicyImporter) UpdatePolicy(upd *policytypes.PolicyUpdate) {
	if f.OnUpdatePolicy != nil {
		f.OnUpdatePolicy(upd)
	} else {
		panic("OnUpdatePolicy(upd *policytypes.PolicyUpdate) was called but was not set")
	}
}

func addrToCIDRRule(addr netip.Addr) api.CIDRRule {
	return api.CIDRRule{
		Cidr:      api.CIDR(netip.PrefixFrom(addr, addr.BitLen()).String()),
		Generated: true,
	}
}

func sortCIDRSet(s api.CIDRRuleSlice) api.CIDRRuleSlice {
	slices.SortFunc(s, func(a, b api.CIDRRule) int {
		return cmp.Compare(a.Cidr, b.Cidr)
	})
	return s
}

type servicesFixture struct {
	db       *statedb.DB
	services statedb.RWTable[*loadbalancer.Service]
	backends statedb.RWTable[*loadbalancer.Backend]
}

func newServicesFixture(t *testing.T) servicesFixture {
	db := statedb.New()
	services, err := loadbalancer.NewServicesTable(loadbalancer.DefaultConfig, db)
	require.NoError(t, err)
	backends, err := loadbalancer.NewBackendsTable(db)
	require.NoError(t, err)

	return servicesFixture{
		db:       db,
		services: services,
		backends: backends,
	}
}

func (sf *servicesFixture) upsertService(name loadbalancer.ServiceName, lbls, selectors map[string]string, backendAddrs []cmtypes.AddrCluster, prev *serviceEvent) serviceEvent {
	var ev serviceEvent
	ev.name = name
	ev.labels = labels.Map2Labels(lbls, "k8s")
	if prev != nil {
		copy := *prev
		ev.previous = &copy
	}

	wtxn := sf.db.WriteTxn(sf.services, sf.backends)
	defer wtxn.Commit()
	sf.services.Insert(wtxn, &loadbalancer.Service{
		Name:     name,
		Labels:   ev.labels,
		Selector: selectors,
	})
	// Clear any old associations.
	bes, _ := loadbalancer.ListBackendsByServiceName(wtxn, sf.backends, name)
	for be := range bes {
		sf.backends.Delete(wtxn, be)
	}
	for _, addrCluster := range backendAddrs {
		addr := loadbalancer.NewL3n4Addr(
			loadbalancer.TCP,
			addrCluster,
			0,
			loadbalancer.ScopeExternal)
		be := &loadbalancer.Backend{
			ServiceName: name,
			Address:     addr,
			Source:      source.Kubernetes,
		}
		ev.backendRevisions = append(ev.backendRevisions, sf.backends.Revision(wtxn))
		sf.backends.Insert(wtxn, be)
	}
	return ev
}

func TestPolicyWatcher_serviceResolver(t *testing.T) {
	sf := newServicesFixture(t)
	p := &policyWatcher{db: sf.db, services: sf.services, backends: sf.backends}

	dnsPorts := map[string]uint16{"dns": 53, "dns-tcp": 53, "metrics": 9153}
	insertBackend := func(wtxn statedb.WriteTxn, svc loadbalancer.ServiceName, addr string, proto loadbalancer.L4Type, port uint16, portName string) {
		sf.backends.Insert(wtxn, &loadbalancer.Backend{
			ServiceName: svc,
			Address:     loadbalancer.NewL3n4Addr(proto, cmtypes.MustParseAddrCluster(addr), port, loadbalancer.ScopeExternal),
			PortNames:   []string{portName},
			Source:      source.Kubernetes,
		})
	}

	selectorSvc := loadbalancer.NewServiceName("kube-system", "kube-dns")
	selectorlessSvc := loadbalancer.NewServiceName("kube-system", "external-dns")
	globalSelectorSvc := loadbalancer.NewServiceName("kube-system", "global-dns")
	globalSelectorlessSvc := loadbalancer.NewServiceName("kube-system", "global-external-dns")
	nonK8sSvc := loadbalancer.NewServiceName("kube-system", "local-dns")
	unnamedPortSvc := loadbalancer.NewServiceName("kube-system", "unnamed-dns")
	globalAnnotations := map[string]string{annotation.GlobalService: "true"}

	wtxn := sf.db.WriteTxn(sf.services, sf.backends)
	sf.services.Insert(wtxn, &loadbalancer.Service{
		Name:      selectorSvc,
		Source:    source.Kubernetes,
		Selector:  map[string]string{"k8s-app": "kube-dns"},
		PortNames: dnsPorts,
	})
	sf.services.Insert(wtxn, &loadbalancer.Service{
		Name:      selectorlessSvc,
		Source:    source.Kubernetes,
		PortNames: dnsPorts,
	})
	sf.services.Insert(wtxn, &loadbalancer.Service{
		Name:        globalSelectorSvc,
		Source:      source.Kubernetes,
		Selector:    map[string]string{"k8s-app": "kube-dns"},
		Annotations: globalAnnotations,
		PortNames:   dnsPorts,
	})
	sf.services.Insert(wtxn, &loadbalancer.Service{
		Name:        globalSelectorlessSvc,
		Source:      source.Kubernetes,
		Annotations: globalAnnotations,
		PortNames:   dnsPorts,
	})
	sf.services.Insert(wtxn, &loadbalancer.Service{
		Name:      nonK8sSvc,
		Source:    source.Local,
		Selector:  map[string]string{"k8s-app": "kube-dns"},
		PortNames: dnsPorts,
	})
	sf.services.Insert(wtxn, &loadbalancer.Service{
		Name:      unnamedPortSvc,
		Source:    source.Kubernetes,
		Selector:  map[string]string{"k8s-app": "kube-dns"},
		PortNames: map[string]uint16{"": 53},
	})
	for _, svc := range []loadbalancer.ServiceName{selectorSvc, selectorlessSvc, globalSelectorSvc, globalSelectorlessSvc, nonK8sSvc} {
		for _, addr := range []string{"10.0.0.2", "10.0.0.1"} {
			insertBackend(wtxn, svc, addr, loadbalancer.UDP, 1053, "dns")
			insertBackend(wtxn, svc, addr, loadbalancer.TCP, 1053, "dns-tcp")
			insertBackend(wtxn, svc, addr, loadbalancer.TCP, 9153, "metrics")
		}
		// Remote ClusterMesh backend: must only be included when the service is global.
		sf.backends.Insert(wtxn, &loadbalancer.Backend{
			ServiceName: svc,
			Address:     loadbalancer.NewL3n4Addr(loadbalancer.UDP, cmtypes.MustParseAddrCluster("10.1.0.1"), 2053, loadbalancer.ScopeExternal),
			PortNames:   []string{"dns"},
			ClusterID:   2,
			Source:      source.ClusterMesh,
		})
		// Non-alive backends: must be ignored.
		sf.backends.Insert(wtxn, &loadbalancer.Backend{
			ServiceName: svc,
			Address:     loadbalancer.NewL3n4Addr(loadbalancer.UDP, cmtypes.MustParseAddrCluster("10.0.0.10"), 3053, loadbalancer.ScopeExternal),
			PortNames:   []string{"dns"},
			State:       loadbalancer.BackendStateMaintenance,
			Source:      source.Kubernetes,
		})
		sf.backends.Insert(wtxn, &loadbalancer.Backend{
			ServiceName: svc,
			Address:     loadbalancer.NewL3n4Addr(loadbalancer.UDP, cmtypes.MustParseAddrCluster("10.0.0.11"), 3054, loadbalancer.ScopeExternal),
			PortNames:   []string{"dns"},
			State:       loadbalancer.BackendStateQuarantined,
			Source:      source.Kubernetes,
		})
		sf.backends.Insert(wtxn, &loadbalancer.Backend{
			ServiceName: svc,
			Address:     loadbalancer.NewL3n4Addr(loadbalancer.UDP, cmtypes.MustParseAddrCluster("10.0.0.12"), 3055, loadbalancer.ScopeExternal),
			PortNames:   []string{"dns"},
			State:       loadbalancer.BackendStateTerminatingNotServing,
			Source:      source.Kubernetes,
		})
		sf.backends.Insert(wtxn, &loadbalancer.Backend{
			ServiceName: svc,
			Address:     loadbalancer.NewL3n4Addr(loadbalancer.UDP, cmtypes.MustParseAddrCluster("10.0.0.13"), 3056, loadbalancer.ScopeExternal),
			PortNames:   []string{"dns"},
			State:       loadbalancer.BackendStateActive,
			Unhealthy:   true,
			Source:      source.Kubernetes,
		})
		// Port 0 backend: must be ignored to avoid generating a wildcard port rule.
		sf.backends.Insert(wtxn, &loadbalancer.Backend{
			ServiceName: svc,
			Address:     loadbalancer.NewL3n4Addr(loadbalancer.UDP, cmtypes.MustParseAddrCluster("10.0.0.14"), 0, loadbalancer.ScopeExternal),
			PortNames:   []string{"dns"},
			Source:      source.Kubernetes,
		})
		// Unnamed backend port on a named multi-port service: must be ignored.
		sf.backends.Insert(wtxn, &loadbalancer.Backend{
			ServiceName: svc,
			Address:     loadbalancer.NewL3n4Addr(loadbalancer.TCP, cmtypes.MustParseAddrCluster("10.0.0.15"), 8080, loadbalancer.ScopeExternal),
			PortNames:   nil,
			Source:      source.Kubernetes,
		})
	}
	// Terminating-but-serving healthy backend on unnamed single-port service: must be included.
	sf.backends.Insert(wtxn, &loadbalancer.Backend{
		ServiceName: unnamedPortSvc,
		Address:     loadbalancer.NewL3n4Addr(loadbalancer.UDP, cmtypes.MustParseAddrCluster("10.0.0.20"), 5353, loadbalancer.ScopeExternal),
		PortNames:   nil,
		State:       loadbalancer.BackendStateTerminating,
		Source:      source.Kubernetes,
	})
	wtxn.Commit()

	backendPorts := []api.PortProtocol{
		{Port: "1053", Protocol: api.ProtoTCP},
		{Port: "1053", Protocol: api.ProtoUDP},
	}

	tests := []struct {
		name         string
		svc          loadbalancer.ServiceName
		servicePorts []uint16
		expected     fqdnconfig.ServiceBackends
	}{
		{
			name:         "selector service, service port translated to backend port",
			svc:          selectorSvc,
			servicePorts: []uint16{53},
			expected: fqdnconfig.ServiceBackends{
				PodSelector: map[string]string{"k8s-app": "kube-dns"},
				Ports:       backendPorts,
			},
		},
		{
			name:         "selectorless service returns only alive local backend IPs",
			svc:          selectorlessSvc,
			servicePorts: []uint16{53},
			expected: fqdnconfig.ServiceBackends{
				IPs:   []string{"10.0.0.1", "10.0.0.2"},
				Ports: backendPorts,
			},
		},
		{
			name:         "global selector service includes remote backend ports and marks Global",
			svc:          globalSelectorSvc,
			servicePorts: []uint16{53},
			expected: fqdnconfig.ServiceBackends{
				PodSelector: map[string]string{"k8s-app": "kube-dns"},
				Ports:       append(slices.Clone(backendPorts), api.PortProtocol{Port: "2053", Protocol: api.ProtoUDP}),
				Global:      true,
			},
		},
		{
			name:         "global selectorless service includes remote backend IPs and ports",
			svc:          globalSelectorlessSvc,
			servicePorts: []uint16{53},
			expected: fqdnconfig.ServiceBackends{
				IPs:   []string{"10.0.0.1", "10.0.0.2", "10.1.0.1"},
				Ports: append(slices.Clone(backendPorts), api.PortProtocol{Port: "2053", Protocol: api.ProtoUDP}),
			},
		},
		{
			name:         "non-Kubernetes service is ignored",
			svc:          nonK8sSvc,
			servicePorts: []uint16{53},
		},
		{
			name:         "unnamed service port matches unnamed alive terminating backend",
			svc:          unnamedPortSvc,
			servicePorts: []uint16{53},
			expected: fqdnconfig.ServiceBackends{
				PodSelector: map[string]string{"k8s-app": "kube-dns"},
				Ports:       []api.PortProtocol{{Port: "5353", Protocol: api.ProtoUDP}},
			},
		},
		{
			name:         "multiple service ports",
			svc:          selectorSvc,
			servicePorts: []uint16{53, 9153},
			expected: fqdnconfig.ServiceBackends{
				PodSelector: map[string]string{"k8s-app": "kube-dns"},
				Ports:       append(slices.Clone(backendPorts), api.PortProtocol{Port: "9153", Protocol: api.ProtoTCP}),
			},
		},
		{
			name:         "no matching service port",
			svc:          selectorSvc,
			servicePorts: []uint16{5353},
		},
		{
			name:         "unknown service",
			svc:          loadbalancer.NewServiceName("kube-system", "unknown"),
			servicePorts: []uint16{53},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := p.serviceResolver(tt.svc.Namespace(), tt.svc.Name(), tt.servicePorts)
			require.Equal(t, tt.expected, got)
		})
	}
}

func TestPolicyWatcher_updateToServicesPolicies(t *testing.T) {
	policyAdd := make(chan policytypes.PolicyEntries, 3)
	policyImporter := &fakePolicyImporter{
		OnUpdatePolicy: func(upd *policytypes.PolicyUpdate) {
			policyAdd <- upd.Rules
		},
	}

	barSvcLabels := map[string]string{
		"app": "bar",
	}
	barSvcSelector := api.ServiceSelector(api.NewESFromMatchRequirements(barSvcLabels, nil))

	svcByNameCNP := &types.SlimCNP{
		CiliumNetworkPolicy: &cilium_v2.CiliumNetworkPolicy{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "cilium.io/v2",
				Kind:       "CiliumNetworkPolicy",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:      "svc-by-name",
				Namespace: "test",
			},
			Spec: &api.Rule{
				EndpointSelector: api.NewESFromLabels(),
				Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									// Selects foo service by name
									K8sService: &api.K8sServiceNamespace{
										ServiceName: "foo-svc",
										Namespace:   "foo-ns",
									},
								},
								{
									// Selects bar service by name
									K8sService: &api.K8sServiceNamespace{
										ServiceName: "bar-svc",
										Namespace:   "bar-ns",
									},
								},
							},
						},
					},
				},
			},
			Specs: api.Rules{
				{
					EndpointSelector: api.NewESFromLabels(),
					Egress: []api.EgressRule{
						{
							EgressCommonRule: api.EgressCommonRule{
								ToServices: []api.Service{
									{
										// Selects foo service by name
										K8sService: &api.K8sServiceNamespace{
											ServiceName: "foo-svc",
											Namespace:   "foo-ns",
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	svcByNameLbl := labels.NewLabel("io.cilium.k8s.policy.name", svcByNameCNP.Name, "k8s")
	svcByNameKey := resource.NewKey(svcByNameCNP)
	svcByNameResourceID := resourceIDForCiliumNetworkPolicy(svcByNameKey, svcByNameCNP)

	svcByLabelCNP := &types.SlimCNP{
		CiliumNetworkPolicy: &cilium_v2.CiliumNetworkPolicy{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "cilium.io/v2",
				Kind:       "ClusterwideCiliumNetworkPolicy",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:      "svc-by-label",
				Namespace: "",
			},
			Spec: &api.Rule{
				EndpointSelector: api.NewESFromLabels(),
				Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									// Selects bar service by label selector
									K8sServiceSelector: &api.K8sServiceSelectorNamespace{
										Selector: barSvcSelector,
									},
								},
							},
						},
					},
				},
			},
		},
	}
	svcByLabelLbl := labels.NewLabel("io.cilium.k8s.policy.name", svcByLabelCNP.Name, "k8s")
	svcByLabelKey := resource.NewKey(svcByLabelCNP)
	svcByLabelResourceID := resourceIDForCiliumNetworkPolicy(svcByLabelKey, svcByLabelCNP)

	fooEpAddr1 := cmtypes.MustParseAddrCluster("10.1.1.1")
	fooEpAddr2 := cmtypes.MustParseAddrCluster("10.1.1.2")
	fooSvcID := loadbalancer.NewServiceName("foo-ns", "foo-svc")
	fooEps := []cmtypes.AddrCluster{fooEpAddr1, fooEpAddr2}

	barEpAddr := cmtypes.MustParseAddrCluster("192.168.1.1")
	barSvcID := loadbalancer.NewServiceName("bar-ns", "bar-svc")
	barEps := []cmtypes.AddrCluster{barEpAddr}

	// baz is similar to bar, but not an external service (thus not selectable)
	bazSvcID := loadbalancer.NewServiceName("baz-ns", "baz-svc")
	bazSvcSelector := map[string]string{
		"app.kubernetes.io/name": "baz",
	}
	bazEps := []cmtypes.AddrCluster{barEpAddr}

	servicesFixture := newServicesFixture(t)

	p := &policyWatcher{
		log:                hivetest.Logger(t),
		config:             &option.DaemonConfig{},
		k8sResourceSynced:  &k8sSynced.Resources{CacheStatus: make(k8sSynced.CacheStatus)},
		k8sAPIGroups:       &k8sSynced.APIGroups{},
		db:                 servicesFixture.db,
		services:           servicesFixture.services,
		backends:           servicesFixture.backends,
		policyImporter:     policyImporter,
		cnpCache:           map[resource.Key]*types.SlimCNP{},
		toServicesPolicies: map[resource.Key]struct{}{},
		cnpByServiceID:     map[loadbalancer.ServiceName]map[resource.Key]struct{}{},
		metricsManager:     NewCNPMetricsNoop(),
	}

	// Upsert policies. No services are known, so generated ToCIDRSet should be empty
	err := p.onUpsert(svcByNameCNP, svcByNameKey, k8sAPIGroupCiliumNetworkPolicyV2, svcByNameResourceID, nil)
	assert.NoError(t, err)
	rules := <-policyAdd
	assert.Len(t, rules, 2)
	assert.Empty(t, rules[0].L3)
	assert.Empty(t, rules[1].L3)

	err = p.onUpsert(svcByLabelCNP, svcByLabelKey, k8sAPIGroupCiliumNetworkPolicyV2, svcByLabelResourceID, nil)
	assert.NoError(t, err)
	rules = <-policyAdd
	assert.Len(t, rules, 1)
	assert.Empty(t, rules[0].L3)

	// Check that policies are recognized as ToServices policies
	assert.Equal(t, map[resource.Key]struct{}{
		svcByNameKey:  {},
		svcByLabelKey: {},
	}, p.toServicesPolicies)

	select {
	case <-policyAdd:
		t.Fatalf("Unknown policy imported")
	default:
	}

	// Add foo-svc, which is selected by svcByNameCNP twice
	fooEv := servicesFixture.upsertService(fooSvcID, nil, nil, fooEps, nil)

	p.updateToServicesPolicies(fooEv)
	rules = <-policyAdd
	assert.Len(t, rules, 2)

	// Check that Spec was translated
	assert.Contains(t, rules[0].Labels, svcByNameLbl)
	assert.Equal(t, api.CIDRRuleSlice{
		addrToCIDRRule(fooEpAddr1.Addr()),
		addrToCIDRRule(fooEpAddr2.Addr()),
	}, sortCIDRSet(rules[0].L3.CIDRRules()))

	// Check that Specs was translated
	assert.Contains(t, rules[1].Labels, svcByNameLbl)
	assert.Equal(t, api.CIDRRuleSlice{
		addrToCIDRRule(fooEpAddr1.Addr()),
		addrToCIDRRule(fooEpAddr2.Addr()),
	}, sortCIDRSet(rules[1].L3.CIDRRules()))

	// Check that policy has been marked
	assert.Equal(t, map[loadbalancer.ServiceName]map[resource.Key]struct{}{
		fooSvcID: {
			svcByNameKey: {},
		},
	}, p.cnpByServiceID)

	// Add bar-svc, which is selected by both policies
	barEv := servicesFixture.upsertService(barSvcID, barSvcLabels, nil, barEps, nil)
	p.updateToServicesPolicies(barEv)

	// Expect two policies to be updated (in any order)
	var policies [2]policytypes.PolicyEntries
	policies[0] = <-policyAdd
	policies[1] = <-policyAdd
	slices.SortFunc(policies[:], func(a, b policytypes.PolicyEntries) int {
		return cmp.Compare(len(b), len(a))
	})
	byNameRules, byLabelRules := policies[0], policies[1]

	// Check that svcByNameCNP Spec (matching foo and bar) was translated
	assert.Len(t, byNameRules, 2)
	assert.Contains(t, byNameRules[0].Labels, svcByNameLbl)
	assert.Equal(t, api.CIDRRuleSlice{
		addrToCIDRRule(fooEpAddr1.Addr()),
		addrToCIDRRule(fooEpAddr2.Addr()),
		addrToCIDRRule(barEpAddr.Addr()),
	}, sortCIDRSet(byNameRules[0].L3.CIDRRules()))

	// Check that svcByNameCNP Specs (matching only foo) was translated
	assert.Contains(t, byNameRules[1].Labels, svcByNameLbl)
	assert.Equal(t, api.CIDRRuleSlice{
		addrToCIDRRule(fooEpAddr1.Addr()),
		addrToCIDRRule(fooEpAddr2.Addr()),
	}, sortCIDRSet(byNameRules[1].L3.CIDRRules()))

	// Check that svcByLabelCNP Spec (matching only bar) was translated
	assert.Len(t, byLabelRules, 1)
	assert.Contains(t, byLabelRules[0].Labels, svcByLabelLbl)
	assert.Equal(t, api.CIDRRuleSlice{
		addrToCIDRRule(barEpAddr.Addr()),
	}, sortCIDRSet(byLabelRules[0].L3.CIDRRules()))

	// Check that policies have been marked
	assert.Equal(t, map[loadbalancer.ServiceName]map[resource.Key]struct{}{
		fooSvcID: {
			svcByNameKey: {},
		},
		barSvcID: {
			svcByNameKey:  {},
			svcByLabelKey: {},
		},
	}, p.cnpByServiceID)

	// Change foo-svc endpoints, which is selected by svcByNameCNP twice
	fooEv = servicesFixture.upsertService(fooSvcID, nil, nil, fooEps[:1], &fooEv)
	p.updateToServicesPolicies(fooEv)

	byNameRules = <-policyAdd
	assert.Len(t, byNameRules, 2)

	// Check that svcByNameCNP Spec (matching foo and bar) was translated
	assert.Contains(t, byNameRules[0].Labels, svcByNameLbl)
	assert.Equal(t, api.CIDRRuleSlice{
		addrToCIDRRule(fooEpAddr1.Addr()),
		addrToCIDRRule(barEpAddr.Addr()),
	}, sortCIDRSet(byNameRules[0].L3.CIDRRules()))

	// Check that Specs was translated (matching only foo) was translated
	assert.Contains(t, byNameRules[1].Labels, svcByNameLbl)
	assert.Equal(t, api.CIDRRuleSlice{
		addrToCIDRRule(fooEpAddr1.Addr()),
	}, sortCIDRSet(byNameRules[1].L3.CIDRRules()))

	// Delete bar-svc labels. This should remove all CIDRs from svcByLabelCNP
	barEv = servicesFixture.upsertService(barSvcID, nil, nil, barEps, &barEv)
	p.updateToServicesPolicies(barEv)

	// Expect two policies to be updated (in any order)
	oldByNameRules := make(policytypes.PolicyEntries, 0)
	for _, r := range byNameRules {
		oldRule := *r
		oldByNameRules = append(oldByNameRules, &oldRule)
	}
	policies[0] = <-policyAdd
	policies[1] = <-policyAdd
	slices.SortFunc(policies[:], func(a, b policytypes.PolicyEntries) int {
		return cmp.Compare(len(b), len(a))
	})
	byNameRules, byLabelRules = policies[0], policies[1]

	// Check that svcByNameCNP has not changed
	assert.Equal(t,
		sortCIDRSet(byNameRules[0].L3.CIDRRules()),
		sortCIDRSet(oldByNameRules[0].L3.CIDRRules()))
	assert.Equal(t,
		sortCIDRSet(byNameRules[1].L3.CIDRRules()),
		sortCIDRSet(oldByNameRules[1].L3.CIDRRules()))

	// Check that svcByLabelCNP Spec no longer matches anything
	assert.Len(t, byLabelRules, 1)
	assert.Contains(t, byLabelRules[0].Labels, svcByLabelLbl)
	assert.Empty(t, byLabelRules[0].L3)

	// Check that policies have been cleared
	assert.Equal(t, map[loadbalancer.ServiceName]map[resource.Key]struct{}{
		fooSvcID: {
			svcByNameKey: {},
		},
		barSvcID: {
			svcByNameKey: {},
		},
	}, p.cnpByServiceID)

	// Add baz-svc, which is selected by svcByLabelCNP
	bazEv := servicesFixture.upsertService(bazSvcID, barSvcLabels, bazSvcSelector, bazEps, nil)
	p.updateToServicesPolicies(bazEv)
	rules = <-policyAdd
	assert.Len(t, rules, 1)
	// Check that Spec was translated
	assert.Contains(t, rules[0].Labels, svcByLabelLbl)
	assert.Len(t, rules[0].L3, 1)

	bazEndpointSelector := newEndpointSelectorForServiceSelector(bazSvcID.Namespace(), bazSvcSelector)
	assert.Equal(t, bazEndpointSelector.LabelSelector.String(), rules[0].L3[0].Key())

	// Check that policy has been marked
	assert.Equal(t, map[loadbalancer.ServiceName]map[resource.Key]struct{}{
		fooSvcID: {
			svcByNameKey: {},
		},
		barSvcID: {
			svcByNameKey: {},
		},
		bazSvcID: {
			svcByLabelKey: {},
		},
	}, p.cnpByServiceID)
}

func TestPolicyWatcher_updateToServicesPoliciesTransformToEndpoint(t *testing.T) {
	policyAdd := make(chan policytypes.PolicyEntries, 1)
	policyDelete := make(chan policytypes.PolicyEntries, 1)
	policyImporter := &fakePolicyImporter{
		OnUpdatePolicy: func(upd *policytypes.PolicyUpdate) {
			if upd.Rules == nil {
				policyDelete <- nil
			} else {
				policyAdd <- upd.Rules
			}
		},
	}

	svcByNameCNP := &types.SlimCNP{
		CiliumNetworkPolicy: &cilium_v2.CiliumNetworkPolicy{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "cilium.io/v2",
				Kind:       "CiliumNetworkPolicy",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:      "svc-by-name",
				Namespace: "test",
			},
			Spec: &api.Rule{
				EndpointSelector: api.NewESFromLabels(),
				Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									// Selects foo service by name
									K8sService: &api.K8sServiceNamespace{
										ServiceName: "foo-svc",
										Namespace:   "foo-ns",
									},
								},
							},
						},
					},
				},
			},
		},
	}
	svcByNameLbl := labels.NewLabel("io.cilium.k8s.policy.name", svcByNameCNP.Name, "k8s")
	svcByNameKey := resource.NewKey(svcByNameCNP)
	svcByNameResourceID := resourceIDForCiliumNetworkPolicy(svcByNameKey, svcByNameCNP)

	servicesFixture := newServicesFixture(t)

	p := &policyWatcher{
		log:                hivetest.Logger(t),
		config:             &option.DaemonConfig{},
		k8sResourceSynced:  &k8sSynced.Resources{CacheStatus: make(k8sSynced.CacheStatus)},
		k8sAPIGroups:       &k8sSynced.APIGroups{},
		policyImporter:     policyImporter,
		db:                 servicesFixture.db,
		services:           servicesFixture.services,
		backends:           servicesFixture.backends,
		cnpCache:           map[resource.Key]*types.SlimCNP{},
		toServicesPolicies: map[resource.Key]struct{}{},
		cnpByServiceID:     map[loadbalancer.ServiceName]map[resource.Key]struct{}{},
		metricsManager:     NewCNPMetricsNoop(),
	}

	// Upsert policies. No services are known, so generated ToEndpoints should be empty
	err := p.onUpsert(svcByNameCNP, svcByNameKey, k8sAPIGroupCiliumNetworkPolicyV2, svcByNameResourceID, nil)
	assert.NoError(t, err)
	rules := <-policyAdd
	assert.Len(t, rules, 1)
	assert.Empty(t, rules[0].L3)

	// Check that policies are recognized as ToServices policies
	assert.Equal(t, map[resource.Key]struct{}{
		svcByNameKey: {},
	}, p.toServicesPolicies)
	fooSvcID := loadbalancer.NewServiceName("foo-ns", "foo-svc")
	fooSvcSelector := map[string]string{
		"app": "foo",
	}

	fooEv := servicesFixture.upsertService(fooSvcID, nil, fooSvcSelector, nil, nil)
	p.updateToServicesPolicies(fooEv)
	rules = <-policyAdd
	assert.Len(t, rules, 1)

	// Check that Spec was translated
	assert.Contains(t, rules[0].Labels, svcByNameLbl)
	assert.Len(t, rules[0].L3, 1)

	fooEndpointSelector := newEndpointSelectorForServiceSelector(fooSvcID.Namespace(), fooSvcSelector)
	assert.Equal(t, fooEndpointSelector.LabelSelector.String(), rules[0].L3[0].Key())

	// Check that policies have been marked
	assert.Equal(t, map[loadbalancer.ServiceName]map[resource.Key]struct{}{
		fooSvcID: {
			svcByNameKey: {},
		},
	}, p.cnpByServiceID)

	// Change foo-svc labels. This should keep the ToEndpoints
	fooSvcLabels := map[string]string{
		"app": "foo",
		"new": "label",
	}
	fooEv = servicesFixture.upsertService(fooSvcID, fooSvcLabels, fooSvcSelector, nil, &fooEv)
	p.updateToServicesPolicies(fooEv)
	rules = <-policyAdd
	assert.Len(t, rules, 1)
	assert.Len(t, rules[0].L3, 1)

	assert.Equal(t, fooEndpointSelector.LabelSelector.String(), rules[0].L3[0].Key())

	// bar-svc is selected by svcByLabelCNP
	barSvcLabels := map[string]string{
		"app": "bar",
	}
	barSvcSelector := api.ServiceSelector(api.NewESFromMatchRequirements(barSvcLabels, nil))

	svcByLabelCNP := &types.SlimCNP{
		CiliumNetworkPolicy: &cilium_v2.CiliumNetworkPolicy{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "cilium.io/v2",
				Kind:       "ClusterwideCiliumNetworkPolicy",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:      "svc-by-label",
				Namespace: "",
			},
			Spec: &api.Rule{
				EndpointSelector: api.NewESFromLabels(),
				Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									// Selects bar service by label selector
									K8sServiceSelector: &api.K8sServiceSelectorNamespace{
										Selector: barSvcSelector,
									},
								},
							},
						},
					},
				},
			},
		},
	}
	// svcByLabelLbl := labels.NewLabel("io.cilium.k8s.policy.name", svcByLabelCNP.Name, "k8s")
	svcByLabelKey := resource.NewKey(svcByLabelCNP)
	svcByLabelResourceID := resourceIDForCiliumNetworkPolicy(svcByLabelKey, svcByLabelCNP)
	barSvcID := loadbalancer.NewServiceName("bar-ns", "bar-svc")
	err = p.onUpsert(svcByLabelCNP, svcByLabelKey, k8sAPIGroupCiliumNetworkPolicyV2, svcByLabelResourceID, nil)
	// Upsert policies. No services are known, so generated ToEndpoints should be empty
	assert.NoError(t, err)
	rules = <-policyAdd
	assert.Len(t, rules, 1)
	assert.Empty(t, rules[0].L3)

	barEv := servicesFixture.upsertService(barSvcID, barSvcLabels, barSvcLabels, nil, nil)
	p.updateToServicesPolicies(barEv)

	rules = <-policyAdd
	assert.Len(t, rules, 1)
	assert.Len(t, rules[0].L3, 1)

	barEndpointSelector := newEndpointSelectorForServiceSelector(barSvcID.Namespace(), barSvcLabels)
	assert.Equal(t, barEndpointSelector.LabelSelector.String(), rules[0].L3[0].Key())

	// Check that policies have been marked
	assert.Equal(t, map[loadbalancer.ServiceName]map[resource.Key]struct{}{
		fooSvcID: {
			svcByNameKey: {},
		},
		barSvcID: {
			svcByLabelKey: {},
		},
	}, p.cnpByServiceID)

	// Delete bar-svc labels. This should remove all toEndpoints from svcByLabelCNP
	barEv = servicesFixture.upsertService(barSvcID, nil, barSvcLabels, nil, &barEv)
	p.updateToServicesPolicies(barEv)
	rules = <-policyAdd
	assert.Len(t, rules, 1)
	assert.Empty(t, rules[0].L3)

	// Check that policies have been cleared
	assert.Equal(t, map[loadbalancer.ServiceName]map[resource.Key]struct{}{
		fooSvcID: {
			svcByNameKey: {},
		},
	}, p.cnpByServiceID)

	// Delete svc-by-name policy and check that the policy is removed
	p.onDelete(svcByNameCNP, svcByNameKey, k8sAPIGroupCiliumNetworkPolicyV2, svcByNameResourceID, nil)

	// Expect policy to be deleted
	<-policyDelete

	// Check that policies have been cleared
	assert.Equal(t, map[loadbalancer.ServiceName]map[resource.Key]struct{}{}, p.cnpByServiceID)

	// Add foo-svc again, which should re-add the policy
	fooEv.previous = nil // Bypass change checks
	p.updateToServicesPolicies(fooEv)
	p.onUpsert(svcByNameCNP, svcByNameKey, k8sAPIGroupCiliumNetworkPolicyV2, svcByNameResourceID, nil)
	rules = <-policyAdd
	assert.Len(t, rules, 1)
	assert.Len(t, rules[0].L3, 1)

	assert.Equal(t, fooEndpointSelector.LabelSelector.String(), rules[0].L3[0].Key())

	// Check that policies have been marked
	assert.Equal(t, map[loadbalancer.ServiceName]map[resource.Key]struct{}{
		fooSvcID: {
			svcByNameKey: {},
		},
	}, p.cnpByServiceID)
}

func TestPolicyWatcher_updateToServicesPoliciesUnresolvedWithToPorts(t *testing.T) {
	policyAdd := make(chan policytypes.PolicyEntries, 1)
	policyImporter := &fakePolicyImporter{
		OnUpdatePolicy: func(upd *policytypes.PolicyUpdate) {
			policyAdd <- upd.Rules
		},
	}

	svcID := loadbalancer.NewServiceName("foo-ns", "foo-svc")
	cnp := &types.SlimCNP{
		CiliumNetworkPolicy: &cilium_v2.CiliumNetworkPolicy{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "cilium.io/v2",
				Kind:       "CiliumNetworkPolicy",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:      "svc-by-name-with-ports",
				Namespace: "test",
			},
			Spec: &api.Rule{
				EndpointSelector: api.NewESFromLabels(),
				Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sService: &api.K8sServiceNamespace{
										ServiceName: svcID.Name(),
										Namespace:   svcID.Namespace(),
									},
								},
							},
						},
						ToPorts: api.PortRules{
							{Ports: []api.PortProtocol{{Port: "80", Protocol: api.ProtoTCP}}},
						},
					},
				},
			},
		},
	}
	key := resource.NewKey(cnp)
	resourceID := resourceIDForCiliumNetworkPolicy(key, cnp)

	servicesFixture := newServicesFixture(t)
	p := &policyWatcher{
		log:                hivetest.Logger(t),
		config:             &option.DaemonConfig{},
		k8sResourceSynced:  &k8sSynced.Resources{CacheStatus: make(k8sSynced.CacheStatus)},
		k8sAPIGroups:       &k8sSynced.APIGroups{},
		policyImporter:     policyImporter,
		db:                 servicesFixture.db,
		services:           servicesFixture.services,
		backends:           servicesFixture.backends,
		cnpCache:           map[resource.Key]*types.SlimCNP{},
		toServicesPolicies: map[resource.Key]struct{}{},
		cnpByServiceID:     map[loadbalancer.ServiceName]map[resource.Key]struct{}{},
		metricsManager:     NewCNPMetricsNoop(),
	}

	require.NoError(t, p.onUpsert(cnp, key, k8sAPIGroupCiliumNetworkPolicyV2, resourceID, nil))
	rules := <-policyAdd
	require.Len(t, rules, 1)
	assert.Nil(t, rules[0].L3)
	assert.NotEmpty(t, rules[0].L4)

	ev := servicesFixture.upsertService(svcID, nil, nil, nil, nil)
	p.updateToServicesPolicies(ev)
	rules = <-policyAdd
	require.Len(t, rules, 1)
	assert.Nil(t, rules[0].L3)
	assert.NotEmpty(t, rules[0].L4)
	assert.Contains(t, p.cnpByServiceID[svcID], key)
}

func Test_hasMatchingToServices(t *testing.T) {
	type args struct {
		spec *api.Rule
		ev   serviceEvent
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{
			name: "nil rule",
			args: args{
				spec: nil,
				ev: serviceEvent{
					name: loadbalancer.NewServiceName("test-ns", "test-svc"),
				},
			},
			want: false,
		},
		{
			name: "by name and namespace",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{K8sService: &api.K8sServiceNamespace{
									ServiceName: "test-svc",
									Namespace:   "test-ns",
								}},
							},
						},
					},
				}},
				ev: serviceEvent{
					name: loadbalancer.NewServiceName("test-ns", "test-svc"),
				},
			},
			want: true,
		},
		{
			name: "by name without namespace",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{K8sService: &api.K8sServiceNamespace{
									ServiceName: "test-svc",
									Namespace:   "",
								}},
							},
						},
					},
				}},
				ev: serviceEvent{
					name: loadbalancer.NewServiceName("test-ns", "test-svc"),
				},
			},
			want: true,
		},
		{
			name: "by name with wrong namespace",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sService: &api.K8sServiceNamespace{
										ServiceName: "test-svc",
										Namespace:   "test-ns",
									},
								},
							},
						},
					},
				}},
				ev: serviceEvent{
					name: loadbalancer.NewServiceName("not-test-ns", "test-svc"),
				},
			},
			want: false,
		},
		{
			name: "invalid namespace-only selector",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sService: &api.K8sServiceNamespace{
										ServiceName: "",
										Namespace:   "test-ns",
									},
								},
							},
						},
					},
				}},
				ev: serviceEvent{
					name: loadbalancer.NewServiceName("test-ns", "test-svc"),
				},
			},
			want: false,
		},
		{
			name: "empty selector",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sService: &api.K8sServiceNamespace{
										ServiceName: "",
										Namespace:   "",
									},
								},
							},
						},
					},
				}},
				ev: serviceEvent{
					name: loadbalancer.NewServiceName("test-ns", "test-svc"),
				},
			},
			want: false,
		},
		{
			name: "second selector",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sService: &api.K8sServiceNamespace{
										ServiceName: "foo-svc",
										Namespace:   "",
									},
								},
								{
									K8sService: &api.K8sServiceNamespace{
										ServiceName: "test-svc",
										Namespace:   "test-ns",
									},
								},
							},
						},
					},
				}},
				ev: serviceEvent{
					name: loadbalancer.NewServiceName("test-ns", "test-svc"),
				},
			},
			want: true,
		},
		{
			name: "by label",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sServiceSelector: &api.K8sServiceSelectorNamespace{
										Selector: api.ServiceSelector(api.NewESFromMatchRequirements(map[string]string{
											"foo": "bar",
										}, nil)),
									},
								},
							},
						},
					},
				}},
				ev: serviceEvent{
					name:   loadbalancer.NewServiceName("test-ns", "test-svc"),
					labels: labels.NewLabelsFromSortedList("baz=qux;foo=bar"),
				},
			},
			want: true,
		},
		{
			name: "by label requirements",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sServiceSelector: &api.K8sServiceSelectorNamespace{
										Selector: api.ServiceSelector(api.NewESFromMatchRequirements(nil, []slim_metav1.LabelSelectorRequirement{
											{Key: "foo", Operator: "Exists"},
										})),
									},
								},
							},
						},
					},
				}},
				ev: serviceEvent{
					name:   loadbalancer.NewServiceName("test-ns", "test-svc"),
					labels: labels.NewLabelsFromSortedList("baz=qux;foo=bar"),
				},
			},
			want: true,
		},
		{
			name: "overspecific label selector",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sServiceSelector: &api.K8sServiceSelectorNamespace{
										Selector: api.ServiceSelector(api.NewESFromMatchRequirements(map[string]string{
											"foo": "bar",
											"not": "present",
										}, nil)),
									},
								},
							},
						},
					},
				}},
				ev: serviceEvent{
					name:   loadbalancer.NewServiceName("test-ns", "test-svc"),
					labels: labels.NewLabelsFromSortedList("baz=qux;foo=bar"),
				},
			},
			want: false,
		},
		{
			name: "by label with wrong namespace",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sServiceSelector: &api.K8sServiceSelectorNamespace{
										Selector: api.ServiceSelector(api.NewESFromMatchRequirements(map[string]string{
											"foo": "bar",
										}, nil)),
										Namespace: "not-test-ns",
									},
								},
							},
						},
					},
				}},
				ev: serviceEvent{
					name:   loadbalancer.NewServiceName("test-ns", "test-svc"),
					labels: labels.NewLabelsFromSortedList("baz=qux,foo=bar"),
				},
			},
			want: false,
		},
		{
			name: "by label takes precedence over by name",
			args: args{
				spec: &api.Rule{Egress: []api.EgressRule{
					{
						EgressCommonRule: api.EgressCommonRule{
							ToServices: []api.Service{
								{
									K8sService: &api.K8sServiceNamespace{
										ServiceName: "test-svc",
										Namespace:   "test-ns",
									},
									K8sServiceSelector: &api.K8sServiceSelectorNamespace{
										Selector: api.ServiceSelector(api.NewESFromMatchRequirements(map[string]string{
											"no": "match",
										}, nil)),
									},
								},
							},
						},
					},
				}},
				ev: serviceEvent{
					name:   loadbalancer.NewServiceName("test-ns", "test-svc"),
					labels: labels.NewLabelsFromSortedList("baz=qux,foo=bar"),
				},
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equalf(t, tt.want, hasMatchingToServices(tt.args.spec, tt.args.ev), "hasMatchingToServices(%v, %v)", tt.args.spec, tt.args.ev)
		})
	}
}

func TestServiceEventStream(t *testing.T) {
	servicesFixture := newServicesFixture(t)
	serviceEvents := stream.ToChannel(
		t.Context(),
		serviceEventStream(servicesFixture.db, servicesFixture.services, servicesFixture.backends),
	)

	svc := loadbalancer.NewServiceName("test", "svc1")
	lbls := map[string]string{"foo": "bar"}
	addr := cmtypes.MustParseAddrCluster("10.0.0.1")

	testCases := []struct {
		step     string
		name     loadbalancer.ServiceName
		labels   map[string]string
		selector map[string]string
		backends []cmtypes.AddrCluster
		expected serviceEvent
		skip     bool
		delete   bool
	}{
		{
			step:     "initial",
			name:     svc,
			expected: serviceEvent{name: svc},
		},
		// Repeating the same will not emit event
		{
			step: "repeat",
			name: svc,
			skip: true,
		},
		// Updating labels emits event
		{
			step:     "update labels",
			name:     svc,
			labels:   lbls,
			expected: serviceEvent{name: svc, labels: labels.Map2Labels(lbls, "k8s")},
		},
		// Updating selectors emits event
		{
			step:     "update selectors",
			name:     svc,
			labels:   lbls,
			selector: lbls,
			expected: serviceEvent{name: svc, labels: labels.Map2Labels(lbls, "k8s"), selector: lbls},
		},
		// Adding backends emits event
		{
			step:     "add backends",
			name:     svc,
			labels:   lbls,
			selector: lbls,
			backends: []cmtypes.AddrCluster{addr},
			expected: serviceEvent{name: svc, labels: labels.Map2Labels(lbls, "k8s"), selector: lbls, backendRevisions: []uint64{1}},
		},
		// Deleting a service emits delete event with data from last one.
		{
			step:     "delete service",
			name:     svc,
			delete:   true,
			expected: serviceEvent{deleted: true, name: svc, labels: labels.Map2Labels(lbls, "k8s"), selector: lbls, backendRevisions: []uint64{1}},
		},
	}

	for _, testCase := range testCases {
		t.Logf("STEP: %s", testCase.step)
		if testCase.delete {
			wtxn := servicesFixture.db.WriteTxn(servicesFixture.services)
			servicesFixture.services.Delete(wtxn, &loadbalancer.Service{
				Name: testCase.name,
			})
			wtxn.Commit()
		} else {
			servicesFixture.upsertService(testCase.name, testCase.labels, testCase.selector, testCase.backends, nil)
		}
		if !testCase.skip {
			ev := <-serviceEvents
			require.True(t, ev.Equal(testCase.expected), "expected %+v to equal %+v", ev, testCase.expected)
		}
	}
}

func TestServiceEventStreamPortNames(t *testing.T) {
	sf := newServicesFixture(t)
	serviceEvents := stream.ToChannel(t.Context(), serviceEventStream(sf.db, sf.services, sf.backends))

	svc := loadbalancer.NewServiceName("test", "svc1")
	upsert := func(portNames map[string]uint16) {
		wtxn := sf.db.WriteTxn(sf.services)
		sf.services.Insert(wtxn, &loadbalancer.Service{Name: svc, PortNames: portNames})
		wtxn.Commit()
	}

	upsert(map[string]uint16{"dns": 53})
	ev := <-serviceEvents
	require.Equal(t, map[string]uint16{"dns": 53}, ev.portNames)

	// Changing only the service ports emits an event, since it can change the
	// translation of service ports to backend ports.
	upsert(map[string]uint16{"dns": 5353})
	ev = <-serviceEvents
	require.Equal(t, map[string]uint16{"dns": 5353}, ev.portNames)
	require.NotNil(t, ev.previous)
	require.Equal(t, map[string]uint16{"dns": 53}, ev.previous.portNames)
}

func TestServiceSelectorMatches(t *testing.T) {
	testSvc := func(lbls map[string]string, source string) serviceDetailer {
		return serviceEvent{
			name:   loadbalancer.NewServiceName("test-ns", "test-svc"),
			labels: labels.Map2Labels(lbls, source),
		}
	}

	tests := []struct {
		name       string
		sel        *api.K8sServiceSelectorNamespace
		matches    []serviceDetailer
		notMatches []serviceDetailer
	}{
		{
			name: "matchLabels",
			sel: &api.K8sServiceSelectorNamespace{
				Selector: api.ServiceSelector{
					LabelSelector: &slim_metav1.LabelSelector{
						MatchLabels: map[string]string{"app": "bar"},
					},
				},
			},
			matches: []serviceDetailer{
				testSvc(map[string]string{"app": "bar"}, "k8s"),
				testSvc(map[string]string{"app": "bar"}, "other"),
			},
			notMatches: []serviceDetailer{
				testSvc(map[string]string{"app": "baz"}, "k8s"),
				testSvc(map[string]string{"any.app": "bar"}, "k8s"),
			},
		},
		{
			name: "matchLabels - dotted key",
			sel: &api.K8sServiceSelectorNamespace{
				Selector: api.ServiceSelector{
					LabelSelector: &slim_metav1.LabelSelector{
						MatchLabels: map[string]string{"app.kubernetes.io/name": "my-app"},
					},
				},
			},
			matches: []serviceDetailer{
				testSvc(map[string]string{"app.kubernetes.io/name": "my-app"}, "k8s"),
				testSvc(map[string]string{"app.kubernetes.io/name": "my-app"}, "any"),
			},
			notMatches: []serviceDetailer{
				testSvc(map[string]string{"app.kubernetes.io/name": "not-my-app"}, "k8s"),
			},
		},
		{
			name: "matchExpression",
			sel: &api.K8sServiceSelectorNamespace{
				Selector: api.ServiceSelector{
					LabelSelector: &slim_metav1.LabelSelector{
						MatchExpressions: []slim_metav1.LabelSelectorRequirement{
							{Key: "app.kubernetes.io/name", Operator: slim_metav1.LabelSelectorOpExists},
						},
					},
				},
			},
			matches: []serviceDetailer{
				testSvc(map[string]string{"app.kubernetes.io/name": "my-app"}, "k8s"),
				testSvc(map[string]string{"app.kubernetes.io/name": "my-app"}, "any"),
			},
			notMatches: []serviceDetailer{
				testSvc(map[string]string{"apps.kubernetes.io/name": "not-my-app"}, "k8s"),
			},
		},
		{
			name: "matchLabels - k8s source prefix",
			sel: &api.K8sServiceSelectorNamespace{
				Selector: api.ServiceSelector{
					LabelSelector: &slim_metav1.LabelSelector{
						MatchLabels: map[string]string{"k8s:app": "my-app"},
					},
				},
			},
			matches: []serviceDetailer{
				testSvc(map[string]string{"app": "my-app"}, "k8s"),
			},
			notMatches: []serviceDetailer{
				testSvc(map[string]string{"app": "my-app"}, "other"),
				testSvc(map[string]string{"app": "not-my-app"}, "k8s"),
			},
		},
		{
			name: "matchLabels - any source prefix",
			sel: &api.K8sServiceSelectorNamespace{
				Selector: api.ServiceSelector{
					LabelSelector: &slim_metav1.LabelSelector{
						MatchLabels: map[string]string{"any:app": "my-app"},
					},
				},
			},
			matches: []serviceDetailer{
				testSvc(map[string]string{"app": "my-app"}, "k8s"),
				testSvc(map[string]string{"app": "my-app"}, "other"),
			},
			notMatches: []serviceDetailer{
				testSvc(map[string]string{"app": "not-my-app"}, "k8s"),
			},
		},
		{
			name: "matchLabels and matchExpressions",
			sel: &api.K8sServiceSelectorNamespace{
				Selector: api.ServiceSelector{
					LabelSelector: &slim_metav1.LabelSelector{
						MatchLabels: map[string]string{"app": "bar"},
						MatchExpressions: []slim_metav1.LabelSelectorRequirement{
							{Key: "app.kubernetes.io/name", Operator: slim_metav1.LabelSelectorOpIn, Values: []string{"my-app"}},
							{Key: "k8s:env", Operator: slim_metav1.LabelSelectorOpExists},
						},
					},
				},
			},
			matches: []serviceDetailer{
				testSvc(map[string]string{
					"app.kubernetes.io/name": "my-app",
					"app":                    "bar",
					"env":                    "prod",
				}, "k8s"),
			},
			notMatches: []serviceDetailer{
				testSvc(map[string]string{
					"app.kubernetes.io/name": "my-app",
					"env":                    "prod",
				}, "k8s"),
				testSvc(map[string]string{
					"app.kubernetes.io/name": "my-app",
					"app":                    "bar",
					"env":                    "prod",
				}, "other"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, svc := range tt.matches {
				require.True(t, serviceSelectorMatches(tt.sel, svc))
			}
			for _, svc := range tt.notMatches {
				require.False(t, serviceSelectorMatches(tt.sel, svc))
			}
		})
	}
}

func TestPolicyWatcher_updateDNSServerServicePolicies(t *testing.T) {
	servicesFixture := newServicesFixture(t)

	dnsSvcID := loadbalancer.NewServiceName("kube-system", "kube-dns")
	dnsSvcLabels := map[string]string{"k8s-app": "kube-dns"}

	policyAdd := make(chan policytypes.PolicyEntries, 10)
	importer := &fakePolicyImporter{
		OnUpdatePolicy: func(upd *policytypes.PolicyUpdate) {
			policyAdd <- upd.Rules
		},
	}

	p := &policyWatcher{
		log:                     hivetest.Logger(t),
		clusterInfo:             cmtypes.ClusterInfo{Name: "cluster1"},
		clusterMeshPolicyConfig: cmtypes.PolicyConfig{PolicyDefaultLocalCluster: false},
		fqdnPolicyDNSServerConfig: fqdnconfig.FQDNPolicyDNSServerConfig{
			FQDNPolicyDNSServerService: "kube-system/kube-dns",
			FQDNPolicyDNSServerPorts:   []string{"53"},
		},
		policyImporter:     importer,
		k8sResourceSynced:  &k8sSynced.Resources{},
		db:                 servicesFixture.db,
		services:           servicesFixture.services,
		backends:           servicesFixture.backends,
		fqdnKCNPs:          make(map[resource.Key]*policyv1beta1.ClusterNetworkPolicy),
		cnpCache:           make(map[resource.Key]*types.SlimCNP),
		toServicesPolicies: make(map[resource.Key]struct{}),
		cnpByServiceID:     make(map[loadbalancer.ServiceName]map[resource.Key]struct{}),
	}

	// Add KCNP with FQDN egress rule
	kcnp := &policyv1beta1.ClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "kcnp-fqdn-test",
		},
		Spec: policyv1beta1.ClusterNetworkPolicySpec{
			Priority: 10,
			Subject: policyv1beta1.ClusterNetworkPolicySubject{
				Namespaces: &metav1.LabelSelector{},
			},
			Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{
				{
					Action: policyv1beta1.ClusterNetworkPolicyRuleActionAccept,
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{
						{
							DomainNames: []policyv1beta1.DomainName{"example.com"},
						},
					},
				},
			},
		},
	}
	// KCNP without domainNames peers, which must not be recomputed on DNS changes.
	plainKCNP := &policyv1beta1.ClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "kcnp-plain-test",
		},
		Spec: policyv1beta1.ClusterNetworkPolicySpec{
			Priority: 20,
			Subject: policyv1beta1.ClusterNetworkPolicySubject{
				Namespaces: &metav1.LabelSelector{},
			},
			Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{
				{
					Action: policyv1beta1.ClusterNetworkPolicyRuleActionAccept,
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{
						{Namespaces: &metav1.LabelSelector{}},
					},
				},
			},
		},
	}
	for _, k := range []*policyv1beta1.ClusterNetworkPolicy{kcnp, plainKCNP} {
		require.NoError(t, p.addK8sClusterNetworkPolicy(k, k8sAPIGroupPolicyNetworkingV1Beta1, nil, ""))
		<-policyAdd
	}
	require.Equal(t, []resource.Key{{Name: kcnp.Name}}, slices.Collect(maps.Keys(p.fqdnKCNPs)))

	// upsertDNSService upserts the kube-dns service with pod selector, where
	// service port 53 is served by a backend on backendPort.
	upsertDNSService := func(backendAddr string, backendPort uint16, annotations map[string]string) serviceEvent {
		wtxn := servicesFixture.db.WriteTxn(servicesFixture.services, servicesFixture.backends)
		defer wtxn.Commit()
		servicesFixture.services.Insert(wtxn, &loadbalancer.Service{
			Name:        dnsSvcID,
			Source:      source.Kubernetes,
			Selector:    dnsSvcLabels,
			Annotations: annotations,
			PortNames:   map[string]uint16{"dns": 53},
		})
		bes, _ := loadbalancer.ListBackendsByServiceName(wtxn, servicesFixture.backends, dnsSvcID)
		for be := range bes {
			servicesFixture.backends.Delete(wtxn, be)
		}
		servicesFixture.backends.Insert(wtxn, &loadbalancer.Backend{
			ServiceName: dnsSvcID,
			Address:     loadbalancer.NewL3n4Addr(loadbalancer.UDP, cmtypes.MustParseAddrCluster(backendAddr), backendPort, loadbalancer.ScopeExternal),
			PortNames:   []string{"dns"},
			Source:      source.Kubernetes,
		})
		return serviceEvent{
			name:            dnsSvcID,
			source:          source.Kubernetes,
			selector:        dnsSvcLabels,
			includeExternal: annotations[annotation.GlobalService] == "true",
		}
	}

	// Non-global DNS service stays pinned to clusterInfo.Name even with PolicyDefaultLocalCluster=false.
	expectedLocalL3 := policytypes.ToSelectors(api.NewESFromLabels(
		labels.NewLabel("k8s-app", "kube-dns", labels.LabelSourceK8s),
		labels.NewLabel(k8sConst.PodNamespaceLabel, "kube-system", labels.LabelSourceK8s),
		labels.NewLabel(k8sConst.PolicyLabelCluster, "cluster1", labels.LabelSourceK8s),
	))
	expectedGlobalL3 := policytypes.ToSelectors(api.NewESFromLabels(
		labels.NewLabel("k8s-app", "kube-dns", labels.LabelSourceK8s),
		labels.NewLabel(k8sConst.PodNamespaceLabel, "kube-system", labels.LabelSourceK8s),
	))
	expectUpdate := func(expectedL3 policytypes.Selectors, backendPort string) {
		t.Helper()
		select {
		case rules := <-policyAdd:
			require.Len(t, rules, 2)
			// rules[0] is the DNS egress policy entry resolved via serviceResolver
			require.Equal(t, expectedL3, rules[0].L3)
			require.Equal(t, []api.PortProtocol{{Port: backendPort, Protocol: api.ProtoUDP}}, rules[0].L4[0].Ports)
		default:
			t.Fatalf("Expected policy update after DNS service event, but none received")
		}
	}

	// Initial event computes the policy with the backend port.
	require.NoError(t, p.updateDNSServerServicePolicies(upsertDNSService("10.0.0.1", 1053, nil)))
	expectUpdate(expectedLocalL3, "1053")

	// A new backend IP on the same port does not change the policy.
	require.NoError(t, p.updateDNSServerServicePolicies(upsertDNSService("10.0.0.2", 1053, nil)))
	require.Empty(t, policyAdd)

	// Marking the service as a global ClusterMesh service drops the local cluster restriction.
	require.NoError(t, p.updateDNSServerServicePolicies(upsertDNSService("10.0.0.2", 1053, map[string]string{annotation.GlobalService: "true"})))
	expectUpdate(expectedGlobalL3, "1053")

	// Removing the global annotation re-pins the DNS service to the local cluster.
	require.NoError(t, p.updateDNSServerServicePolicies(upsertDNSService("10.0.0.2", 1053, nil)))
	expectUpdate(expectedLocalL3, "1053")

	// A backend port change recomputes the policy.
	require.NoError(t, p.updateDNSServerServicePolicies(upsertDNSService("10.0.0.2", 2053, nil)))
	expectUpdate(expectedLocalL3, "2053")
	require.Empty(t, policyAdd)

	// A failed recompute leaves the cache unset, so that the next event retries.
	// The KCNP fails to parse since node selector labels are disabled.
	oldNodeSelectorLabels := option.Config.EnableNodeSelectorLabels
	option.Config.EnableNodeSelectorLabels = false
	t.Cleanup(func() { option.Config.EnableNodeSelectorLabels = oldNodeSelectorLabels })
	failingKCNP := kcnp.DeepCopy()
	failingKCNP.Name = "kcnp-failing-test"
	failingKCNP.Spec.Egress[0].To = append(failingKCNP.Spec.Egress[0].To,
		policyv1beta1.ClusterNetworkPolicyEgressPeer{Nodes: &metav1.LabelSelector{}})
	failingKey := resource.Key{Name: failingKCNP.Name}
	p.fqdnKCNPs[failingKey] = failingKCNP
	require.Error(t, p.updateDNSServerServicePolicies(upsertDNSService("10.0.0.2", 3053, nil)))
	require.Nil(t, p.dnsServerBackends)
	expectUpdate(expectedLocalL3, "3053")

	delete(p.fqdnKCNPs, failingKey)
	require.NoError(t, p.updateDNSServerServicePolicies(upsertDNSService("10.0.0.2", 3053, nil)))
	expectUpdate(expectedLocalL3, "3053")
	require.NotNil(t, p.dnsServerBackends)
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package egressgateway

import (
	"context"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/linux/sysctl"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/hive"
	cilium_api_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	k8sTypes "github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/maps/egressmap"
	"github.com/cilium/cilium/pkg/maps/registry"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
	testidentity "github.com/cilium/cilium/pkg/testutils/identity"
)

const (
	testInterface1 = "cilium_egw1"
	testInterface2 = "cilium_egw2"

	node1 = "k8s1"

	destCIDR = "1.1.1.0/24"

	egressIP1 = "192.168.101.1"
	egressIP2 = "192.168.102.1"

	destCIDRv6 = "2001:db8::/64"

	egressIP1v6 = "2001:db8:101::1"
)

var (
	ep1Labels = map[string]string{"test-key": "test-value-1"}

	ns1Labels = map[string]string{"test-key": "ns-test-value-1"}

	identityAllocator = testidentity.NewMockIdentityAllocator(nil)
)

type EgressGatewayTestSuite struct {
	manager   *Manager
	policies  fakeResource[*Policy]
	nodes     fakeResource[*cilium_api_v2.CiliumNode]
	endpoints fakeResource[*k8sTypes.CiliumEndpoint]
	sysctl    sysctl.Sysctl
}

func newTestRegistry(tb testing.TB, config egressmap.PolicyConfig) *registry.MapRegistry {
	var reg *registry.MapRegistry
	h := hive.New(
		cell.Config(config),
		registry.Cell,
		cell.Invoke(func(r *registry.MapRegistry) {
			reg = r
		}),
		egressmap.ConfigurePolicyMapsCell,
	)
	logger := hivetest.Logger(tb)
	require.NoError(tb, h.Start(logger, context.TODO()))
	tb.Cleanup(func() { require.NoError(tb, h.Stop(logger, context.TODO())) })
	return reg
}

func setupEgressGatewayTestSuite(t *testing.T) *EgressGatewayTestSuite {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	bpf.CheckOrMountFS(logger, "")

	err := rlimit.RemoveMemlock()
	require.NoError(t, err)

	nodeTypes.SetName(node1)

	k := &EgressGatewayTestSuite{}
	k.policies = make(fakeResource[*Policy])
	k.nodes = make(fakeResource[*cilium_api_v2.CiliumNode])
	k.endpoints = make(fakeResource[*k8sTypes.CiliumEndpoint])
	k.sysctl = sysctl.NewDirectSysctl(afero.NewOsFs(), "/proc")

	lc := hivetest.Lifecycle(t)
	mapRegistry := newTestRegistry(t, egressmap.DefaultPolicyConfig)
	policyMap4V2 := egressmap.CreatePrivatePolicyMap4V2(lc, mapRegistry, nil)
	policyMap6 := egressmap.CreatePrivatePolicyMap6(lc, mapRegistry, nil)

	var (
		db          *statedb.DB
		deviceTable statedb.Table[*tables.Device]
	)

	// create a hive to provide statedb
	h := hive.New(
		cell.Provide(
			tables.NewDeviceTable,
		),

		cell.Invoke(func(db_ *statedb.DB,
			dT statedb.RWTable[*tables.Device]) {
			db = db_
			deviceTable = dT
		}),
	)

	require.NoError(t, h.Start(logger, context.TODO()))

	t.Cleanup(func() {
		require.NoError(t, h.Stop(logger, context.TODO()))
	})

	k.manager, err = newEgressGatewayManager(Params{
		Logger:            logger,
		Lifecycle:         lc,
		Config:            Config{1 * time.Millisecond},
		DaemonConfig:      &option.DaemonConfig{},
		IdentityAllocator: identityAllocator,
		PolicyMap4V2:      policyMap4V2,
		PolicyMap6:        policyMap6,
		Policies:          k.policies,
		Nodes:             k.nodes,
		Endpoints:         k.endpoints,
		Sysctl:            k.sysctl,
		DB:                db,
		DeviceTable:       deviceTable,
	})
	require.NoError(t, err)
	require.NotNil(t, k.manager)

	return k
}

func TestMain(m *testing.M) {
	testutils.GoleakVerifyTestMain(m)
}

func TestPrivilegedEgressGatewayCEGPParser(t *testing.T) {
	setupEgressGatewayTestSuite(t)
	// must specify name
	policy := policyParams{
		name:             "",
		destinationCIDRs: []string{destCIDR},
		policyGwParams: []policyGatewayParams{
			{
				iface: testInterface1,
			},
		},
	}

	cegp, _ := newCEGP(&policy)
	_, err := ParseCEGP(cegp)
	require.Error(t, err)

	// catch nil DestinationCIDR field
	policy = policyParams{
		name: "policy-1",
		policyGwParams: []policyGatewayParams{
			{
				iface: testInterface1,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	cegp.Spec.DestinationCIDRs = nil
	_, err = ParseCEGP(cegp)
	require.Error(t, err)

	// must specify at least one DestinationCIDR
	policy = policyParams{
		name: "policy-1",
		policyGwParams: []policyGatewayParams{
			{
				iface: testInterface1,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.Error(t, err)

	// catch nil EgressGateway field
	policy = policyParams{
		name:             "policy-1",
		destinationCIDRs: []string{destCIDR},
		policyGwParams: []policyGatewayParams{
			{
				iface: testInterface1,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	cegp.Spec.EgressGateway = nil
	_, err = ParseCEGP(cegp)
	require.Error(t, err)

	// Catch EgressGateways that don't contain EgressGateway or EgressGateways fields.
	policy = policyParams{
		name:             "policy-1",
		destinationCIDRs: []string{destCIDR},
		policyGwParams: []policyGatewayParams{
			{
				iface: testInterface1,
			},
			{
				iface: testInterface2,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	cegp.Spec.EgressGateways = nil
	cegp.Spec.EgressGateway = nil
	_, err = ParseCEGP(cegp)
	require.Error(t, err)

	// must specify some sort of endpoint selector
	policy = policyParams{
		name:             "policy-1",
		destinationCIDRs: []string{destCIDR},
		policyGwParams: []policyGatewayParams{
			{
				iface: testInterface1,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	cegp.Spec.Selectors[0].NamespaceSelector = nil
	cegp.Spec.Selectors[0].PodSelector = nil
	_, err = ParseCEGP(cegp)
	require.Error(t, err)

	// PodSelector is not mutated by the CEGP parser
	policy = policyParams{
		name:             "policy-1",
		endpointLabels:   ep1Labels,
		destinationCIDRs: []string{destCIDR},
		policyGwParams: []policyGatewayParams{
			{
				iface: testInterface1,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.NoError(t, err)
	require.Equal(t, ep1Labels, cegp.Spec.Selectors[0].PodSelector.MatchLabels)

	// NamespaceSelector is not mutated by the CEGP parser
	policy = policyParams{
		name:             "policy-1",
		namespaceLabels:  ns1Labels,
		destinationCIDRs: []string{destCIDR},
		policyGwParams: []policyGatewayParams{
			{
				iface: testInterface1,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.NoError(t, err)
	require.Equal(t, ns1Labels, cegp.Spec.Selectors[0].NamespaceSelector.MatchLabels)

	// can't specify both egress iface and IP
	policy = policyParams{
		name:             "policy-1",
		destinationCIDRs: []string{destCIDR},
		policyGwParams: []policyGatewayParams{
			{
				iface:    testInterface1,
				egressIP: egressIP1,
			},
			{
				iface:    testInterface2,
				egressIP: egressIP2,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.Error(t, err)

	// IPv6 egress IP with IPv6 destination CIDR should succeed
	policy = policyParams{
		name:             "policy-ipv6",
		destinationCIDRs: []string{destCIDRv6},
		policyGwParams: []policyGatewayParams{
			{
				egressIP: egressIP1v6,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.NoError(t, err)

	// IPv6 egress IP with IPv4 destination CIDR should succeed
	// (egressIP selects the interface, IPv4 is derived from it)
	policy = policyParams{
		name:             "policy-ipv6-with-v4-dest",
		destinationCIDRs: []string{destCIDR},
		policyGwParams: []policyGatewayParams{
			{
				egressIP: egressIP1v6,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.NoError(t, err)

	// IPv4 egress IP with IPv6 destination CIDR should succeed
	// (egressIP selects the interface, IPv6 is derived from it)
	policy = policyParams{
		name:             "policy-ipv4-with-v6-dest",
		destinationCIDRs: []string{destCIDRv6},
		policyGwParams: []policyGatewayParams{
			{
				egressIP: egressIP1,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.NoError(t, err)

	// Dual-stack destination CIDRs with IPv4 egress IP should succeed
	// (egressIP selects the interface, IPv6 is derived from it)
	policy = policyParams{
		name:             "policy-dualstack-v4",
		destinationCIDRs: []string{destCIDR, destCIDRv6},
		policyGwParams: []policyGatewayParams{
			{
				egressIP: egressIP1,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.NoError(t, err)

	// Dual-stack destination CIDRs with IPv6 egress IP should succeed
	// (egressIP selects the interface, IPv4 is derived from it)
	policy = policyParams{
		name:             "policy-dualstack-v6",
		destinationCIDRs: []string{destCIDR, destCIDRv6},
		policyGwParams: []policyGatewayParams{
			{
				egressIP: egressIP1v6,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.NoError(t, err)

	// Dual-stack destination CIDRs with interface (no egress IP) should succeed
	policy = policyParams{
		name:             "policy-dualstack-iface",
		destinationCIDRs: []string{destCIDR, destCIDRv6},
		policyGwParams: []policyGatewayParams{
			{
				iface: testInterface1,
			},
		},
	}

	cegp, _ = newCEGP(&policy)
	_, err = ParseCEGP(cegp)
	require.NoError(t, err)
}

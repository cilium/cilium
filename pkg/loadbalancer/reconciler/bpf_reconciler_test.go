// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package reconciler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/loadbalancer/maps"
	"github.com/cilium/cilium/pkg/maglev"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/source"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/time"
)

// Convenient aliases for the service types.
const (
	HostPort      = loadbalancer.SVCTypeHostPort
	ClusterIP     = loadbalancer.SVCTypeClusterIP
	NodePort      = loadbalancer.SVCTypeNodePort
	ExternalIPs   = loadbalancer.SVCTypeExternalIPs
	LoadBalancer  = loadbalancer.SVCTypeLoadBalancer
	LocalRedirect = loadbalancer.SVCTypeLocalRedirect
)

var (
	// special addresses that are replaced by the test runner.
	autoAddr = loadbalancer.NewL3n4Addr(
		loadbalancer.NONE,
		types.MustParseAddrCluster("0.0.0.1"),
		0,
		loadbalancer.ScopeExternal,
	)
	zeroAddr = loadbalancer.NewL3n4Addr(
		loadbalancer.NONE,
		types.MustParseAddrCluster("0.0.0.3"),
		0,
		loadbalancer.ScopeExternal,
	)
	extraFrontend = loadbalancer.NewL3n4Addr(
		loadbalancer.TCP,
		types.MustParseAddrCluster("10.0.0.2"),
		80,
		loadbalancer.ScopeExternal,
	)

	// backend addresses
	backend1 = loadbalancer.NewL3n4Addr(
		loadbalancer.TCP,
		types.MustParseAddrCluster("10.1.0.1"),
		80,
		loadbalancer.ScopeExternal,
	)
	backend2 = loadbalancer.NewL3n4Addr(
		loadbalancer.TCP,
		types.MustParseAddrCluster("10.1.0.2"),
		80,
		loadbalancer.ScopeExternal,
	)
	backend3 = loadbalancer.NewL3n4Addr(
		loadbalancer.TCP,
		types.MustParseAddrCluster("10.1.0.3"),
		80,
		loadbalancer.ScopeExternal,
	)

	// frontendAddrs are assigned to the <auto>/autoAddr. Each test set is run with
	// each of these.
	frontendAddrs = []loadbalancer.L3n4Addr{
		parseAddrPort("10.0.0.1:80"),
		parseAddrPort("[2001::1]:80"),
	}

	nodePortAddrs = []netip.Addr{
		netip.MustParseAddr("10.0.0.3"),
		netip.MustParseAddr("2002::1"),
	}
)

func withClusterID(be loadbalancer.L3n4Addr, clusterID uint32) loadbalancer.L3n4Addr {
	return loadbalancer.NewL3n4Addr(
		be.Protocol(),
		types.AddrClusterFrom(be.AddrCluster().Addr(), clusterID),
		be.Port(), be.Scope(),
	)
}

func parseAddrPort(s string) loadbalancer.L3n4Addr {
	addrS, portS, found := strings.Cut(s, "]:")
	if found {
		// IPv6
		addrS = addrS[1:] // drop [
	} else {
		// IPv4
		addrS, portS, found = strings.Cut(s, ":")
		if !found {
			panic("bad <ip:port>")
		}
	}
	addr := types.MustParseAddrCluster(addrS)
	port, _ := strconv.ParseInt(portS, 10, 16)
	return loadbalancer.NewL3n4Addr(
		loadbalancer.TCP,
		addr, uint16(port), loadbalancer.ScopeExternal,
	)
}

func dumpLBMapsWithReplace(lbmaps maps.LBMaps, feAddr loadbalancer.L3n4Addr, sanitizeIDs bool) (out []maps.MapDump) {
	replaceAddr := func(addr types.AddrCluster, port uint16) (s string) {
		s = addr.String()
		if !addr.Is4() {
			s = "[" + s + "]"
		}
		s = fmt.Sprintf("%s:%d", s, port)
		if addr.IsUnspecified() {
			s = "<zero>"
			return
		}
		switch addr.String() {
		case feAddr.AddrCluster().String():
			s = "<auto>"
		case nodePortAddrs[0].String():
			s = "<nodePort>"
		case nodePortAddrs[1].String():
			s = "<nodePort>"
		}
		return
	}
	return maps.DumpLBMaps(lbmaps, sanitizeIDs, replaceAddr)
}

type testCase struct {
	name string

	// frontend and the associated service + backends.
	frontend loadbalancer.Frontend

	delete bool

	// kubeProxyReplacement overrides the default enabled setting for this case.
	kubeProxyReplacement *bool
	expectIDCleared      bool

	// expectErr when true causes UpdateService to fail on backend slots
	// and expects Update to return an error.
	expectErr bool

	// maps and maglev are the dumped BPF maps. These should not be hand-written but rather
	// pasted in from the failing test case when a new test-case is added.
	// Sorted.
	maps, maglev []maps.MapDump
}

// faultyLBMaps wraps an LBMaps and can inject errors on map operations.
type faultyLBMaps struct {
	maps.LBMaps
	fail                    bool
	failDeleteService       bool
	failDeleteSourceRange   bool
	failDeleteAffinity      bool
	failDumpAffinity        bool
	failDumpService         bool
	failUpdateBackend       bool
	shouldFailUpdateService func(maps.ServiceKey) bool
}

func (m *faultyLBMaps) UpdateService(key maps.ServiceKey, value maps.ServiceValue) error {
	hostKey := key.ToHost()
	if hostKey.GetBackendSlot() > 0 &&
		(m.fail || m.shouldFailUpdateService != nil && m.shouldFailUpdateService(hostKey)) {
		return errors.New("update service failed")
	}
	return m.LBMaps.UpdateService(key, value)
}

func (m *faultyLBMaps) DeleteService(key maps.ServiceKey) error {
	if m.failDeleteService {
		return errors.New("delete service failed")
	}
	return m.LBMaps.DeleteService(key)
}

func (m *faultyLBMaps) DumpService(cb func(maps.ServiceKey, maps.ServiceValue)) error {
	if m.failDumpService {
		return errors.New("dump service failed")
	}
	return m.LBMaps.DumpService(cb)
}

func (m *faultyLBMaps) DeleteSourceRange(key maps.SourceRangeKey) error {
	if m.failDeleteSourceRange {
		return errors.New("delete source range failed")
	}
	return m.LBMaps.DeleteSourceRange(key)
}

func (m *faultyLBMaps) DeleteAffinityMatch(key *maps.AffinityMatchKey) error {
	if m.failDeleteAffinity {
		return errors.New("delete affinity match failed")
	}
	return m.LBMaps.DeleteAffinityMatch(key)
}

func (m *faultyLBMaps) DumpAffinityMatch(cb func(*maps.AffinityMatchKey, *maps.AffinityMatchValue)) error {
	if m.failDumpAffinity {
		return errors.New("dump affinity match failed")
	}
	return m.LBMaps.DumpAffinityMatch(cb)
}

func (m *faultyLBMaps) UpdateBackend(key maps.BackendKey, value maps.BackendValue) error {
	if m.failUpdateBackend {
		return errors.New("update backend failed")
	}
	return m.LBMaps.UpdateBackend(key, value)
}

var testServiceName = loadbalancer.NewServiceName("test", "test")

var baseService = loadbalancer.Service{
	Name:                   testServiceName,
	Source:                 source.Kubernetes,
	Labels:                 nil,
	NatPolicy:              loadbalancer.SVCNatPolicyNone,
	ExtTrafficPolicy:       loadbalancer.SVCTrafficPolicyLocal,
	IntTrafficPolicy:       loadbalancer.SVCTrafficPolicyLocal,
	SessionAffinity:        false,
	SessionAffinityTimeout: 0,
	ProxyRedirects:         nil,
	LoopbackHostPort:       false,
}

var baseFrontend = loadbalancer.Frontend{
	FrontendParams: loadbalancer.FrontendParams{
		ServiceName: testServiceName,
		PortName:    "", // Ignored, backends already resolved.
	},
	Backends: func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {},
	Status:   reconciler.StatusPending(),
}

var (
	baseBackend         = newTestBackend(backend1, loadbalancer.BackendStateActive)
	nextBackendRevision = statedb.Revision(1)
)

func concatBe(bes loadbalancer.BackendsSeq2, be loadbalancer.Backend, rev statedb.Revision) loadbalancer.BackendsSeq2 {
	return func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {
		if !yield(&be, rev) {
			return
		}
		bes(yield)
	}
}

func newTestBackend(addr loadbalancer.L3n4Addr, state loadbalancer.BackendState) loadbalancer.Backend {
	be := loadbalancer.Backend{
		ServiceName: testServiceName,
		Address:     addr,
		NodeName:    "",
		PortNames:   nil,
		Weight:      0,
		State:       state,
		Source:      source.Kubernetes,
	}
	be.SetSourcePriority(0)
	return be
}

// newTestCase creates a testCase from a function that manipulates the base service and frontends.
func newTestCase(name string, mod func(*loadbalancer.Service, *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend), maps []maps.MapDump, maglev []maps.MapDump, expectErr bool) testCase {
	svc := baseService
	fe := baseFrontend
	delete, bes := mod(&svc, &fe)
	fe.Service = &svc
	for _, be := range bes {
		be.ServiceName = loadbalancer.ServiceName{}
		be.SetSourcePriority(0)
		fe.Backends = concatBe(fe.Backends, be, nextBackendRevision)
		nextBackendRevision++
	}
	return testCase{
		name:      name,
		frontend:  fe,
		delete:    delete,
		expectErr: expectErr,
		maps:      maps,
		maglev:    maglev,
	}
}

func withKubeProxyReplacement(enabled bool, tc testCase) testCase {
	tc.kubeProxyReplacement = &enabled
	return tc
}

func withStaleFrontendID(tc testCase) testCase {
	tc.frontend.ID = 123
	tc.expectIDCleared = true
	return tc
}

func deleteFrontend(addr loadbalancer.L3n4Addr, typ loadbalancer.SVCType) func(*loadbalancer.Service, *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
	return func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
		fe.Type = typ
		fe.Address = addr
		return true, nil
	}
}

// clusterIPTestCases test the ClusterIP type and the backend handling that's common for all
// service types.
var clusterIPTestCases = []testCase{
	newTestCase(
		"ClusterIP_no_backends",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, nil
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"ClusterIP_1_backend",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{baseBackend}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"ClusterIP_2_backends",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			be1, be2 := newTestBackend(backend1, loadbalancer.BackendStateActive),
				newTestBackend(backend2, loadbalancer.BackendStateActive)
			return false, []loadbalancer.Backend{be1, be2}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"BE: ID=2 ADDR=10.1.0.2:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=2 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=2 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"ClusterIP_add_backends_with_cluster_id",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			be1, be2, be3, be4 := newTestBackend(backend1, loadbalancer.BackendStateActive),
				newTestBackend(backend2, loadbalancer.BackendStateActive),
				newTestBackend(withClusterID(backend2, 10), loadbalancer.BackendStateActive),
				newTestBackend(withClusterID(backend2, 20), loadbalancer.BackendStateActive)
			return false, []loadbalancer.Backend{be1, be2, be3, be4}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"BE: ID=2 ADDR=10.1.0.2:80/TCP STATE=active",
			"BE: ID=3 ADDR=10.1.0.2@10:80/TCP STATE=active",
			"BE: ID=4 ADDR=10.1.0.2@20:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=4 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=2 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=3 BEID=3 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=4 BEID=4 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"ClusterIP_delete_backends",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, nil
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	// Test that adding another frontend allocates new IDs correctly.
	newTestCase(
		"ClusterIP_extra_frontend",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = extraFrontend
			return false, nil
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"REV: ID=2 ADDR=10.0.0.2:80",
			"SVC: ID=0 ADDR=10.0.0.2:0/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=2 ADDR=10.0.0.2:80/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"ClusterIP_delete_extra",
		deleteFrontend(extraFrontend, ClusterIP),
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	// Adding the same frontend again won't reuse the ID as it should have been released.
	newTestCase(
		"ClusterIP_extra_frontend_again",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = extraFrontend
			return false, nil
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"REV: ID=3 ADDR=10.0.0.2:80",
			"SVC: ID=0 ADDR=10.0.0.2:0/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=3 ADDR=10.0.0.2:80/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"ClusterIP_delete_extra_again",
		deleteFrontend(extraFrontend, ClusterIP),
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"ClusterIP_cleanup",
		deleteFrontend(autoAddr, ClusterIP),
		[]maps.MapDump{},
		nil,
		false,
	),
}

var quarantineTestCases = []testCase{
	newTestCase(
		"Quarantine_2_active_backends",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			be1, be2 := newTestBackend(backend1, loadbalancer.BackendStateActive),
				newTestBackend(backend2, loadbalancer.BackendStateActive)
			return false, []loadbalancer.Backend{be1, be2}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"BE: ID=2 ADDR=10.1.0.2:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=2 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=2 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"Quarantine_1_active_1_quarantined",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			be1, be2 := newTestBackend(backend1, loadbalancer.BackendStateQuarantined),
				newTestBackend(backend2, loadbalancer.BackendStateActive)
			return false, []loadbalancer.Backend{be1, be2}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=quarantined",
			"BE: ID=2 ADDR=10.1.0.2:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=1 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=2 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+quarantined",
		},
		nil,
		false,
	),

	newTestCase(
		"Quarantine_cleanup",
		deleteFrontend(autoAddr, ClusterIP),
		[]maps.MapDump{},
		nil,
		false,
	),
}

var nodePortTestCases = []testCase{
	newTestCase(
		"NodePort",

		// For NodePort we only create the surrogate entry with zero IP
		// address. From this additional services map entries are created
		// for each node IP address.

		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = NodePort
			fe.Address = zeroAddr
			be1, be2 := newTestBackend(backend1, loadbalancer.BackendStateActive),
				newTestBackend(backend2, loadbalancer.BackendStateActive)
			return false, []loadbalancer.Backend{be1, be2}
		},

		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"BE: ID=2 ADDR=10.1.0.2:80/TCP STATE=active",
			"REV: ID=1 ADDR=<zero>",
			"REV: ID=2 ADDR=<nodePort>",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=2 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=2 BEID=2 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=2 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=2 BEID=2 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
		},
		[]maps.MapDump{
			"MAGLEV: ID=2 INNER=[1(511), 2(510)]",
		},
		false,
	),

	withStaleFrontendID(withKubeProxyReplacement(false, newTestCase(
		"NodePort_non_candidate_cleanup",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = NodePort
			fe.Address = zeroAddr
			return false, nil
		},
		[]maps.MapDump{},
		nil,
		false,
	))),
}

var hostPortTestCases = []testCase{
	// HostPort. Essentially same as NodePort when zero address is used,
	// e.g. there's a service frontend for each Node IP address.
	newTestCase(
		"HostPort_zero",

		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = HostPort
			fe.Address = zeroAddr
			return false, []loadbalancer.Backend{baseBackend}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=1 ADDR=<zero>",
			"REV: ID=2 ADDR=<nodePort>",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=HostPort+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=HostPort+Local+InternalLocal+non-routable",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=HostPort+Local+InternalLocal",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=HostPort+Local+InternalLocal",
		},
		[]maps.MapDump{
			"MAGLEV: ID=2 INNER=[1(1021)]",
		},
		false,
	),

	withKubeProxyReplacement(false, newTestCase(
		"HostPort_zero_non_candidate_cleanup",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = HostPort
			fe.Address = zeroAddr
			return false, nil
		},
		[]maps.MapDump{},
		nil,
		false,
	)),

	// HostPort with fixed address.
	newTestCase(
		"HostPort_fixed",

		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = HostPort
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{baseBackend}
		},
		[]maps.MapDump{
			"BE: ID=2 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=3 ADDR=<auto>",
			"SVC: ID=3 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=HostPort+Local+InternalLocal",
			"SVC: ID=3 ADDR=<auto>/TCP SLOT=1 BEID=2 COUNT=0 QCOUNT=0 FLAGS=HostPort+Local+InternalLocal",
		},
		[]maps.MapDump{
			"MAGLEV: ID=3 INNER=[2(1021)]",
		},
		false,
	),

	withKubeProxyReplacement(false, newTestCase(
		"HostPort_fixed_non_candidate_cleanup",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = HostPort
			fe.Address = autoAddr
			return false, nil
		},
		[]maps.MapDump{},
		nil,
		false,
	)),
}

var proxyTestCases = []testCase{
	newTestCase(
		"L7Proxy",

		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr

			// The port is stored as the backend ID in network byte-order, which is different
			// from how the backend ID is normally stored (host byte-order). Hence to make this
			// work on both little and big-endian machine's the port is set to a value that's the
			// same in both byte orders.
			svc.ProxyRedirects = loadbalancer.ProxyRedirects{{
				ProxyPort: 0x0a0a, // 2570
			}}
			return false, []loadbalancer.Backend{baseBackend}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 L7Proxy=2570 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
		},
		nil,
		false,
	),
	newTestCase(
		"L7Proxy_cleanup",
		deleteFrontend(autoAddr, ClusterIP),
		[]maps.MapDump{},
		nil,
		false,
	),
	newTestCase(
		"L7Proxy_distinct_port80",

		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			fe.ServicePort = 80

			svc.ProxyRedirects = loadbalancer.ProxyRedirects{
				{ProxyPort: 0x0a0a, Ports: []uint16{80}},
				{ProxyPort: 0x0b0b, Ports: []uint16{443}},
			}
			return false, []loadbalancer.Backend{baseBackend}
		},
		[]maps.MapDump{
			"BE: ID=2 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=2 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=2 ADDR=<auto>/TCP SLOT=0 L7Proxy=2570 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
			"SVC: ID=2 ADDR=<auto>/TCP SLOT=1 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
		},
		nil,
		false,
	),
	newTestCase(
		"L7Proxy_distinct_port443",

		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = loadbalancer.NewL3n4Addr(loadbalancer.TCP, types.MustParseAddrCluster("10.0.0.2"), 443, loadbalancer.ScopeExternal)
			fe.ServicePort = 443

			svc.ProxyRedirects = loadbalancer.ProxyRedirects{
				{ProxyPort: 0x0a0a, Ports: []uint16{80}},
				{ProxyPort: 0x0b0b, Ports: []uint16{443}},
			}
			return false, []loadbalancer.Backend{baseBackend}
		},
		[]maps.MapDump{
			"BE: ID=2 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=2 ADDR=<auto>",
			"REV: ID=3 ADDR=10.0.0.2:443",
			"SVC: ID=0 ADDR=10.0.0.2:0/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=2 ADDR=<auto>/TCP SLOT=0 L7Proxy=2570 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
			"SVC: ID=2 ADDR=<auto>/TCP SLOT=1 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
			"SVC: ID=3 ADDR=10.0.0.2:443/TCP SLOT=0 L7Proxy=2827 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
			"SVC: ID=3 ADDR=10.0.0.2:443/TCP SLOT=1 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
		},
		nil,
		false,
	),
	newTestCase(
		"L7Proxy_distinct_cleanup",
		deleteFrontend(autoAddr, ClusterIP),
		[]maps.MapDump{
			"BE: ID=2 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=3 ADDR=10.0.0.2:443",
			"SVC: ID=0 ADDR=10.0.0.2:0/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=3 ADDR=10.0.0.2:443/TCP SLOT=0 L7Proxy=2827 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
			"SVC: ID=3 ADDR=10.0.0.2:443/TCP SLOT=1 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+l7-load-balancer",
		},
		nil,
		false,
	),
	newTestCase(
		"L7Proxy_distinct_cleanup_2",
		deleteFrontend(
			loadbalancer.NewL3n4Addr(loadbalancer.TCP, types.MustParseAddrCluster("10.0.0.2"), 443, loadbalancer.ScopeExternal),
			ClusterIP,
		),
		[]maps.MapDump{},
		nil,
		false,
	),
}

var extraFrontendInternal = loadbalancer.NewL3n4Addr(
	extraFrontend.Protocol(),
	extraFrontend.AddrCluster(),
	extraFrontend.Port(),
	loadbalancer.ScopeInternal,
)

var miscFlagsTestCases = []testCase{
	newTestCase(
		"MiscFlags_Nat46x64",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			svc.NatPolicy = loadbalancer.SVCNatPolicyNat46
			return false, []loadbalancer.Backend{}
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable+46x64",
		},
		nil,
		false,
	),

	newTestCase(
		"MiscFlags_Ext_Cluster",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			svc.ExtTrafficPolicy = loadbalancer.SVCTrafficPolicyCluster
			return false, []loadbalancer.Backend{}
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"MiscFlags_Int_Cluster",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			svc.IntTrafficPolicy = loadbalancer.SVCTrafficPolicyCluster
			return false, []loadbalancer.Backend{}
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"MiscFlags_Both_Cluster",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr

			svc.IntTrafficPolicy = loadbalancer.SVCTrafficPolicyCluster

			return false, []loadbalancer.Backend{}
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"MiscFlags_cleanup_1",
		deleteFrontend(autoAddr, ClusterIP),
		[]maps.MapDump{},
		nil,
		false,
	),

	newTestCase(
		"MiscFlags_ScopeInternal",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = HostPort
			fe.Address = extraFrontendInternal

			return false, []loadbalancer.Backend{}
		},
		[]maps.MapDump{
			"REV: ID=2 ADDR=10.0.0.2:80",
			"SVC: ID=2 ADDR=10.0.0.2:80/TCP/i SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=HostPort+Local+InternalLocal",
		},
		nil,
		false,
	),

	newTestCase(
		"MiscFlags_TwoTrafficPolicyScopes",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = HostPort
			fe.Address = extraFrontendInternal

			svc.ExtTrafficPolicy = loadbalancer.SVCTrafficPolicyLocal
			svc.IntTrafficPolicy = loadbalancer.SVCTrafficPolicyCluster

			return false, []loadbalancer.Backend{}
		},
		[]maps.MapDump{
			"REV: ID=2 ADDR=10.0.0.2:80",
			"SVC: ID=2 ADDR=10.0.0.2:80/TCP/i SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=HostPort+Local+two-scopes",
		},
		nil,
		false,
	),

	newTestCase(
		"MiscFlags_cleanup_2",
		deleteFrontend(extraFrontendInternal, ClusterIP),
		[]maps.MapDump{},
		nil,
		false,
	),
}

var loadBalancerTestCases = []testCase{
	// TODO/NOTE: Current idea is that:
	// the NodePort service for LoadBalancer should be created by the data reflector,
	// e.g. a K8s LoadBalancer service should create one LoadBalancer per loadbalancerIP and one
	// NodePort with zero address.
	// Is this reasonable approach?
	newTestCase(
		"LoadBalancer",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = LoadBalancer
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{}
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=LoadBalancer+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=LoadBalancer+Local+InternalLocal",
		},
		nil,
		false,
	),

	newTestCase(
		"LoadBalancer_cleanup",
		deleteFrontend(autoAddr, LoadBalancer),
		[]maps.MapDump{},
		nil,
		false,
	),
}

var sourceRangesTestCases = []testCase{
	newTestCase(
		"SourceRanges",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = LoadBalancer
			fe.Address = extraFrontend
			fe.ServicePort = 80
			fe.SourceRanges = []netip.Prefix{
				netip.MustParsePrefix("198.51.100.0/24"),
			}
			return false, nil
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=10.0.0.2:80",
			"SRCRANGE: ID=1 CIDR=198.51.100.0/24",
			"SVC: ID=0 ADDR=10.0.0.2:0/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=LoadBalancer+non-routable",
			"SVC: ID=1 ADDR=10.0.0.2:80/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=LoadBalancer+Local+InternalLocal+check source-range",
		},
		nil,
		false,
	),

	newTestCase(
		"SourceRanges_cleanup",
		deleteFrontend(extraFrontend, LoadBalancer),
		[]maps.MapDump{},
		nil,
		false,
	),
}

var externalIPTestCases = []testCase{
	newTestCase(
		"ExternalIPs",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = ExternalIPs
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{}
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ExternalIPs+Local+InternalLocal",
		},
		nil,
		false,
	),

	newTestCase(
		"ExternalIPs_cleanup",
		deleteFrontend(autoAddr, ExternalIPs),
		[]maps.MapDump{},
		nil,
		false,
	),
}

var localRedirectTestCases = []testCase{
	// If a frontend has a redirect set to another service it will have the "LocalRedirect" flag.
	withKubeProxyReplacement(false, newTestCase(
		"LocalRedirect",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = LocalRedirect
			svcName := loadbalancer.NewServiceName("bar", "foo")
			fe.RedirectTo = &svcName
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{}
		},
		[]maps.MapDump{
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=LocalRedirect+Local+InternalLocal",
		},
		nil,
		false,
	)),

	newTestCase(
		"LocalRedirect_cleanup",
		deleteFrontend(autoAddr, LocalRedirect),
		[]maps.MapDump{},
		nil,
		false,
	),
}

var sessionAffinityTestCases = []testCase{
	newTestCase(
		"SessionAffinity",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = NodePort
			fe.Address = zeroAddr
			svc.SessionAffinity = true
			svc.SessionAffinityTimeout = time.Second
			be1, be2 := newTestBackend(backend1, loadbalancer.BackendStateActive),
				newTestBackend(backend2, loadbalancer.BackendStateActive)
			return false, []loadbalancer.Backend{be1, be2}
		},

		[]maps.MapDump{
			"AFF: ID=1 BEID=1",
			"AFF: ID=1 BEID=2",
			"AFF: ID=2 BEID=1",
			"AFF: ID=2 BEID=2",
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"BE: ID=2 ADDR=10.1.0.2:80/TCP STATE=active",
			"REV: ID=1 ADDR=<zero>",
			"REV: ID=2 ADDR=<nodePort>",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=0 LBALG=undef AFFTimeout=1 COUNT=2 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity+non-routable",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity+non-routable",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=2 BEID=2 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity+non-routable",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=0 LBALG=undef AFFTimeout=1 COUNT=2 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=2 BEID=2 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity",
		},
		[]maps.MapDump{
			"MAGLEV: ID=2 INNER=[1(511), 2(510)]",
		},
		false,
	),

	newTestCase(
		"SessionAffinity_quarantine",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = NodePort
			fe.Address = zeroAddr
			svc.SessionAffinity = true
			svc.SessionAffinityTimeout = time.Second
			be1, be2 := newTestBackend(backend1, loadbalancer.BackendStateQuarantined),
				newTestBackend(backend2, loadbalancer.BackendStateActive)
			return false, []loadbalancer.Backend{be1, be2}
		},

		[]maps.MapDump{
			"AFF: ID=1 BEID=2",
			"AFF: ID=2 BEID=2",
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=quarantined",
			"BE: ID=2 ADDR=10.1.0.2:80/TCP STATE=active",
			"REV: ID=1 ADDR=<zero>",
			"REV: ID=2 ADDR=<nodePort>",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=0 LBALG=undef AFFTimeout=1 COUNT=1 QCOUNT=1 FLAGS=NodePort+Local+InternalLocal+sessionAffinity+non-routable",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=1 BEID=2 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity+non-routable",
			"SVC: ID=1 ADDR=<zero>/TCP SLOT=2 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity+non-routable+quarantined",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=0 LBALG=undef AFFTimeout=1 COUNT=1 QCOUNT=1 FLAGS=NodePort+Local+InternalLocal+sessionAffinity",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=1 BEID=2 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity",
			"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=2 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity+quarantined",
		},
		[]maps.MapDump{
			"MAGLEV: ID=2 INNER=[2(1021)]",
		},
		false,
	),
	newTestCase(
		"SessionAffinity_cleanup_1",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = NodePort
			fe.Address = zeroAddr
			// Even if SessionAffinity was turned off the affinity map should be cleaned.
			svc.SessionAffinity = false
			return true, nil
		},
		[]maps.MapDump{},
		nil,
		false,
	),

	newTestCase(
		"SessionAffinity_add_to_disable",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = NodePort
			fe.Address = zeroAddr
			svc.SessionAffinity = true
			return false, []loadbalancer.Backend{baseBackend}
		},
		[]maps.MapDump{
			"AFF: ID=3 BEID=3",
			"AFF: ID=4 BEID=3",
			"BE: ID=3 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=3 ADDR=<zero>",
			"REV: ID=4 ADDR=<nodePort>",
			"SVC: ID=3 ADDR=<zero>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity+non-routable",
			"SVC: ID=3 ADDR=<zero>/TCP SLOT=1 BEID=3 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity+non-routable",
			"SVC: ID=4 ADDR=<nodePort>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity",
			"SVC: ID=4 ADDR=<nodePort>/TCP SLOT=1 BEID=3 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+sessionAffinity",
		},
		[]maps.MapDump{
			"MAGLEV: ID=4 INNER=[3(1021)]",
		},
		false,
	),

	// Disable session affinity to verify that the affinity match maps are cleaned up.
	newTestCase(
		"SessionAffinity_disable",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = NodePort
			fe.Address = zeroAddr
			svc.SessionAffinity = false
			return false, []loadbalancer.Backend{baseBackend}
		},
		[]maps.MapDump{
			"BE: ID=3 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=3 ADDR=<zero>",
			"REV: ID=4 ADDR=<nodePort>",
			"SVC: ID=3 ADDR=<zero>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
			"SVC: ID=3 ADDR=<zero>/TCP SLOT=1 BEID=3 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
			"SVC: ID=4 ADDR=<nodePort>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
			"SVC: ID=4 ADDR=<nodePort>/TCP SLOT=1 BEID=3 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
		},
		[]maps.MapDump{
			"MAGLEV: ID=4 INNER=[3(1021)]",
		},
		false,
	),

	newTestCase(
		"SessionAffinity_cleanup_2",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
			fe.Type = NodePort
			fe.Address = zeroAddr
			// Flip SessionAffinity on again to verify that it doesn't affect the deletion
			// even when this frontend was reconciled without SessionAffinity.
			svc.SessionAffinity = true
			return true, nil
		},
		[]maps.MapDump{},
		nil,
		false,
	),
}

// mapErrorTestCases exercises the UpdateService error path.
var mapErrorTestCases = []testCase{
	// Step 1: Create a ClusterIP with one backend. This succeeds and establishes
	// frontendStates[fe].backendReferences = {backend1}.
	newTestCase(
		"MapError_setup_1_backend",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{
				newTestBackend(backend1, loadbalancer.BackendStateActive),
			}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	// Step 2: Switch to backend2 with an error injected. Backend state and the
	// frontend reference are recorded before upsertService fails on the slot,
	// so the invariant check in runTests verifies that backendStates[backend2].addr
	// is still set for cleanup or retry.
	newTestCase(
		"MapError_update_service_fails",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{
				newTestBackend(backend2, loadbalancer.BackendStateActive),
			}
		},
		nil, // maps not checked on error
		nil,
		true,
	),

	// Step 3: Retry without the error. The reconciler recovers and proceeds normally.
	newTestCase(
		"MapError_retry_succeeds",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{
				newTestBackend(backend2, loadbalancer.BackendStateActive),
			}
		},
		[]maps.MapDump{
			"BE: ID=2 ADDR=10.1.0.2:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	// Step 4: Clean up.
	newTestCase(
		"MapError_cleanup",
		deleteFrontend(autoAddr, ClusterIP),
		[]maps.MapDump{},
		nil,
		false,
	),
}

// mapErrorDeleteTestCases verifies that deleting a frontend after a failed
// update, but before the update is retried, does not leak the newly upserted
// backend in the BPF maps or in BPFOps bookkeeping.
var mapErrorDeleteTestCases = []testCase{
	// Step 1: Create a ClusterIP with one backend. This succeeds and establishes
	// frontendStates[fe].backendReferences = {backend1}.
	newTestCase(
		"MapErrorDelete_setup_1_backend",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{
				newTestBackend(backend1, loadbalancer.BackendStateActive),
			}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	// Step 2: Switch to backend2 and fail while updating its service slot. The
	// backend map upsert has already succeeded and the new reference is retained
	// so deletion can clean it up before a retry.
	newTestCase(
		"MapErrorDelete_update_service_fails",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{
				newTestBackend(backend2, loadbalancer.BackendStateActive),
			}
		},
		nil, // maps not checked on error
		nil,
		true,
	),

	// Step 3: Delete the frontend before the failed update is retried. Pruning
	// and the final runTests assertions verify that no BPF or in-memory state
	// remains for either backend.
	newTestCase(
		"MapErrorDelete_delete_before_retry",
		deleteFrontend(autoAddr, ClusterIP),
		[]maps.MapDump{},
		nil,
		false,
	),
}

// mapErrorShrinkTestCases verifies that releasing backend references does not
// lose the number of service slots that still need to be removed after a
// failed update.
var mapErrorShrinkTestCases = []testCase{
	newTestCase(
		"MapErrorShrink_setup_3_backends",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{
				newTestBackend(backend1, loadbalancer.BackendStateActive),
				newTestBackend(backend2, loadbalancer.BackendStateActive),
				newTestBackend(backend3, loadbalancer.BackendStateActive),
			}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"BE: ID=2 ADDR=10.1.0.2:80/TCP STATE=active",
			"BE: ID=3 ADDR=10.1.0.3:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=3 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=2 BEID=2 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=3 BEID=3 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	// The backend references are released before updating slot 1. The slot
	// update then fails, so the separately tracked slot count must remain 3.
	newTestCase(
		"MapErrorShrink_update_service_fails",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{
				newTestBackend(backend1, loadbalancer.BackendStateActive),
			}
		},
		nil,
		nil,
		true,
	),

	newTestCase(
		"MapErrorShrink_retry_cleans_old_slots",
		func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (bool, []loadbalancer.Backend) {
			fe.Type = ClusterIP
			fe.Address = autoAddr
			return false, []loadbalancer.Backend{
				newTestBackend(backend1, loadbalancer.BackendStateActive),
			}
		},
		[]maps.MapDump{
			"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
			"REV: ID=1 ADDR=<auto>",
			"SVC: ID=0 ADDR=<auto>/ANY SLOT=0 LBALG=undef AFFTimeout=0 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
			"SVC: ID=1 ADDR=<auto>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=ClusterIP+Local+InternalLocal+non-routable",
		},
		nil,
		false,
	),

	newTestCase(
		"MapErrorShrink_cleanup",
		deleteFrontend(autoAddr, ClusterIP),
		[]maps.MapDump{},
		nil,
		false,
	),
}

var testCases = [][]testCase{
	clusterIPTestCases,
	quarantineTestCases,
	nodePortTestCases,
	hostPortTestCases,
	proxyTestCases,
	miscFlagsTestCases,
	loadBalancerTestCases,
	sourceRangesTestCases,
	externalIPTestCases,
	localRedirectTestCases,
	sessionAffinityTestCases,
	mapErrorTestCases,
	mapErrorDeleteTestCases,
	mapErrorShrinkTestCases,
}

type setWithAlgo struct {
	testCaseSet []testCase
	algo        string
}

var perServiceAlgorithmCases = []setWithAlgo{
	{
		testCaseSet: []testCase{
			newTestCase(
				"NodePort_1_backend_explicitMaglev",
				func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
					fe.Type = NodePort
					fe.Address = zeroAddr
					if svc.Annotations == nil {
						svc.Annotations = make(map[string]string)
					}
					svc.Annotations[annotation.ServiceLoadBalancingAlgorithm] = loadbalancer.LBAlgorithmMaglev
					return false, []loadbalancer.Backend{baseBackend}
				},
				[]maps.MapDump{
					"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
					"REV: ID=1 ADDR=<zero>",
					"REV: ID=2 ADDR=<nodePort>",
					"SVC: ID=1 ADDR=<zero>/TCP SLOT=0 LBALG=maglev AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
					"SVC: ID=1 ADDR=<zero>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
					"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=0 LBALG=maglev AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
					"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
				},
				[]maps.MapDump{
					"MAGLEV: ID=2 INNER=[1(1021)]",
				},
				false,
			),
			newTestCase(
				"NodePorts_explicitMaglev_cleanup",
				deleteFrontend(zeroAddr, NodePort),
				[]maps.MapDump{},
				nil,
				false,
			),
		},
		algo: loadbalancer.LBAlgorithmRandom,
	},
	{
		testCaseSet: []testCase{
			newTestCase(
				"NodePort_1_backend_noExplicitMaglev",
				func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
					fe.Type = NodePort
					fe.Address = zeroAddr
					return false, []loadbalancer.Backend{baseBackend}
				},
				[]maps.MapDump{
					"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
					"REV: ID=1 ADDR=<zero>",
					"REV: ID=2 ADDR=<nodePort>",
					"SVC: ID=1 ADDR=<zero>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
					"SVC: ID=1 ADDR=<zero>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
					"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
					"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
				},
				nil,
				false,
			),
			newTestCase(
				"NodePorts_noExplicitMaglev_cleanup",
				deleteFrontend(zeroAddr, NodePort),
				[]maps.MapDump{},
				nil,
				false,
			),
		},
		algo: loadbalancer.LBAlgorithmRandom,
	},
	{
		testCaseSet: []testCase{
			newTestCase(
				"NodePort_1_backend_explicitRandom",
				func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
					fe.Type = NodePort
					fe.Address = zeroAddr
					if svc.Annotations == nil {
						svc.Annotations = make(map[string]string)
					}
					svc.Annotations[annotation.ServiceLoadBalancingAlgorithm] = loadbalancer.LBAlgorithmRandom
					return false, []loadbalancer.Backend{baseBackend}
				},
				[]maps.MapDump{
					"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
					"REV: ID=1 ADDR=<zero>",
					"REV: ID=2 ADDR=<nodePort>",
					"SVC: ID=1 ADDR=<zero>/TCP SLOT=0 LBALG=random AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
					"SVC: ID=1 ADDR=<zero>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
					"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=0 LBALG=random AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
					"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
				},
				nil,
				false,
			),
			newTestCase(
				"NodePorts_explicitRandom_cleanup",
				deleteFrontend(zeroAddr, NodePort),
				[]maps.MapDump{},
				nil,
				false,
			),
		},
		algo: loadbalancer.LBAlgorithmMaglev,
	},
	{
		testCaseSet: []testCase{
			newTestCase(
				"NodePort_1_backend_noExplicitRandom",
				func(svc *loadbalancer.Service, fe *loadbalancer.Frontend) (delete bool, bes []loadbalancer.Backend) {
					fe.Type = NodePort
					fe.Address = zeroAddr
					return false, []loadbalancer.Backend{baseBackend}
				},
				[]maps.MapDump{
					"BE: ID=1 ADDR=10.1.0.1:80/TCP STATE=active",
					"REV: ID=1 ADDR=<zero>",
					"REV: ID=2 ADDR=<nodePort>",
					"SVC: ID=1 ADDR=<zero>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
					"SVC: ID=1 ADDR=<zero>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal+non-routable",
					"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=0 LBALG=undef AFFTimeout=0 COUNT=1 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
					"SVC: ID=2 ADDR=<nodePort>/TCP SLOT=1 BEID=1 COUNT=0 QCOUNT=0 FLAGS=NodePort+Local+InternalLocal",
				},
				[]maps.MapDump{
					"MAGLEV: ID=2 INNER=[1(1021)]",
				},
				false,
			),
			newTestCase(
				"NodePorts_noExplicitMaglev_cleanup",
				deleteFrontend(zeroAddr, NodePort),
				[]maps.MapDump{},
				nil,
				false,
			),
		},
		algo: loadbalancer.LBAlgorithmMaglev,
	},
}

type bpfOpsLeakTestFixture struct {
	ops    *BPFOps
	db     *statedb.DB
	lbmaps maps.LBMaps
}

func newBPFOpsLeakTestFixture(
	t *testing.T,
	lbmaps maps.LBMaps,
	nodeAddresses []netip.Addr,
	configure func(*loadbalancer.Config, *loadbalancer.ExternalConfig),
) bpfOpsLeakTestFixture {
	t.Helper()

	lc := hivetest.Lifecycle(t)
	log := hivetest.Logger(t)
	maglevCfg, err := maglev.UserConfig{
		TableSize: 1021,
		HashSeed:  maglev.DefaultHashSeed,
	}.ToConfig()
	require.NoError(t, err, "ToConfig")
	maglev := maglev.New(maglevCfg, lc)

	extCfg := loadbalancer.ExternalConfig{
		ZoneMapper:           &option.DaemonConfig{},
		EnableIPv4:           true,
		EnableIPv6:           true,
		KubeProxyReplacement: true,
		DefaultLBServiceIPAM: "lbipam",
		EnableLBIPAM:         true,
	}
	cfg, err := loadbalancer.NewConfig(log, loadbalancer.DefaultUserConfig, &option.DaemonConfig{}, kpr.KPRConfig{})
	require.NoError(t, err, "NewConfig")
	if configure != nil {
		configure(&cfg, &extCfg)
	}

	db := statedb.New()
	nodeAddrs, err := tables.NewNodeAddressTable(db)
	require.NoError(t, err, "NewNodeAddressTable")
	frontends, err := loadbalancer.NewFrontendsTable(cfg, db)
	require.NoError(t, err, "NewFrontendsTable")
	if len(nodeAddresses) > 0 {
		wtxn := db.WriteTxn(nodeAddrs)
		for _, addr := range nodeAddresses {
			_, _, err := nodeAddrs.Insert(wtxn, tables.NodeAddress{
				Addr:       addr,
				NodePort:   true,
				Primary:    true,
				DeviceName: "test0",
			})
			require.NoError(t, err, "insert node address")
		}
		wtxn.Commit()
	}

	if lbmaps == nil {
		lbmaps = maps.NewFakeLBMaps()
	}
	ops := newBPFOps(bpfOpsParams{
		Lifecycle:      lc,
		Log:            log,
		Config:         cfg,
		ExternalConfig: extCfg,
		LBMaps:         lbmaps,
		Maglev:         maglev,
		DB:             db,
		NodeAddresses:  nodeAddrs,
		Frontends:      frontends,
		Metrics:        newReconcilerMetrics(),
	})

	return bpfOpsLeakTestFixture{ops: ops, db: db, lbmaps: lbmaps}
}

func newLeakTestFrontend(
	addr loadbalancer.L3n4Addr,
	typ loadbalancer.SVCType,
	backends ...loadbalancer.Backend,
) loadbalancer.Frontend {
	svc := baseService
	fe := baseFrontend
	fe.Address = addr
	fe.Type = typ
	fe.Service = &svc
	for i := range backends {
		fe.Backends = concatBe(fe.Backends, backends[i], statedb.Revision(i+1))
	}
	return fe
}

func hasWildcardService(t *testing.T, lbmaps maps.LBMaps, addr loadbalancer.L3n4Addr) bool {
	t.Helper()
	found := false
	err := lbmaps.DumpService(func(key maps.ServiceKey, _ maps.ServiceValue) {
		key = key.ToHost()
		found = found || key.GetAddress() == addr.Addr() &&
			key.GetPort() == WildcardPortNumber &&
			key.GetProtocol() == uint8(WildcardProtoNumber)
	})
	require.NoError(t, err, "DumpService")
	return found
}

func maglevEntryCount(t *testing.T, lbmaps maps.LBMaps) int {
	t.Helper()
	count := 0
	err := lbmaps.DumpMaglev(func(
		maps.MaglevOuterKey,
		maps.MaglevOuterVal,
		maps.MaglevInnerKey,
		*maps.MaglevInnerVal,
		bool,
	) {
		count++
	})
	require.NoError(t, err, "DumpMaglev")
	return count
}

func affinityEntryCount(t *testing.T, lbmaps maps.LBMaps) int {
	t.Helper()
	count := 0
	err := lbmaps.DumpAffinityMatch(func(*maps.AffinityMatchKey, *maps.AffinityMatchValue) {
		count++
	})
	require.NoError(t, err, "DumpAffinityMatch")
	return count
}

func TestBPFOpsLeakRegressions(t *testing.T) {
	t.Run("partial NodePort expansion is deleted", func(t *testing.T) {
		firstNodeAddr := netip.MustParseAddr("10.0.0.3")
		failingNodeAddr := netip.MustParseAddr("10.0.0.4")
		fakeMaps := maps.NewFakeLBMaps()
		faultMaps := &faultyLBMaps{
			LBMaps: fakeMaps,
			shouldFailUpdateService: func(key maps.ServiceKey) bool {
				return key.GetAddress() == failingNodeAddr
			},
		}
		fixture := newBPFOpsLeakTestFixture(
			t,
			faultMaps,
			[]netip.Addr{firstNodeAddr, failingNodeAddr},
			nil,
		)

		parentAddr := loadbalancer.NewL3n4Addr(
			loadbalancer.TCP,
			types.MustParseAddrCluster("0.0.0.0"),
			30080,
			loadbalancer.ScopeExternal,
		)
		frontend := newLeakTestFrontend(parentAddr, NodePort, baseBackend)
		err := fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend)
		require.Error(t, err, "Update")

		successfulExpansion := loadbalancer.NewL3n4Addr(
			parentAddr.Protocol(),
			types.AddrClusterFrom(firstNodeAddr, 0),
			parentAddr.Port(),
			parentAddr.Scope(),
		)
		failedExpansion := loadbalancer.NewL3n4Addr(
			parentAddr.Protocol(),
			types.AddrClusterFrom(failingNodeAddr, 0),
			parentAddr.Port(),
			parentAddr.Scope(),
		)
		require.Contains(t, fixture.ops.serviceIDAlloc.addrToId, successfulExpansion,
			"first expanded frontend was not programmed before the injected failure")
		require.Contains(t, fixture.ops.frontendStates, failedExpansion,
			"failed expanded frontend did not create partial state")
		key := nodePortAddrKey{
			family:   parentAddr.IsIPv6(),
			protocol: loadbalancer.L4TypeAsProtocolNumber(parentAddr.Protocol()),
			port:     parentAddr.Port(),
		}
		require.ElementsMatch(t, []netip.Addr{firstNodeAddr, failingNodeAddr},
			fixture.ops.nodePortAddrByPort[key], "partially attempted expansions were not tracked")

		faultMaps.shouldFailUpdateService = nil
		require.NoError(t, fixture.ops.Delete(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "Delete")

		remainingMaps := dumpLBMapsWithReplace(fakeMaps, parentAddr, false)
		if len(remainingMaps) != 0 || !fixture.ops.StateIsEmpty() {
			t.Fatalf("NodePort deletion leaked state after a partial expansion\nBPF maps:\n%sinternal state:\n%s",
				showMaps(remainingMaps), fixture.ops.StateSummary())
		}
	})

	t.Run("wildcard is removed when frontend becomes ineligible", func(t *testing.T) {
		fixture := newBPFOpsLeakTestFixture(t, nil, nil, func(cfg *loadbalancer.Config, _ *loadbalancer.ExternalConfig) {
			cfg.EnableWildcardEntries = true
		})
		frontend := newLeakTestFrontend(extraFrontend, LoadBalancer)

		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "initial Update")
		require.True(t, hasWildcardService(t, fixture.lbmaps, frontend.Address), "wildcard service was not programmed")

		otherClass := "example.com/other"
		frontend.Service.LoadBalancerClass = &otherClass
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "class Update")

		parentState := fixture.ops.frontendStates[frontend.Address]
		wildcardAddr := wildcardStateAddr(frontend.Address)
		if hasWildcardService(t, fixture.lbmaps, frontend.Address) ||
			parentState == nil || parentState.wildcardRefCount != 0 ||
			fixture.ops.frontendStates[wildcardAddr] != nil {
			t.Fatalf("wildcard ownership remained after the frontend became ineligible\n%s", fixture.ops.StateSummary())
		}
	})

	t.Run("Maglev is removed when algorithm changes", func(t *testing.T) {
		fixture := newBPFOpsLeakTestFixture(t, nil, nil, func(cfg *loadbalancer.Config, _ *loadbalancer.ExternalConfig) {
			cfg.AlgorithmAnnotation = true
			cfg.LBAlgorithm = loadbalancer.LBAlgorithmRandom
		})
		frontend := newLeakTestFrontend(extraFrontend, LoadBalancer, baseBackend)
		frontend.Service.Annotations = map[string]string{
			annotation.ServiceLoadBalancingAlgorithm: loadbalancer.LBAlgorithmMaglev,
		}

		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "Maglev Update")
		require.Equal(t, 1, maglevEntryCount(t, fixture.lbmaps), "Maglev entries after initial Update")

		frontend.Service.Annotations = map[string]string{
			annotation.ServiceLoadBalancingAlgorithm: loadbalancer.LBAlgorithmRandom,
		}
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "random Update")
		require.Zero(t, maglevEntryCount(t, fixture.lbmaps), "stale Maglev entries after algorithm change")
	})

	t.Run("startup prune removes stale Maglev", func(t *testing.T) {
		lbmaps := maps.NewFakeLBMaps()
		configure := func(cfg *loadbalancer.Config, _ *loadbalancer.ExternalConfig) {
			cfg.AlgorithmAnnotation = true
			cfg.LBAlgorithm = loadbalancer.LBAlgorithmRandom
		}
		fixture := newBPFOpsLeakTestFixture(t, lbmaps, nil, configure)
		frontend := newLeakTestFrontend(extraFrontend, LoadBalancer, baseBackend)
		frontend.Service.Annotations = map[string]string{
			annotation.ServiceLoadBalancingAlgorithm: loadbalancer.LBAlgorithmMaglev,
		}
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "Maglev Update")
		require.Equal(t, 1, maglevEntryCount(t, lbmaps), "Maglev entries before restart")

		fixture = newBPFOpsLeakTestFixture(t, lbmaps, nil, configure)
		frontend = newLeakTestFrontend(extraFrontend, LoadBalancer, baseBackend)
		frontend.Service.Annotations = map[string]string{
			annotation.ServiceLoadBalancingAlgorithm: loadbalancer.LBAlgorithmRandom,
		}
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "random Update")
		require.Equal(t, 1, maglevEntryCount(t, lbmaps), "Maglev should remain until Prune")
		require.NoError(t, fixture.ops.Prune(context.TODO(), nil, nil), "Prune")
		require.Zero(t, maglevEntryCount(t, lbmaps), "stale Maglev entries after Prune")
	})

	t.Run("failed startup update preserves Maglev", func(t *testing.T) {
		lbmaps := maps.NewFakeLBMaps()
		configure := func(cfg *loadbalancer.Config, _ *loadbalancer.ExternalConfig) {
			cfg.AlgorithmAnnotation = true
			cfg.LBAlgorithm = loadbalancer.LBAlgorithmRandom
		}
		fixture := newBPFOpsLeakTestFixture(t, lbmaps, nil, configure)
		frontend := newLeakTestFrontend(extraFrontend, LoadBalancer, baseBackend)
		frontend.Service.Annotations = map[string]string{
			annotation.ServiceLoadBalancingAlgorithm: loadbalancer.LBAlgorithmMaglev,
		}
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "Maglev Update")
		require.Equal(t, 1, maglevEntryCount(t, lbmaps), "Maglev entries before restart")

		faultMaps := &faultyLBMaps{LBMaps: lbmaps, fail: true}
		fixture = newBPFOpsLeakTestFixture(t, faultMaps, nil, configure)
		frontend = newLeakTestFrontend(extraFrontend, LoadBalancer, baseBackend)
		frontend.Service.Annotations = map[string]string{
			annotation.ServiceLoadBalancingAlgorithm: loadbalancer.LBAlgorithmMaglev,
		}
		require.Error(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "failed Maglev Update")
		require.NoError(t, fixture.ops.Prune(context.TODO(), nil, nil), "Prune")
		require.Equal(t, 1, maglevEntryCount(t, lbmaps), "Maglev entries after failed startup Update")
	})

	t.Run("proxy redirect retries affinity cleanup", func(t *testing.T) {
		lbmaps := maps.NewFakeLBMaps()
		faultMaps := &faultyLBMaps{LBMaps: lbmaps}
		fixture := newBPFOpsLeakTestFixture(t, faultMaps, nil, nil)
		frontend := newLeakTestFrontend(extraFrontend, ClusterIP,
			baseBackend, newTestBackend(backend2, loadbalancer.BackendStateActive))
		frontend.ServicePort = frontend.Address.Port()
		frontend.Service.SessionAffinity = true
		frontend.Service.SessionAffinityTimeout = time.Second
		redirects := loadbalancer.ProxyRedirects{{ProxyPort: 2570, Ports: []uint16{frontend.ServicePort}}}

		var records []slog.Record
		fixture.ops.log = newRateLimitingLogger(slog.New(recordedLogs{
			Handler: slog.DiscardHandler,
			records: &records,
		}))
		for _, step := range []struct {
			name         string
			redirects    loadbalancer.ProxyRedirects
			expectErr    bool
			matches      int
			wantWarnings int
		}{
			{name: "enable affinity", matches: 2},
			// Failure writing the first backend slot leaves the second match in place.
			{name: "redirect update fails partway", redirects: redirects, expectErr: true, matches: 1},
			{name: "retry removes remaining match", redirects: redirects, wantWarnings: 1},
			{name: "refresh keeps one warning", redirects: redirects, wantWarnings: 1},
			{name: "redirect removal fails partway", expectErr: true, matches: 1, wantWarnings: 1},
			{name: "retry restores affinity after redirect removal", matches: 2, wantWarnings: 1},
			{name: "adding redirect again emits a new warning", redirects: redirects, wantWarnings: 2},
		} {
			t.Run(step.name, func(t *testing.T) {
				frontend.Service.ProxyRedirects = step.redirects
				faultMaps.fail = step.expectErr
				err := fixture.ops.Update(t.Context(), fixture.db.ReadTxn(), 0, &frontend)
				if step.expectErr {
					require.ErrorContains(t, err, "update service failed")
				} else {
					require.NoError(t, err)
				}
				require.Equal(t, step.matches, affinityEntryCount(t, lbmaps), "affinity matches")

				warnings := 0
				for _, record := range records {
					if record.Level == slog.LevelWarn && record.Message == "Proxy redirect takes precedence over ClientIP session affinity" {
						warnings++
					}
				}
				require.Equal(t, step.wantWarnings, warnings, "affinity suppression warnings")
			})
		}
	})

	t.Run("startup prune removes stale session affinity", func(t *testing.T) {
		lbmaps := maps.NewFakeLBMaps()
		fixture := newBPFOpsLeakTestFixture(t, lbmaps, nil, nil)
		frontend := newLeakTestFrontend(extraFrontend, ClusterIP, baseBackend)
		frontend.Service.SessionAffinity = true
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "affinity Update")
		require.Equal(t, 1, affinityEntryCount(t, lbmaps), "affinity entries before restart")

		fixture = newBPFOpsLeakTestFixture(t, lbmaps, nil, nil)
		frontend = newLeakTestFrontend(extraFrontend, ClusterIP, baseBackend)
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "non-affinity Update")
		require.Equal(t, 1, affinityEntryCount(t, lbmaps), "affinity entry should remain until Prune")
		require.NoError(t, fixture.ops.Prune(context.TODO(), nil, nil), "Prune")
		require.Zero(t, affinityEntryCount(t, lbmaps), "stale affinity entries after Prune")
	})

	t.Run("failed startup update preserves session affinity", func(t *testing.T) {
		lbmaps := maps.NewFakeLBMaps()
		fixture := newBPFOpsLeakTestFixture(t, lbmaps, nil, nil)
		frontend := newLeakTestFrontend(extraFrontend, ClusterIP, baseBackend)
		frontend.Service.SessionAffinity = true
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "affinity Update")
		require.Equal(t, 1, affinityEntryCount(t, lbmaps), "affinity entries before restart")

		faultMaps := &faultyLBMaps{LBMaps: lbmaps, failUpdateBackend: true}
		fixture = newBPFOpsLeakTestFixture(t, faultMaps, nil, nil)
		frontend = newLeakTestFrontend(extraFrontend, ClusterIP, baseBackend)
		frontend.Service.SessionAffinity = true
		require.Error(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "failed affinity Update")
		require.NoError(t, fixture.ops.Prune(context.TODO(), nil, nil), "Prune")
		require.Equal(t, 1, affinityEntryCount(t, lbmaps), "affinity entries after failed startup Update")
	})

	programQuarantinedFrontend := func(t *testing.T, lbmaps maps.LBMaps) loadbalancer.L3n4Addr {
		t.Helper()
		fixture := newBPFOpsLeakTestFixture(t, lbmaps, nil, nil)
		quarantinedBackend := newTestBackend(backend1, loadbalancer.BackendStateActive)
		quarantinedBackend.Unhealthy = true
		frontend := newLeakTestFrontend(extraFrontend, ClusterIP, quarantinedBackend)
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "quarantined Update")
		return frontend.Address
	}

	t.Run("restored quarantine drops backends omitted by frontend", func(t *testing.T) {
		lbmaps := maps.NewFakeLBMaps()
		frontendAddr := programQuarantinedFrontend(t, lbmaps)
		fixture := newBPFOpsLeakTestFixture(t, lbmaps, nil, nil)

		restoredState := fixture.ops.frontendStates[frontendAddr]
		require.NotNil(t, restoredState, "restored frontend state")
		require.True(t, restoredState.restoredQuarantinedBackends.Has(backend1),
			"quarantined backend was not restored")

		frontend := newLeakTestFrontend(frontendAddr, ClusterIP,
			newTestBackend(backend2, loadbalancer.BackendStateActive))
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "Update")
		require.NoError(t, fixture.ops.Prune(context.TODO(), nil, nil), "Prune")

		state := fixture.ops.frontendStates[frontendAddr]
		require.NotNil(t, state, "updated frontend state")
		require.True(t, state.restoredQuarantinedBackends.Empty(),
			"restored quarantine state for an omitted backend remains")
	})

	t.Run("restored quarantine retains referenced backends", func(t *testing.T) {
		lbmaps := maps.NewFakeLBMaps()
		fixture := newBPFOpsLeakTestFixture(t, lbmaps, nil, nil)
		firstBackend := newTestBackend(backend1, loadbalancer.BackendStateActive)
		firstBackend.Unhealthy = true
		secondBackend := newTestBackend(backend2, loadbalancer.BackendStateActive)
		secondBackend.Unhealthy = true
		frontend := newLeakTestFrontend(extraFrontend, ClusterIP, firstBackend, secondBackend)
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "quarantined Update")

		fixture = newBPFOpsLeakTestFixture(t, lbmaps, nil, nil)
		state := fixture.ops.frontendStates[frontend.Address]
		require.NotNil(t, state, "restored frontend state")
		require.True(t, state.restoredQuarantinedBackends.Has(backend1),
			"first quarantined backend was not restored")
		require.True(t, state.restoredQuarantinedBackends.Has(backend2),
			"second quarantined backend was not restored")

		frontend = newLeakTestFrontend(extraFrontend, ClusterIP,
			newTestBackend(backend2, loadbalancer.BackendStateActive))
		require.NoError(t, fixture.ops.Update(context.TODO(), fixture.db.ReadTxn(), 0, &frontend), "Update")

		state = fixture.ops.frontendStates[frontend.Address]
		require.NotNil(t, state, "updated frontend state")
		require.False(t, state.restoredQuarantinedBackends.Has(backend1),
			"restored quarantine state for an omitted backend remains")
		require.True(t, state.restoredQuarantinedBackends.Has(backend2),
			"restored quarantine state for a referenced backend was dropped")
	})

	t.Run("startup prune removes restore-only quarantine state", func(t *testing.T) {
		lbmaps := maps.NewFakeLBMaps()
		frontendAddr := programQuarantinedFrontend(t, lbmaps)
		fixture := newBPFOpsLeakTestFixture(t, lbmaps, nil, nil)

		restoredState := fixture.ops.frontendStates[frontendAddr]
		require.NotNil(t, restoredState, "restored frontend state")
		require.True(t, restoredState.restoredQuarantinedBackends.Has(backend1),
			"quarantined backend was not restored")

		require.NoError(t, fixture.ops.Prune(context.TODO(), nil, nil), "Prune")
		remainingMaps := dumpLBMapsWithReplace(lbmaps, frontendAddr, false)
		if len(remainingMaps) != 0 || !fixture.ops.StateIsEmpty() {
			t.Fatalf("startup pruning leaked restore-only quarantine state\nBPF maps:\n%sinternal state:\n%s",
				showMaps(remainingMaps), fixture.ops.StateSummary())
		}
	})
}

// newTestRegistry returns a started MapRegistry.
func newTestRegistry(tb testing.TB, cfg loadbalancer.Config,
	maglevCfg maglev.Config) *registry.MapRegistry {
	var reg *registry.MapRegistry
	h := hive.New(
		cell.Provide(func() (loadbalancer.Config, maglev.Config) { return cfg, maglevCfg }),
		registry.Cell,
		cell.Invoke(func(r *registry.MapRegistry) { reg = r }),
		maps.ConfigureMaglevMapsCell,
	)

	logger := hivetest.Logger(tb)
	require.NoError(tb, h.Start(logger, context.TODO()))
	tb.Cleanup(func() { require.NoError(tb, h.Stop(logger, context.TODO())) })

	return reg
}

func TestBPFOps(t *testing.T) {
	lc := hivetest.Lifecycle(t)
	log := hivetest.Logger(t)

	maglevCfg, err := maglev.UserConfig{
		TableSize: 1021,
		HashSeed:  maglev.DefaultHashSeed,
	}.ToConfig()
	require.NoError(t, err, "ToConfig")
	maglev := maglev.New(maglevCfg, lc)

	// Enable features.
	extCfg := loadbalancer.ExternalConfig{
		ZoneMapper:           &option.DaemonConfig{},
		EnableIPv4:           true,
		EnableIPv6:           true,
		KubeProxyReplacement: true,
		DefaultLBServiceIPAM: "lbipam",
		EnableLBIPAM:         true,
		EnableNodeIPAM:       false,
	}

	cfg, _ := loadbalancer.NewConfig(log, loadbalancer.DefaultUserConfig, &option.DaemonConfig{}, kpr.KPRConfig{})

	var lbmaps maps.LBMaps
	if testutils.IsPrivileged() {
		r := &maps.BPFLBMaps{
			Log:         log,
			Pinned:      false,
			ExtCfg:      extCfg,
			MapRegistry: newTestRegistry(t, cfg, maglevCfg),
		}
		lc.Append(r)
		lbmaps = r
	} else {
		lbmaps = maps.NewFakeLBMaps()
	}

	// Insert node addrs used for NodePort/HostPort
	db := statedb.New()
	nodeAddrs, err := tables.NewNodeAddressTable(db)
	require.NoError(t, err)
	frontends, err := loadbalancer.NewFrontendsTable(cfg, db)
	require.NoError(t, err)
	wtxn := db.WriteTxn(nodeAddrs)
	for _, n := range nodePortAddrs {
		na := tables.NodeAddress{
			Addr:       n,
			NodePort:   true,
			Primary:    true,
			DeviceName: "lol0",
		}
		_, _, err := nodeAddrs.Insert(wtxn, na)
		require.NoError(t, err)
	}
	wtxn.Commit()

	faultMaps := &faultyLBMaps{LBMaps: lbmaps}

	t.Run("Update_withdraws_non_candidate_without_prune", func(t *testing.T) {
		// The table-driven cases below invoke Prune before validating the maps,
		// which could hide an incomplete deletion in Update. This test checks the
		// maps and BPFOps bookkeeping immediately after a frontend becomes a
		// non-candidate, without giving Prune an opportunity to clean up for it.
		external := extCfg
		localCfg := cfg
		localCfg.LBAlgorithm = loadbalancer.LBAlgorithmRandom
		ops := newBPFOps(bpfOpsParams{
			Lifecycle:      lc,
			Log:            log,
			Config:         localCfg,
			ExternalConfig: external,
			LBMaps:         faultMaps,
			Maglev:         maglev,
			DB:             db,
			NodeAddresses:  nodeAddrs,
			Frontends:      frontends,
			Metrics:        newReconcilerMetrics(),
		})

		svc := baseService
		frontend := baseFrontend
		frontend.Type = LoadBalancer
		frontend.Address = extraFrontend
		frontend.Service = &svc
		frontend.Backends = concatBe(frontend.Backends, baseBackend, 1)

		require.NoError(t, ops.Update(context.TODO(), db.ReadTxn(), 0, &frontend))
		require.NotZero(t, frontend.ID, "programmed Frontend ID")
		require.False(t, lbmaps.IsEmpty(), "programmed BPF maps")

		ops.extCfg.KubeProxyReplacement = false
		// Withdrawing a frontend performs multiple map operations. A failed
		// operation must leave the ID intact so the reconciler can retry the
		// partially completed deletion.
		faultMaps.failDeleteService = true
		err := ops.Update(context.TODO(), db.ReadTxn(), 0, &frontend)
		faultMaps.failDeleteService = false
		require.Error(t, err)
		require.NotZero(t, frontend.ID, "Frontend ID after failed withdrawal")
		require.Equal(t, []loadbalancer.L3n4Addr{frontend.Address}, ops.serviceIDAlloc.idToAddrs[frontend.ID].AsSlice(),
			"Frontend ID allocation after failed withdrawal")

		require.NoError(t, ops.Update(context.TODO(), db.ReadTxn(), 0, &frontend))

		require.Zero(t, frontend.ID, "withdrawn Frontend ID")
		require.True(t, lbmaps.IsEmpty(), "BPF maps after Update")
		require.Empty(t, ops.serviceIDAlloc.idToAddrs, "Frontend ID allocations remain")
		require.Empty(t, ops.backendIDAlloc.idToAddrs, "Backend ID allocations remain")
		require.Empty(t, ops.backendStates, "Backend state remains")
		require.Empty(t, ops.frontendStates, "Frontend state remains")
	})

	runTests := func(ops *BPFOps, testCaseSet []testCase, algo string, addr loadbalancer.L3n4Addr, validateMaglev bool) {
		for _, testCase := range testCaseSet {
			t.Run(fmt.Sprintf("%s/%s/ipv6:%v", testCase.name, algo, addr.IsIPv6()), func(t *testing.T) {
				ops.extCfg.KubeProxyReplacement = true
				if testCase.kubeProxyReplacement != nil {
					ops.extCfg.KubeProxyReplacement = *testCase.kubeProxyReplacement
				}

				frontend := testCase.frontend

				switch frontend.Address.String() {
				case autoAddr.String():
					frontend.Address = addr
				case zeroAddr.String():
					if addr.IsIPv6() {
						frontend.Address = loadbalancer.NewL3n4Addr(
							addr.Protocol(),
							types.AddrClusterFrom(netip.IPv6Unspecified(), 0),
							addr.Port(),
							addr.Scope(),
						)
					} else {
						frontend.Address = loadbalancer.NewL3n4Addr(
							addr.Protocol(),
							types.AddrClusterFrom(netip.IPv4Unspecified(), 0),
							addr.Port(),
							addr.Scope(),
						)
					}
				}

				if testCase.expectErr {
					faultMaps.fail = true
					defer func() { faultMaps.fail = false }()
				}

				if !testCase.delete {
					err := ops.Update(
						context.TODO(),
						db.ReadTxn(),
						0,
						&frontend,
					)
					if testCase.expectErr {
						require.Error(t, err, "Update")
					} else {
						require.NoError(t, err, "Update")
					}
					if testCase.expectIDCleared {
						require.Zero(t, frontend.ID, "non-candidate Frontend ID")
					}

					// Invariant: every backendStates entry must have a non-zero addr.
					for beAddr, state := range ops.backendStates {
						require.NotEqual(t, loadbalancer.L3n4Addr{}, state.addr,
							"backendStates[%s] has zero-value addr; would panic in orphan cleanup", beAddr)
					}
				} else {
					err := ops.Delete(
						context.TODO(),
						db.ReadTxn(),
						0,
						&frontend,
					)
					require.NoError(t, err, "Delete")
				}

				// Skip map validation and prune for error cases since the BPF maps
				// are in a partially inconsistent state after a failed Update.
				if testCase.expectErr {
					return
				}

				// Prune to catch unexpected deletions.
				require.NoError(t,
					ops.Prune(
						context.TODO(),
						nil, // ReadTxn (unused)
						nil, // Iterator[*loadbalancer.Frontend] (unused)
					),
					"Prune")

				nonMaglev := []string{}
				maglev := []string{}
				for _, v := range dumpLBMapsWithReplace(lbmaps, addr, false) {
					if strings.HasPrefix(v, "MAGLEV") {
						maglev = append(maglev, v)
					} else {
						nonMaglev = append(nonMaglev, v)
					}
				}

				if !slices.Equal(nonMaglev, testCase.maps) {
					t.Fatalf("BPF map contents differ!\nexpected:\n%s\nactual:\n%s", showMaps(testCase.maps), showMaps(nonMaglev))
				}
				wantMaglev := []string{}
				if validateMaglev {
					wantMaglev = testCase.maglev
				}
				if !slices.Equal(maglev, wantMaglev) {
					t.Fatalf("BPF map contents differ for Maglev!\nexpected:\n%s\nactual:\n%s", showMaps(wantMaglev), showMaps(maglev))
				}
			})
		}

		// Verify that the BPF maps are empty after the test set.
		maps := dumpLBMapsWithReplace(lbmaps, addr, false)
		require.Empty(t, maps, "BPF maps not empty")

		// Verify that all internal state has been cleaned up.
		require.Empty(t, ops.backendIDAlloc.idToAddrs, "Backend ID allocations remain")
		require.Empty(t, ops.serviceIDAlloc.idToAddrs, "Frontend ID allocations remain")
		require.Empty(t, ops.backendStates, "Backend state remain")
		require.Empty(t, ops.frontendStates, "Frontend state remains")
		require.Empty(t, ops.nodePortAddrByPort, "NodePort addrs state remain")
	}

	for _, testCaseSet := range testCases {
		// Run each set with Random and Maglev load balancing algos.
		for _, algo := range []string{loadbalancer.LBAlgorithmRandom, loadbalancer.LBAlgorithmMaglev} {
			testCaseSet := testCaseSet
			if algo == loadbalancer.LBAlgorithmMaglev {
				for i, tc := range testCaseSet {
					for j, line := range tc.maps {
						line = strings.Replace(line, "LBALG=undef", "LBALG=undef", 1)
						testCaseSet[i].maps[j] = line
					}
				}
			}
			// Run each set with IPv4 and IPv6 addresses.
			for _, addr := range frontendAddrs {
				// For each set of test cases, use a fresh instance so each set gets
				// fresh IDs.
				external := extCfg
				cfg := cfg
				cfg.LBAlgorithm = algo
				p := bpfOpsParams{
					Lifecycle:      lc,
					Log:            log,
					Config:         cfg,
					ExternalConfig: external,
					LBMaps:         faultMaps,
					Maglev:         maglev,
					DB:             db,
					NodeAddresses:  nodeAddrs,
					Frontends:      frontends,
					Metrics:        newReconcilerMetrics(),
				}

				ops := newBPFOps(p)
				validateMaglev := algo == loadbalancer.LBAlgorithmMaglev
				runTests(ops, testCaseSet, algo, addr, validateMaglev)
			}
		}
	}

	cfg.AlgorithmAnnotation = true
	for _, setWithAlgo := range perServiceAlgorithmCases {
		// Run each set with IPv4 and IPv6 addresses.
		for _, addr := range frontendAddrs {
			// For each set of test cases, use a fresh instance so each set gets
			// fresh IDs.
			external := extCfg
			cfg.LBAlgorithm = setWithAlgo.algo
			p := bpfOpsParams{
				Lifecycle:      lc,
				Log:            log,
				Config:         cfg,
				ExternalConfig: external,
				LBMaps:         faultMaps,
				Maglev:         maglev,
				DB:             db,
				NodeAddresses:  nodeAddrs,
				Frontends:      frontends,
				Metrics:        newReconcilerMetrics(),
			}
			ops := newBPFOps(p)
			runTests(ops, setWithAlgo.testCaseSet, setWithAlgo.algo, addr, true)
		}
	}
}

func TestIDMappingsPendingRestoreMetric(t *testing.T) {
	metrics := newReconcilerMetrics()
	ops := &BPFOps{
		metrics: metrics,
		restoredServiceIDs: map[loadbalancer.L3n4Addr]loadbalancer.ServiceID{
			frontendAddrs[0]: 1,
		},
		restoredBackendIDs: map[loadbalancer.L3n4Addr]loadbalancer.BackendID{
			backend1: 1,
			backend2: 2,
		},
	}

	metrics.setIDMappingsPendingRestore(idAllocTypeService, len(ops.restoredServiceIDs))
	metrics.setIDMappingsPendingRestore(idAllocTypeBackend, len(ops.restoredBackendIDs))
	require.Equal(t, float64(1), metrics.IDMappingsPendingRestore.WithLabelValues(idAllocTypeService).Get())
	require.Equal(t, float64(2), metrics.IDMappingsPendingRestore.WithLabelValues(idAllocTypeBackend).Get())

	ops.pruneRestoredIDs(set.Set[serviceIDUse]{})
	require.Zero(t, metrics.IDMappingsPendingRestore.WithLabelValues(idAllocTypeService).Get())
	require.Zero(t, metrics.IDMappingsPendingRestore.WithLabelValues(idAllocTypeBackend).Get())
}

// showMaps formats the map dumps as the Go code expected in the test cases.
func showMaps(m []maps.MapDump) string {
	var w strings.Builder
	w.WriteString("[]mapDump{\n")
	for _, line := range m {
		w.WriteString("  \"")
		w.WriteString(line)
		w.WriteString("\",\n")
	}
	w.WriteString("},\n")
	return w.String()
}

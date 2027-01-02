// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package writer

import (
	"context"
	"encoding/binary"
	"iter"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/pkg/annotation"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/node"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/source"
	"github.com/cilium/cilium/pkg/time"
)

type testParams struct {
	cell.In

	DB     *statedb.DB
	Writer *Writer

	LocalNodeStore *node.LocalNodeStore

	NodeAddressTable statedb.RWTable[tables.NodeAddress]
	ServiceTable     statedb.Table[*loadbalancer.Service]
	FrontendTable    statedb.Table[*loadbalancer.Frontend]
	BackendTable     statedb.Table[*loadbalancer.Backend]
	Nodes            statedb.Table[*node.LocalNode]
}

func fixture(t testing.TB) (p testParams) {
	log := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))

	h := hive.New(
		loadbalancer.ConfigCell,
		node.LocalNodeStoreTestCell,
		Cell,
		cell.Provide(
			func() cmtypes.ClusterInfo { return cmtypes.ClusterInfo{} },
			func() *option.DaemonConfig { return &option.DaemonConfig{} },
			tables.NewNodeAddressTable,
			statedb.RWTable[tables.NodeAddress].ToTable,
			source.NewSources,
			func() kpr.KPRConfig { return kpr.KPRConfig{} },
		),
		cell.Invoke(func(p_ testParams) { p = p_ }),
	)

	require.NoError(t, h.Start(log, context.TODO()))
	t.Cleanup(func() {
		h.Stop(log, context.TODO())
	})
	return p
}

func intToAddr(i int) cmtypes.AddrCluster {
	var addr [4]byte
	binary.BigEndian.PutUint32(addr[:], 0x0100_0000+uint32(i))
	addrCluster := cmtypes.AddrClusterFrom(netip.AddrFrom4(addr), 0)
	return addrCluster
}

func TestWriter_Service_UpsertDelete(t *testing.T) {
	p := fixture(t)
	name := loadbalancer.NewServiceName("test", "test1")
	addrCluster := intToAddr(1)
	frontend := loadbalancer.NewL3n4Addr(loadbalancer.TCP, addrCluster, 12345, loadbalancer.ScopeExternal)

	// Add a dump of the state if the test fails. Note that we abort
	// the delete write transactions so they're not visible via this.
	t.Cleanup(func() {
		if t.Failed() {
			p.Writer.DebugDump(p.DB.ReadTxn(), os.Stdout)
		}
	})

	// UpsertServiceAndFrontends
	{
		wtxn := p.Writer.WriteTxn()

		svc := &loadbalancer.Service{
			Name:   name,
			Source: source.Kubernetes,
		}
		err := p.Writer.UpsertServiceAndFrontends(
			wtxn,
			svc,
			loadbalancer.FrontendParams{
				ServiceName: name,
				Address:     frontend,
				Type:        loadbalancer.SVCTypeClusterIP,
				ServicePort: frontend.Port(),
			},
		)
		require.NoError(t, err, "UpsertServiceAndFrontends")

		origSVC := svc
		svc = &loadbalancer.Service{
			Name:            name,
			Source:          source.Kubernetes,
			SessionAffinity: true,
		}
		old, err := p.Writer.UpsertService(wtxn, svc)
		require.NoError(t, err, "UpsertService")
		require.Equal(t, origSVC, old)

		wtxn.Commit()
	}

	// Lookup service and frontend
	{
		txn := p.DB.ReadTxn()
		assert.Equal(t, 1, p.ServiceTable.NumObjects(txn))
		assert.Equal(t, 1, p.FrontendTable.NumObjects(txn))

		svc, _, found := p.ServiceTable.Get(txn, loadbalancer.ServiceByName(name))
		if assert.True(t, found, "Service not found by name") {
			assert.NotNil(t, svc)
			assert.Equal(t, name, svc.Name, "Service name not equal")
		}

		fe, _, found := p.FrontendTable.Get(txn, loadbalancer.FrontendByAddress(frontend))
		if assert.True(t, found, "Frontend not found by addr") {
			assert.NotNil(t, fe)
			assert.Equal(t, name, fe.ServiceName, "Service name not equal")
			assert.Equal(t, reconciler.StatusKindPending, fe.Status.Kind, "Expected pending status")
		}
		fe, _, found = p.FrontendTable.Get(txn, loadbalancer.FrontendByServiceName(name))
		if assert.True(t, found, "Frontend not found by name") {
			assert.NotNil(t, fe)
			assert.Equal(t, name, fe.ServiceName, "Service name not equal")
		}
	}

	// Deletion by name
	{
		wtxn := p.Writer.WriteTxn()
		assert.Equal(t, 1, p.ServiceTable.NumObjects(wtxn))

		_, err := p.Writer.DeleteServiceAndFrontends(wtxn, name)
		assert.NoError(t, err, "DeleteService failed")

		_, _, found := p.ServiceTable.Get(wtxn, loadbalancer.ServiceByName(name))
		assert.False(t, found, "Service found after delete")

		_, _, found = p.FrontendTable.Get(wtxn, loadbalancer.FrontendByServiceName(name))
		assert.False(t, found, "Frontend found after delete")

		wtxn.Abort()
	}

	// Deletion by source
	{
		wtxn := p.Writer.WriteTxn()
		require.Equal(t, 1, p.ServiceTable.NumObjects(wtxn))
		err := p.Writer.DeleteServicesBySource(wtxn, source.Kubernetes)
		require.NoError(t, err, "DeleteServicesBySource failed")

		_, _, found := p.ServiceTable.Get(wtxn, loadbalancer.ServiceByName(name))
		assert.False(t, found, "Service found after delete")

		wtxn.Abort()
	}
}

func TestWriter_FrontendSourceRanges(t *testing.T) {
	name := loadbalancer.NewServiceName("test", "source-ranges")
	frontendAddr := loadbalancer.NewL3n4Addr(
		loadbalancer.TCP,
		intToAddr(1),
		80,
		loadbalancer.ScopeExternal,
	)
	serviceRanges := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	overrideRanges := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	updatedServiceRanges := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}

	createServiceAndFrontend := func(t testing.TB, p testParams) {
		t.Helper()
		wtxn := p.Writer.WriteTxn()
		require.NoError(t, p.Writer.UpsertServiceAndFrontends(
			wtxn,
			&loadbalancer.Service{
				Name:         name,
				Source:       source.Kubernetes,
				SourceRanges: serviceRanges,
				Annotations: map[string]string{
					annotation.ServiceSourceRangesPolicy: string(loadbalancer.SVCSourceRangesPolicyDeny),
				},
			},
			loadbalancer.FrontendParams{
				Address: frontendAddr,
				Type:    loadbalancer.SVCTypeLoadBalancer,
			},
		))
		wtxn.Commit()
	}

	updateService := func(t testing.TB, p testParams) {
		t.Helper()
		wtxn := p.Writer.WriteTxn()
		_, err := p.Writer.UpsertService(wtxn, &loadbalancer.Service{
			Name:         name,
			Source:       source.Kubernetes,
			SourceRanges: updatedServiceRanges,
		})
		require.NoError(t, err)
		wtxn.Commit()
	}

	assertFrontend := func(t testing.TB, p testParams, wantRanges []netip.Prefix, wantPolicy loadbalancer.SVCSourceRangesPolicy) {
		t.Helper()
		fe, _, found := p.FrontendTable.Get(p.DB.ReadTxn(), loadbalancer.FrontendByAddress(frontendAddr))
		require.True(t, found)
		require.Equal(t, wantRanges, fe.SourceRanges)
		require.Equal(t, wantPolicy, fe.SourceRangesPolicy)
	}

	t.Run("from service", func(t *testing.T) {
		p := fixture(t)
		p.Writer.SetFrontendSourceRangesFunc(func(*loadbalancer.Service, *loadbalancer.Frontend) (loadbalancer.SVCSourceRangesPolicy, []netip.Prefix, bool) {
			return "", nil, false
		})

		createServiceAndFrontend(t, p)
		assertFrontend(t, p, serviceRanges, loadbalancer.SVCSourceRangesPolicyDeny)

		updateService(t, p)
		assertFrontend(t, p, updatedServiceRanges, loadbalancer.SVCSourceRangesPolicyAllow)
	})

	t.Run("with overrides", func(t *testing.T) {
		p := fixture(t)
		p.Writer.SetFrontendSourceRangesFunc(func(*loadbalancer.Service, *loadbalancer.Frontend) (loadbalancer.SVCSourceRangesPolicy, []netip.Prefix, bool) {
			return loadbalancer.SVCSourceRangesPolicyAllow, overrideRanges, true
		})

		createServiceAndFrontend(t, p)
		assertFrontend(t, p, overrideRanges, loadbalancer.SVCSourceRangesPolicyAllow)

		updateService(t, p)
		assertFrontend(t, p, overrideRanges, loadbalancer.SVCSourceRangesPolicyAllow)
	})
}

func TestWriter_Backend_UpsertDelete(t *testing.T) {
	p := fixture(t)

	// Add a dump of the state if the test fails. Note that we abort
	// the delete write transactions so they're not visible via this.
	t.Cleanup(func() {
		if t.Failed() {
			p.Writer.DebugDump(p.DB.ReadTxn(), os.Stdout)
		}
	})

	name1 := loadbalancer.NewServiceName("test", "test1")
	name2 := loadbalancer.NewServiceName("test", "test2")

	nextAddr := 0
	mkAddr := func(port uint16) loadbalancer.L3n4Addr {
		nextAddr++
		addrCluster := intToAddr(nextAddr)
		return loadbalancer.NewL3n4Addr(loadbalancer.TCP, addrCluster, port, loadbalancer.ScopeExternal)
	}
	frontend := mkAddr(3000)

	// Add a service with [name1] for backends to refer to.
	// [name2] is left non-existing.
	{
		wtxn := p.Writer.WriteTxn()

		err := p.Writer.UpsertServiceAndFrontends(
			wtxn,
			&loadbalancer.Service{
				Name:   name1,
				Source: source.Kubernetes,
			},
			loadbalancer.FrontendParams{
				Address:     frontend,
				Type:        loadbalancer.SVCTypeClusterIP,
				ServicePort: frontend.Port(),
			})

		require.NoError(t, err, "UpsertService failed")
		wtxn.Commit()
	}

	// UpsertBackends
	beAddr1, beAddr2, beAddr3 := mkAddr(4000), mkAddr(5000), mkAddr(6000)
	{
		wtxn := p.Writer.WriteTxn()

		// Add two backends for [name1].
		p.Writer.UpsertBackends(
			wtxn,
			name1,
			source.Kubernetes,
			LocalClusterID,
			slices.Values([]loadbalancer.Backend{
				{
					Address: beAddr1,
					State:   loadbalancer.BackendStateActive,
				},
				{
					Address: beAddr2,
					State:   loadbalancer.BackendStateActive,
				}}),
		)

		// Add a backend for the non-existing [name2].
		p.Writer.UpsertBackends(
			wtxn,
			name2,
			source.Kubernetes,
			LocalClusterID,
			slices.Values([]loadbalancer.Backend{
				{
					Address: beAddr3,
					State:   loadbalancer.BackendStateActive,
				}}),
		)

		wtxn.Commit()
	}

	// Lookup
	{
		txn := p.DB.ReadTxn()

		// By address
		for _, addr := range []loadbalancer.L3n4Addr{beAddr1, beAddr2, beAddr3} {
			bes := statedb.Collect(p.BackendTable.List(txn, loadbalancer.BackendByAddress(addr)))
			if assert.NotEmpty(t, bes, "Backend not found with address %s", addr) {
				for _, be := range bes {
					assert.Equal(t, addr, be.Address, "Backend address %s does not match %s", be.Address, addr)
				}
			}
		}

		// By service
		seq, _ := loadbalancer.ListBackendsByServiceName(txn, p.BackendTable, name1)
		bes := statedb.Collect(seq)
		require.Len(t, bes, 2)
		require.Equal(t, beAddr1, bes[0].Address)
		require.Equal(t, beAddr2, bes[1].Address)

		// Backends for [name2] can be found even though the service doesn't exist (yet).
		seq, _ = loadbalancer.ListBackendsByServiceName(txn, p.BackendTable, name2)
		bes = statedb.Collect(seq)
		require.Len(t, bes, 1)
		require.Equal(t, beAddr3, bes[0].Address)
	}

	// ReleaseBackend
	{
		wtxn := p.Writer.WriteTxn()

		// Release the [name1] reference to [beAddr1].
		require.Equal(t, 3, p.BackendTable.NumObjects(wtxn))
		err := p.Writer.DeleteBackendsByAddress(wtxn, name1, source.Kubernetes, LocalClusterID, slices.Values([]loadbalancer.L3n4Addr{beAddr1}))
		require.NoError(t, err, "ReleaseBackend failed")

		wtxn.Abort()
	}
}

func TestWriter_UpdateBackendHealth_AllSources(t *testing.T) {
	p := fixture(t)
	name := loadbalancer.NewServiceName("test", "test-health")
	feAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(100), 3000, loadbalancer.ScopeExternal)
	beAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(101), 4000, loadbalancer.ScopeExternal)

	wtxn := p.Writer.WriteTxn()
	_, err := p.Writer.UpsertService(wtxn, &loadbalancer.Service{Name: name, Source: source.Kubernetes})
	require.NoError(t, err)
	_, err = p.Writer.UpsertFrontend(wtxn, loadbalancer.FrontendParams{ServiceName: name, Address: feAddr, Type: loadbalancer.SVCTypeClusterIP})
	require.NoError(t, err)

	for _, src := range []source.Source{source.Kubernetes, source.KubeAPIServer} {
		err = p.Writer.UpsertBackends(
			wtxn,
			name,
			src,
			LocalClusterID,
			slices.Values([]loadbalancer.Backend{{
				Address: beAddr,
				State:   loadbalancer.BackendStateActive,
			}}),
		)
		require.NoError(t, err)
	}

	changed, err := p.Writer.UpdateBackendHealth(wtxn, name, beAddr, false)
	require.NoError(t, err)
	require.True(t, changed)
	wtxn.Commit()

	txn := p.DB.ReadTxn()
	bes, _ := loadbalancer.ListBackendsByServiceNameAndAddress(txn, p.BackendTable, name, beAddr)
	count := 0
	for be := range bes {
		count++
		require.True(t, be.Unhealthy)
		require.NotNil(t, be.UnhealthyUpdatedAt)
	}
	require.Equal(t, 2, count)

	// Updating again returns false since nothing changed
	wtxn = p.Writer.WriteTxn()
	defer wtxn.Abort()
	changed, err = p.Writer.UpdateBackendHealth(wtxn, name, beAddr, false)
	require.NoError(t, err)
	require.False(t, changed)
}

// TestWriter_Initializers checks that all tables managed by Writer are only initialized
// when all registered initializers have completed. The table initialization is a signal
// to the reconciler to initiate pruning.
func TestWriter_Initializers(t *testing.T) {
	p := fixture(t)

	complete1 := p.Writer.RegisterInitializer("test1")
	complete2 := p.Writer.RegisterInitializer("test2")

	wtxn := p.Writer.WriteTxn()
	addr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(123), 12345, loadbalancer.ScopeExternal)
	name := loadbalancer.NewServiceName("test-ns", "test-name")
	err := p.Writer.UpsertServiceAndFrontends(
		wtxn,
		&loadbalancer.Service{
			Name:   name,
			Source: source.Kubernetes,
		},
		loadbalancer.FrontendParams{
			ServiceName: name,
			Address:     addr,
			Type:        loadbalancer.SVCTypeClusterIP,
			ServicePort: 12345,
		},
	)
	require.NoError(t, err, "UpsertServiceAndFrontends")
	wtxn.Commit()

	txn := p.DB.ReadTxn()
	firstTxn := txn
	require.Equal(t, 1, p.FrontendTable.NumObjects(txn), "expected one object")
	require.NotEmpty(t, p.FrontendTable.PendingInitializers(txn), "expected frontends to be uninitialized")
	require.NotEmpty(t, p.BackendTable.PendingInitializers(txn), "expected backends to be uninitialized")
	require.NotEmpty(t, p.ServiceTable.PendingInitializers(txn), "expected services to be uninitialized")

	wtxn = p.Writer.WriteTxn()
	complete1(wtxn)
	wtxn.Commit()

	// Still uninitialized as one initializer remaining.
	txn = p.DB.ReadTxn()
	require.NotEmpty(t, p.FrontendTable.PendingInitializers(txn), "expected frontends to be uninitialized")
	require.NotEmpty(t, p.BackendTable.PendingInitializers(txn), "expected backends to be uninitialized")
	require.NotEmpty(t, p.ServiceTable.PendingInitializers(txn), "expected services to be uninitialized")

	wtxn = p.Writer.WriteTxn()
	complete2(wtxn)
	wtxn.Commit()

	txn = p.DB.ReadTxn()
	require.Empty(t, p.FrontendTable.PendingInitializers(txn), "expected frontends to be initialized")
	require.Empty(t, p.BackendTable.PendingInitializers(txn), "expected backends to be initialized")
	require.Empty(t, p.ServiceTable.PendingInitializers(txn), "expected services to be initialized")

	// The original read transaction still shows the tables as uninitialized (since the data
	// available to it is still incomplete).
	require.NotEmpty(t, p.FrontendTable.PendingInitializers(firstTxn), "expected frontends to be uninitialized")
	require.NotEmpty(t, p.BackendTable.PendingInitializers(firstTxn), "expected backends to be uninitialized")
	require.NotEmpty(t, p.ServiceTable.PendingInitializers(firstTxn), "expected services to be uninitialized")
}

func TestWriter_WildcardAddressReconciler(t *testing.T) {
	p := fixture(t)

	wildcardName := loadbalancer.NewServiceName("test", "wildcard")
	otherName := loadbalancer.NewServiceName("test", "other")
	wildcardAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(200), 2000, loadbalancer.ScopeExternal)
	otherAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(201), 2001, loadbalancer.ScopeInternal)

	// Add one wildcard-candidate frontend and one non-candidate frontend.
	wtxn := p.Writer.WriteTxn()
	require.NoError(t, p.Writer.UpsertServiceAndFrontends(
		wtxn,
		&loadbalancer.Service{Name: wildcardName, Source: source.Kubernetes},
		loadbalancer.FrontendParams{
			ServiceName: wildcardName,
			Address:     wildcardAddr,
			Type:        loadbalancer.SVCTypeClusterIP,
			ServicePort: wildcardAddr.Port(),
		},
	))
	require.NoError(t, p.Writer.UpsertServiceAndFrontends(
		wtxn,
		&loadbalancer.Service{Name: otherName, Source: source.Kubernetes},
		loadbalancer.FrontendParams{
			ServiceName: otherName,
			Address:     otherAddr,
			Type:        loadbalancer.SVCTypeClusterIP,
			ServicePort: otherAddr.Port(),
		},
	))
	wtxn.Commit()

	// Mark both frontends as done so the reconciler has to push them back to pending.
	wtxn = p.Writer.WriteTxn()
	frontendTable, ok := any(p.FrontendTable).(statedb.RWTable[*loadbalancer.Frontend])
	require.True(t, ok)
	wildcardFE, _, found := p.FrontendTable.Get(wtxn, loadbalancer.FrontendByAddress(wildcardAddr))
	require.True(t, found)
	otherFE, _, found := p.FrontendTable.Get(wtxn, loadbalancer.FrontendByAddress(otherAddr))
	require.True(t, found)

	wildcardFE = wildcardFE.Clone()
	wildcardFE.Status = reconciler.StatusDone()
	_, _, err := frontendTable.Insert(wtxn, wildcardFE)
	require.NoError(t, err)

	otherFE = otherFE.Clone()
	otherFE.Status = reconciler.StatusDone()
	_, _, err = frontendTable.Insert(wtxn, otherFE)
	require.NoError(t, err)
	wtxn.Commit()

	// Change the node-address set to trigger the wildcard address reconciler.
	ntxn := p.DB.WriteTxn(p.NodeAddressTable)
	_, _, err = p.NodeAddressTable.Insert(ntxn, tables.NodeAddress{
		Addr:       intToAddr(250).Addr(),
		Primary:    true,
		DeviceName: "eth0",
	})
	require.NoError(t, err)
	ntxn.Commit()

	// Verify that only the wildcard candidate gets requeued to pending.
	require.Eventually(t, func() bool {
		txn := p.DB.ReadTxn()
		wildcardFE, _, found := p.FrontendTable.Get(txn, loadbalancer.FrontendByAddress(wildcardAddr))
		if !found || wildcardFE.Status.Kind != reconciler.StatusKindPending {
			return false
		}

		otherFE, _, found := p.FrontendTable.Get(txn, loadbalancer.FrontendByAddress(otherAddr))
		return found && otherFE.Status.Kind == reconciler.StatusKindDone
	}, 5*time.Second, 100*time.Millisecond)
}

func TestWriter_SetBackends(t *testing.T) {
	p := fixture(t)

	name1 := loadbalancer.NewServiceName("test", "test1")
	name2 := loadbalancer.NewServiceName("test", "test2")

	feAddr1 := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(1231), 1231, loadbalancer.ScopeExternal)
	feAddr2 := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(1232), 1232, loadbalancer.ScopeExternal)

	beAddr1 := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(121), 4241, loadbalancer.ScopeExternal)
	beAddr2 := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(122), 4242, loadbalancer.ScopeExternal)
	beAddr3 := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(123), 4243, loadbalancer.ScopeExternal)

	backend1 := loadbalancer.Backend{Address: beAddr1}
	backend2 := loadbalancer.Backend{Address: beAddr2}
	backend3 := loadbalancer.Backend{Address: beAddr3}

	backend1_cluster1 := loadbalancer.Backend{Address: beAddr1, ClusterID: 1}
	backend2_cluster1 := loadbalancer.Backend{Address: beAddr2, ClusterID: 1}
	backend3_cluster2 := loadbalancer.Backend{Address: beAddr3, ClusterID: 2}

	type testCase struct {
		desc   string
		action func(*testing.T, *Writer, *WriteTxn)
		// In the references and existence maps below, false values should be specified explicitly
		// for the non-existence to be verified.
		references map[loadbalancer.ServiceName]map[loadbalancer.L3n4Addr]bool
		existence  map[loadbalancer.L3n4Addr]bool
	}
	tcs := []testCase{
		{
			desc: "create two services and frontends",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				_, err := w.UpsertService(wtxn, &loadbalancer.Service{Name: name1})
				require.NoError(t, err)
				_, err = w.UpsertService(wtxn, &loadbalancer.Service{Name: name2})
				require.NoError(t, err)
				_, err = w.UpsertFrontend(wtxn, loadbalancer.FrontendParams{Address: feAddr1, ServiceName: name1})
				require.NoError(t, err)
				_, err = w.UpsertFrontend(wtxn, loadbalancer.FrontendParams{Address: feAddr2, ServiceName: name2})
				require.NoError(t, err)
			},
		},
		{
			desc: "add all backends to first service",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackends(wtxn, name1, source.Kubernetes, backend1, backend2, backend3))
			},
			references: map[loadbalancer.ServiceName]map[loadbalancer.L3n4Addr]bool{
				name1: {beAddr1: true, beAddr2: true, beAddr3: true},
				name2: {beAddr1: false, beAddr2: false, beAddr3: false},
			},
			existence: map[loadbalancer.L3n4Addr]bool{beAddr1: true, beAddr2: true, beAddr3: true},
		},
		{
			desc: "add all backends to second service",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackends(wtxn, name2, source.Kubernetes, backend1, backend2, backend3))
			},
			references: map[loadbalancer.ServiceName]map[loadbalancer.L3n4Addr]bool{
				name1: {beAddr1: true, beAddr2: true, beAddr3: true},
				name2: {beAddr1: true, beAddr2: true, beAddr3: true},
			},
			existence: map[loadbalancer.L3n4Addr]bool{beAddr1: true, beAddr2: true, beAddr3: true},
		},
		{
			desc: "delete third backend from first service",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackends(wtxn, name1, source.Kubernetes, backend1, backend2))
			},
			references: map[loadbalancer.ServiceName]map[loadbalancer.L3n4Addr]bool{
				name1: {beAddr1: true, beAddr2: true, beAddr3: false},
				name2: {beAddr1: true, beAddr2: true, beAddr3: true},
			},
			existence: map[loadbalancer.L3n4Addr]bool{beAddr1: true, beAddr2: true, beAddr3: true},
		},
		{
			desc: "delete first backend from both services",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackends(wtxn, name1, source.Kubernetes, backend2))
				require.NoError(t, w.SetBackends(wtxn, name2, source.Kubernetes, backend2, backend3))
			},
			references: map[loadbalancer.ServiceName]map[loadbalancer.L3n4Addr]bool{
				name1: {beAddr1: false, beAddr2: true, beAddr3: false},
				name2: {beAddr1: false, beAddr2: true, beAddr3: true},
			},
			existence: map[loadbalancer.L3n4Addr]bool{beAddr1: false, beAddr2: true, beAddr3: true},
		},
		{
			desc: "delete remaining two backends from second service",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackends(wtxn, name2, source.Kubernetes))
			},
			references: map[loadbalancer.ServiceName]map[loadbalancer.L3n4Addr]bool{
				name1: {beAddr1: false, beAddr2: true, beAddr3: false},
				name2: {beAddr1: false, beAddr2: false, beAddr3: false},
			},
			existence: map[loadbalancer.L3n4Addr]bool{beAddr1: false, beAddr2: true, beAddr3: false},
		},
		{
			desc: "delete remaining backend from first service",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackends(wtxn, name1, source.Kubernetes))
				require.NoError(t, w.SetBackends(wtxn, name2, source.Kubernetes))
			},
			references: map[loadbalancer.ServiceName]map[loadbalancer.L3n4Addr]bool{
				name1: {beAddr1: false, beAddr2: false, beAddr3: false},
				name2: {beAddr1: false, beAddr2: false, beAddr3: false},
			},
			existence: map[loadbalancer.L3n4Addr]bool{beAddr1: false, beAddr2: false, beAddr3: false},
		},
		{
			desc: "add backend from other clusters",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackendsOfCluster(wtxn, name1, source.ClusterMesh, 1, backend1_cluster1, backend2_cluster1))
				require.NoError(t, w.SetBackendsOfCluster(wtxn, name1, source.ClusterMesh, 2, backend3_cluster2))
			},
			references: map[loadbalancer.ServiceName]map[loadbalancer.L3n4Addr]bool{
				name1: {beAddr1: true, beAddr2: true, beAddr3: true},
			},
			existence: map[loadbalancer.L3n4Addr]bool{beAddr1: true, beAddr2: true, beAddr3: true},
		},
		{
			desc: "delete backend2 from first cluster",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackendsOfCluster(wtxn, name1, source.ClusterMesh, 1, backend1_cluster1))
				require.NoError(t, w.SetBackendsOfCluster(wtxn, name1, source.ClusterMesh, 2, backend3_cluster2))
			},
			references: map[loadbalancer.ServiceName]map[loadbalancer.L3n4Addr]bool{
				name1: {beAddr1: true, beAddr2: false, beAddr3: true},
			},
			existence: map[loadbalancer.L3n4Addr]bool{beAddr1: true, beAddr2: false, beAddr3: true},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			wtxn := p.Writer.WriteTxn()
			tc.action(t, p.Writer, wtxn)
			txn := wtxn.Commit()
			for name, innerMap := range tc.references {
				for addr, present := range innerMap {
					fe, _, ok := p.Writer.Frontends().Get(txn, loadbalancer.FrontendByServiceName(name)) // We assume only one frontend per service
					require.True(t, ok)
					if !present {
						bes := statedb.Collect(p.Writer.Backends().List(txn, loadbalancer.BackendByAddress(addr)))
						if len(bes) > 0 { // Backend should not exist...
							foundForService := false
							for _, be := range bes {
								if be.ServiceName == name {
									foundForService = true
									break
								}
							}
							require.False(t, foundForService) // ...or not be associated with the service.
						}
						for be := range fe.Backends {
							require.NotEqual(t, addr, be.Address)
						}
					} else {
						bes := statedb.Collect(p.Writer.Backends().List(txn, loadbalancer.BackendByAddress(addr)))
						require.NotEmpty(t, bes)
						foundForService := false
						for _, be := range bes {
							if be.ServiceName == name {
								foundForService = true
								break
							}
						}
						require.True(t, foundForService)
						foundInFrontend := false
						for be := range fe.Backends {
							foundInFrontend = foundInFrontend || be.Address == addr
						}
						require.True(t, foundInFrontend)
					}
				}
			}
			for addr, shouldExist := range tc.existence {
				bes := statedb.Collect(p.Writer.Backends().List(txn, loadbalancer.BackendByAddress(addr)))
				require.Equal(t, shouldExist, len(bes) > 0, "address: %s", addr.String())
			}
		})
	}
}

func TestWriter_WithConflictingSources(t *testing.T) {
	p := fixture(t)

	name1 := loadbalancer.NewServiceName("test", "test1")
	name2 := loadbalancer.NewServiceName("test", "test2")

	feAddr1 := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(1234), 1234, loadbalancer.ScopeExternal)
	feAddr2 := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(1235), 1235, loadbalancer.ScopeExternal)

	backendTemplate := loadbalancer.Backend{Address: loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(123), 4242, loadbalancer.ScopeExternal)}
	backend10 := backendTemplate
	backend10.Weight = 10
	backend11 := backendTemplate
	backend11.Weight = 11
	backend12 := backendTemplate
	backend12.Weight = 12
	backend20 := backendTemplate
	backend20.Weight = 20

	type weight = uint16
	type testCase struct {
		desc   string
		action func(*testing.T, *Writer, *WriteTxn)
		// want specifies the weight of the single tested backend for a given service.
		// Use nil to indicate that instance for a given service should not exist.
		want map[loadbalancer.ServiceName]*weight
	}

	tcs := []testCase{
		{
			desc: "create services and frontends",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				_, err := w.UpsertService(wtxn, &loadbalancer.Service{Name: name1})
				require.NoError(t, err)
				_, err = w.UpsertService(wtxn, &loadbalancer.Service{Name: name2})
				require.NoError(t, err)
				_, err = w.UpsertFrontend(wtxn, loadbalancer.FrontendParams{Address: feAddr1, ServiceName: name1})
				require.NoError(t, err)
				_, err = w.UpsertFrontend(wtxn, loadbalancer.FrontendParams{Address: feAddr2, ServiceName: name2})
				require.NoError(t, err)
			},
			want: map[loadbalancer.ServiceName]*weight{name1: nil, name2: nil},
		},
		{
			desc: "add backends for two services",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.UpsertBackends(wtxn, name1, source.Kubernetes, LocalClusterID,
					slices.Values([]loadbalancer.Backend{backend10})))
				require.NoError(t, w.UpsertBackends(wtxn, name2, source.KubeAPIServer, LocalClusterID,
					slices.Values([]loadbalancer.Backend{backend20})))
			},
			want: map[loadbalancer.ServiceName]*weight{name1: ptr.To[weight](10), name2: ptr.To[weight](20)},
		},
		{
			desc: "update backend from higher priority source",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.UpsertBackends(wtxn, name1, source.KubeAPIServer, LocalClusterID,
					slices.Values([]loadbalancer.Backend{backend11})))
			},
			want: map[loadbalancer.ServiceName]*weight{name1: ptr.To[weight](11), name2: ptr.To[weight](20)},
		},
		{
			desc: "update backend from lower priority source",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.UpsertBackends(wtxn, name1, source.Kubernetes, LocalClusterID,
					slices.Values([]loadbalancer.Backend{backend12})))
			},
			want: map[loadbalancer.ServiceName]*weight{name1: ptr.To[weight](11), name2: ptr.To[weight](20)}, // no change here
		},
		{
			desc: "delete backends",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.DeleteBackendsOfService(wtxn, name1, source.KubeAPIServer))
				require.NoError(t, w.DeleteBackendsOfService(wtxn, name2, source.KubeAPIServer))
			},
			want: map[loadbalancer.ServiceName]*weight{name1: ptr.To[weight](12), name2: nil}, // change from the previous case surfaces now
		},
		{
			desc: "add deleted backends back",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.UpsertBackends(wtxn, name1, source.KubeAPIServer, LocalClusterID,
					slices.Values([]loadbalancer.Backend{backend11})))
				require.NoError(t, w.UpsertBackends(wtxn, name2, source.KubeAPIServer, LocalClusterID,
					slices.Values([]loadbalancer.Backend{backend20})))
			},
			want: map[loadbalancer.ServiceName]*weight{name1: ptr.To[weight](11), name2: ptr.To[weight](20)},
		},
		{
			desc: "delete via SetBackends",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackends(wtxn, name1, source.KubeAPIServer))
			},
			want: map[loadbalancer.ServiceName]*weight{name1: ptr.To[weight](12), name2: ptr.To[weight](20)},
		},
		{
			desc: "add it back via SetBackends",
			action: func(t *testing.T, w *Writer, wtxn *WriteTxn) {
				require.NoError(t, w.SetBackends(wtxn, name1, source.KubeAPIServer, backend11))
			},
			want: map[loadbalancer.ServiceName]*weight{name1: ptr.To[weight](11), name2: ptr.To[weight](20)},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			wtxn := p.Writer.WriteTxn()
			tc.action(t, p.Writer, wtxn)
			txn := wtxn.Commit()
			for name, weight := range tc.want {
				fe, _, ok := p.Writer.Frontends().Get(txn, loadbalancer.FrontendByServiceName(name)) // We assume only one frontend per service
				require.True(t, ok)
				if weight == nil {
					bes, _ := loadbalancer.ListBackendsByServiceName(txn, p.Writer.Backends(), name)
					preferred := loadbalancer.PreferredBackendsByAddress(bes)
					backendRows := statedb.Collect(preferred)
					require.Empty(t, backendRows)
					require.Empty(t, statedb.Collect(iter.Seq2[*loadbalancer.Backend, statedb.Revision](fe.Backends)))
				} else {
					bes, _ := loadbalancer.ListBackendsByServiceName(txn, p.Writer.Backends(), name)
					backends := loadbalancer.PreferredBackendsByAddress(bes)
					count := 0
					var backendFromTable *loadbalancer.Backend
					for b := range backends {
						count++
						backendFromTable = b
					}
					require.Equal(t, 1, count)
					actual := slices.Collect(statedb.ToSeq(iter.Seq2[*loadbalancer.Backend, statedb.Revision](fe.Backends)))
					require.Len(t, actual, 1)
					backendFromTableParams := *backendFromTable
					backendFromTableParams.ServiceName = loadbalancer.ServiceName{}
					backendFromTableParams.SetSourcePriority(0)
					for desc, b := range map[string]*loadbalancer.Backend{"from table": &backendFromTableParams, "from Frontend": actual[0]} {
						require.NotNil(t, b, desc)
						require.Equal(t, int(*weight), int(b.Weight), "backend %s", desc)
					}
				}
			}
		})
	}
}

func TestWriter_SetSelectBackends(t *testing.T) {
	p := fixture(t)
	w := p.Writer

	var feAddr loadbalancer.L3n4Addr
	feAddr.ParseFromString("1.0.0.1:80/TCP")
	svcName := loadbalancer.NewServiceName("test", "svc")

	var beAddr loadbalancer.L3n4Addr
	beAddr.ParseFromString("2.0.0.1:80/TCP")

	w.SetSelectBackendsFunc(func(_ statedb.ReadTxn, bes iter.Seq2[*loadbalancer.Backend, statedb.Revision], svc *loadbalancer.Service, fe *loadbalancer.Frontend) iter.Seq2[*loadbalancer.Backend, statedb.Revision] {
		require.NotNil(t, bes)
		require.NotNil(t, svc)
		require.NotNil(t, fe)
		require.Equal(t, feAddr.String(), fe.Address.String())
		return func(yield func(*loadbalancer.Backend, uint64) bool) {
			yield(&loadbalancer.Backend{
				Address: beAddr,
				Source:  "test",
			}, 1)
		}
	})

	wtxn := w.WriteTxn()
	err := w.UpsertServiceAndFrontends(wtxn,
		&loadbalancer.Service{Name: svcName},
		loadbalancer.FrontendParams{Address: feAddr, ServiceName: loadbalancer.NewServiceName("test", "test")})
	require.NoError(t, err, "UpsertServiceAndFrontends")
	txn := wtxn.Commit()

	fe, _, found := w.Frontends().Get(txn, loadbalancer.FrontendByAddress(feAddr))
	require.True(t, found)
	bes := slices.Collect(statedb.ToSeq(iter.Seq2[*loadbalancer.Backend, statedb.Revision](fe.Backends)))
	require.Len(t, bes, 1)
	require.Equal(t, beAddr.String(), bes[0].Address.String())
}

func TestWriter_SelectBackends_PreferCloseFallsBackFromUnhealthySameZone(t *testing.T) {
	p := fixture(t)
	p.Writer.config.EnableServiceTopology = true
	p.Writer.SetIsServiceHealthCheckedFunc(func(*loadbalancer.Service) bool { return true })
	p.LocalNodeStore.Update(func(n *node.LocalNode) {
		if n.Labels == nil {
			n.Labels = map[string]string{}
		}
		n.Labels[corev1.LabelTopologyZone] = "zone-a"
	})

	svcName := loadbalancer.NewServiceName("test", "svc")
	feAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(1), 80, loadbalancer.ScopeExternal)
	localAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(2), 8080, loadbalancer.ScopeExternal)
	remoteAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(3), 8080, loadbalancer.ScopeExternal)
	now := time.Now()

	svc := &loadbalancer.Service{
		Name:                svcName,
		Source:              source.Kubernetes,
		TrafficDistribution: loadbalancer.TrafficDistributionPreferClose,
	}
	fe := &loadbalancer.Frontend{
		FrontendParams: loadbalancer.FrontendParams{
			ServiceName: svcName,
			Address:     feAddr,
			Type:        loadbalancer.SVCTypeClusterIP,
			ServicePort: feAddr.Port(),
		},
		Service: svc,
	}
	backends := iter.Seq2[*loadbalancer.Backend, statedb.Revision](func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {
		for i, be := range []*loadbalancer.Backend{
			{
				Address:            localAddr,
				State:              loadbalancer.BackendStateActive,
				Unhealthy:          true,
				UnhealthyUpdatedAt: &now,
				Zone:               &loadbalancer.BackendZone{Zone: "zone-a", ForZones: []string{"zone-a"}},
			},
			{
				Address:            remoteAddr,
				State:              loadbalancer.BackendStateActive,
				UnhealthyUpdatedAt: &now,
				Zone:               &loadbalancer.BackendZone{Zone: "zone-b", ForZones: []string{"zone-b"}},
			},
		} {
			if !yield(be, statedb.Revision(i+1)) {
				return
			}
		}
	})

	selected := slices.Collect(statedb.ToSeq(p.Writer.SelectBackends(p.DB.ReadTxn(), backends, svc, fe)))
	require.Len(t, selected, 2)
	addresses := []loadbalancer.L3n4Addr{selected[0].Address, selected[1].Address}
	assert.Contains(t, addresses, localAddr)
	assert.Contains(t, addresses, remoteAddr)
}

// TestWriter_SelectBackends_PreferCloseIgnoresNonActiveForMissingHints verifies
// that non-active backends are excluded from the missing-hints safeguard.
// Without this exclusion, a non-serving backend without hints could disable
// topology-aware routing for the entire Service.
func TestWriter_SelectBackends_PreferCloseIgnoresNonActiveForMissingHints(t *testing.T) {
	p := fixture(t)
	p.Writer.config.EnableServiceTopology = true
	p.LocalNodeStore.Update(func(n *node.LocalNode) {
		if n.Labels == nil {
			n.Labels = map[string]string{}
		}
		n.Labels[corev1.LabelTopologyZone] = "zone-a"
	})

	svcName := loadbalancer.NewServiceName("test", "svc")
	feAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(1), 80, loadbalancer.ScopeExternal)
	activeLocalAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(2), 8080, loadbalancer.ScopeExternal)
	activeRemoteAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(3), 8080, loadbalancer.ScopeExternal)
	terminatingAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(4), 8080, loadbalancer.ScopeExternal)
	terminatingNoZoneAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(5), 8080, loadbalancer.ScopeExternal)
	maintenanceAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(6), 8080, loadbalancer.ScopeExternal)
	quarantinedAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(7), 8080, loadbalancer.ScopeExternal)

	svc := &loadbalancer.Service{
		Name:                svcName,
		Source:              source.Kubernetes,
		TrafficDistribution: loadbalancer.TrafficDistributionPreferClose,
	}
	fe := &loadbalancer.Frontend{
		FrontendParams: loadbalancer.FrontendParams{
			ServiceName: svcName,
			Address:     feAddr,
			Type:        loadbalancer.SVCTypeClusterIP,
			ServicePort: feAddr.Port(),
		},
		Service: svc,
	}
	backends := iter.Seq2[*loadbalancer.Backend, statedb.Revision](func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {
		for i, be := range []*loadbalancer.Backend{
			{
				Address: activeLocalAddr,
				State:   loadbalancer.BackendStateActive,
				Zone:    &loadbalancer.BackendZone{Zone: "zone-a", ForZones: []string{"zone-a"}},
			},
			{
				Address: activeRemoteAddr,
				State:   loadbalancer.BackendStateActive,
				Zone:    &loadbalancer.BackendZone{Zone: "zone-b", ForZones: []string{"zone-b"}},
			},
			{
				// Terminating Pod whose endpoint kept its zone label but has no
				// ForZones hint. Pre-fix this would have set missingHints=true and
				// disabled topology routing for the whole Service.
				Address: terminatingAddr,
				State:   loadbalancer.BackendStateTerminating,
				Zone:    &loadbalancer.BackendZone{Zone: "zone-c"},
			},
			{
				// Terminating Pod on a node without a zone label. Pre-fix the
				// emit loop would have nil-dereferenced be.Zone.ForZones.
				Address: terminatingNoZoneAddr,
				State:   loadbalancer.BackendStateTerminatingNotServing,
			},
			{
				// A backend under maintenance similarly must not participate in
				// topology safeguards if it is missing zone hints.
				Address: maintenanceAddr,
				State:   loadbalancer.BackendStateMaintenance,
				Zone:    &loadbalancer.BackendZone{Zone: "zone-d"},
			},
			{
				// Quarantined backends are also non-serving and must be ignored
				// when evaluating whether topology hints are complete.
				Address: quarantinedAddr,
				State:   loadbalancer.BackendStateQuarantined,
				Zone:    &loadbalancer.BackendZone{Zone: "zone-e"},
			},
		} {
			if !yield(be, statedb.Revision(i+1)) {
				return
			}
		}
	})

	selected := slices.Collect(statedb.ToSeq(p.Writer.SelectBackends(p.DB.ReadTxn(), backends, svc, fe)))

	// Topology safeguard must remain engaged: among the Active backends only
	// the zone-a one is selected (zone-b is filtered). Terminating backends
	// are retained in the selection regardless of hints so that they stay in
	// the datapath maps and their established connections can drain.
	require.Len(t, selected, 3)
	addresses := make([]string, 0, len(selected))
	for _, be := range selected {
		addresses = append(addresses, be.Address.String())
	}
	assert.Contains(t, addresses, activeLocalAddr.String())
	assert.Contains(t, addresses, terminatingAddr.String())
	assert.Contains(t, addresses, terminatingNoZoneAddr.String())
	assert.NotContains(t, addresses, activeRemoteAddr.String())
}

// TestWriter_SelectBackends_PreferCloseFallsBackWhenOnlyTerminating verifies that
// when every backend is terminating, the safeguard reports no candidates and we
// fall back to the default behaviour (yield all backends), preserving graceful
// drain semantics. The nil-Zone backend must not panic.
func TestWriter_SelectBackends_PreferCloseFallsBackWhenOnlyTerminating(t *testing.T) {
	p := fixture(t)
	p.Writer.config.EnableServiceTopology = true
	p.LocalNodeStore.Update(func(n *node.LocalNode) {
		if n.Labels == nil {
			n.Labels = map[string]string{}
		}
		n.Labels[corev1.LabelTopologyZone] = "zone-a"
	})

	svcName := loadbalancer.NewServiceName("test", "svc")
	feAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(1), 80, loadbalancer.ScopeExternal)
	terminatingAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(2), 8080, loadbalancer.ScopeExternal)
	terminatingNoZoneAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(3), 8080, loadbalancer.ScopeExternal)

	svc := &loadbalancer.Service{
		Name:                svcName,
		Source:              source.Kubernetes,
		TrafficDistribution: loadbalancer.TrafficDistributionPreferClose,
	}
	fe := &loadbalancer.Frontend{
		FrontendParams: loadbalancer.FrontendParams{
			ServiceName: svcName,
			Address:     feAddr,
			Type:        loadbalancer.SVCTypeClusterIP,
			ServicePort: feAddr.Port(),
		},
		Service: svc,
	}
	backends := iter.Seq2[*loadbalancer.Backend, statedb.Revision](func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {
		for i, be := range []*loadbalancer.Backend{
			{
				Address: terminatingAddr,
				State:   loadbalancer.BackendStateTerminating,
				Zone:    &loadbalancer.BackendZone{Zone: "zone-a"},
			},
			{
				Address: terminatingNoZoneAddr,
				State:   loadbalancer.BackendStateTerminating,
			},
		} {
			if !yield(be, statedb.Revision(i+1)) {
				return
			}
		}
	})

	selected := slices.Collect(statedb.ToSeq(p.Writer.SelectBackends(p.DB.ReadTxn(), backends, svc, fe)))
	require.Len(t, selected, 2)
	addresses := []loadbalancer.L3n4Addr{selected[0].Address, selected[1].Address}
	assert.Contains(t, addresses, terminatingAddr)
	assert.Contains(t, addresses, terminatingNoZoneAddr)
}

func TestWriter_SelectBackends_PreferSameNodeIgnoresNonActiveBackends(t *testing.T) {
	oldName := nodeTypes.GetName()
	nodeTypes.SetName("node-a")
	t.Cleanup(func() {
		nodeTypes.SetName(oldName)
	})

	p := fixture(t)
	p.Writer.config.EnableServiceTopology = true

	svcName := loadbalancer.NewServiceName("test", "svc")
	feAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(1), 80, loadbalancer.ScopeExternal)
	activeLocalAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(2), 8080, loadbalancer.ScopeExternal)
	terminatingLocalAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(3), 8080, loadbalancer.ScopeExternal)
	maintenanceLocalAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(4), 8080, loadbalancer.ScopeExternal)
	quarantinedLocalAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(5), 8080, loadbalancer.ScopeExternal)

	svc := &loadbalancer.Service{
		Name:                svcName,
		Source:              source.Kubernetes,
		TrafficDistribution: loadbalancer.TrafficDistributionPreferSameNode,
	}
	fe := &loadbalancer.Frontend{
		FrontendParams: loadbalancer.FrontendParams{
			ServiceName: svcName,
			Address:     feAddr,
			Type:        loadbalancer.SVCTypeClusterIP,
			ServicePort: feAddr.Port(),
		},
		Service: svc,
	}
	backends := iter.Seq2[*loadbalancer.Backend, statedb.Revision](func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {
		for i, be := range []*loadbalancer.Backend{
			{
				Address:  activeLocalAddr,
				State:    loadbalancer.BackendStateActive,
				NodeName: "node-a",
			},
			{
				Address:  terminatingLocalAddr,
				State:    loadbalancer.BackendStateTerminating,
				NodeName: "node-a",
			},
			{
				Address:  maintenanceLocalAddr,
				State:    loadbalancer.BackendStateMaintenance,
				NodeName: "node-a",
			},
			{
				Address:  quarantinedLocalAddr,
				State:    loadbalancer.BackendStateQuarantined,
				NodeName: "node-a",
			},
		} {
			if !yield(be, statedb.Revision(i+1)) {
				return
			}
		}
	})

	selected := slices.Collect(statedb.ToSeq(p.Writer.SelectBackends(p.DB.ReadTxn(), backends, svc, fe)))

	// The active local backend is selected for new connections.
	// The terminating backend is retained in the selection so that it stays in
	// the datapath maps and its established connections can drain; its state
	// excludes it from new-connection selection.
	require.Len(t, selected, 2)
	addresses := make([]string, 0, len(selected))
	for _, be := range selected {
		addresses = append(addresses, be.Address.String())
	}
	assert.Contains(t, addresses, activeLocalAddr.String())
	assert.Contains(t, addresses, terminatingLocalAddr.String())
}

// TestWriter_SelectBackends_PreferSameNodeFallsBackToSameZone verifies the
// KEP-3015 fallback chain for PreferSameNode: same-node backends are preferred,
// then backends whose ForZones hints include the local zone, and finally all
// backends.
func TestWriter_SelectBackends_PreferSameNodeFallsBackToSameZone(t *testing.T) {
	oldName := nodeTypes.GetName()
	nodeTypes.SetName("node-a")
	t.Cleanup(func() {
		nodeTypes.SetName(oldName)
	})

	p := fixture(t)
	p.Writer.config.EnableServiceTopology = true
	p.LocalNodeStore.Update(func(n *node.LocalNode) {
		if n.Labels == nil {
			n.Labels = map[string]string{}
		}
		n.Labels[corev1.LabelTopologyZone] = "zone-a"
	})

	svcName := loadbalancer.NewServiceName("test", "svc")
	feAddr := loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(1), 80, loadbalancer.ScopeExternal)
	beAddr := func(i int) loadbalancer.L3n4Addr {
		return loadbalancer.NewL3n4Addr(loadbalancer.TCP, intToAddr(i), 8080, loadbalancer.ScopeExternal)
	}
	sameNode := &loadbalancer.Backend{
		Address:  beAddr(2),
		State:    loadbalancer.BackendStateActive,
		NodeName: "node-a",
		Zone:     &loadbalancer.BackendZone{Zone: "zone-a", ForZones: []string{"zone-a"}},
	}
	sameNodeQuarantined := &loadbalancer.Backend{
		Address:  beAddr(2),
		State:    loadbalancer.BackendStateQuarantined,
		NodeName: "node-a",
		Zone:     &loadbalancer.BackendZone{Zone: "zone-a", ForZones: []string{"zone-a"}},
	}
	sameZone := &loadbalancer.Backend{
		Address:  beAddr(3),
		State:    loadbalancer.BackendStateActive,
		NodeName: "node-b",
		Zone:     &loadbalancer.BackendZone{Zone: "zone-a", ForZones: []string{"zone-a"}},
	}
	otherZone := &loadbalancer.Backend{
		Address:  beAddr(4),
		State:    loadbalancer.BackendStateActive,
		NodeName: "node-c",
		Zone:     &loadbalancer.BackendZone{Zone: "zone-b", ForZones: []string{"zone-b"}},
	}
	otherZoneNoHints := &loadbalancer.Backend{
		Address:  beAddr(4),
		State:    loadbalancer.BackendStateActive,
		NodeName: "node-c",
		Zone:     &loadbalancer.BackendZone{Zone: "zone-b"},
	}
	otherZoneTerminating := &loadbalancer.Backend{
		Address:  beAddr(5),
		State:    loadbalancer.BackendStateTerminating,
		NodeName: "node-c",
		Zone:     &loadbalancer.BackendZone{Zone: "zone-b"},
	}

	tests := []struct {
		name     string
		backends []*loadbalancer.Backend
		expected []*loadbalancer.Backend
	}{
		{
			name:     "same-node backend preferred",
			backends: []*loadbalancer.Backend{sameNode, sameZone, otherZone},
			expected: []*loadbalancer.Backend{sameNode},
		},
		{
			name:     "no same-node backend, fall back to same zone",
			backends: []*loadbalancer.Backend{sameZone, otherZone},
			expected: []*loadbalancer.Backend{sameZone},
		},
		{
			// The quarantined backend is in the local zone and is thus kept in
			// the selection, but it is not used for new connections.
			name:     "same-node backend not active, fall back to same zone",
			backends: []*loadbalancer.Backend{sameNodeQuarantined, sameZone, otherZone},
			expected: []*loadbalancer.Backend{sameNodeQuarantined, sameZone},
		},
		{
			name:     "terminating backends kept for draining in zone fallback",
			backends: []*loadbalancer.Backend{sameZone, otherZone, otherZoneTerminating},
			expected: []*loadbalancer.Backend{sameZone, otherZoneTerminating},
		},
		{
			name:     "no backend in the local zone, fall back to all",
			backends: []*loadbalancer.Backend{otherZone},
			expected: []*loadbalancer.Backend{otherZone},
		},
		{
			name:     "missing zone hints, fall back to all",
			backends: []*loadbalancer.Backend{sameZone, otherZoneNoHints},
			expected: []*loadbalancer.Backend{sameZone, otherZoneNoHints},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &loadbalancer.Service{
				Name:                svcName,
				Source:              source.Kubernetes,
				TrafficDistribution: loadbalancer.TrafficDistributionPreferSameNode,
			}
			fe := &loadbalancer.Frontend{
				FrontendParams: loadbalancer.FrontendParams{
					ServiceName: svcName,
					Address:     feAddr,
					Type:        loadbalancer.SVCTypeClusterIP,
					ServicePort: feAddr.Port(),
				},
				Service: svc,
			}
			backends := iter.Seq2[*loadbalancer.Backend, statedb.Revision](func(yield func(*loadbalancer.Backend, statedb.Revision) bool) {
				for i, be := range tt.backends {
					if !yield(be, statedb.Revision(i+1)) {
						return
					}
				}
			})

			selected := slices.Collect(statedb.ToSeq(p.Writer.SelectBackends(p.DB.ReadTxn(), backends, svc, fe)))
			require.ElementsMatch(t, tt.expected, selected)
		})
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package reconciler

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	statedbReconciler "github.com/cilium/statedb/reconciler"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/api/v1/models"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/endpointstate"
	"github.com/cilium/cilium/pkg/hive"
	ipamOption "github.com/cilium/cilium/pkg/ipam/option"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/promise"
	testendpointmanager "github.com/cilium/cilium/pkg/testutils/endpointmanager"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
)

func TestEndpointRulesManager(t *testing.T) {
	db := statedb.New()
	table, err := newEndpointRulesTable(db)
	require.NoError(t, err)

	manager := &endpointRulesManager{
		logger: slog.Default(),
		db:     db,
		table:  table,
	}
	ep := newTestEndpoint(t, "container-a", "192.0.2.10", "2001:db8::10")

	manager.EndpointCreated(ep)

	v4, _, found := table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(netip.MustParseAddr("192.0.2.10")))
	require.True(t, found)
	require.Equal(t, statedbReconciler.StatusKindPending, v4.Status.Kind)
	require.Equal(t, "container-a:eth0", v4.Owner)

	v6, _, found := table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(netip.MustParseAddr("2001:db8::10")))
	require.True(t, found)
	require.Equal(t, statedbReconciler.StatusKindPending, v6.Status.Kind)
	require.Equal(t, "container-a:eth0", v6.Owner)

	txn := db.WriteTxn(table)
	v4 = v4.Clone().SetStatus(statedbReconciler.StatusDone())
	_, _, err = table.Insert(txn, v4)
	require.NoError(t, err)
	txn.Commit()

	// A duplicate lifecycle event must not reset a successfully reconciled
	// object to Pending.
	manager.EndpointRestored(ep)
	v4, _, found = table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(netip.MustParseAddr("192.0.2.10")))
	require.True(t, found)
	require.Equal(t, statedbReconciler.StatusKindDone, v4.Status.Kind)

	manager.EndpointDeleted(ep, endpoint.DeleteConfig{})
	_, _, found = table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(netip.MustParseAddr("192.0.2.10")))
	require.False(t, found)
	_, _, found = table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(netip.MustParseAddr("2001:db8::10")))
	require.False(t, found)
}

func TestEndpointRulesManagerNodeLocalIPv4(t *testing.T) {
	db := statedb.New()
	table, err := newEndpointRulesTable(db)
	require.NoError(t, err)
	manager := &endpointRulesManager{
		enabled:         true,
		ipamMode:        ipamOption.IPAMENI,
		localEgressCIDR: netip.MustParsePrefix("192.168.254.0/24"),
		logger:          slog.Default(),
		db:              db,
		table:           table,
	}
	ep := newTestEndpoint(t, "container-a", "192.168.254.23", "2001:db8::23")
	manager.EndpointCreated(ep)
	manager.EndpointRestored(ep)
	require.Equal(t, 1, table.NumObjects(db.ReadTxn()))
	v6, _, found := table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(ep.IPv6Address()))
	require.True(t, found)

	txn := db.WriteTxn(table)
	_, _, err = table.Insert(txn, v6.Clone().SetStatus(statedbReconciler.StatusDone()))
	require.NoError(t, err)
	txn.Commit()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, manager.WaitForEndpointRouting(ctx, ep))

	manager.EndpointDeleted(ep, endpoint.DeleteConfig{})
	require.Zero(t, table.NumObjects(db.ReadTxn()))
}

func TestEndpointRulesManagerAlibabaCloudIPv6(t *testing.T) {
	db := statedb.New()
	table, err := newEndpointRulesTable(db)
	require.NoError(t, err)

	manager := &endpointRulesManager{
		enabled:  true,
		ipamMode: ipamOption.IPAMAlibabaCloud,
		logger:   slog.Default(),
		db:       db,
		table:    table,
	}
	ep := newTestEndpoint(t, "container-a", "192.0.2.10", "2001:db8::10")

	manager.EndpointCreated(ep)

	v4, _, found := table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(ep.IPv4Address()))
	require.True(t, found)
	_, _, found = table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(ep.IPv6Address()))
	require.False(t, found)

	txn := db.WriteTxn(table)
	v4 = v4.Clone().SetStatus(statedbReconciler.StatusDone())
	_, _, err = table.Insert(txn, v4)
	require.NoError(t, err)
	txn.Commit()

	err = manager.WaitForEndpointRouting(t.Context(), ep)
	require.ErrorContains(t, err, "AlibabaCloud IPAM does not support IPv6 endpoint routing")

	manager.EndpointDeleted(ep, endpoint.DeleteConfig{})
	_, _, found = table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(ep.IPv4Address()))
	require.False(t, found)
}

func TestEndpointRulesManagerFencesStaleEndpointDeletion(t *testing.T) {
	db := statedb.New()
	table, err := newEndpointRulesTable(db)
	require.NoError(t, err)

	manager := &endpointRulesManager{
		logger: slog.Default(),
		db:     db,
		table:  table,
	}
	address := netip.MustParseAddr("192.0.2.10")
	// A replacement endpoint with a different attachment ID reuses the IP.
	oldEndpoint := newTestEndpoint(t, "old-container", address.String(), "")
	newEndpoint := newTestEndpoint(t, "new-container", address.String(), "")

	// insert the old endpoint into the table
	manager.EndpointCreated(oldEndpoint)
	oldRules, _, found := table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(address))
	require.True(t, found)

	txn := db.WriteTxn(table)
	oldRules = oldRules.Clone().SetStatus(statedbReconciler.StatusDone())
	_, _, err = table.Insert(txn, oldRules)
	require.NoError(t, err)
	txn.Commit()

	// Publish the replacement endpoint for the same address.
	manager.EndpointCreated(newEndpoint)
	newRules, _, found := table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(address))
	require.True(t, found)
	require.NotEqual(t, oldRules.Owner, newRules.Owner)
	require.Equal(t, "new-container:eth0", newRules.Owner)
	require.Equal(t, statedbReconciler.StatusKindPending, newRules.Status.Kind)

	// a delay in dispatching the deletion event should not remove new endpoint (and its rules) from the table
	manager.EndpointDeleted(oldEndpoint, endpoint.DeleteConfig{})
	current, _, found := table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(address))
	require.True(t, found)
	require.Equal(t, newRules, current)

	// deleting the new endpoint should remove it from the table
	manager.EndpointDeleted(newEndpoint, endpoint.DeleteConfig{})
	_, _, found = table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(address))
	require.False(t, found)
}

func TestEndpointRulesManagerInitialization(t *testing.T) {
	db := statedb.New()
	table, err := newEndpointRulesTable(db)
	require.NoError(t, err)

	live := newTestEndpoint(t, "live-container", "192.0.2.10", "")
	deletedDuringInitialization := newTestEndpoint(t, "deleted-container", "192.0.2.11", "")
	replacedDuringInitialization := newTestEndpoint(t, "old-container", "192.0.2.12", "")
	replacement := newTestEndpoint(t, "new-container", "192.0.2.12", "")
	endpointManager := testendpointmanager.NewMockEndpointManager()

	resolver, restorerPromise := promise.New[endpointstate.Restorer]()
	resolver.Resolve(fakeRestorer{})
	var jobGroup job.Group
	require.NoError(t, hive.New(
		cell.Invoke(func(group job.Group) {
			jobGroup = group
		}),
	).Populate(slog.Default()))

	manager := newEndpointRulesManager(endpointRulesManagerParams{
		Logger:          slog.Default(),
		Lifecycle:       cell.NewDefaultLifecycle(nil, 0, 0),
		JobGroup:        jobGroup,
		DB:              db,
		Table:           table,
		DaemonConfig:    &option.DaemonConfig{IPAM: ipamOption.IPAMENI},
		EndpointManager: endpointManager,
		Restorer:        restorerPromise,
	})

	initialized, _ := table.Initialized(db.ReadTxn())
	require.False(t, initialized)

	manager.EndpointRestored(live)
	manager.EndpointCreated(deletedDuringInitialization)
	manager.EndpointDeleted(deletedDuringInitialization, endpoint.DeleteConfig{})
	manager.EndpointCreated(replacedDuringInitialization)
	manager.EndpointCreated(replacement)
	manager.EndpointDeleted(replacedDuringInitialization, endpoint.DeleteConfig{})
	require.Zero(t, table.NumObjects(db.ReadTxn()))

	health, _ := cell.NewSimpleHealth()
	require.NoError(t, manager.initialize(t.Context(), health))

	initialized, _ = table.Initialized(db.ReadTxn())
	require.True(t, initialized)
	require.Equal(t, 2, table.NumObjects(db.ReadTxn()))

	_, _, found := table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(live.IPv4Address()))
	require.True(t, found)
	_, _, found = table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(deletedDuringInitialization.IPv4Address()))
	require.False(t, found)
	rules, _, found := table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(replacement.IPv4Address()))
	require.True(t, found)
	require.Equal(t, endpointRulesOwner(replacement), rules.Owner)
	require.NotEqual(t, endpointRulesOwner(replacedDuringInitialization), rules.Owner)

	// After initialization, lifecycle events update the table directly.
	manager.EndpointDeleted(live, endpoint.DeleteConfig{})
	_, _, found = table.Get(db.ReadTxn(), endpointRulesAddressIndex.Query(live.IPv4Address()))
	require.False(t, found)
}

func newTestEndpoint(t *testing.T, containerID, ipv4, ipv6 string) *endpoint.Endpoint {
	t.Helper()

	logger := slog.Default()
	ep, err := endpoint.NewEndpointFromChangeModel(
		endpoint.EndpointParams{
			Logger:     logger,
			PolicyRepo: policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop()),
		},
		nil,
		nil,
		&models.EndpointChangeRequest{
			ContainerID:            containerID,
			ContainerInterfaceName: "eth0",
		},
		nil,
	)
	require.NoError(t, err)
	if ipv4 != "" {
		ep.IPv4 = netip.MustParseAddr(ipv4)
	}
	if ipv6 != "" {
		ep.IPv6 = netip.MustParseAddr(ipv6)
	}
	return ep
}

type fakeRestorer struct{}

func (fakeRestorer) WaitForEndpointRestoreWithoutRegeneration(context.Context) error {
	return nil
}

func (fakeRestorer) WaitForEndpointRestore(context.Context) error {
	return nil
}

func (fakeRestorer) WaitForInitialPolicy(context.Context) error {
	return nil
}

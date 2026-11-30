// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package policycell

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/ipcache"
	ipcachetypes "github.com/cilium/cilium/pkg/ipcache/types"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy"
	policyapi "github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/compute"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
	policyutils "github.com/cilium/cilium/pkg/policy/utils"
	testcompute "github.com/cilium/cilium/pkg/testutils/compute"
	testidentity "github.com/cilium/cilium/pkg/testutils/identity"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
)

type fakeEPM struct {
	regen    *set.Set[identity.NumericIdentity]
	fromRev  uint64
	toRev    uint64
	regenAll bool
}

func (m *fakeEPM) UpdatePolicy(idsToRegen *set.Set[identity.NumericIdentity], fromRev, toRev uint64) {
	m.regen = idsToRegen
	m.fromRev = fromRev
	m.toRev = toRev

}

func (m *fakeEPM) RegenerateAllForPolicy() *sync.WaitGroup {
	m.regenAll = true
	return &sync.WaitGroup{}
}

type fakeipcache struct {
	waited  bool
	added   set.Set[string]
	removed set.Set[string]
}

func (ipc *fakeipcache) UpsertMetadataBatch(updates ...ipcache.MU) (revision uint64) {
	ipc.added = set.Set[string]{}
	for _, update := range updates {
		ipc.added.Insert(update.Prefix.String())
	}
	return 2
}
func (ipc *fakeipcache) RemoveMetadataBatch(updates ...ipcache.MU) (revision uint64) {
	ipc.removed = set.Set[string]{}
	for _, update := range updates {
		ipc.removed.Insert(update.Prefix.String())
	}
	return 2
}
func (ipc *fakeipcache) WaitForRevision(ctx context.Context, rev uint64) error {
	ipc.waited = true
	return nil
}

func TestAddReplaceRemoveRule(t *testing.T) {
	resource := ipcachetypes.ResourceID("resourceid")
	epm := &fakeEPM{}
	ipc := &fakeipcache{}

	ids := identity.IdentityMap{
		100: labels.LabelArray{
			{
				Source: labels.LabelSourceK8s,
				Key:    "id",
				Value:  "100",
			},
		}.Labels(),
		101: labels.LabelArray{
			{
				Source: labels.LabelSourceK8s,
				Key:    "id",
				Value:  "101",
			},
		}.Labels(),
		102: labels.LabelArray{
			{
				Source: labels.LabelSourceK8s,
				Key:    "id",
				Value:  "102",
			},
		}.Labels(),
	}

	logger := hivetest.Logger(t)
	idmgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, ids, nil, nil, idmgr, testpolicy.NewPolicyMetricsNoop())
	polComputer := testcompute.InstantiateCellForTesting(t, logger, "policy-cell", "TestAddReplaceRemoveRule", repo, idmgr)

	pi := &Importer{
		log:      logger,
		repo:     repo,
		computer: polComputer,
		epm:      epm,
		ipc:      ipc,

		q: make(chan *policytypes.PolicyUpdate, 10),

		prefixesByResource: map[ipcachetypes.ResourceID][]netip.Prefix{},
	}
	wg := &sync.WaitGroup{}
	pi.repo.GetSubjectSelectorCache().UpdateIdentities(ids, nil, wg)
	wg.Wait()
	pi.repo.GetSelectorCache().SetLocalIdentityNotifier(testidentity.NewDummyIdentityNotifier())

	writeRules := func(rules ...*policyapi.Rule) uint64 {
		t.Helper()

		for _, r := range rules {
			require.NoError(t, r.ValidateAndSanitize())
		}

		dc := make(chan uint64, 1)
		pi.processUpdates(context.Background(), []*policytypes.PolicyUpdate{
			{
				Rules:    policyutils.RulesToPolicyEntries(rules),
				Resource: resource,
				DoneChan: dc,
			},
		})
		return <-dc
	}

	rev := writeRules(policyapi.NewRule().
		WithEndpointSelector(policyapi.NewESFromK8sLabelSelector("",
			&slim_metav1.LabelSelector{
				MatchLabels: map[string]string{
					"id": "100",
				},
			}),
		).
		WithEgressRules([]policyapi.EgressRule{{
			EgressCommonRule: policyapi.EgressCommonRule{
				ToCIDR: policyapi.CIDRSlice{"1.0.1.0/24"},
			}}}))

	// Check that prefix was allocated
	require.True(t, ipc.waited)
	require.ElementsMatch(t, ipc.added.AsSlice(), []string{"1.0.1.0/24"})
	require.Empty(t, ipc.removed.AsSlice())

	// Check that the right endpoints were updated
	require.Equal(t, rev, epm.toRev)
	require.ElementsMatch(t, epm.regen.AsSlice(), []identity.NumericIdentity{100})

	// Update to new rule that selects id 101 and has three prefixes
	// we should see 2 new prefixes, and 2 regenerated endpoints
	rule := policyapi.NewRule().
		WithEndpointSelector(policyapi.NewESFromK8sLabelSelector("",
			&slim_metav1.LabelSelector{
				MatchLabels: map[string]string{
					"id": "101",
				},
			}),
		).
		WithEgressRules([]policyapi.EgressRule{{
			EgressCommonRule: policyapi.EgressCommonRule{
				ToCIDR: policyapi.CIDRSlice{"1.0.1.0/24", "1.0.2.0/24", "1.0.3.0/24"},
			}}})
	rev = writeRules(rule)

	require.True(t, ipc.waited)
	// We only allocate 2 new CIDRs
	require.ElementsMatch(t, ipc.added.AsSlice(), []string{"1.0.2.0/24", "1.0.3.0/24"})
	require.Empty(t, ipc.removed.AsSlice())

	require.ElementsMatch(t, pi.prefixesByResource[resource], []netip.Prefix{
		netip.MustParsePrefix("1.0.1.0/24"),
		netip.MustParsePrefix("1.0.2.0/24"),
		netip.MustParsePrefix("1.0.3.0/24"),
	})

	// Check that the right endpoints were updated
	require.Equal(t, rev, epm.toRev)
	require.ElementsMatch(t, epm.regen.AsSlice(), []identity.NumericIdentity{100, 101})

	// Reapplying three unchanged CIDRs must not allocate any additional references.
	ipc.added.Clear()
	ipc.removed.Clear()
	writeRules(rule)
	require.Empty(t, ipc.added.AsSlice())
	require.Empty(t, ipc.removed.AsSlice())

	// Swap endpoints and prefixes
	rev = writeRules(policyapi.NewRule().
		WithEndpointSelector(policyapi.NewESFromK8sLabelSelector("",
			&slim_metav1.LabelSelector{
				MatchLabels: map[string]string{
					"id": "102",
				},
			}),
		).
		WithEgressRules([]policyapi.EgressRule{{
			EgressCommonRule: policyapi.EgressCommonRule{
				ToCIDR: policyapi.CIDRSlice{"2.0.0.0/24"},
			}}}))

	require.True(t, ipc.waited)
	// We only allocate 1 new cidr
	require.ElementsMatch(t, ipc.removed.AsSlice(), []string{"1.0.1.0/24", "1.0.2.0/24", "1.0.3.0/24"})
	require.ElementsMatch(t, ipc.added.AsSlice(), []string{"2.0.0.0/24"})

	// Check that the right endpoints were updated
	require.Equal(t, rev, epm.toRev)
	require.ElementsMatch(t, epm.regen.AsSlice(), []identity.NumericIdentity{101, 102})

	// Remove all CIDRs
	rev = writeRules(policyapi.NewRule().
		WithEndpointSelector(policyapi.NewESFromK8sLabelSelector("",
			&slim_metav1.LabelSelector{
				MatchLabels: map[string]string{
					"id": "102",
				},
			}),
		).
		WithEgressRules([]policyapi.EgressRule{{
			EgressCommonRule: policyapi.EgressCommonRule{
				ToEntities: policyapi.EntitySlice{policyapi.EntityHost},
			}}}))

	require.True(t, ipc.waited)

	// We only remove 1 cidr
	require.ElementsMatch(t, ipc.removed.AsSlice(), []string{"2.0.0.0/24"})
	// When no new CIDRs are added the ipc.added value is not updated
	// require.ElementsMatch(t, ipc.added.AsSlice(), []string{})

	// Check that the right endpoints were updated
	require.Equal(t, rev, epm.toRev)
	require.ElementsMatch(t, epm.regen.AsSlice(), []identity.NumericIdentity{102})

	require.ElementsMatch(t, pi.prefixesByResource[resource], []netip.Prefix{})

	rev = writeRules()

	// We removed the rule, so the prefix should no longer be counted
	_, found := pi.prefixesByResource[resource]
	require.False(t, found)
	require.Equal(t, rev, epm.toRev)

}

// fakeComputer records the revisions the importer hands to the computer.
type fakeComputer struct {
	compute.PolicyRecomputer
	fromRev, toRev  uint64
	recomputeAllRev uint64
}

func (c *fakeComputer) UpdatePolicy(_ set.Set[identity.NumericIdentity], fromRev, toRev uint64) {
	c.fromRev, c.toRev = fromRev, toRev
}

func (c *fakeComputer) RecomputeIdentityPolicyForAllIdentities(toRev uint64) (*statedb.WatchSet, error) {
	c.recomputeAllRev = toRev
	return statedb.NewWatchSet(), nil
}

// fakeRepo advances the revision on each ReplaceByResource, by the next value
// of bumps, or by one once bumps is exhausted. A value above one models another
// code path calling BumpRevision during the import.
type fakeRepo struct {
	policy.PolicyRepository
	rev   uint64
	bumps []uint64
}

func (r *fakeRepo) GetRevision() uint64 { return r.rev }

func (r *fakeRepo) ReplaceByResource(policytypes.PolicyEntries, ipcachetypes.ResourceID) (*set.Set[identity.NumericIdentity], uint64, int) {
	bump := uint64(1)
	if len(r.bumps) > 0 {
		bump, r.bumps = r.bumps[0], r.bumps[1:]
	}
	r.rev += bump
	return &set.Set[identity.NumericIdentity]{}, r.rev, 0
}

// TestImporterInterleavedBump checks that the importer advances the identities
// it didn't affect, and when another path bumped the revision during the
// import, recomputes and regenerates everything instead.
func TestImporterInterleavedBump(t *testing.T) {
	const startRev = 10
	for _, tc := range []struct {
		name        string
		bumps       []uint64
		interleaved bool
	}{
		{"no outside bump", []uint64{1}, false},
		{"batched import, no outside bump", []uint64{1, 1, 1}, false},
		{"outside bump before the first update", []uint64{2}, true},
		{"batched import, outside bump", []uint64{1, 2, 1}, true},
		{"batched import, outside bump before the last update", []uint64{1, 1, 2}, true},
		{"batched import, several outside bumps", []uint64{2, 1, 3, 1}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endRev := uint64(startRev)
			for _, b := range tc.bumps {
				endRev += b
			}
			repo := &fakeRepo{rev: startRev, bumps: tc.bumps}
			comp := &fakeComputer{}
			epm := &fakeEPM{}
			pi := &Importer{
				log:                hivetest.Logger(t),
				repo:               repo,
				computer:           comp,
				epm:                epm,
				ipc:                &fakeipcache{},
				q:                  make(chan *policytypes.PolicyUpdate, 10),
				prefixesByResource: map[ipcachetypes.ResourceID][]netip.Prefix{},
			}

			updates := make([]*policytypes.PolicyUpdate, len(tc.bumps))
			for i := range updates {
				updates[i] = &policytypes.PolicyUpdate{Resource: ipcachetypes.ResourceID(fmt.Sprintf("res-%d", i))}
			}
			pi.processUpdates(context.Background(), updates)

			if tc.interleaved {
				require.Equal(t, endRev, comp.recomputeAllRev)
				require.True(t, epm.regenAll)
				require.Zero(t, comp.toRev, "advanced despite the outside bump")
				require.Zero(t, epm.toRev)
			} else {
				require.Zero(t, comp.recomputeAllRev)
				require.False(t, epm.regenAll)
				require.Equal(t, uint64(startRev), comp.fromRev)
				require.Equal(t, endRev, comp.toRev)
				require.Equal(t, endRev, epm.toRev)
			}
		})
	}
}

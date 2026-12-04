// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package compute

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/testutils"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	"github.com/cilium/cilium/pkg/u8proto"
)

func TestRecomputeIdentityPolicy(t *testing.T) {
	testutils.GoleakVerifyNone(t, testutils.GoleakIgnoreCurrent())

	t.Run("creates entry and fires waiting watch", func(t *testing.T) {
		_, _, computer, idmgr := fixture(t)

		targetID := identity.NumericIdentity(7)
		id := identity.NewIdentity(targetID, labels.Labels{})

		_, _, watch, found := computer.GetIdentityPolicyByIdentity(id)
		require.False(t, found)
		require.NotNil(t, watch)

		idmgr.Add(id)
		done, err := computer.RecomputeIdentityPolicy(id, 1)
		require.NoError(t, err)
		<-done

		select {
		case <-watch:
		case <-time.After(time.Second):
			t.Fatal("watch channel not closed after key creation")
		}

		obj, _, _, found := computer.GetIdentityPolicyByIdentity(id)
		require.True(t, found)
		assert.Equal(t, targetID, obj.Identity)
	})

	t.Run("registration computes full policy after unregistered request", func(t *testing.T) {
		prev := policy.GetPolicyEnabled()
		policy.SetPolicyEnabled(option.DefaultEnforcement)
		t.Cleanup(func() { policy.SetPolicyEnabled(prev) })

		_, _, computer, idmgr, repo := fixtureWithRepo(t, nil)
		_, rev := repo.MustAddList(api.Rules{{
			EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("k8s:app=target")),
			Ingress: []api.IngressRule{{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{api.WildcardEndpointSelector},
				},
			}},
		}})

		id := identity.NewIdentity(identity.NumericIdentity(9), labels.NewLabelsFromModel([]string{"k8s:app=target"}))

		_, err := computer.RecomputeIdentityPolicy(id, rev)
		require.ErrorIs(t, err, ErrIdentityNotRegistered)

		idmgr.Add(id)
		obj := waitForEntry(t, computer, id, true)
		require.Equal(t, rev, obj.Revision)

		logger := hivetest.Logger(t)
		ep := obj.NewPolicy.DistillPolicy(logger, fakeOwner{}, nil)
		t.Cleanup(func() { ep.Detach(logger) })
		require.True(t, ep.SelectorPolicy.IngressPolicyEnabled)
	})

	t.Run("update fires watch", func(t *testing.T) {
		db, table, computer, idmgr := fixture(t)

		targetID := identity.NumericIdentity(10)
		id := identity.NewIdentity(targetID, labels.Labels{})
		idmgr.Add(id)

		done, err := computer.RecomputeIdentityPolicy(id, 1)
		require.NoError(t, err)
		<-done

		obj, _, watch, found := computer.GetIdentityPolicyByNumericIdentity(targetID)
		require.True(t, found)
		require.NotNil(t, watch)

		select {
		case <-watch:
			t.Fatal("watch channel closed before any update")
		default:
		}

		wtxn := db.WriteTxn(table)
		_, _, err = table.Insert(wtxn, Result{Identity: targetID, Revision: obj.Revision + 1})
		require.NoError(t, err)
		wtxn.Commit()

		select {
		case <-watch:
		case <-time.After(time.Second):
			t.Fatal("watch channel not closed after revision update")
		}

		newObj, _, _, found := computer.GetIdentityPolicyByNumericIdentity(targetID)
		require.True(t, found)
		assert.Equal(t, obj.Revision+1, newObj.Revision)
	})

	t.Run("watch loop converges to target revision", func(t *testing.T) {
		db, table, computer, idmgr := fixture(t)

		targetID := identity.NumericIdentity(20)
		id := identity.NewIdentity(targetID, labels.Labels{})
		idmgr.Add(id)

		done, err := computer.RecomputeIdentityPolicy(id, 1)
		require.NoError(t, err)
		<-done

		const wantedRevision = uint64(3)

		// Write unrelated entries.
		go func() {
			for i := identity.NumericIdentity(100); i < 110; i++ {
				wtxn := db.WriteTxn(table)
				table.Insert(wtxn, Result{Identity: i, Revision: 1})
				wtxn.Commit()
			}
			for _, rev := range []uint64{2, 3} {
				wtxn := db.WriteTxn(table)
				_, _, err := table.Insert(wtxn, Result{Identity: targetID, Revision: rev})
				require.NoError(t, err)
				wtxn.Commit()
			}
		}()

		// Loop until the watch returns the target we want.
		deadline := time.After(2 * time.Second)
		for {
			obj, _, watch, found := computer.GetIdentityPolicyByNumericIdentity(targetID)
			if found && obj.Revision >= wantedRevision {
				assert.Equal(t, targetID, obj.Identity)
				return
			}
			if found {
				require.Equal(t, targetID, obj.Identity)
			}
			select {
			case <-watch:
			case <-deadline:
				t.Fatal("did not converge to wantedRevision in time")
			}
		}
	})

	t.Run("recomputation supersedes the replaced policy", func(t *testing.T) {
		_, _, computer, idmgr := fixture(t)

		id := computeFor(t, computer, idmgr, identity.NumericIdentity(30))
		old, _, _, found := computer.GetIdentityPolicyByIdentity(id)
		require.True(t, found)

		done, err := computer.RecomputeIdentityPolicy(id, old.Revision+1)
		require.NoError(t, err)
		<-done
		computeFor(t, computer, idmgr, identity.NumericIdentity(31))

		require.False(t, old.NewPolicy.AddHold(), "replaced policy was not superseded")
	})

	// A superseded policy must not keep any live references once another
	// policy has replaced it.
	t.Run("superseded policy is not leaked", func(t *testing.T) {
		_, _, computer, idmgr := fixture(t)
		id := computeFor(t, computer, idmgr, identity.NumericIdentity(32))

		collected := make(chan struct{})
		var rev uint64
		func() {
			obj, _, _, found := computer.GetIdentityPolicyByIdentity(id)
			require.True(t, found)
			require.NotNil(t, obj.NewPolicy)
			runtime.SetFinalizer(obj.NewPolicy, func(any) { close(collected) })
			rev = obj.Revision
		}()

		done, err := computer.RecomputeIdentityPolicy(id, rev+1)
		require.NoError(t, err)
		<-done
		// The batch holds the old policy until it has superseded it, so wait for
		// the next batch.
		computeFor(t, computer, idmgr, identity.NumericIdentity(33))

		// A single GC can run while a transient reference is still live.
		// Force another collection if the finalizer has not run yet.
		require.Eventually(t, func() bool {
			runtime.GC()
			select {
			case <-collected:
				return true
			default:
				return false
			}
		}, 5*time.Second, 10*time.Millisecond, "superseded policy was not finalized after its replacement committed")
	})

	// A failed computation is requeued with enqueueLocked, so it merges with a
	// request for the same identity that came in while its batch was computed.
	t.Run("failed computation merges its retry with a pending request", func(t *testing.T) {
		db := statedb.New()
		tbl, _, err := NewPolicyComputationTable(db)
		require.NoError(t, err)
		r := &IdentityPolicyComputer{db: db, tbl: tbl, logger: hivetest.Logger(t), localIdentities: map[identity.NumericIdentity]uint64{}}

		id := identity.NewIdentity(11, labels.Labels{})
		markLocal(r, id)
		r.reqsMu.Lock()
		r.enqueueLocked(id, 5)
		r.reqsMu.Unlock()

		failed := newResult(r, id, Result{Err: errors.New("failed")})
		failed.toRev = 7
		wtxn := db.WriteTxn(tbl)
		_, _, _, retry := r.commitResults(wtxn, []computeResult{failed})
		wtxn.Commit()

		require.True(t, retry)
		require.Len(t, r.reqs, 1)
		require.Equal(t, id.ID, r.reqs[0].identity.ID)
		require.Equal(t, uint64(7), r.reqs[0].toRev)
	})
}

func TestIdentityManagerObserver(t *testing.T) {
	testutils.GoleakVerifyNone(t, testutils.GoleakIgnoreCurrent())

	t.Run("add triggers implicit recompute", func(t *testing.T) {
		_, _, computer, idmgr := fixture(t)
		repo := computer.(*IdentityPolicyComputer).repo
		rev := repo.BumpRevision()

		targetID := identity.NumericIdentity(7)
		id := identity.NewIdentity(targetID, labels.Labels{})

		idmgr.Add(id)

		// The computation reads the live revision, whatever was requested.
		obj := waitForEntry(t, computer, id, true)
		assert.Equal(t, targetID, obj.Identity)
		assert.Equal(t, rev, obj.Revision)
		assert.Equal(t, rev, obj.CurrentAtRevision)
	})

	t.Run("remove deletes entry", func(t *testing.T) {
		_, _, computer, idmgr := fixture(t)

		targetID := identity.NumericIdentity(8)
		id := identity.NewIdentity(targetID, labels.Labels{})

		idmgr.Add(id)
		waitForEntry(t, computer, id, true)

		idmgr.Remove(id)
		waitForEntry(t, computer, id, false)

		// UpdatePolicy and RecomputeIdentityPolicyForAllIdentities look
		// identities up before they lock reqsMu, so a request can come after
		// the removal. It must not be queued.
		done := computer.(*IdentityPolicyComputer).recompute(id, 0)
		select {
		case <-done:
		default:
			t.Fatal("request for a removed identity was queued")
		}
		_, _, _, found := computer.GetIdentityPolicyByIdentity(id)
		require.False(t, found)
	})

	t.Run("remove during computation drops result", func(t *testing.T) {
		_, _, computer, idmgr := fixture(t)
		r := computer.(*IdentityPolicyComputer)

		removed := computeFor(t, computer, idmgr, 9)
		readded := computeFor(t, computer, idmgr, 10)
		kept := computeFor(t, computer, idmgr, 11)
		sp := waitForEntry(t, computer, removed, true).NewPolicy
		// Computations queued now, and still running when the identities are
		// removed, or removed and added again.
		results := []computeResult{
			newResult(r, removed, Result{NewPolicy: sp}),
			newResult(r, removed, Result{Err: errors.New("failed")}),
			newResult(r, readded, Result{}),
			newResult(r, kept, Result{}),
		}
		idmgr.Remove(removed)
		waitForEntry(t, computer, removed, false)
		idmgr.Remove(readded)
		idmgr.Add(readded)

		wtxn := r.db.WriteTxn(r.tbl)
		committed, _, dropped, retry := r.commitResults(wtxn, results)
		wtxn.Commit()

		require.Len(t, committed, 1)
		require.Equal(t, kept.ID, committed[0].res.Identity)
		require.Equal(t, []policy.SelectorPolicy{sp}, dropped)
		require.False(t, retry, "failed computation of a removed identity was requeued")
		_, _, _, found := computer.GetIdentityPolicyByNumericIdentity(removed.ID)
		require.False(t, found, "removed identity has a committed policy")
	})

}

// markLocal makes id local to r without computing its policy.
func markLocal(r *IdentityPolicyComputer, id *identity.Identity) {
	r.reqsMu.Lock()
	r.addLocalLocked(id)
	r.reqsMu.Unlock()
}

// newResult returns the result of computing res for id, as if the request for
// it was queued now.
func newResult(r *IdentityPolicyComputer, id *identity.Identity, res Result) computeResult {
	r.reqsMu.Lock()
	generation := r.localIdentities[id.ID]
	r.reqsMu.Unlock()
	res.Identity = id.ID
	return computeResult{
		pending: pending{computeRequest: computeRequest{identity: id, generation: generation}},
		res:     res,
	}
}

func waitForEntry(t *testing.T, computer PolicyRecomputer, id *identity.Identity, want bool) Result {
	t.Helper()
	timeout := time.After(time.Second)
	for {
		obj, _, watch, found := computer.GetIdentityPolicyByIdentity(id)
		if found == want {
			return obj
		}
		select {
		case <-watch:
		case <-timeout:
			t.Fatalf("timed out waiting for entry found=%v for identity %d", want, id.ID)
		}
	}
}

// computeFor adds an identity and waits for its initial policy to be committed.
func computeFor(t *testing.T, computer PolicyRecomputer, idmgr identitymanager.IDManager, nid identity.NumericIdentity) *identity.Identity {
	t.Helper()
	id := identity.NewIdentity(nid, labels.Labels{})
	idmgr.Add(id)
	done, err := computer.RecomputeIdentityPolicy(id, 1)
	require.NoError(t, err)
	<-done
	return id
}

func TestGetPolicySnapshot(t *testing.T) {
	testutils.GoleakVerifyNone(t, testutils.GoleakIgnoreCurrent())

	_, _, computer, idmgr := fixture(t)
	id := computeFor(t, computer, idmgr, identity.NumericIdentity(42))

	require.Contains(t, computer.GetPolicySnapshot(), id.ID)
}

func TestBulkRecompute(t *testing.T) {
	testutils.GoleakVerifyNone(t, testutils.GoleakIgnoreCurrent())

	_, _, computer, idmgr := fixture(t)
	id := computeFor(t, computer, idmgr, identity.NumericIdentity(42))

	computer.UpdatePolicy(set.NewSet(id.ID), 0, 2)
	ws, err := computer.RecomputeIdentityPolicyForAllIdentities(3)
	require.NoError(t, err)
	require.NotNil(t, ws)
}

// An identity that a policy update does not select keeps its committed policy,
// but must still have its revision advanced to the update's revision. Otherwise
// an endpoint exposed after the importer snapshotted the endpoint list has no
// way to tell that its policy is already current, and realizes a pre-import
// revision until the next unrelated update or periodic regeneration.
func TestUpdatePolicyAdvancesUnaffectedIdentities(t *testing.T) {
	testutils.GoleakVerifyNone(t, testutils.GoleakIgnoreCurrent())

	_, _, computer, idmgr := fixture(t)

	affected := computeFor(t, computer, idmgr, identity.NumericIdentity(51))
	unaffected := computeFor(t, computer, idmgr, identity.NumericIdentity(52))

	// The importer passes the repository revision the update started from,
	// which is the revision the committed policies are current at.
	before, _, _, found := computer.GetIdentityPolicyByIdentity(unaffected)
	require.True(t, found)
	fromRev := before.CurrentAtRevision
	toRev := fromRev + 1

	computer.UpdatePolicy(set.NewSet(affected.ID), fromRev, toRev)

	// The unaffected identity is not recomputed, so only the advance can mark
	// it current at toRev.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		obj, _, _, found := computer.GetIdentityPolicyByIdentity(unaffected)
		assert.True(c, found)
		assert.GreaterOrEqual(c, obj.CurrentAtRevision, toRev)
	}, time.Second, time.Millisecond, "unaffected identity never became current at revision %d", toRev)

	// It must be marked current without being recomputed: the committed policy
	// is still the very same object.
	obj, _, _, found := computer.GetIdentityPolicyByIdentity(unaffected)
	require.True(t, found)
	require.NotNil(t, obj.NewPolicy)
	require.Same(t, before.NewPolicy, obj.NewPolicy,
		"unaffected identity was recomputed, not just advanced")
	// An advance must leave the revision it was computed at alone.
	require.Equal(t, before.Revision, obj.Revision)
}

// Carrying a policy forward must never satisfy a request to recompute it.
//
// Revision (computed-at) is what processRequests uses to decide whether a
// requested computation has already run. CurrentAtRevision is only a statement
// about the committed policy still being valid, so deciding on it instead would
// close a request that no computation ever served, leaving the policy stale with
// nothing left to re-trigger it.
func TestAdvanceDoesNotSatisfyRecompute(t *testing.T) {
	testutils.GoleakVerifyNone(t, testutils.GoleakIgnoreCurrent())

	_, _, computer, idmgr := fixture(t)

	carried := computeFor(t, computer, idmgr, identity.NumericIdentity(71))
	other := computeFor(t, computer, idmgr, identity.NumericIdentity(72))

	before, _, _, found := computer.GetIdentityPolicyByIdentity(carried)
	require.True(t, found)
	base := before.CurrentAtRevision

	// Carry `carried` forward without recomputing it.
	toRev := base + 1
	computer.UpdatePolicy(set.NewSet(other.ID), base, toRev)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		obj, _, _, found := computer.GetIdentityPolicyByIdentity(carried)
		assert.True(c, found)
		assert.Equal(c, toRev, obj.CurrentAtRevision)
	}, time.Second, time.Millisecond)

	// Now ask for a recomputation at the revision it was carried forward to. A
	// computation must actually run, even though CurrentAtRevision already
	// reports that revision.
	done, err := computer.RecomputeIdentityPolicy(carried, toRev)
	require.NoError(t, err)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("recomputation request never completed")
	}

	// Only a computation that ran replaces the committed policy, so a new
	// NewPolicy tells us "this was recomputed and not carried over".
	obj, _, _, found := computer.GetIdentityPolicyByIdentity(carried)
	require.True(t, found)
	require.NotSame(t, before.NewPolicy, obj.NewPolicy,
		"requested recomputation was skipped because the policy had been carried forward")
	require.GreaterOrEqual(t, obj.Revision, before.Revision)
}

// A late-delivered update for an older revision range must not drag an
// identity's revision backwards.
func TestUpdatePolicyAdvanceDoesNotRegress(t *testing.T) {
	testutils.GoleakVerifyNone(t, testutils.GoleakIgnoreCurrent())

	_, _, computer, idmgr := fixture(t)

	other := computeFor(t, computer, idmgr, identity.NumericIdentity(61))
	ahead := computeFor(t, computer, idmgr, identity.NumericIdentity(62))

	before, _, _, found := computer.GetIdentityPolicyByIdentity(ahead)
	require.True(t, found)
	base := before.CurrentAtRevision

	// Carry `ahead` forward twice, then replay the first update.
	computer.UpdatePolicy(set.NewSet(other.ID), base, base+1)
	computer.UpdatePolicy(set.NewSet(other.ID), base+1, base+2)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		obj, _, _, found := computer.GetIdentityPolicyByIdentity(ahead)
		assert.True(c, found)
		assert.Equal(c, base+2, obj.CurrentAtRevision)
	}, time.Second, time.Millisecond)

	computer.UpdatePolicy(set.NewSet(other.ID), base, base+1)

	require.Never(t, func() bool {
		obj, _, _, found := computer.GetIdentityPolicyByIdentity(ahead)
		return found && obj.CurrentAtRevision < base+2
	}, 100*time.Millisecond, 10*time.Millisecond, "revision regressed below %d", base+2)
}

// An advance only carries a policy that is current at or past its from
// revision and below its to revision, and only if it doesn't affect the
// policy's identity. Advances apply in order, so one continues from where an
// earlier one left the policy.
func TestRevisionAfterAdvances(t *testing.T) {
	const id = identity.NumericIdentity(1)
	adv := func(from, to uint64, selected ...identity.NumericIdentity) advanceRequest {
		return advanceRequest{idsToRegen: set.NewSet(selected...), fromRev: from, toRev: to}
	}
	for _, tc := range []struct {
		name     string
		advances []advanceRequest
		current  uint64
		want     uint64
	}{
		{"carried", []advanceRequest{adv(10, 11)}, 10, 11},
		{"carried from past the from revision", []advanceRequest{adv(10, 12)}, 11, 12},
		{"below the from revision", []advanceRequest{adv(10, 11)}, 9, 9},
		{"at the to revision", []advanceRequest{adv(10, 11)}, 11, 11},
		{"past the to revision", []advanceRequest{adv(10, 11)}, 12, 12},
		{"selected", []advanceRequest{adv(10, 11, id)}, 10, 10},
		{"another identity selected", []advanceRequest{adv(10, 11, id+1)}, 10, 11},
		{"contiguous advances", []advanceRequest{adv(10, 11), adv(11, 12)}, 10, 12},
		{"gap between advances", []advanceRequest{adv(10, 11), adv(12, 13)}, 10, 11},
		{"advances out of order", []advanceRequest{adv(11, 12), adv(10, 11)}, 10, 11},
		{"selected by the first advance", []advanceRequest{adv(10, 11, id), adv(11, 12)}, 10, 10},
		{"selected by the second advance", []advanceRequest{adv(10, 11), adv(11, 12, id)}, 10, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, revisionAfterAdvances(tc.advances, id, tc.current))
		})
	}
}

func fixture(t *testing.T) (*statedb.DB, statedb.RWTable[Result], PolicyRecomputer, identitymanager.IDManager) {
	t.Helper()

	db, table, computer, idmgr, _ := fixtureWithRepo(t, nil)
	return db, table, computer, idmgr
}

func fixtureWithRepo(t *testing.T, wrap func(policy.PolicyRepository) policy.PolicyRepository) (*statedb.DB, statedb.RWTable[Result], PolicyRecomputer, identitymanager.IDManager, *policy.Repository) {
	t.Helper()

	logger := hivetest.Logger(t)
	idmgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, idmgr, testpolicy.NewPolicyMetricsNoop())
	var computerRepo policy.PolicyRepository = repo
	if wrap != nil {
		computerRepo = wrap(repo)
	}

	var (
		db       *statedb.DB
		table    statedb.RWTable[Result]
		computer PolicyRecomputer
	)

	h := hive.New(
		cell.Module("test", "test",
			cell.Invoke(
				func(t statedb.RWTable[Result], db_ *statedb.DB, c_ PolicyRecomputer) error {
					table = t
					db = db_
					computer = c_
					return nil
				},
			),

			cell.ProvidePrivate(func() policy.PolicyRepository { return computerRepo }),
			cell.ProvidePrivate(func() identitymanager.IDManager { return idmgr }),

			cell.Provide(
				func(params Params) PolicyRecomputer {
					return NewIdentityPolicyComputer(params)
				},
			),
			cell.ProvidePrivate(NewPolicyComputationTable),
		),
	)

	if err := h.Start(logger, context.Background()); err != nil {
		t.Fatalf("failed to start hive: %v", err)
	}
	t.Cleanup(func() {
		if err := h.Stop(logger, context.Background()); err != nil {
			t.Fatalf("failed to stop hive: %v", err)
		}
	})

	assert.NotNil(t, db)
	assert.NotNil(t, table)
	assert.NotNil(t, computer)

	return db, table, computer, idmgr, repo
}

type fakeOwner struct{}

func (fakeOwner) GetID() uint64                                      { return 1 }
func (fakeOwner) GetIngressNamedPort(string, u8proto.U8proto) uint16 { return 0 }
func (fakeOwner) PolicyDebug(string, ...any)                         {}
func (fakeOwner) IsHost() bool                                       { return false }
func (fakeOwner) PreviousMapStateSizes() policy.MapStateSizes        { return policy.MapStateSizes{} }
func (fakeOwner) RegenerateIfAlive(*regeneration.ExternalRegenerationMetadata) <-chan bool {
	ch := make(chan bool)
	close(ch)
	return ch
}

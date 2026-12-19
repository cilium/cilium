// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/completion"
	linuxConfig "github.com/cilium/cilium/pkg/datapath/linux/config"
	"github.com/cilium/cilium/pkg/datapath/loader/metrics"
	fakeendpoint "github.com/cilium/cilium/pkg/endpoint/fake"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	endpointtypes "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/maps/lxcmap"
	"github.com/cilium/cilium/pkg/maps/policymap"
	fakepolicymap "github.com/cilium/cilium/pkg/maps/policymap/fake"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/compute"
	"github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/u8proto"
)

// newRegenTestEndpoint returns an endpoint that regenerateBPF can run on up to
// the point where it needs a policy map.
func newRegenTestEndpoint(t *testing.T, repo *policy.Repository, endpointPolicy *policy.EndpointPolicy) *Endpoint {
	ep := &Endpoint{
		aliveCtx:                   t.Context(),
		orchestrator:               &fakeendpoint.FakeOrchestrator{},
		compilationLock:            &lock.RWMutex{},
		policyRepo:                 repo,
		dnsRulesAPI:                noopDNSRulesAPI{},
		desiredPolicy:              endpointPolicy,
		realizedPolicy:             endpointPolicy,
		initialEnvoyPolicyComputed: make(chan struct{}),
		ctCleaned:                  true,
	}
	ep.logger.Store(hivetest.Logger(t))
	return ep
}

// recordingGCRunner records the filter passed to Run.
type recordingGCRunner struct {
	ctmap.GCRunner
	filter ctmap.GCFilter
}

func (r *recordingGCRunner) Run(filter ctmap.GCFilter) (int, error) {
	r.filter = filter
	return 0, nil
}

// The conntrack scrub of an endpoint's IPs also removes expired entries.
func TestScrubIPsInConntrackTableLocked(t *testing.T) {
	gc := &recordingGCRunner{GCRunner: ctmap.NewFakeGCRunner()}
	ep := &Endpoint{
		ctMapGC: gc,
		IPv4:    netip.MustParseAddr("10.0.0.1"),
		IPv6:    netip.MustParseAddr("fd00::1"),
	}

	ep.scrubIPsInConntrackTableLocked()

	require.True(t, gc.filter.RemoveExpired)
	require.Equal(t, map[ctmap.NetAddr]struct{}{
		{Addr: ep.IPv4}: {},
		{Addr: ep.IPv6}: {},
	}, gc.filter.MatchIPs)
}

func TestRegenerateBPFFailureReverts(t *testing.T) {
	endpointPolicy := &policy.EndpointPolicy{}
	ep := newRegenTestEndpoint(t, &policy.Repository{}, endpointPolicy)
	ep.policyFetcher = &compute.IdentityPolicyComputer{}
	datapath := &datapathRegenerationContext{
		policyResult: &policyGenerateResult{endpointPolicy: endpointPolicy},
		ctCleaned:    make(chan struct{}),
	}
	var pending *completion.Completion
	// Queue asynchronous work before pre-compilation fails.
	ep.dnsRulesAPI = noopDNSRulesAPI{onRead: func() {
		pending = datapath.proxyWaitGroup.AddCompletion(nil)
	}}
	var reverted bool
	datapath.revertibles.AddRevert(func() error {
		require.ErrorIs(t, pending.Err(), context.Canceled, "pending completions must settle before rollback")
		reverted = true
		return nil
	})

	ep.buildMutex.Lock()
	defer ep.buildMutex.Unlock()
	_, err := ep.regenerateBPF(&regenerationContext{
		parentContext:               t.Context(),
		datapathRegenerationContext: datapath,
	})
	require.ErrorContains(t, err, "endpoint has nil policyMapFactory")
	require.True(t, reverted)
}

type lockdownTestPolicyMapFactory struct {
	fakepolicymap.Factory
	syncErr     error
	lockdownErr error
	lockedDown  []uint16
	// endpointMax is the limit of entries per endpoint, or 0 for no limit.
	endpointMax int
	// syncs counts the syncs of endpoint policies.
	syncs int
}

func (f *lockdownTestPolicyMapFactory) SharedPolicyEnabled() bool { return true }

func (f *lockdownTestPolicyMapFactory) SharedPolicyEndpointMaxEntries() int { return f.endpointMax }

func (f *lockdownTestPolicyMapFactory) SyncEndpointOverlay(uint16, iter.Seq2[types.Key, types.MapStateEntry]) error {
	f.syncs++
	return f.syncErr
}

func (f *lockdownTestPolicyMapFactory) LockdownEndpoint(epID uint16) error {
	f.lockedDown = append(f.lockedDown, epID)
	return f.lockdownErr
}

// TestSharedPolicyLockdown checks that with the shared policy map, an endpoint whose policy
// does not fit in the map is locked down, that its regeneration is retried, and that the
// lockdown ends once the policy fits.
func TestSharedPolicyLockdown(t *testing.T) {
	lockdown := option.Config.EnableEndpointLockdownOnPolicyOverflow
	t.Cleanup(func() { option.Config.EnableEndpointLockdownOnPolicyOverflow = lockdown })
	option.Config.EnableEndpointLockdownOnPolicyOverflow = true

	errFull := fmt.Errorf("sync failed: %w", policymap.ErrSharedPolicyMapFull)
	factory := &lockdownTestPolicyMapFactory{syncErr: errFull}
	ep := &Endpoint{
		ID:               1,
		policyMapFactory: factory,
		desiredPolicy:    &policy.EndpointPolicy{},
		regenFailedChan:  make(chan struct{}, 1),
	}
	ep.logger.Store(hivetest.Logger(t))

	err := ep.syncSharedPolicyLocked()
	require.ErrorIs(t, err, ErrPolicyEntryMaxExceeded)
	require.ErrorIs(t, err, policymap.ErrSharedPolicyMapFull)
	require.True(t, ep.lockdown)
	require.Equal(t, []uint16{1}, factory.lockedDown)
	require.Len(t, ep.regenFailedChan, 1, "regeneration is retried until the policy fits")

	// Still full: the endpoint stays locked down.
	<-ep.regenFailedChan
	require.ErrorIs(t, ep.syncSharedPolicyLocked(), ErrPolicyEntryMaxExceeded)
	require.True(t, ep.lockdown)
	require.Equal(t, []uint16{1}, factory.lockedDown)
	require.Len(t, ep.regenFailedChan, 1)

	// The policy fits again: the lockdown ends.
	<-ep.regenFailedChan
	factory.syncErr = nil
	require.NoError(t, ep.syncSharedPolicyLocked())
	require.False(t, ep.lockdown)
	require.Empty(t, ep.regenFailedChan)

	// Other errors are returned as is.
	factory.syncErr = errors.New("other error")
	require.ErrorIs(t, ep.syncSharedPolicyLocked(), factory.syncErr)
	require.False(t, ep.lockdown)
	require.Empty(t, ep.regenFailedChan)

	// Without lockdown on policy overflow, the endpoint keeps its current rule set, and
	// the regeneration is still retried.
	option.Config.EnableEndpointLockdownOnPolicyOverflow = false
	factory.syncErr = errFull
	require.ErrorIs(t, ep.syncSharedPolicyLocked(), policymap.ErrSharedPolicyMapFull)
	require.False(t, ep.lockdown)
	require.Equal(t, []uint16{1}, factory.lockedDown)
	require.Len(t, ep.regenFailedChan, 1)
}

// policyWithEntries returns an endpoint policy with n entries.
func policyWithEntries(t *testing.T, n int) *policy.EndpointPolicy {
	t.Helper()
	p := policy.NewEndpointPolicy(hivetest.Logger(t), &policy.Repository{})
	m := make(types.MapStateMap, n)
	for i := range n {
		m[types.KeyForDirection(0).WithIdentity(identity.NumericIdentity(1000+i))] = types.AllowEntry()
	}
	p.CopyMapStateFrom(m)
	require.Equal(t, n, p.Len())
	return p
}

// TestSharedPolicyEndpointMax checks that with the shared policy map, a policy with more
// entries than an endpoint may have is not synced, so that the endpoint keeps its current
// rule set, that the endpoint is locked down if lockdown on policy overflow is enabled, and
// that the lockdown ends once the policy fits again. This applies both to the syncs of
// regenerations and to incremental changes synced in a batch.
func TestSharedPolicyEndpointMax(t *testing.T) {
	lockdown := option.Config.EnableEndpointLockdownOnPolicyOverflow
	t.Cleanup(func() { option.Config.EnableEndpointLockdownOnPolicyOverflow = lockdown })
	option.Config.EnableEndpointLockdownOnPolicyOverflow = false

	factory := &lockdownTestPolicyMapFactory{endpointMax: 2}
	initial := policyWithEntries(t, 2)
	ep := &Endpoint{
		ID:               1,
		policyMapFactory: factory,
		desiredPolicy:    initial,
		realizedPolicy:   initial,
		regenFailedChan:  make(chan struct{}, 1),
	}
	ep.logger.Store(hivetest.Logger(t))

	// A policy within the limit is synced.
	require.NoError(t, ep.syncSharedPolicyLocked())
	require.Equal(t, 1, factory.syncs)

	// A policy over the limit is not synced, so the endpoint keeps its current rule set.
	over := policyWithEntries(t, 3)
	ep.desiredPolicy = over
	ep.realizedPolicy = over
	err := ep.syncSharedPolicyLocked()
	require.ErrorIs(t, err, ErrPolicyEntryMaxExceeded)
	require.ErrorContains(t, err, policymap.PolicySharedMapEndpointMaxName)
	require.Equal(t, 1, factory.syncs)
	require.Nil(t, ep.sharedPolicySynced)
	require.False(t, ep.lockdown)
	require.Empty(t, factory.lockedDown)
	require.Empty(t, ep.regenFailedChan, "a retry does not help until the policy changes")

	// Incremental changes over the limit are not added to a batch either, and clear any
	// pending batch sync so its finish cannot overwrite the failure.
	ep.sharedPolicyPending = new(policymap.EndpointOverlay)
	ctx := &datapathRegenerationContext{sharedPolicyBatch: &SharedPolicyBatch{}}
	require.ErrorIs(t, ep.syncSharedPolicyChangesLocked(ctx), ErrPolicyEntryMaxExceeded)
	require.Nil(t, ctx.sharedPolicySync)
	require.Nil(t, ep.sharedPolicyPending)

	// If LockdownEndpoint fails, the error is returned, lockdown stays false so it will be
	// retried, and regeneration is signaled.
	option.Config.EnableEndpointLockdownOnPolicyOverflow = true
	errLockdown := errors.New("lockdown failed")
	factory.lockdownErr = errLockdown
	err = ep.syncSharedPolicyLocked()
	require.ErrorIs(t, err, errLockdown)
	require.NotErrorIs(t, err, ErrPolicyEntryMaxExceeded)
	require.False(t, ep.lockdown)
	require.Equal(t, []uint16{1}, factory.lockedDown)
	require.Len(t, ep.regenFailedChan, 1, "failed lockdown triggers a retry")
	<-ep.regenFailedChan

	// Once LockdownEndpoint succeeds, the endpoint is locked down, once.
	factory.lockdownErr = nil
	require.ErrorIs(t, ep.syncSharedPolicyLocked(), ErrPolicyEntryMaxExceeded)
	require.True(t, ep.lockdown)
	require.Equal(t, []uint16{1, 1}, factory.lockedDown)
	require.Empty(t, ep.regenFailedChan)
	require.ErrorIs(t, ep.syncSharedPolicyChangesLocked(ctx), ErrPolicyEntryMaxExceeded)
	require.Nil(t, ctx.sharedPolicySync)
	require.Equal(t, []uint16{1, 1}, factory.lockedDown)
	require.Equal(t, 1, factory.syncs)

	// If a batched sync was prepared while locked down and the policy exceeds the limit
	// again before it finishes, LockdownEndpoint is called again to supersede it.
	ep.sharedPolicyPending = new(policymap.EndpointOverlay)
	require.ErrorIs(t, ep.syncSharedPolicyChangesLocked(ctx), ErrPolicyEntryMaxExceeded)
	require.Nil(t, ep.sharedPolicyPending)
	require.True(t, ep.lockdown)
	require.Equal(t, []uint16{1, 1, 1}, factory.lockedDown)

	// If that forced LockdownEndpoint fails, lockdown is cleared so it will be retried.
	ep.sharedPolicyPending = new(policymap.EndpointOverlay)
	factory.lockdownErr = errLockdown
	require.ErrorIs(t, ep.syncSharedPolicyLocked(), errLockdown)
	require.Nil(t, ep.sharedPolicyPending)
	require.False(t, ep.lockdown)
	require.Len(t, ep.regenFailedChan, 1)
	<-ep.regenFailedChan
	factory.lockdownErr = nil
	require.ErrorIs(t, ep.syncSharedPolicyLocked(), ErrPolicyEntryMaxExceeded)
	require.True(t, ep.lockdown)

	// The policy fits again: it is synced, and the lockdown ends.
	fit := policyWithEntries(t, 2)
	ep.desiredPolicy = fit
	ep.realizedPolicy = fit
	require.NoError(t, ep.syncSharedPolicyLocked())
	require.False(t, ep.lockdown)
	require.Equal(t, 2, factory.syncs)

	// Incremental changes within the limit are added to the batch.
	small := policyWithEntries(t, 1)
	ep.desiredPolicy = small
	ep.realizedPolicy = small
	require.NoError(t, ep.syncSharedPolicyChangesLocked(ctx))
	require.NotNil(t, ctx.sharedPolicySync)

	// Without a limit, any policy is synced.
	factory.endpointMax = 0
	ep.desiredPolicy = policyWithEntries(t, 3)
	require.NoError(t, ep.syncSharedPolicyLocked())
	require.Equal(t, 3, factory.syncs)
}

// TestSharedPolicyUpdateRealizedStateSyncsPendingChanges checks that incremental shared
// policy syncs skip an unrealized new policy (waiting for policyMapSync after Envoy ACKs),
// and that updateRealizedState syncs any incremental changes that arrived between
// policyMapSync and setting realizedPolicy.
func TestSharedPolicyUpdateRealizedStateSyncsPendingChanges(t *testing.T) {
	factory := &lockdownTestPolicyMapFactory{}
	oldPolicy := policyWithEntries(t, 1)
	newPolicy := policyWithEntries(t, 2)

	ep := newRegenTestEndpoint(t, &policy.Repository{}, oldPolicy)
	ep.ID = 1
	ep.policyMapFactory = factory
	ep.desiredPolicy = newPolicy
	ep.realizedPolicy = oldPolicy
	ep.sharedPolicySynced = oldPolicy
	ep.properties = map[string]any{endpointtypes.PropertyFakeEndpoint: true}

	// While desiredPolicy != realizedPolicy, incremental syncs (batched or direct) must
	// not push the unrealized policy before Envoy ACKs.
	ctx := &datapathRegenerationContext{sharedPolicyBatch: &SharedPolicyBatch{}}
	require.NoError(t, ep.syncSharedPolicyChangesLocked(ctx))
	require.Nil(t, ctx.sharedPolicySync)
	require.Zero(t, factory.syncs)
	require.NoError(t, ep.syncSharedPolicyChangesLocked(&datapathRegenerationContext{}))
	require.Zero(t, factory.syncs)

	// Case 1: policyMapSync already synced newPolicy and nothing changed before
	// updateRealizedState -> no redundant sync.
	origStateDir := option.Config.StateDir
	option.Config.StateDir = t.TempDir()
	t.Cleanup(func() { option.Config.StateDir = origStateDir })
	syncDirs := func() string {
		t.Helper()
		require.NoError(t, os.MkdirAll(ep.StateDirectoryPath(), 0o777))
		require.NoError(t, os.MkdirAll(ep.NextDirectoryPath(), 0o777))
		return ep.StateDirectoryPath()
	}

	ep.sharedPolicySynced = newPolicy
	require.NoError(t, ep.updateRealizedState(new(regenerationStatistics), syncDirs(), 10))
	require.Same(t, newPolicy, ep.realizedPolicy)
	require.Zero(t, factory.syncs)
	require.Equal(t, uint64(10), ep.policyRevision)

	// Case 2: an incremental change cleared sharedPolicySynced between policyMapSync and
	// updateRealizedState -> updateRealizedState syncs it once realizedPolicy is updated.
	nextPolicy := policyWithEntries(t, 2)
	ep.desiredPolicy = nextPolicy
	ep.sharedPolicySynced = nil
	require.NoError(t, ep.updateRealizedState(new(regenerationStatistics), syncDirs(), 11))
	require.Same(t, nextPolicy, ep.realizedPolicy)
	require.Same(t, nextPolicy, ep.sharedPolicySynced)
	require.Equal(t, 1, factory.syncs)
	require.Equal(t, uint64(11), ep.policyRevision)

	// Case 3: if that catch-up sync fails, updateRealizedState returns the error and does
	// not advance policyRevision.
	failPolicy := policyWithEntries(t, 2)
	ep.desiredPolicy = failPolicy
	ep.sharedPolicySynced = nil
	errSync := errors.New("sync failed")
	factory.syncErr = errSync
	require.ErrorIs(t, ep.updateRealizedState(new(regenerationStatistics), syncDirs(), 12), errSync)
	require.Same(t, failPolicy, ep.realizedPolicy)
	require.Nil(t, ep.sharedPolicySynced)
	require.Equal(t, uint64(11), ep.policyRevision)

	// Case 4: endpoints with PropertySkipBPFPolicy (e.g. Ingress) never sync BPF policy.
	factory.syncErr = nil
	skipPolicy := policyWithEntries(t, 2)
	ep.desiredPolicy = skipPolicy
	ep.sharedPolicySynced = nil
	ep.properties[endpointtypes.PropertySkipBPFPolicy] = true
	require.NoError(t, ep.updateRealizedState(new(regenerationStatistics), syncDirs(), 13))
	require.Equal(t, 2, factory.syncs, "PropertySkipBPFPolicy must not sync shared policy")
	require.Equal(t, uint64(13), ep.policyRevision)
}

// TestSharedPolicyRegenerateBPFCapExceeded checks that regenerateBPF returns an error and
// reverts changes when the endpoint's desired policy exceeds the shared policy endpoint cap,
// even when desiredPolicy == realizedPolicy (e.g. after incremental updates mutated the policy
// in place).
func TestSharedPolicyRegenerateBPFCapExceeded(t *testing.T) {
	origLockdown := option.Config.EnableEndpointLockdownOnPolicyOverflow
	t.Cleanup(func() { option.Config.EnableEndpointLockdownOnPolicyOverflow = origLockdown })

	for _, lockdown := range []bool{false, true} {
		t.Run(fmt.Sprintf("lockdown=%t", lockdown), func(t *testing.T) {
			option.Config.EnableEndpointLockdownOnPolicyOverflow = lockdown

			endpointPolicy := policyWithEntries(t, 3)
			factory := &lockdownTestPolicyMapFactory{endpointMax: 2}
			ep := newRegenTestEndpoint(t, &policy.Repository{}, endpointPolicy)
			ep.ID = 1
			ep.SecurityIdentity = &identity.Identity{ID: 100}
			ep.policyMapFactory = factory
			ep.policyFetcher = &compute.IdentityPolicyComputer{}
			ep.Options = option.NewIntOptions(&option.OptionLibrary{})

			datapath := &datapathRegenerationContext{
				policyResult: &policyGenerateResult{
					endpointPolicy:   endpointPolicy,
					identity:         ep.SecurityIdentity.ID,
					identityRevision: ep.identityRevision,
				},
				ctCleaned: make(chan struct{}),
			}
			var reverted bool
			datapath.revertibles.AddRevert(func() error {
				reverted = true
				return nil
			})

			ep.buildMutex.Lock()
			defer ep.buildMutex.Unlock()
			_, err := ep.regenerateBPF(&regenerationContext{
				parentContext:               t.Context(),
				datapathRegenerationContext: datapath,
			})
			require.ErrorIs(t, err, ErrPolicyEntryMaxExceeded)
			require.True(t, reverted)
			require.Equal(t, lockdown, ep.lockdown)
			require.Nil(t, ep.sharedPolicySynced)
		})
	}
}

// An endpoint's first regeneration reuses the policy that ComputeInitialPolicy
// computed, unless the endpoint's identity or the policy changed in between.
func TestFirstRegenerationComputesPolicyOnce(t *testing.T) {
	f := newPolicyTestFixture(t)
	otherID := identity.NewIdentity(f.podID.ID+1, labels.Labels{"other": labels.NewLabel("k8s:other", "", "")})
	f.idManager.Add(otherID)

	for _, tc := range []struct {
		name       string
		change     func(t *testing.T, ep *Endpoint)
		recomputed bool
	}{
		{"unchanged", func(*testing.T, *Endpoint) {}, false},
		{"policy changed", func(t *testing.T, ep *Endpoint) {
			rev := f.repo.BumpRevision()
			_, err := f.polComputer.RecomputeIdentityPolicyForAllIdentities(rev)
			require.NoError(t, err)
			computePolicyForEPAndWait(t, ep, f.polComputer, rev)
			// The regeneration of all endpoints that follows.
			ep.requestPolicyRevision()
		}, true},
		{"labels changed", func(_ *testing.T, ep *Endpoint) {
			ep.identityRevision++
		}, true},
		{"identity changed", func(t *testing.T, ep *Endpoint) {
			ep.SecurityIdentity = otherID
			computePolicyForEPAndWait(t, ep, f.polComputer, f.repo.GetRevision())
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := newRegenTestEndpoint(t, f.repo, policy.NewEndpointPolicy(hivetest.Logger(t), f.repo))
			ep.policyFetcher = f.polComputer
			ep.SecurityIdentity = f.podID
			ep.Options = option.NewIntOptions(&EndpointMutableOptionLibrary)
			computePolicyForEPAndWait(t, ep, f.polComputer, f.repo.GetRevision())

			regenCtx := &regenerationContext{
				parentContext:               t.Context(),
				datapathRegenerationContext: &datapathRegenerationContext{ctCleaned: make(chan struct{})},
			}
			err, release := ep.ComputeInitialPolicy(regenCtx)
			require.NoError(t, err)
			defer release()
			require.NotNil(t, regenCtx.datapathRegenerationContext.policyResult, "initial policy was not computed")

			tc.change(t, ep)

			// runPreCompilationSteps times the policy calculation only when it
			// doesn't reuse the initial result. This skips regenerate(), which
			// normally reads the requested revision.
			regenCtx.Stats = regenerationStatistics{}
			regenCtx.datapathRegenerationContext.policyRevision = ep.requestedPolicyRevision.Load()
			func() {
				ep.buildMutex.Lock()
				defer ep.buildMutex.Unlock()
				_, err = ep.regenerateBPF(regenCtx)
			}()
			// The regeneration gets past the policy step and fails once it
			// needs a policy map.
			require.ErrorContains(t, err, "endpoint has nil policyMapFactory")
			require.Equal(t, tc.recomputed, regenCtx.Stats.policyCalculation.Total() > 0)
		})
	}
}

type recordingAckRedirectProxy struct {
	FakeEndpointProxy
	redirects map[string]uint16
	onAck     func()
	err       error
}

func (p *recordingAckRedirectProxy) AckRedirects(_ context.Context, redirects map[string]uint16) error {
	p.redirects = redirects
	if p.onAck != nil {
		p.onAck()
	}
	return p.err
}

type regenerationDatapath struct {
	fakeendpoint.FakeOrchestrator
	lxcmap.Map
	events []string
}

func (d *regenerationDatapath) ReloadDatapath(context.Context, endpointtypes.Endpoint, *metrics.SpanStat) error {
	d.events = append(d.events, "load-bpf")
	return nil
}

func (d *regenerationDatapath) WriteEndpoint(lxcmap.EndpointFrontend) error {
	d.events = append(d.events, "publish-endpoint")
	return nil
}

func (*regenerationDatapath) Update(PolicyMapPressureEvent) {}
func (*regenerationDatapath) Remove(uint16)                 {}

func TestRegenerateBPFWaitsForProxy(t *testing.T) {
	f := newPolicyTestFixture(t)
	nackErr := errors.New("proxy rejected update")
	rulesErr := errors.New("installing proxy rules failed")
	for _, mode := range []struct {
		name      string
		restored  bool
		skipBPF   bool
		level     regeneration.DatapathRegenerationLevel
		beforeAck []string
		afterAck  []string
	}{
		{
			name: "empty-map", level: regeneration.RegenerateWithDatapath,
			afterAck: []string{"redirect-rules", "load-bpf", "publish-endpoint"},
		},
		{
			name: "restored-map", restored: true, level: regeneration.RegenerateWithDatapath,
			beforeAck: []string{"load-bpf", "publish-endpoint"},
			afterAck:  []string{"load-bpf", "publish-endpoint", "redirect-rules"},
		},
		{
			name: "no-reload", restored: true, level: regeneration.RegenerateWithoutDatapath,
			beforeAck: []string{"publish-endpoint"},
			afterAck:  []string{"publish-endpoint", "redirect-rules"},
		},
		{
			name: "ingress", skipBPF: true, level: regeneration.RegenerateWithDatapath,
			afterAck: []string{"publish-endpoint"},
		},
	} {
		t.Run(mode.name, func(t *testing.T) {
			for _, tt := range []struct {
				name       string
				cancel     bool
				reject     bool
				rulesError error
				err        error
			}{
				{name: "ack"},
				{name: "nack", reject: true, err: nackErr},
				{name: "parent-canceled", cancel: true, err: context.Canceled},
				{name: "rules-error", rulesError: rulesErr, err: rulesErr},
			} {
				if mode.skipBPF && tt.rulesError != nil {
					continue // Ingress endpoints have no redirects to acknowledge.
				}
				t.Run(tt.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						logger := hivetest.Logger(t)
						ctx, cancel := context.WithCancel(t.Context())
						dp := &regenerationDatapath{}
						proxy := &recordingAckRedirectProxy{
							err: tt.rulesError,
							onAck: func() {
								dp.events = append(dp.events, "redirect-rules")
							},
						}
						realized := policy.NewEndpointPolicy(logger, f.repo)
						desired := policy.NewEndpointPolicy(logger, f.repo)
						desired.SelectorPolicy.L4Policy.Revision = f.repo.GetRevision()
						key := policy.EgressKey().WithPortProto(u8proto.TCP, 80)
						entries := policy.MapStateMap{key: (policy.MapStateEntry{}).WithProxyPort(12345)}
						desired.CopyMapStateFrom(entries)
						if !mode.skipBPF {
							desired.Redirects = map[string]uint16{"redirect": 12345}
						}
						ep := newRegenTestEndpoint(t, f.repo, realized)
						ep.SecurityIdentity = f.podID
						ep.IPv4 = netip.MustParseAddr("10.0.0.1")
						desired.PolicyOwner = ep
						ep.proxy = proxy
						ep.orchestrator = dp
						ep.lxcMap = dp
						ep.PolicyMapPressureUpdater = dp
						ep.Options = option.NewIntOptions(&EndpointMutableOptionLibrary)
						if mode.skipBPF {
							ep.properties = map[string]any{endpointtypes.PropertySkipBPFPolicy: true, endpointtypes.PropertyAtHostNS: true}
						}
						pm := fakepolicymap.NewFakePolicyMap()
						ep.policyMap = pm
						if mode.restored {
							k := policymap.NewKeyFromPolicyKey(key)
							v := policymap.NewEntryFromPolicyEntry(k, (policy.MapStateEntry{}).WithDeny(false))
							require.NoError(t, pm.Update(&k, &v))
						}
						original, err := pm.DumpToMapStateMap()
						require.NoError(t, err)
						dir := t.TempDir()
						datapath := &datapathRegenerationContext{
							policyResult: &policyGenerateResult{
								endpointPolicy: desired,
								identity:       f.podID.ID,
								policyRevision: f.repo.GetRevision(),
							},
							ctCleaned:         make(chan struct{}),
							currentDir:        dir,
							nextDir:           dir,
							regenerationLevel: mode.level,
						}
						var pending, result *completion.Completion
						ep.dnsRulesAPI = noopDNSRulesAPI{onRead: func() {
							pending = datapath.proxyWaitGroup.AddCompletion(nil)
							result = datapath.proxyWaitGroup.AddCompletion(nil)
						}}
						defer func() {
							cancel()
							synctest.Wait()
							if trigger := ep.dnsHistoryTrigger.Load(); trigger != nil {
								ep.dnsRulesAPI = noopDNSRulesAPI{}
								ep.state = StateDisconnected
								trigger.Shutdown()
							}
						}()
						done := make(chan error, 1)
						go func() {
							ep.buildMutex.Lock()
							defer ep.buildMutex.Unlock()
							_, err := ep.regenerateBPF(&regenerationContext{
								parentContext: ctx, datapathRegenerationContext: datapath,
							})
							done <- err
						}()

						// Leave proxy updates pending until regeneration blocks on them.
						synctest.Wait()
						require.NotNil(t, pending)
						require.Zero(t, ep.proxyPolicyRevision)
						require.Equal(t, mode.beforeAck, dp.events)
						current, err := pm.DumpToMapStateMap()
						require.NoError(t, err)
						if mode.restored || mode.skipBPF {
							require.Equal(t, original, current)
						} else {
							require.Equal(t, entries, current)
						}

						switch {
						case tt.cancel:
							cancel()
						case tt.reject:
							result.Complete(nackErr)
						default:
							pending.Complete(nil)
							result.Complete(nil)
						}
						require.ErrorIs(t, <-done, tt.err)
						var acceptedRevision uint64
						if !mode.skipBPF && !tt.cancel && !tt.reject {
							acceptedRevision = desired.SelectorPolicy.L4Policy.Revision
						}
						require.Equal(t, acceptedRevision, ep.proxyPolicyRevision)
						if tt.cancel || tt.reject {
							require.ErrorIs(t, pending.Err(), context.Canceled)
							require.Nil(t, proxy.redirects)
							require.Equal(t, mode.beforeAck, dp.events)
						} else {
							require.NoError(t, pending.Err())
							require.Equal(t, desired.Redirects, proxy.redirects)
							want := mode.afterAck
							if tt.rulesError != nil && !mode.restored {
								want = []string{"redirect-rules"}
							}
							require.Equal(t, want, dp.events)
						}
						current, err = pm.DumpToMapStateMap()
						require.NoError(t, err)
						if tt.err != nil || mode.skipBPF {
							require.Equal(t, original, current)
						} else {
							require.Equal(t, entries, current)
						}
					})
				})
			}
		})
	}
}

func TestWaitForProxyCompletionsDrainsRejectedUpdates(t *testing.T) {
	f := newPolicyTestFixture(t)
	selectorPolicy := computeSelectorPolicy(t, f, "proxy-wait")
	nackErr := errors.New("proxy rejected update")
	rulesErr := errors.New("installing proxy rules failed")
	tests := []struct {
		name       string
		cancel     bool
		reject     bool
		noWait     bool
		noPolicy   bool
		accepted   uint64
		rulesError error
		err        error
	}{
		{name: "ack"},
		{name: "nack", reject: true, err: nackErr},
		{name: "parent-canceled", cancel: true, reject: true, err: context.Canceled},
		{name: "rules-error", rulesError: rulesErr, err: rulesErr},
		{name: "no-wait", noWait: true},
		{name: "no-policy", noPolicy: true},
		{name: "newer-policy-already-accepted", accepted: 100},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxy := &recordingAckRedirectProxy{err: tt.rulesError}
			ep := &Endpoint{
				proxy:               proxy,
				IPv4:                netip.MustParseAddr("10.0.0.1"),
				isIngress:           true,
				status:              NewEndpointStatus(),
				proxyPolicyRevision: tt.accepted,
			}
			ep.logger.Store(hivetest.Logger(t))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wg := completion.NewWaitGroup(ctx)
			defer wg.Cancel()
			var submittedRevision uint64
			if !tt.noPolicy {
				submitted := selectorPolicy.DistillPolicy(ep.getLogger(), ep, nil)
				ep.desiredPolicy = submitted
				t.Cleanup(func() {
					submitted.Ready()
					submitted.Detach(ep.getLogger())
				})
				err, rollback, revision := ep.ApplyPolicyMapChanges(wg)
				require.NoError(t, err)
				if rollback != nil {
					rollback.Finalize()
				}
				submittedRevision = revision
				require.Equal(t, submitted.SelectorPolicy.L4Policy.Revision, revision)
				require.NotZero(t, revision)

				// A newer desired policy must not be reported as accepted by
				// the wait for the previously submitted policy.
				ep.desiredPolicy = policy.NewEndpointPolicyForTest(types.MockSelectorSnapshot())
				ep.desiredPolicy.SelectorPolicy.L4Policy.Revision = revision + 1
				ep.desiredPolicyRevision = revision + 2
			}
			pending := wg.AddCompletion(nil)
			result := wg.AddCompletion(nil)
			if tt.reject {
				result.Complete(nackErr)
			} else {
				pending.Complete(nil)
				result.Complete(nil)
			}
			if tt.cancel {
				cancel()
			}

			redirects := map[string]uint16{"redirect": 12345}
			waitGroup := wg
			if tt.noWait {
				waitGroup = nil
			}
			require.ErrorIs(t, ep.waitForProxyCompletions(ctx, waitGroup, redirects, submittedRevision), tt.err)
			expectedRevision := tt.accepted
			if !tt.reject && !tt.noWait {
				expectedRevision = max(expectedRevision, submittedRevision)
			}
			require.Equal(t, expectedRevision, ep.proxyPolicyRevision)
			if tt.cancel {
				// Regeneration drains an early return before reverting resources.
				wg.Cancel()
			}
			if tt.reject {
				require.ErrorIs(t, pending.Err(), context.Canceled)
				require.Nil(t, proxy.redirects, "a failed wait must not acknowledge proxy ports")
			} else if !tt.noWait {
				require.NoError(t, pending.Err())
				require.Equal(t, redirects, proxy.redirects)
			}
		})
	}
}

func TestWriteInformationalComments(t *testing.T) {
	s := setupEndpointSuite(t)

	model := newTestEndpointModel(100, StateWaitingForIdentity)
	p := createEndpointParams(t, s.orchestrator, s.repo, s.fetcher)
	e, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
	require.NoError(t, err)

	e.Start(uint16(model.ID))
	t.Cleanup(e.Stop)

	var f bytes.Buffer
	err = e.writeInformationalComments(&f)
	require.NoError(t, err)
}

type writeFunc func(io.Writer) error

func BenchmarkWriteHeaderfile(b *testing.B) {
	testutils.IntegrationTest(b)

	s := setupEndpointSuite(b)

	model := newTestEndpointModel(100, StateWaitingForIdentity)
	p := createEndpointParams(b, s.orchestrator, s.repo, s.fetcher)
	e, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
	require.NoError(b, err)

	e.Start(uint16(model.ID))
	b.Cleanup(e.Stop)

	configWriter := &linuxConfig.HeaderfileWriter{}

	targetComments := func(w io.Writer) error {
		return e.writeInformationalComments(w)
	}
	targetConfig := func(w io.Writer) error {
		return configWriter.WriteEndpointConfig(w, e)
	}

	var buf bytes.Buffer
	memoryBacked := func() (io.Writer, func() error) {
		return &buf, func() error { buf.Reset(); return nil }
	}

	f, err := os.CreateTemp("", "cilium_ep_bench_")
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()

	fileBacked := func() (io.Writer, func() error) {
		return f, func() error {
			_, err := f.Seek(0, io.SeekStart)
			return err
		}
	}

	benchmarks := []struct {
		name       string
		outputFunc func() (io.Writer, func() error)
		write      writeFunc
	}{
		{"in-memory-info", memoryBacked, targetComments},
		{"in-memory-cfg", memoryBacked, targetConfig},
		{"to-disk-info", fileBacked, targetComments},
		{"to-disk-cfg", fileBacked, targetConfig},
	}

	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			output, reset := bm.outputFunc()
			// Prewarn caches, buffers and the golang JSON marshaller. Since we use b.Loop() this will not be counted
			if err := bm.write(output); err != nil {
				b.Fatal(err)
			}

			for b.Loop() {
				// Reset buffer/file offset to avoid allocating unbounded amounts of memory or disk
				if err := reset(); err != nil {
					b.Fatal(err)
				}
				if err := bm.write(output); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

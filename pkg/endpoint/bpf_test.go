// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission

package endpoint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/completion"
	linuxConfig "github.com/cilium/cilium/pkg/datapath/linux/config"
	"github.com/cilium/cilium/pkg/datapath/loader/metrics"
	fakeendpoint "github.com/cilium/cilium/pkg/endpoint/fake"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	endpointtypes "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/maps/lxcmap"
	"github.com/cilium/cilium/pkg/maps/policymap"
	fakepolicymap "github.com/cilium/cilium/pkg/maps/policymap/fake"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/compute"
	"github.com/cilium/cilium/pkg/policy/types"
	proxyendpoint "github.com/cilium/cilium/pkg/proxy/endpoint"
	"github.com/cilium/cilium/pkg/revert"
	"github.com/cilium/cilium/pkg/testutils"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	"github.com/cilium/cilium/pkg/time"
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
	syncErr    error
	lockedDown []uint16
}

func (f *lockdownTestPolicyMapFactory) SharedPolicyEnabled() bool { return true }

func (f *lockdownTestPolicyMapFactory) SyncEndpointOverlay(uint16, iter.Seq2[types.Key, types.MapStateEntry]) error {
	return f.syncErr
}

func (f *lockdownTestPolicyMapFactory) LockdownEndpoint(epID uint16) error {
	f.lockedDown = append(f.lockedDown, epID)
	return nil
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

	// Regeneration can end lockdown once the policy fits.
	<-ep.regenFailedChan
	factory.syncErr = nil
	require.NoError(t, ep.syncSharedPolicyChangesLocked(&datapathRegenerationContext{}))
	require.True(t, ep.lockdown)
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
			oldPolicy, oldRevision := ep.desiredPolicy, ep.desiredPolicyRevision
			var cachedPolicy *policy.EndpointPolicy
			ep.proxy = &recordingAckRedirectProxy{onPolicy: func(p *policy.EndpointPolicy, _ *completion.WaitGroup) revert.Revertible {
				previous := cachedPolicy
				cachedPolicy = p
				return revert.RevertFunc(func() error {
					cachedPolicy = previous
					return nil
				})
			}}
			computePolicyForEPAndWait(t, ep, f.polComputer, f.repo.GetRevision())

			regenCtx := &regenerationContext{
				parentContext:               t.Context(),
				datapathRegenerationContext: &datapathRegenerationContext{ctCleaned: make(chan struct{})},
			}
			err, release := ep.ComputeInitialPolicy(regenCtx)
			require.NoError(t, err)
			defer release()
			result := regenCtx.datapathRegenerationContext.policyResult
			require.NotNil(t, result, "initial policy was not computed")
			initialPolicy := result.endpointPolicy
			require.NotNil(t, initialPolicy)
			require.Same(t, initialPolicy, cachedPolicy)
			require.Same(t, oldPolicy, ep.desiredPolicy)
			require.Equal(t, oldRevision, ep.desiredPolicyRevision)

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
			require.Same(t, oldPolicy, ep.desiredPolicy)
			require.Equal(t, oldRevision, ep.desiredPolicyRevision)
			require.Same(t, initialPolicy, cachedPolicy, "failed regeneration must preserve the startup policy")
		})
	}
}

type recordingAckRedirectProxy struct {
	FakeEndpointProxy
	redirects map[string]uint16
	onAck     func()
	onPolicy  func(*policy.EndpointPolicy, *completion.WaitGroup) revert.Revertible
	err       error
}

func (p *recordingAckRedirectProxy) UpdateNetworkPolicy(_ context.Context, _ proxyendpoint.EndpointUpdater, endpointPolicy *policy.EndpointPolicy, wg *completion.WaitGroup) (error, revert.Revertible) {
	if p.onPolicy != nil {
		return nil, p.onPolicy(endpointPolicy, wg)
	}
	return nil, nil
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
	events   []string
	pressure float64
}

func (d *regenerationDatapath) ReloadDatapath(context.Context, endpointtypes.Endpoint, *metrics.SpanStat) (string, error) {
	d.events = append(d.events, "load-bpf")
	return "", nil
}

func (d *regenerationDatapath) WriteEndpoint(lxcmap.EndpointFrontend) error {
	d.events = append(d.events, "publish-endpoint")
	return nil
}

func (d *regenerationDatapath) Update(ev PolicyMapPressureEvent) {
	d.pressure = ev.Value
}

func (*regenerationDatapath) Remove(uint16) {}

func TestRegenerateBPFWaitsForProxy(t *testing.T) {
	f := newPolicyTestFixture(t)
	nackErr := errors.New("proxy rejected update")
	rulesErr := errors.New("installing proxy rules failed")
	overlayErr := errors.New("writing the first shared overlay failed")
	for _, mode := range []struct {
		name      string
		restored  bool
		shared    bool
		skipBPF   bool
		noID      bool
		level     regeneration.DatapathRegenerationLevel
		beforeAck []string
		afterAck  []string
	}{
		{
			name: "empty-map", level: regeneration.RegenerateWithDatapath,
			afterAck: []string{"redirect-rules", "load-bpf", "publish-endpoint"},
		},
		{
			name: "missing-overlay", shared: true, level: regeneration.RegenerateWithDatapath,
			afterAck: []string{"redirect-rules", "load-bpf", "publish-endpoint"},
		},
		{
			name: "missing-overlay-no-identity", shared: true, noID: true, level: regeneration.RegenerateWithDatapath,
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
				overlayErr error
				err        error
			}{
				{name: "ack"},
				{name: "nack", reject: true, err: nackErr},
				{name: "parent-canceled", cancel: true, err: context.Canceled},
				{name: "rules-error", rulesError: rulesErr, err: rulesErr},
				{name: "overlay-error", overlayErr: overlayErr, err: overlayErr},
			} {
				if mode.skipBPF && tt.rulesError != nil {
					continue // Ingress endpoints have no redirects to acknowledge.
				}
				if mode.noID && !tt.cancel {
					continue
				}
				if tt.overlayErr != nil && !mode.shared {
					continue
				}
				t.Run(tt.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						logger := hivetest.Logger(t)
						ctx, cancel := context.WithCancel(t.Context())
						dp := &regenerationDatapath{}
						var policySubmitted bool
						proxy := &recordingAckRedirectProxy{
							onPolicy: func(*policy.EndpointPolicy, *completion.WaitGroup) revert.Revertible {
								policySubmitted = true
								return nil
							},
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
							ep.isIngress = true
							ep.properties = map[string]any{endpointtypes.PropertySkipBPFPolicy: true, endpointtypes.PropertyAtHostNS: true}
						}
						if mode.shared {
							ep.policyMapFactory = &syncErrorSharedPolicyMap{syncErr: tt.overlayErr}
						} else {
							pm := fakepolicymap.NewFakePolicyMap()
							ep.policyMap = pm
							if mode.restored {
								k := policymap.NewKeyFromPolicyKey(key)
								v := policymap.NewEntryFromPolicyEntry(k, (policy.MapStateEntry{}).WithDeny(false))
								require.NoError(t, pm.Update(&k, &v))
							}
						}
						original := readRegenTestPolicyMap(t, ep)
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
						if mode.noID {
							ep.SecurityIdentity = nil
							datapath.policyResult = nil
						}
						var pending, result *completion.Completion
						ep.dnsRulesAPI = noopDNSRulesAPI{onRead: func() {
							if mode.noID {
								// Cancel the build with an empty proxy wait group.
								cancel()
								return
							}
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

						synctest.Wait()
						require.Zero(t, ep.proxyPolicyRevision)
						require.Equal(t, mode.beforeAck, dp.events)
						current := readRegenTestPolicyMap(t, ep)
						if mode.noID {
							require.ErrorIs(t, <-done, context.Canceled)
							require.Equal(t, original, current)
							return
						}
						require.True(t, policySubmitted)
						require.NotNil(t, pending)
						if tt.overlayErr != nil {
							require.ErrorIs(t, <-done, tt.err)
							require.ErrorIs(t, pending.Err(), context.Canceled)
							require.Equal(t, original, current)
							return
						}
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
						current = readRegenTestPolicyMap(t, ep)
						if tt.err != nil || mode.skipBPF {
							require.Equal(t, original, current)
						} else {
							require.Equal(t, entries, current)
						}
						if tt.err != nil && !mode.shared && !mode.skipBPF {
							require.Equal(t, float64(len(entries))/float64(ep.policyMap.MaxEntries()), dp.pressure)
						}
					})
				})
			}
		})
	}
}

type syncErrorSharedPolicyMap struct {
	fakepolicymap.Factory
	entries policy.MapStateMap
	syncErr error
}

func (*syncErrorSharedPolicyMap) SharedPolicyEnabled() bool        { return true }
func (m *syncErrorSharedPolicyMap) HasEndpointOverlay(uint16) bool { return m.entries != nil }
func (m *syncErrorSharedPolicyMap) SyncEndpointOverlay(_ uint16, entries iter.Seq2[types.Key, types.MapStateEntry]) error {
	if entries == nil {
		m.entries = nil
	} else {
		m.entries = maps.Collect(entries)
	}
	err := m.syncErr
	m.syncErr = nil
	return err
}

func (m *syncErrorSharedPolicyMap) SnapshotEndpointOverlay(uint16) policy.MapStateMap {
	return maps.Clone(m.entries)
}

func readRegenTestPolicyMap(t *testing.T, ep *Endpoint) policy.MapStateMap {
	t.Helper()
	if ep.sharedPolicyEnabled() {
		return ep.policyMapFactory.SnapshotEndpointOverlay(ep.ID)
	}
	entries, err := ep.policyMap.DumpToMapStateMap()
	require.NoError(t, err)
	return entries
}

type syncErrorPolicyMap struct {
	policymap.PolicyMap
	syncErr error
}

func (m *syncErrorPolicyMap) Update(key *policymap.PolicyKey, entry *policymap.PolicyEntry) error {
	if err := m.PolicyMap.Update(key, entry); err != nil {
		return err
	}
	if entry.GetProxyPort() != 0 {
		return m.syncErr
	}
	return nil
}

type blockingSelectorCacheUser struct {
	testpolicy.DummySelectorCacheUser
	identity identity.NumericIdentity
	resume   <-chan struct{}
}

func (u *blockingSelectorCacheUser) IdentitySelectionUpdated(_ *slog.Logger, _ types.CachedSelector, added, _ []identity.NumericIdentity) {
	if slices.Contains(added, u.identity) {
		<-u.resume
	}
}

func newDeferredIdentityEndpoint(t *testing.T, f *policyTestFixture, selectors policy.SelectorPolicy, shared, failSync bool) (*Endpoint, policy.MapStateMap) {
	t.Helper()
	logger := hivetest.Logger(t)
	ep := newRegenTestEndpoint(t, f.repo, policy.NewEndpointPolicy(logger, f.repo))
	ep.SecurityIdentity = f.podID
	ep.IPv4 = netip.MustParseAddr("10.0.0.1")
	ep.Options = option.NewIntOptions(&EndpointMutableOptionLibrary)
	ep.status = NewEndpointStatus()
	dp := &regenerationDatapath{}
	ep.lxcMap, ep.PolicyMapPressureUpdater = dp, dp

	oldKey := policy.EgressKey().WithPortProto(u8proto.UDP, 53)
	original := selectors.DistillPolicy(logger, ep, nil)
	require.NoError(t, original.Ready())
	original.CopyMapStateFrom(policy.MapStateMap{oldKey: types.DenyEntry()})
	ep.desiredPolicy, ep.realizedPolicy = original, original
	ep.desiredPolicyRevision = f.repo.GetRevision() - 1

	var syncErr error
	if failSync {
		syncErr = errors.New("test map write failed")
	}
	if shared {
		ep.policyMapFactory = &syncErrorSharedPolicyMap{entries: maps.Collect(original.Entries()), syncErr: syncErr}
	} else {
		pm := &syncErrorPolicyMap{PolicyMap: fakepolicymap.NewFakePolicyMap(), syncErr: syncErr}
		ep.policyMap = pm
		for key, entry := range original.Entries() {
			mapKey := policymap.NewKeyFromPolicyKey(key)
			mapEntry := policymap.NewEntryFromPolicyEntry(mapKey, entry)
			require.NoError(t, pm.Update(&mapKey, &mapEntry))
		}
	}
	return ep, readRegenTestPolicyMap(t, ep)
}

type deferredIdentityProxyUpdate struct {
	*completion.Completion
	deadline         time.Time
	mapRevision      types.SelectorRevision
	selectorRevision types.SelectorRevision
}

type deferredIdentityBuild struct {
	proxyUpdates <-chan deferredIdentityProxyUpdate
	done         <-chan error
	cancel       context.CancelFunc
	proxyReverts int
}

// startDeferredIdentityBuild lets the test acknowledge each proxy submission explicitly.
func startDeferredIdentityBuild(t *testing.T, ep *Endpoint, candidate *policy.EndpointPolicy, failProxyRevert bool, beforeHandoff func(context.Context)) *deferredIdentityBuild {
	t.Helper()
	dir := t.TempDir()
	revision := ep.policyRepo.GetRevision()
	regen := &datapathRegenerationContext{
		policyRevision: revision,
		policyResult: &policyGenerateResult{
			endpointPolicy: candidate,
			identity:       ep.SecurityIdentity.ID,
			policyRevision: revision,
		},
		ctCleaned:  make(chan struct{}),
		currentDir: dir,
		nextDir:    dir,
	}
	ctx, cancel := context.WithCancel(t.Context())
	aliveCtx, stop := context.WithCancel(t.Context())
	ep.aliveCtx = aliveCtx
	proxyUpdates := make(chan deferredIdentityProxyUpdate, 2)
	done := make(chan error, 1)
	build := &deferredIdentityBuild{proxyUpdates: proxyUpdates, done: done, cancel: cancel}
	ep.proxy = &recordingAckRedirectProxy{onPolicy: func(p *policy.EndpointPolicy, wg *completion.WaitGroup) revert.Revertible {
		if beforeHandoff != nil && wg == regen.proxyWaitGroup {
			// Regeneration cancels the proxy context after dropping the endpoint lock,
			// before it finalizes the policy and takes the deferred group.
			cancelProxy := regen.completionCancel
			regen.completionCancel = func() {
				cancelProxy()
				beforeHandoff(ctx)
			}
		}
		deadline, _ := wg.Deadline()
		proxyUpdates <- deferredIdentityProxyUpdate{
			Completion:       wg.AddCompletion(nil),
			deadline:         deadline,
			mapRevision:      p.MapStateSelectorRevision(),
			selectorRevision: p.GetPolicySelectors().Revision,
		}
		if failProxyRevert && wg == regen.proxyWaitGroup {
			return revert.RevertFunc(func() error {
				build.proxyReverts++
				return errors.New("test proxy rollback failed")
			})
		}
		return nil
	}}
	t.Cleanup(func() {
		cancel()
		stop()
		for range done {
		}
		if trigger := ep.dnsHistoryTrigger.Load(); trigger != nil {
			ep.state = StateDisconnected
			trigger.Shutdown()
		}
	})
	go func() {
		defer close(done)
		ep.buildMutex.Lock()
		defer ep.buildMutex.Unlock()
		_, err := ep.regenerateBPF(&regenerationContext{parentContext: ctx, datapathRegenerationContext: regen})
		done <- err
	}()
	return build
}

func (b *deferredIdentityBuild) nextProxyUpdate(t *testing.T) deferredIdentityProxyUpdate {
	t.Helper()
	select {
	case update := <-b.proxyUpdates:
		return update
	case err := <-b.done:
		t.Fatalf("regeneration finished before submitting a proxy update: %v", err)
		return deferredIdentityProxyUpdate{}
	}
}

func TestRegenerateBPFAppliesDeferredIdentityUpdates(t *testing.T) {
	f := newPolicyTestFixture(t)
	selectors := computeSelectorPolicy(t, f, "deferred identity updates")
	enableEnvoyConfig := option.Config.EnableEnvoyConfig
	option.Config.EnableEnvoyConfig = true
	t.Cleanup(func() { option.Config.EnableEnvoyConfig = enableEnvoyConfig })

	sc := f.repo.GetSelectorCache()
	const blockingIdentity, unrelatedIdentity identity.NumericIdentity = 46000, 46001
	resume := make(chan struct{})
	resumeNotifications := sync.OnceFunc(func() { close(resume) })
	defer resumeNotifications()
	sc.AddIdentitySelectorForTest(&blockingSelectorCacheUser{identity: blockingIdentity, resume: resume},
		api.NewESFromLabels(labels.ParseSelectLabel("unrelated")))

	// Publish updates outside the synctest bubbles, where the cache worker runs.
	updates, updated := make(chan identity.IdentityMap), make(chan *sync.WaitGroup)
	defer close(updates)
	go func() {
		for identities := range updates {
			notifications := &sync.WaitGroup{}
			sc.UpdateIdentities(identities, nil, notifications)
			updated <- notifications
		}
	}()
	addIdentity := func(id identity.NumericIdentity, label string) *sync.WaitGroup {
		updates <- identity.IdentityMap{id: labels.ParseLabels(label)}
		return <-updated
	}

	const (
		duringProxyWait = iota
		beforeRegeneration
		afterDeferral
		unrelatedAfterDeferral
		beforeSnapshotRefresh
		duringHandoff
	)
	nackErr := errors.New("proxy rejected policy")
	for i, tc := range []struct {
		name              string
		shared            bool
		updateTiming      int
		regenErr          error
		failSync          bool
		failProxyRevert   bool
		allWaitersCovered bool
		bpfOnlyUpdate     bool
		waitErr           error
	}{
		{name: "sync succeeds"},
		{name: "BPF-only update skips Envoy after full sync", bpfOnlyUpdate: true},
		{name: "caller joins deferred group during handoff", updateTiming: duringHandoff},
		{name: "regeneration covers the deferred update", updateTiming: beforeRegeneration, allWaitersCovered: true},
		{name: "newer waiter waits for deferred apply", updateTiming: afterDeferral},
		{name: "unrelated identity arrives after deferral", updateTiming: unrelatedAfterDeferral, allWaitersCovered: true},
		{name: "proxy snapshot advances beyond the map", updateTiming: beforeSnapshotRefresh},
		{name: "proxy rejects policy", regenErr: nackErr},
		{name: "proxy rejects policy that covered the update", updateTiming: beforeRegeneration, regenErr: nackErr},
		{name: "regeneration canceled", regenErr: context.Canceled},
		{name: "full sync fails", failSync: true},
		{name: "full sync and proxy revert fail", failSync: true, failProxyRevert: true},
		{name: "incremental wait canceled", waitErr: context.Canceled},
		{name: "incremental deadline already expired", waitErr: context.DeadlineExceeded},
		{name: "shared/sync succeeds", shared: true},
		{name: "shared/regeneration covers the deferred update", shared: true, updateTiming: beforeRegeneration, allWaitersCovered: true},
		{name: "shared/proxy rejects policy", shared: true, regenErr: nackErr},
		{name: "shared/regeneration canceled", shared: true, regenErr: context.Canceled},
		{name: "shared/full sync fails", shared: true, failSync: true},
		{name: "shared/full sync and proxy revert fail", shared: true, failSync: true, failProxyRevert: true},
		{name: "shared/incremental wait canceled", shared: true, waitErr: context.Canceled},
		{name: "shared/incremental deadline already expired", shared: true, waitErr: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.bpfOnlyUpdate {
				option.Config.EnableEnvoyConfig = false
				t.Cleanup(func() { option.Config.EnableEnvoyConfig = true })
			}
			synctest.Test(t, func(t *testing.T) {
				ep, before := newDeferredIdentityEndpoint(t, f, selectors, tc.shared, tc.failSync)
				oldRevision := ep.desiredPolicyRevision
				peer := identity.NumericIdentity(45001 + i)
				addPeer := func() {
					addIdentity(peer, "k8s:peer").Wait()
				}

				newKey := policy.EgressKey().WithPortProto(u8proto.TCP, 443)
				candidate := selectors.DistillPolicy(ep.getLogger(), ep, map[string]uint16{"redirect": 12345})
				candidate.CopyMapStateFrom(policy.MapStateMap{newKey: (policy.MapStateEntry{}).WithProxyPort(12345)})
				var pending *sync.WaitGroup
				if tc.updateTiming == beforeSnapshotRefresh {
					// Publish a matching identity while its notifications are queued.
					// Envoy reopens the newer snapshot before BPF can consume the change.
					require.NoError(t, candidate.Ready())
					addIdentity(blockingIdentity, "k8s:unrelated")
					pending = addIdentity(peer, "k8s:peer")
				}
				if tc.updateTiming == beforeRegeneration || tc.updateTiming == unrelatedAfterDeferral {
					addPeer()
				}

				var handoffStarted, resumeHandoff chan struct{}
				var beforeHandoff func(context.Context)
				if tc.updateTiming == duringHandoff {
					handoffStarted, resumeHandoff = make(chan struct{}), make(chan struct{})
					beforeHandoff = func(ctx context.Context) {
						close(handoffStarted)
						select {
						case <-resumeHandoff:
						case <-ctx.Done():
						}
					}
				}

				// Wait until regeneration is blocked on the proxy ACK before registering updates.
				build := startDeferredIdentityBuild(t, ep, candidate, tc.failProxyRevert, beforeHandoff)
				initial := build.nextProxyUpdate(t)
				if pending != nil {
					resumeNotifications()
					pending.Wait()
				}
				synctest.Wait()

				if tc.updateTiming == duringProxyWait || tc.updateTiming == duringHandoff {
					addPeer()
				}

				waitTimeout := time.Minute
				if errors.Is(tc.waitErr, context.DeadlineExceeded) {
					waitTimeout = 0
				}
				waitCtx, cancelWait := context.WithTimeout(t.Context(), waitTimeout)
				defer cancelWait()
				apply := ep.ApplyPolicyMapChanges
				if tc.shared {
					apply = func(wg *completion.WaitGroup) (error, revert.Revertible, uint64) {
						return ep.ApplyPolicyMapChangesBatched(wg, &SharedPolicyBatch{})
					}
				}
				registerUpdate := func() *completion.WaitGroup {
					t.Helper()
					wg := completion.NewWaitGroup(waitCtx)
					err, revertible, revision := apply(wg)
					require.NoError(t, err)
					require.Nil(t, revertible)
					require.Zero(t, revision)
					return wg
				}
				var covered <-chan error
				if tc.updateTiming == afterDeferral {
					// The first waiter is covered by the build. The next needs the new identity.
					older := registerUpdate()
					defer older.Cancel()
					done := make(chan error, 1)
					go func() { done <- older.Wait() }()
					covered = done
					addPeer()
				}
				wg := registerUpdate()
				defer wg.Cancel()
				if tc.updateTiming == unrelatedAfterDeferral {
					addIdentity(unrelatedIdentity, "k8s:unrelated").Wait()
				}
				applied := make(chan error, 2)
				if tc.waitErr == nil {
					go func() { applied <- wg.Wait() }()
				} else {
					if errors.Is(tc.waitErr, context.Canceled) {
						cancelWait()
					}
					require.ErrorIs(t, wg.Wait(), tc.waitErr)
				}
				synctest.Wait()
				require.Empty(t, applied, "identity update finished before map sync")
				if covered != nil {
					require.Empty(t, covered, "covered waiter finished before map sync")
				}
				require.Equal(t, before, readRegenTestPolicyMap(t, ep))

				deferredTimeout := waitTimeout
				if errors.Is(tc.waitErr, context.DeadlineExceeded) {
					deferredTimeout = EndpointGenerationTimeout
				} else if errors.Is(tc.waitErr, context.Canceled) {
					// advance simulated synctest clock
					time.Sleep(time.Second)
				}
				// Releasing the proxy wait lets regeneration sync the map or roll back.
				if errors.Is(tc.regenErr, context.Canceled) {
					build.cancel()
				} else {
					initial.Complete(tc.regenErr)
				}
				if handoffStarted != nil {
					select {
					case <-handoffStarted:
					case err := <-build.done:
						t.Fatalf("regeneration finished before the handoff: %v", err)
					}
					require.Equal(t, mapSyncIdle, ep.policyMapSyncState)
					late := registerUpdate()
					defer late.Cancel()
					go func() { applied <- late.Wait() }()
					require.Empty(t, build.proxyUpdates, "late caller submitted its own proxy update")
					close(resumeHandoff)
				}
				if tc.allWaitersCovered || tc.bpfOnlyUpdate {
					synctest.Wait()
					require.Empty(t, build.proxyUpdates, "deferred apply submitted an unexpected proxy update")
				} else {
					// Waiters beyond the build's coverage need the deferred apply's own ACK.
					deferredUpdate := build.nextProxyUpdate(t)
					synctest.Wait()
					require.Empty(t, build.done, "regeneration finished before the deferred policy update was acknowledged")
					require.Empty(t, applied, "identity update finished before the deferred policy update was acknowledged")
					if covered != nil {
						require.Len(t, covered, 1, "covered waiter should finish before the deferred ACK")
						require.NoError(t, <-covered)
					}
					require.Equal(t, time.Now().Add(deferredTimeout), deferredUpdate.deadline)
					require.NoError(t, deferredUpdate.Complete(nil))
				}

				err := <-build.done
				if tc.waitErr == nil {
					require.NoError(t, <-applied)
					if handoffStarted != nil {
						require.NoError(t, <-applied)
					}
				}
				if tc.failProxyRevert {
					require.Equal(t, 1, build.proxyReverts)
				}
				if tc.failSync {
					require.ErrorContains(t, err, "policymap synchronization failed")
				} else {
					require.ErrorIs(t, err, tc.regenErr)
				}

				peerKey := policy.EgressKey().WithIdentity(peer).WithPortProto(u8proto.TCP, 80)
				entries := readRegenTestPolicyMap(t, ep)
				require.Contains(t, entries, peerKey)
				require.True(t, entries[peerKey].IsDeny())
				if err == nil {
					require.Contains(t, entries, newKey)
					require.Equal(t, f.repo.GetRevision(), ep.desiredPolicyRevision)
				} else {
					// Rollback restores the original map before applying the deferred identity update.
					delete(entries, peerKey)
					require.Equal(t, before, entries)
					require.Equal(t, oldRevision, ep.desiredPolicyRevision)
				}
			})
		})
	}

	t.Run("map revision advances beyond the proxy snapshot", func(t *testing.T) {
		repo := policy.NewPolicyRepository(hivetest.Logger(t), cmtypes.DefaultClusterInfo, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop())
		repo.UpdateIdentities(identity.IdentityMap{f.podID.ID: f.podID.Labels}, nil)
		// Matching peers of an unresolved named port advance the revision without map changes.
		repo.MustAddList(api.Rules{{
			EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("pod")),
			Egress: []api.EgressRule{{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{api.NewESFromLabels(labels.ParseSelectLabel("peer"))},
				},
				ToPorts: []api.PortRule{{Ports: []api.PortProtocol{{Port: "unbound", Protocol: api.ProtoTCP}}}},
			}},
		}})
		selectors, _, err := repo.ComputeSelectorPolicy(f.podID)
		require.NoError(t, err)
		t.Cleanup(selectors.Detach)
		sc := repo.GetSelectorCache()
		sc.Commit()

		ep, _ := newDeferredIdentityEndpoint(t, &policyTestFixture{repo: repo, podID: f.podID}, selectors, false, false)
		candidate := selectors.DistillPolicy(ep.getLogger(), ep, nil)

		// Publish after distilling so the candidate's proxy snapshot stays older.
		var notifications sync.WaitGroup
		sc.UpdateIdentities(identity.IdentityMap{
			45001: labels.ParseLabels("k8s:peer"),
		}, nil, &notifications)
		notifications.Wait()

		synctest.Test(t, func(t *testing.T) {
			build := startDeferredIdentityBuild(t, ep, candidate, false, nil)
			initial := build.nextProxyUpdate(t)
			require.Greater(t, initial.mapRevision, initial.selectorRevision)

			wg := completion.NewWaitGroup(t.Context())
			defer wg.Cancel()
			err, revertible, revision := ep.ApplyPolicyMapChanges(wg)
			require.NoError(t, err)
			require.Nil(t, revertible)
			require.Zero(t, revision)
			applied := make(chan error, 1)
			go func() { applied <- wg.Wait() }()

			require.NoError(t, initial.Complete(nil))
			deferredUpdate := build.nextProxyUpdate(t)
			require.Equal(t, initial.mapRevision, deferredUpdate.selectorRevision)
			synctest.Wait()
			require.Empty(t, applied, "identity update finished before the deferred ACK")
			require.NoError(t, deferredUpdate.Complete(nil))
			require.NoError(t, <-applied)
			require.NoError(t, <-build.done)

			entries, err := ep.policyMap.DumpToMapStateMap()
			require.NoError(t, err)
			require.Empty(t, entries)
		})
	})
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

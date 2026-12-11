// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/crypto/certificatemanager"
	fakeipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/fake"
	"github.com/cilium/cilium/pkg/endpoint"
	fakeendpoint "github.com/cilium/cilium/pkg/endpoint/fake"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	envoypolicy "github.com/cilium/cilium/pkg/envoy/policy"
	"github.com/cilium/cilium/pkg/fqdn/rules"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/maps/policymap"
	fakepolicymap "github.com/cilium/cilium/pkg/maps/policymap/fake"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/compute"
	proxyendpoint "github.com/cilium/cilium/pkg/proxy/endpoint"
	"github.com/cilium/cilium/pkg/revert"
	testcompute "github.com/cilium/cilium/pkg/testutils/compute"
	testidentity "github.com/cilium/cilium/pkg/testutils/identity"
	testmonitor "github.com/cilium/cilium/pkg/testutils/monitor"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	fakewireguard "github.com/cilium/cilium/pkg/wireguard/fake"
)

type policyCompletionOwner string

func (o policyCompletionOwner) ID() string {
	return string(o)
}

func (policyCompletionOwner) CleanupAfterWait(*completion.Completion) {}

type recordingEndpointProxy struct {
	mu lock.Mutex

	syncErrByEndpoint map[uint64]error
	completions       map[uint64]*completion.Completion
	revertCalls       map[uint64]int
	finalizeCalls     map[uint64]int

	updatesSeen     int
	expectedUpdates int
	updatesObserved chan struct{}
}

func newRecordingEndpointProxy() *recordingEndpointProxy {
	return &recordingEndpointProxy{
		syncErrByEndpoint: make(map[uint64]error),
		completions:       make(map[uint64]*completion.Completion),
		revertCalls:       make(map[uint64]int),
		finalizeCalls:     make(map[uint64]int),
	}
}

func (p *recordingEndpointProxy) expectUpdates(expected int) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.completions = make(map[uint64]*completion.Completion)
	p.revertCalls = make(map[uint64]int)
	p.finalizeCalls = make(map[uint64]int)
	p.updatesSeen = 0
	p.expectedUpdates = expected
	p.updatesObserved = make(chan struct{})
}

func (p *recordingEndpointProxy) setSynchronousError(endpointID uint64, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil {
		delete(p.syncErrByEndpoint, endpointID)
		return
	}
	p.syncErrByEndpoint[endpointID] = err
}

func (p *recordingEndpointProxy) waitForUpdates(t *testing.T) {
	t.Helper()

	p.mu.Lock()
	ch := p.updatesObserved
	p.mu.Unlock()

	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for proxy update calls")
	}
}

func (p *recordingEndpointProxy) completeUpdate(t *testing.T, endpointID uint64, err error) {
	t.Helper()

	p.mu.Lock()
	comp := p.completions[endpointID]
	p.mu.Unlock()

	require.NotNilf(t, comp, "missing completion for endpoint %d", endpointID)
	comp.Complete(err)
}

func (p *recordingEndpointProxy) revertCount(endpointID uint64) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.revertCalls[endpointID]
}

func (p *recordingEndpointProxy) finalizeCount(endpointID uint64) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.finalizeCalls[endpointID]
}

func (p *recordingEndpointProxy) totalCallbackCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	total := 0
	for _, count := range p.revertCalls {
		total += count
	}
	for _, count := range p.finalizeCalls {
		total += count
	}
	return total
}

func (p *recordingEndpointProxy) CreateOrUpdateRedirect(l4 policy.ProxyPolicy, id string, epID uint16, wg *completion.WaitGroup) (proxyPort uint16, err error, revertFunc revert.RevertFunc) {
	return 0, nil, nil
}

func (p *recordingEndpointProxy) RemoveRedirect(id string) {}

func (p *recordingEndpointProxy) AckRedirects(context.Context, map[string]uint16) error {
	return nil
}

type recordingPolicyRevertible struct {
	proxy      *recordingEndpointProxy
	endpointID uint64
}

func (r recordingPolicyRevertible) Revert() error {
	r.proxy.mu.Lock()
	defer r.proxy.mu.Unlock()
	r.proxy.revertCalls[r.endpointID]++
	return nil
}

func (r recordingPolicyRevertible) Finalize() {
	r.proxy.mu.Lock()
	defer r.proxy.mu.Unlock()
	r.proxy.finalizeCalls[r.endpointID]++
}

func (p *recordingEndpointProxy) UpdateNetworkPolicy(ctx context.Context, ep proxyendpoint.EndpointUpdater, epp *policy.EndpointPolicy, wg *completion.WaitGroup) (error, revert.Revertible) {
	endpointID := ep.GetID()

	p.mu.Lock()
	err := p.syncErrByEndpoint[endpointID]
	trackUpdates := p.expectedUpdates > 0
	if err == nil && wg != nil && trackUpdates {
		p.completions[endpointID] = wg.AddCompletion(policyCompletionOwner("network-policy-update"))
	}
	if trackUpdates {
		p.updatesSeen++
	}
	if trackUpdates && p.updatesSeen == p.expectedUpdates && p.updatesObserved != nil {
		close(p.updatesObserved)
	}
	p.mu.Unlock()

	if err != nil {
		return err, nil
	}

	return nil, recordingPolicyRevertible{proxy: p, endpointID: endpointID}
}

func (p *recordingEndpointProxy) RemoveNetworkPolicy(ctx context.Context, ep proxyendpoint.EndpointInfoSource) {
}

func (p *recordingEndpointProxy) UpdateSDP(rules map[identity.NumericIdentity]policy.SelectorPolicy) {
}

func (p *recordingEndpointProxy) GetListenerProxyPort(listener string) uint16 {
	return 0
}

func (p *recordingEndpointProxy) IsSDPEnabled() bool {
	return false
}

func (p *recordingEndpointProxy) updateCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.updatesSeen
}

func newUpdatePolicyMapsTestRepo(t *testing.T, withL7Rules bool) (*policy.Repository, identitymanager.IDManager, compute.PolicyRecomputer) {
	t.Helper()
	t.Chdir(t.TempDir())

	logger := hivetest.Logger(t)
	idmgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(
		logger,
		cmtypes.DefaultClusterInfo,
		nil,
		nil,
		envoypolicy.NewEnvoyL7RulesTranslator(logger, certificatemanager.NewMockSecretManagerInline()),
		idmgr,
		testpolicy.NewPolicyMetricsNoop(),
	)
	fetcher := testcompute.InstantiateCellForTesting(t, logger, "endpointmanager", "endpoint policy updates", repo, idmgr)

	oldPolicyMode := policy.GetPolicyEnabled()
	policy.SetPolicyEnabled(option.DefaultEnforcement)
	t.Cleanup(func() {
		policy.SetPolicyEnabled(oldPolicyMode)
	})

	portRule := api.PortRule{
		Ports: []api.PortProtocol{{
			Port:     "80",
			Protocol: api.ProtoTCP,
		}},
	}
	if withL7Rules {
		portRule.Rules = &api.L7Rules{
			HTTP: []api.PortRuleHTTP{{
				Path:   "/",
				Method: "GET",
			}},
		}
	}
	repo.MustAddList(api.Rules{{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{{
			ToPorts: []api.PortRule{portRule},
		}},
	}})

	return repo, idmgr, fetcher
}

type initialPolicyMapFactory struct{ policymap.Factory }

func (initialPolicyMapFactory) OpenEndpoint(uint16) (policymap.PolicyMap, error) {
	return fakepolicymap.NewFakePolicyMap(), nil
}

func newUpdatePolicyMapsTestEndpoint(t *testing.T, mgr *endpointManager, repo policy.PolicyRepository, idmgr identitymanager.IDManager, fetcher compute.PolicyRecomputer, proxy endpoint.EndpointProxy, modelID int, addr netip.Addr) *endpoint.Endpoint {
	t.Helper()

	model := newTestEndpointModel(modelID, endpoint.StateWaitingForIdentity)
	ep, err := endpoint.NewEndpointFromChangeModel(endpoint.EndpointParams{
		Logger:          hivetest.Logger(t),
		EPBuildQueue:    endpoint.NewEndpointBuildQueue(),
		Orchestrator:    &fakeendpoint.FakeOrchestrator{},
		PolicyRepo:      repo,
		PolicyFetcher:   fetcher,
		IdentityManager: idmgr,
		IPSecConfig:     fakeipsec.Config{},
		WgConfig:        &fakewireguard.Config{},
		CTMapGC:         ctmap.NewFakeGCRunner(),
		Allocator:       testidentity.NewMockIdentityAllocator(nil),
		KVStoreSynchronizer: ipcache.NewIPIdentitySynchronizer(
			hivetest.Logger(t),
			kvstore.SetupDummy(t, kvstore.DisabledBackendName),
		),
		CompilationLock:  &lock.RWMutex{},
		MonitorAgent:     &testmonitor.TestMonitorAgent{},
		PolicyMapFactory: initialPolicyMapFactory{},
	}, rules.NewDNSRulesService(mgr.logger, nil, repo), proxy, model, nil)
	require.NoError(t, err)

	ep.Start(uint16(model.ID))
	t.Cleanup(ep.Stop)

	ep.IPv4 = addr
	ep.SetIdentity(identity.NewIdentityFromLabelArray(identity.NumericIdentity(1000+modelID), labels.ParseLabelArray("k8s:bar")))

	err = mgr.expose(ep)
	require.NoError(t, err)

	success := <-ep.RegenerateIfAlive(&regeneration.ExternalRegenerationMetadata{
		Reason:            regeneration.ReasonPolicyUpdate,
		RegenerationLevel: regeneration.RegenerateWithoutDatapath,
	})
	require.True(t, success)

	return ep
}

func TestUpdatePolicyMapsResolvesDeferredNetworkPolicyCallbacks(t *testing.T) {
	for _, tt := range []struct {
		name          string
		waitErr       error
		wantReverts   int
		wantFinalizes int
	}{
		{name: "successful wait", wantFinalizes: 1},
		{name: "proxy rejection", waitErr: errors.New("proxy wait failed"), wantReverts: 1},
		{name: "timeout", waitErr: context.DeadlineExceeded, wantFinalizes: 1},
		{name: "cancellation", waitErr: context.Canceled, wantReverts: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logger := hivetest.Logger(t)
			mgr := New(logger, nil, &dummyEpSyncher{}, nil, nil, nil, defaultEndpointManagerConfig)
			repo, idmgr, fetcher := newUpdatePolicyMapsTestRepo(t, true)
			proxy := newRecordingEndpointProxy()

			ep1 := newUpdatePolicyMapsTestEndpoint(t, mgr, repo, idmgr, fetcher, proxy, 101, netip.MustParseAddr("10.0.0.1"))
			ep2 := newUpdatePolicyMapsTestEndpoint(t, mgr, repo, idmgr, fetcher, proxy, 102, netip.MustParseAddr("10.0.0.2"))

			proxy.expectUpdates(2)
			if errors.Is(tt.waitErr, context.DeadlineExceeded) {
				mgr.config.EndpointPolicyUpdateTimeout = 100 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			errCh := make(chan error, 1)
			go func() {
				errCh <- mgr.UpdatePolicyMaps(ctx)
			}()

			proxy.waitForUpdates(t)
			if !errors.Is(tt.waitErr, context.DeadlineExceeded) {
				require.Zero(t, proxy.totalCallbackCount())
			}
			require.Zero(t, ep1.GetModel().Status.Policy.ProxyPolicyRevision)
			require.Zero(t, ep2.GetModel().Status.Policy.ProxyPolicyRevision)
			switch {
			case tt.waitErr == nil:
				proxy.completeUpdate(t, ep1.GetID(), nil)
				proxy.completeUpdate(t, ep2.GetID(), nil)
			case errors.Is(tt.waitErr, context.DeadlineExceeded):
				// Leave both updates pending until the configured timeout expires.
			case errors.Is(tt.waitErr, context.Canceled):
				cancel()
			default:
				proxy.completeUpdate(t, ep1.GetID(), tt.waitErr)
			}

			require.ErrorIs(t, <-errCh, tt.waitErr)
			var wantProxyRevision int64
			if tt.waitErr == nil {
				wantProxyRevision = int64(repo.GetRevision())
			}
			for _, ep := range []*endpoint.Endpoint{ep1, ep2} {
				require.Equal(t, tt.wantReverts, proxy.revertCount(ep.GetID()))
				require.Equal(t, tt.wantFinalizes, proxy.finalizeCount(ep.GetID()))
				require.Equal(t, wantProxyRevision, ep.GetModel().Status.Policy.ProxyPolicyRevision)
			}
		})
	}
}

func TestUpdatePolicyMapsDoesNotDeferCallbacksForSynchronousApplyFailure(t *testing.T) {
	logger := hivetest.Logger(t)
	mgr := New(logger, nil, &dummyEpSyncher{}, nil, nil, nil, defaultEndpointManagerConfig)
	repo, idmgr, fetcher := newUpdatePolicyMapsTestRepo(t, true)
	proxy := newRecordingEndpointProxy()

	ep1 := newUpdatePolicyMapsTestEndpoint(t, mgr, repo, idmgr, fetcher, proxy, 301, netip.MustParseAddr("10.0.2.1"))
	ep2 := newUpdatePolicyMapsTestEndpoint(t, mgr, repo, idmgr, fetcher, proxy, 302, netip.MustParseAddr("10.0.2.2"))

	proxy.expectUpdates(2)
	proxy.setSynchronousError(ep1.GetID(), errors.New("sync proxy error"))

	errCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		errCh <- mgr.UpdatePolicyMaps(ctx)
	}()

	proxy.waitForUpdates(t)
	require.Zero(t, proxy.totalCallbackCount())

	proxy.completeUpdate(t, ep2.GetID(), nil)

	require.NoError(t, <-errCh)
	require.Equal(t, 0, proxy.revertCount(ep1.GetID()))
	require.Equal(t, 0, proxy.finalizeCount(ep1.GetID()))
	require.Equal(t, 0, proxy.revertCount(ep2.GetID()))
	require.Equal(t, 1, proxy.finalizeCount(ep2.GetID()))
	require.Zero(t, ep1.GetModel().Status.Policy.ProxyPolicyRevision)
	require.Equal(t, int64(repo.GetRevision()), ep2.GetModel().Status.Policy.ProxyPolicyRevision)
}

// TestIncrementalProxyPolicyUpdateNoL7Rule verifies that when an endpoint has no L7 rules,
// incremental policy updates are sent to Envoy only when EnvoyConfig is enabled.
func TestIncrementalProxyPolicyUpdateNoL7Rule(t *testing.T) {
	logger := hivetest.Logger(t)
	repo, idmgr, fetcher := newUpdatePolicyMapsTestRepo(t, false)

	setEnvoyConfigOption := func(t *testing.T, value bool) {
		oldValue := option.Config.EnableEnvoyConfig
		option.Config.EnableEnvoyConfig = value
		t.Cleanup(func() { option.Config.EnableEnvoyConfig = oldValue })
	}

	t.Run("EnvoyConfigDisabled", func(t *testing.T) {
		setEnvoyConfigOption(t, false)
		mgr := New(logger, nil, &dummyEpSyncher{}, nil, nil, nil, defaultEndpointManagerConfig)
		proxy := newRecordingEndpointProxy()

		ep := newUpdatePolicyMapsTestEndpoint(t, mgr, repo, idmgr, fetcher, proxy, 401, netip.MustParseAddr("10.0.3.1"))

		// Enable tracking so we can detect if the proxy is unexpectedly called.
		proxy.expectUpdates(1)
		require.NoError(t, mgr.UpdatePolicyMaps(t.Context()))

		// With EnvoyConfig disabled and no L7 rules, no update should be sent to the proxy.
		require.Equal(t, 0, proxy.updateCount())
		require.Zero(t, ep.GetModel().Status.Policy.ProxyPolicyRevision)
	})

	t.Run("EnvoyConfigEnabled", func(t *testing.T) {
		setEnvoyConfigOption(t, true)
		mgr := New(logger, nil, &dummyEpSyncher{}, nil, nil, nil, defaultEndpointManagerConfig)
		proxy := newRecordingEndpointProxy()

		ep := newUpdatePolicyMapsTestEndpoint(t, mgr, repo, idmgr, fetcher, proxy, 402, netip.MustParseAddr("10.0.3.2"))
		proxy.expectUpdates(1)

		errCh := make(chan error, 1)
		go func() {
			errCh <- mgr.UpdatePolicyMaps(t.Context())
		}()

		// With EnvoyConfig enabled, the proxy must receive the incremental update even
		// though there are no L7 rules.
		proxy.waitForUpdates(t)
		proxy.completeUpdate(t, ep.GetID(), nil)

		require.NoError(t, <-errCh)
		require.Equal(t, 1, proxy.updateCount())
		require.Equal(t, int64(repo.GetRevision()), ep.GetModel().Status.Policy.ProxyPolicyRevision)
	})
}

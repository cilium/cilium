// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import (
	"iter"
	"net/netip"
	"sync"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	fakeipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/fake"
	"github.com/cilium/cilium/pkg/endpoint"
	fakeendpoint "github.com/cilium/cilium/pkg/endpoint/fake"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	fqdnrestore "github.com/cilium/cilium/pkg/fqdn/restore"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/maps/policymap"
	fakepolicymap "github.com/cilium/cilium/pkg/maps/policymap/fake"
	monitoragent "github.com/cilium/cilium/pkg/monitor/agent"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
	testcompute "github.com/cilium/cilium/pkg/testutils/compute"
	testidentity "github.com/cilium/cilium/pkg/testutils/identity"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	fakewireguard "github.com/cilium/cilium/pkg/wireguard/fake"
)

// sharedPolicyRecorder records the syncs of endpoints to the shared policy map.
type sharedPolicyRecorder struct {
	fakepolicymap.Factory

	mu       lock.Mutex
	syncs    []uint16
	batches  [][]uint16
	prepared map[*policymap.EndpointOverlay]uint16
}

func (f *sharedPolicyRecorder) SharedPolicyEnabled() bool { return true }

func (f *sharedPolicyRecorder) SyncEndpointOverlay(epID uint16, _ iter.Seq2[policytypes.Key, policytypes.MapStateEntry]) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncs = append(f.syncs, epID)
	return nil
}

func (f *sharedPolicyRecorder) PrepareEndpointOverlay(epID uint16, _ iter.Seq2[policytypes.Key, policytypes.MapStateEntry]) *policymap.EndpointOverlay {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := new(policymap.EndpointOverlay)
	f.prepared[o] = epID
	return o
}

func (f *sharedPolicyRecorder) SyncEndpointOverlays(overlays []*policymap.EndpointOverlay) []error {
	f.mu.Lock()
	defer f.mu.Unlock()
	epIDs := make([]uint16, len(overlays))
	for i, o := range overlays {
		epIDs[i] = f.prepared[o]
	}
	f.batches = append(f.batches, epIDs)
	return make([]error, len(overlays))
}

func (f *sharedPolicyRecorder) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncs, f.batches = nil, nil
}

type noopDNSRulesAPI struct{}

func (noopDNSRulesAPI) GetDNSRules(uint16) fqdnrestore.DNSRules { return nil }
func (noopDNSRulesAPI) RemoveRestoredDNSRules(uint16)           {}

type noopMonitorAgent struct {
	monitoragent.Agent
}

func (noopMonitorAgent) SendEvent(int, any) error { return nil }

// TestUpdatePolicyMapsSharedPolicyBatch checks that UpdatePolicyMaps skips endpoints whose
// initial policy regeneration has not finished yet, syncs realized endpoints whose policy
// changed to the shared policy map in one batch, and does not sync unchanged endpoints.
func TestUpdatePolicyMapsSharedPolicyBatch(t *testing.T) {
	origStateDir := option.Config.StateDir
	option.Config.StateDir = t.TempDir()
	t.Cleanup(func() { option.Config.StateDir = origStateDir })

	logger := hivetest.Logger(t)
	idmgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, idmgr, testpolicy.NewPolicyMetricsNoop())
	fetcher := testcompute.InstantiateCellForTesting(t, logger, "endpointmanager", "shared policy batch", repo, idmgr)
	oldPolicyMode := policy.GetPolicyEnabled()
	policy.SetPolicyEnabled(option.DefaultEnforcement)
	t.Cleanup(func() { policy.SetPolicyEnabled(oldPolicyMode) })

	// Endpoints with the "bar" label allow ingress from identities with the "peer" label.
	repo.MustAddList(api.Rules{{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{{
			IngressCommonRule: api.IngressCommonRule{
				FromEndpoints: []api.EndpointSelector{api.NewESFromLabels(labels.ParseSelectLabel("peer"))},
			},
		}},
	}})

	factory := &sharedPolicyRecorder{prepared: make(map[*policymap.EndpointOverlay]uint16)}
	mgr := New(logger, nil, &dummyEpSyncher{}, nil, nil, nil, defaultEndpointManagerConfig)
	buildQueue := endpoint.NewEndpointBuildQueue()

	newEP := func(id int, addr string, q endpoint.EndpointBuildQueue) *endpoint.Endpoint {
		model := newTestEndpointModel(id, endpoint.StateWaitingForIdentity)
		ep, err := endpoint.NewEndpointFromChangeModel(endpoint.EndpointParams{
			Logger:           logger,
			EPBuildQueue:     q,
			Orchestrator:     &fakeendpoint.FakeOrchestrator{},
			CompilationLock:  &lock.RWMutex{},
			MonitorAgent:     noopMonitorAgent{},
			PolicyRepo:       repo,
			PolicyFetcher:    fetcher,
			PolicyMapFactory: factory,
			IdentityManager:  idmgr,
			IPSecConfig:      fakeipsec.Config{},
			WgConfig:         &fakewireguard.Config{},
			CTMapGC:          ctmap.NewFakeGCRunner(),
			Allocator:        testidentity.NewMockIdentityAllocator(nil),
			KVStoreSynchronizer: ipcache.NewIPIdentitySynchronizer(
				logger,
				kvstore.SetupDummy(t, kvstore.DisabledBackendName),
			),
		}, noopDNSRulesAPI{}, nil, model, nil)
		require.NoError(t, err)
		ep.Start(uint16(model.ID))
		t.Cleanup(ep.Stop)
		ep.IPv4 = netip.MustParseAddr(addr)
		ep.SetIdentity(identity.NewIdentityFromLabelArray(identity.NumericIdentity(1000+id), labels.ParseLabelArray("k8s:bar")))
		require.NoError(t, mgr.expose(ep))
		require.True(t, <-ep.RegenerateIfAlive(&regeneration.ExternalRegenerationMetadata{
			Reason:            regeneration.ReasonPolicyUpdate,
			RegenerationLevel: regeneration.RegenerateWithoutDatapath,
		}))
		return ep
	}

	// An endpoint whose regeneration has not completed (only ComputeInitialPolicy ran)
	// must not have its unrealized policy synced prematurely by UpdatePolicyMaps.
	_ = newEP(500, "10.0.4.100", &endpoint.MockEndpointBuildQueue{})
	factory.reset()
	require.NoError(t, mgr.UpdatePolicyMaps(t.Context()))
	require.Empty(t, factory.syncs)
	require.Empty(t, factory.batches)

	// Endpoints whose regeneration completed sync their initial policy during regeneration.
	eps := []*endpoint.Endpoint{
		newEP(501, "10.0.4.1", buildQueue),
		newEP(502, "10.0.4.2", buildQueue),
	}
	require.Contains(t, factory.syncs, eps[0].ID)
	require.Contains(t, factory.syncs, eps[1].ID)
	require.NotContains(t, factory.syncs, uint16(500))

	// Nothing changed since regeneration.
	factory.reset()
	require.NoError(t, mgr.UpdatePolicyMaps(t.Context()))
	require.Empty(t, factory.syncs)
	require.Empty(t, factory.batches)

	// A new peer changes the policy of both realized endpoints (and skips the unrealized one).
	wg := &sync.WaitGroup{}
	repo.GetSelectorCache().UpdateIdentities(identity.IdentityMap{
		identity.NumericIdentity(1600): labels.NewLabelsFromModel([]string{"k8s:peer"}),
	}, nil, wg)
	wg.Wait()
	factory.reset()
	require.NoError(t, mgr.UpdatePolicyMaps(t.Context()))
	require.Empty(t, factory.syncs, "the endpoints are not synced one by one")
	require.Len(t, factory.batches, 1)
	require.ElementsMatch(t, []uint16{eps[0].ID, eps[1].ID}, factory.batches[0])

	factory.reset()
	require.NoError(t, mgr.UpdatePolicyMaps(t.Context()))
	require.Empty(t, factory.syncs)
	require.Empty(t, factory.batches)
}

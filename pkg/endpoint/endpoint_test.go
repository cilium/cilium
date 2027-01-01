// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sTypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/annotation"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	fakebandwidth "github.com/cilium/cilium/pkg/datapath/linux/bandwidth/fake"
	fakeipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/fake"
	fakeendpoint "github.com/cilium/cilium/pkg/endpoint/fake"
	endpoint "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/eventqueue"
	fqdnrestore "github.com/cilium/cilium/pkg/fqdn/restore"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/cache"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/k8s"
	ciliumio "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	fakepolicymap "github.com/cilium/cilium/pkg/maps/policymap/fake"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/compute"
	proxyendpoint "github.com/cilium/cilium/pkg/proxy/endpoint"
	"github.com/cilium/cilium/pkg/testutils"
	testcompute "github.com/cilium/cilium/pkg/testutils/compute"
	testidentity "github.com/cilium/cilium/pkg/testutils/identity"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	ciliumTypes "github.com/cilium/cilium/pkg/types"
	"github.com/cilium/cilium/pkg/u8proto"
	fakewireguard "github.com/cilium/cilium/pkg/wireguard/fake"
)

type EndpointSuite struct {
	orchestrator endpoint.Orchestrator
	repo         policy.PolicyRepository
	fetcher      compute.PolicyRecomputer
	mgr          *cache.CachingIdentityAllocator
}

func TestAPICanModifyConfig(t *testing.T) {
	tests := []struct {
		name       string
		dropNotify bool
		options    models.ConfigurationMap
		wantErr    string
	}{
		{
			name:       "disable drop notifications",
			dropNotify: true,
			options:    models.ConfigurationMap{option.DropNotify: "0"},
		},
		{
			name:    "enable drop notifications",
			options: models.ConfigurationMap{option.DropNotify: "1"},
		},
		{
			name:       "unchanged drop notifications",
			dropNotify: true,
			options:    models.ConfigurationMap{option.DropNotify: "1"},
		},
		{
			name:    "enable trace notifications",
			options: models.ConfigurationMap{option.TraceNotify: "1"},
		},
		{
			name:    "unchanged protected option",
			options: models.ConfigurationMap{option.SourceIPVerification: "1"},
		},
		{
			name:    "change protected option",
			options: models.ConfigurationMap{option.SourceIPVerification: "0"},
			wantErr: "SourceIPVerification cannot be modified for endpoints with reserved labels",
		},
		{
			name:       "change drop notifications and protected option",
			dropNotify: true,
			options: models.ConfigurationMap{
				option.DropNotify:           "0",
				option.SourceIPVerification: "0",
			},
			wantErr: "SourceIPVerification cannot be modified for endpoints with reserved labels",
		},
	}

	lib := option.GetEndpointMutableOptionLibrary()
	for _, label := range []string{"host", "health"} {
		for _, tt := range tests {
			t.Run(label+"/"+tt.name, func(t *testing.T) {
				ep := &Endpoint{
					labels: labels.OpLabels{
						OrchestrationIdentity: labels.Map2Labels(map[string]string{label: ""}, labels.LabelSourceReserved),
					},
					Options: option.NewIntOptions(&lib),
				}
				ep.Options.SetBool(option.DropNotify, tt.dropNotify)
				ep.Options.SetBool(option.SourceIPVerification, true)

				err := ep.APICanModifyConfig(tt.options)
				if tt.wantErr != "" {
					require.EqualError(t, err, tt.wantErr)
				} else {
					require.NoError(t, err)
				}
			})
		}
	}
}

func TestGetPolicyNamesCachesAddresses(t *testing.T) {
	tests := []struct {
		name string
		ep   *Endpoint
		want []string
	}{
		{
			name: "dual stack",
			ep: &Endpoint{
				IPv4: netip.MustParseAddr("192.0.2.1"),
				IPv6: netip.MustParseAddr("2001:db8::1"),
			},
			want: []string{"2001:db8::1", "192.0.2.1"},
		},
		{
			name: "IPv4 only",
			ep: &Endpoint{
				IPv4: netip.MustParseAddr("192.0.2.1"),
			},
			want: []string{"192.0.2.1"},
		},
		{
			name: "IPv6 only",
			ep: &Endpoint{
				IPv4: netip.MustParseAddr("2001:db8::1"),
			},
			want: []string{"2001:db8::1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first := tt.ep.GetPolicyNames()
			second := tt.ep.GetPolicyNames()

			require.Equal(t, tt.want, first)
			require.Equal(t, len(first), cap(first))
			require.Same(t, &first[0], &second[0])
		})
	}
}

func setupEndpointSuite(tb testing.TB) *EndpointSuite {
	testutils.IntegrationTest(tb)
	logger := hivetest.Logger(tb)

	idmgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, idmgr, testpolicy.NewPolicyMetricsNoop())
	s := &EndpointSuite{
		orchestrator: &fakeendpoint.FakeOrchestrator{},
		repo:         repo,
		mgr:          cache.NewCachingIdentityAllocator(logger, &testidentity.IdentityAllocatorOwnerMock{}, cache.NewTestAllocatorConfig()),
	}
	s.fetcher = testcompute.InstantiateCellForTesting(tb, logger, "endpoint", "setupEndpointSuite", repo, idmgr)

	// GetConfig the default labels prefix filter
	err := labelsfilter.ParseLabelPrefixCfg(logger, nil, nil, "")
	if err != nil {
		panic("ParseLabelPrefixCfg() failed")
	}

	// Register metrics once before running the suite
	metrics.NewLegacyMetrics().EndpointStateCount.SetEnabled(true)

	/* Required to test endpoint CEP policy model */
	client := kvstore.SetupDummy(tb, "etcd")
	// The nils are only used by k8s CRD identities. We default to kvstore.
	<-s.mgr.InitIdentityAllocator(nil, client)

	tb.Cleanup(func() {
		metrics.NewLegacyMetrics().EndpointStateCount.SetEnabled(false)
		s.mgr.Close()
	})

	return s
}

func TestEndpointStatus(t *testing.T) {
	setupEndpointSuite(t)

	eps := NewEndpointStatus()

	require.Equal(t, "OK", eps.String())

	sts := &statusLogMsg{
		Status: Status{
			Code: OK,
			Msg:  "BPF Program compiled",
			Type: BPF,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "OK", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: Failure,
			Msg:  "BPF Program failed to compile",
			Type: BPF,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: OK,
			Msg:  "Policy compiled",
			Type: Policy,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	// An OK message with priority Other can't hide a High Failure message.
	for i := 0; i <= maxLogs; i++ {
		st := &statusLogMsg{
			Status: Status{
				Code: OK,
				Msg:  "Other thing compiled",
				Type: Other,
			},
			Timestamp: time.Now(),
		}
		eps.addStatusLog(st)
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: Failure,
			Msg:  "Policy failed",
			Type: Policy,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: OK,
			Msg:  "BPF Program compiled",
			Type: BPF,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	// BPF might be ok but the policy is still in fail mode.
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: Failure,
			Msg:  "Policy failed",
			Type: Policy,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: OK,
			Msg:  "Policy compiled",
			Type: Policy,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "OK", eps.String())
}

func createEndpointParams(tb testing.TB, o endpoint.Orchestrator, r policy.PolicyRepository, fetcher compute.PolicyRecomputer) EndpointParams {
	tb.Helper()
	logger := hivetest.Logger(tb)
	return EndpointParams{
		Logger:           logger,
		EPBuildQueue:     &MockEndpointBuildQueue{},
		Orchestrator:     o,
		PolicyRepo:       r,
		PolicyFetcher:    fetcher,
		PolicyMapFactory: &fakepolicymap.Factory{},
		IdentityManager:  identitymanager.NewIDManager(logger),
		BandwidthManager: &fakebandwidth.Manager{},
		IPSecConfig:      fakeipsec.Config{},
		WgConfig:         fakewireguard.Config{},
		CTMapGC:          ctmap.NewFakeGCRunner(),
		Allocator:        testidentity.NewMockIdentityAllocator(nil),
		LocalNodeStore:   node.NewTestLocalNodeStore(node.LocalNode{}),
		KVStoreSynchronizer: ipcache.NewIPIdentitySynchronizer(
			logger,
			kvstore.SetupDummy(tb, kvstore.DisabledBackendName),
		),
	}
}

func createTestEndpointParams(tb testing.TB) EndpointParams {
	s := setupEndpointSuite(tb)
	return createEndpointParams(tb, s.orchestrator, s.repo, s.fetcher)
}

func TestEndpointDatapathOptions(t *testing.T) {
	s := setupEndpointSuite(t)

	p := createEndpointParams(t, s.orchestrator, s.repo, s.fetcher)
	p.Allocator = s.mgr
	e, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, &models.EndpointChangeRequest{
		DatapathConfiguration: &models.EndpointDatapathConfiguration{
			DisableSipVerification: true,
		},
	}, nil)
	require.NoError(t, err)
	require.Equal(t, option.OptionDisabled, e.Options.GetValue(option.SourceIPVerification))
}

// TestApplySourceIPVerificationFromAnnotation tests the ApplySourceIPVerificationFromAnnotation method
// which handles pod annotation for source IP verification with namespace permission gate.
// The method returns true if the option value was actually changed, false otherwise.
func TestApplySourceIPVerificationFromAnnotation(t *testing.T) {
	s := setupEndpointSuite(t)
	logger := hivetest.Logger(t)

	tests := []struct {
		name                string
		initialOptionValue  option.OptionSetting // The endpoint's initial SIP verification setting
		podAnnotations      map[string]string
		nsAnnotations       map[string]string
		expectedChanged     bool                 // Whether the value should change (return value)
		expectedOptionValue option.OptionSetting // Expected option value after applying annotation
	}{
		// Namespace permission gate tests
		{
			name:                "ns allows + pod=true: disable SIP",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionDisabled,
		},
		{
			name:                "ns allows + pod=false: enable SIP",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "false"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionEnabled,
		},
		{
			name:                "ns NOT allows + pod=true: use global default (ignored)",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{}, // No namespace permission
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled, // Pod annotation ignored, stays at global default
		},
		{
			name:                "ns NOT allows + pod=true: reset from disabled to global default",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{}, // No namespace permission
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionEnabled, // Pod annotation ignored, reset to global default
		},
		{
			name:                "ns=false + pod=true: use global default (ns explicitly denies)",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "false"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled, // Pod annotation ignored
		},
		{
			name:                "ns=1 + pod=1: disable SIP (ParseBool accepts)",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "1"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "1"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionDisabled,
		},
		{
			name:                "ns allows + pod=0: enable SIP",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "0"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionEnabled,
		},
		{
			name:                "ns allows + no pod annotation: use global default",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled,
		},
		{
			name:                "ns allows + pod invalid: use global default",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "invalid"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionEnabled, // Reset to global default
		},
		{
			name:                "ns allows + pod with spaces: disable SIP",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: " true "},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: " true "},
			expectedChanged:     true,
			expectedOptionValue: option.OptionDisabled,
		},
		{
			name:                "nil ns annotations: use global default",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       nil,
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled, // Pod annotation ignored
		},
		{
			name:                "both nil: no change when same as global",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       nil,
			podAnnotations:      nil,
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled,
		},
		{
			name:                "ns allows + already correct value: no change",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionDisabled,
		},
		{
			name:                "ns=invalid + pod=true: use global default (invalid ns value)",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "invalid"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled, // Invalid NS value treated as not allowed
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Save original global config and restore after test
			originalValue := option.Config.Opts.GetValue(option.SourceIPVerification)
			defer func() {
				option.Config.Opts.SetValidated(option.SourceIPVerification, originalValue)
			}()

			// Set global default to Enabled for predictable testing
			option.Config.Opts.SetValidated(option.SourceIPVerification, option.OptionEnabled)

			// Create a minimal endpoint for testing
			model := newTestEndpointModel(100, StateWaitingForIdentity)
			p := EndpointParams{
				Logger:          logger,
				EPBuildQueue:    &MockEndpointBuildQueue{},
				Orchestrator:    s.orchestrator,
				IdentityManager: identitymanager.NewIDManager(logger),
				PolicyRepo:      s.repo,
				Allocator:       testidentity.NewMockIdentityAllocator(nil),
				CTMapGC:         ctmap.NewFakeGCRunner(),
				WgConfig:        fakewireguard.Config{},
				IPSecConfig:     fakeipsec.Config{},
			}
			ep, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
			require.NoError(t, err)

			// Set the initial option value for this test case
			ep.Options.SetValidated(option.SourceIPVerification, tt.initialOptionValue)

			// Apply the annotation with namespace permission check
			changed := ep.ApplySourceIPVerificationFromAnnotation(tt.podAnnotations, tt.nsAnnotations)

			// Verify the return value (whether value changed)
			require.Equal(t, tt.expectedChanged, changed,
				"Expected changed=%v, got %v", tt.expectedChanged, changed)

			// Verify the option value after applying annotation
			actualValue := ep.Options.GetValue(option.SourceIPVerification)
			require.Equal(t, tt.expectedOptionValue, actualValue,
				"Expected option=%v, got %v", tt.expectedOptionValue, actualValue)
		})
	}
}

// TestApplySourceIPVerificationResetsToGlobalDefault verifies that removing or setting
// an invalid annotation resets the endpoint to the global default configuration,
// and tests the namespace permission gate behavior.
func TestApplySourceIPVerificationResetsToGlobalDefault(t *testing.T) {
	s := setupEndpointSuite(t)
	logger := hivetest.Logger(t)

	// Save original global config and restore after test
	originalValue := option.Config.Opts.GetValue(option.SourceIPVerification)
	defer func() {
		option.Config.Opts.SetValidated(option.SourceIPVerification, originalValue)
	}()

	// Set global default to Enabled
	option.Config.Opts.SetValidated(option.SourceIPVerification, option.OptionEnabled)

	// Create endpoint
	model := newTestEndpointModel(100, StateWaitingForIdentity)
	p := EndpointParams{
		Logger:          logger,
		EPBuildQueue:    &MockEndpointBuildQueue{},
		Orchestrator:    s.orchestrator,
		IdentityManager: identitymanager.NewIDManager(logger),
		PolicyRepo:      s.repo,
		Allocator:       testidentity.NewMockIdentityAllocator(nil),
		CTMapGC:         ctmap.NewFakeGCRunner(),
		WgConfig:        fakewireguard.Config{},
		IPSecConfig:     fakeipsec.Config{},
	}
	ep, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
	require.NoError(t, err)

	// Namespace that allows disabling SIP
	nsAllowAnno := map[string]string{annotation.DelegateSourceIPVerification: "true"}
	// Namespace that does NOT allow
	nsNoAllowAnno := map[string]string{}

	// Step 1: With namespace permission, apply annotation to disable SIP verification
	changed := ep.ApplySourceIPVerificationFromAnnotation(
		map[string]string{annotation.DisableSourceIPVerification: "true"},
		nsAllowAnno,
	)
	require.True(t, changed, "Should return true when value changes from Enabled to Disabled")
	require.Equal(t, option.OptionDisabled, ep.Options.GetValue(option.SourceIPVerification),
		"Annotation should have disabled SIP verification")

	// Step 2: Remove pod annotation - should reset to global default
	changed = ep.ApplySourceIPVerificationFromAnnotation(
		map[string]string{},
		nsAllowAnno,
	)
	require.True(t, changed, "Should return true when value changes from Disabled to Enabled (global default)")
	require.Equal(t, option.OptionEnabled, ep.Options.GetValue(option.SourceIPVerification),
		"Removing annotation should reset to global default (Enabled)")

	// Step 3: Set to disabled, then remove namespace permission - pod annotation should be ignored
	ep.Options.SetValidated(option.SourceIPVerification, option.OptionDisabled)
	changed = ep.ApplySourceIPVerificationFromAnnotation(
		map[string]string{annotation.DisableSourceIPVerification: "true"},
		nsNoAllowAnno, // No namespace permission
	)
	require.True(t, changed, "Should return true when value changes from Disabled to Enabled (ns denies)")
	require.Equal(t, option.OptionEnabled, ep.Options.GetValue(option.SourceIPVerification),
		"Without namespace permission, should reset to global default")

	// Step 4: With invalid pod annotation value, should reset to global default
	ep.Options.SetValidated(option.SourceIPVerification, option.OptionDisabled)
	changed = ep.ApplySourceIPVerificationFromAnnotation(
		map[string]string{annotation.DisableSourceIPVerification: "invalid-value"},
		nsAllowAnno,
	)
	require.True(t, changed, "Should return true when value changes from Disabled to Enabled (global default)")
	require.Equal(t, option.OptionEnabled, ep.Options.GetValue(option.SourceIPVerification),
		"Invalid annotation should reset to global default (Enabled)")
}

func TestEndpointUpdateLabels(t *testing.T) {
	s := setupEndpointSuite(t)

	model := newTestEndpointModel(100, StateWaitingForIdentity)
	p := createEndpointParams(t, s.orchestrator, s.repo, s.fetcher)
	e, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
	require.NoError(t, err)

	e.Start(uint16(model.ID))
	t.Cleanup(e.Stop)

	// Test that inserting identity labels works
	rev := e.replaceIdentityLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo": "bar", "zip": "zop"}, "cilium"))
	require.NotEqual(t, 0, rev)
	require.Equal(t, "cilium:foo=bar;cilium:zip=zop;", string(e.labels.OrchestrationIdentity.SortedList()))
	// Test that nothing changes
	rev = e.replaceIdentityLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo": "bar", "zip": "zop"}, "cilium"))
	require.Equal(t, 0, rev)
	require.Equal(t, "cilium:foo=bar;cilium:zip=zop;", string(e.labels.OrchestrationIdentity.SortedList()))
	// Remove one label, change the source and value of the other.
	rev = e.replaceIdentityLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo": "zop"}, "cilium"))
	require.NotEqual(t, 0, rev)
	require.Equal(t, "cilium:foo=zop;", string(e.labels.OrchestrationIdentity.SortedList()))

	// Test that inserting information labels works
	e.replaceInformationLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo": "bar", "zip": "zop"}, "cilium"))
	require.Equal(t, "cilium:foo=bar;cilium:zip=zop;", string(e.labels.OrchestrationInfo.SortedList()))

	// Test that inserting a new nginx will also keep the previous cilium label
	e.replaceInformationLabels("nginx", labels.Map2Labels(map[string]string{"foo2": "zop2", "zip": "zop2"}, "nginx"))
	require.Equal(t, "cilium:foo=bar;nginx:foo2=zop2;cilium:zip=zop;", string(e.labels.OrchestrationInfo.SortedList()))

	// Test that we will keep the 'nginx' label because we only want to add
	// Cilium labels.
	e.replaceInformationLabels("cilium", labels.Map2Labels(map[string]string{"foo2": "bar2", "zip2": "zop2"}, "cilium"))
	require.Equal(t, "nginx:foo2=zop2;cilium:zip2=zop2;", string(e.labels.OrchestrationInfo.SortedList()))

	// Test that we will keep the 'nginx' label because we only want to update
	// Cilium labels.
	e.replaceInformationLabels("cilium", labels.Map2Labels(map[string]string{"foo3": "bar3"}, "cilium"))
	require.Equal(t, "nginx:foo2=zop2;cilium:foo3=bar3;", string(e.labels.OrchestrationInfo.SortedList()))

	// Test that we will not replace labels from other sources if the key is the same.
	e.replaceInformationLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo2": "bar2"}, "cilium"))
	require.Equal(t, "nginx:foo2=zop2;", string(e.labels.OrchestrationInfo.SortedList()))
}

func TestInitialNamedPortsIdentityLabel(t *testing.T) {
	newEndpoint := func(t *testing.T, securityIdentity *identity.Identity, current labels.Labels) *Endpoint {
		model := newTestEndpointModel(100, StateWaitingForIdentity)
		logger := hivetest.Logger(t)
		idmgr := identitymanager.NewIDManager(logger)
		repo := policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, idmgr, testpolicy.NewPolicyMetricsNoop())
		fetcher := testcompute.InstantiateCellForTesting(t, logger, "endpoint", "TestInitialNamedPortsIdentityLabel", repo, idmgr)
		p := createEndpointParams(
			t,
			&fakeendpoint.FakeOrchestrator{},
			repo,
			fetcher,
		)

		e, err := NewEndpointFromChangeModel(p, nil, nil, model, nil)
		require.NoError(t, err)
		e.SecurityIdentity = securityIdentity

		e.Start(uint16(model.ID))
		t.Cleanup(e.Stop)

		if current != nil {
			rev := e.replaceIdentityLabels(labels.LabelSourceAny, current)
			require.NotZero(t, rev)
		}
		return e
	}

	namedPorts := ciliumTypes.NamedPortMap{
		"https": {Proto: u8proto.TCP, Port: 443},
		"http":  {Proto: u8proto.TCP, Port: 80},
	}
	incoming := func() labels.Labels {
		return labels.Map2Labels(map[string]string{
			"app": "backend",
		}, labels.LabelSourceK8s)
	}
	assertNamedPortsLabels := func(t *testing.T, e *Endpoint, values ...string) {
		t.Helper()

		expected := map[string]string{}
		identityLabels := e.labels.IdentityLabels()
		for i, value := range values {
			key := ciliumio.NamedPortsIdentityLabelNameForIndex(i)
			expected[key] = value

			label, ok := identityLabels[key]
			require.True(t, ok)
			require.Equal(t, value, label.Value)
			require.Equal(t, labels.LabelSourceGenerated, label.Source)
		}
		for key := range identityLabels {
			if ciliumio.IsNamedPortsIdentityLabelName(key) {
				require.Contains(t, expected, key)
			}
		}
	}
	assertNoNamedPortsLabels := func(t *testing.T, lbls labels.Labels) {
		t.Helper()

		for key := range lbls {
			require.False(t, ciliumio.IsNamedPortsIdentityLabelName(key), key)
		}
	}
	resolveMetadata := func(namedPorts ciliumTypes.NamedPortMap) MetadataResolverCB {
		return func(ns, podName, uid string, newPod bool) (*corev1.Pod, *K8sMetadata, error) {
			lbls := incoming()
			if newPod {
				for _, lbl := range k8s.NamedPortsIdentityLabels(namedPorts) {
					lbls[lbl.Key] = lbl
				}
			}
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: ns,
					Name:      podName,
					UID:       k8sTypes.UID(uid),
				},
			}, &K8sMetadata{
				IdentityLabels: lbls,
				NamedPorts:     namedPorts,
			}, nil
		}
	}
	resolvePodMetadata := func(t *testing.T, e *Endpoint, restored bool, namedPorts ciliumTypes.NamedPortMap) {
		e.K8sNamespace, e.K8sPodName, e.K8sUID = "default", "pod", "uid"

		_, err := e.metadataResolver(t.Context(), restored, false, nil, resolveMetadata(namedPorts))
		require.NoError(t, err)
	}

	t.Run("new endpoint gains generated label from metadata", func(t *testing.T) {
		e := newEndpoint(t, nil, nil)

		resolvePodMetadata(t, e, false, namedPorts)

		assertNamedPortsLabels(t, e, "http.TCP.80_https.TCP.443")
	})

	t.Run("new endpoint gains split generated labels from metadata", func(t *testing.T) {
		e := newEndpoint(t, nil, nil)

		resolvePodMetadata(t, e, false, ciliumTypes.NamedPortMap{
			"port-a": {Port: 8000, Proto: u8proto.TCP},
			"port-b": {Port: 8001, Proto: u8proto.TCP},
			"port-c": {Port: 8002, Proto: u8proto.TCP},
			"port-d": {Port: 8003, Proto: u8proto.TCP},
			"port-e": {Port: 8004, Proto: u8proto.TCP},
		})

		assertNamedPortsLabels(t, e,
			"port-a.TCP.8000_port-b.TCP.8001_port-c.TCP.8002_port-d.TCP.8003",
			"port-e.TCP.8004",
		)
	})

	t.Run("new endpoint without named ports does not gain generated label", func(t *testing.T) {
		e := newEndpoint(t, nil, nil)

		resolvePodMetadata(t, e, false, nil)

		assertNoNamedPortsLabels(t, e.labels.IdentityLabels())
	})

	t.Run("restored endpoint does not gain generated label from metadata", func(t *testing.T) {
		e := newEndpoint(t, identity.NewIdentity(identity.ReservedIdentityInit, nil), nil)

		resolvePodMetadata(t, e, true, namedPorts)

		assertNoNamedPortsLabels(t, e.labels.IdentityLabels())
	})

	t.Run("init identity removes disabled generated label", func(t *testing.T) {
		e := newEndpoint(t, identity.NewIdentity(identity.ReservedIdentityInit, nil), incoming())
		e.labels.Disabled[ciliumio.NamedPortsIdentityLabelName] = labels.NewLabel(ciliumio.NamedPortsIdentityLabelName, "http.TCP.80", labels.LabelSourceGenerated)
		e.labels.Disabled[ciliumio.NamedPortsIdentityLabelNameForIndex(1)] = labels.NewLabel(ciliumio.NamedPortsIdentityLabelNameForIndex(1), "https.TCP.443", labels.LabelSourceGenerated)

		e.SetK8sMetadata(nil)
		e.UpdateLabels(t.Context(), labels.LabelSourceAny, incoming(), nil, false)

		assertNoNamedPortsLabels(t, e.labels.Disabled)
		assertNoNamedPortsLabels(t, e.labels.IdentityLabels())
	})

	t.Run("real identity does not gain generated label", func(t *testing.T) {
		e := newEndpoint(t, identity.NewIdentity(12345, nil), nil)

		e.UpdateLabels(t.Context(), labels.LabelSourceK8s, incoming(), nil, false)

		assertNoNamedPortsLabels(t, e.labels.IdentityLabels())
	})

	t.Run("real identity preserves generated label on k8s refresh", func(t *testing.T) {
		current := labels.Labels{
			"app":                                labels.NewLabel("app", "backend", labels.LabelSourceK8s),
			ciliumio.NamedPortsIdentityLabelName: labels.NewLabel(ciliumio.NamedPortsIdentityLabelName, "http.TCP.80", labels.LabelSourceGenerated),
			ciliumio.NamedPortsIdentityLabelNameForIndex(1): labels.NewLabel(
				ciliumio.NamedPortsIdentityLabelNameForIndex(1), "https.TCP.443", labels.LabelSourceGenerated),
		}
		e := newEndpoint(t, identity.NewIdentity(12345, nil), current)

		require.False(t, e.UpdateLabels(t.Context(), labels.LabelSourceK8s, incoming(), nil, false))

		assertNamedPortsLabels(t, e, "http.TCP.80", "https.TCP.443")
	})

	t.Run("real identity preserves generated label on source any label refresh", func(t *testing.T) {
		current := labels.Labels{
			"app":                                labels.NewLabel("app", "backend", labels.LabelSourceK8s),
			ciliumio.NamedPortsIdentityLabelName: labels.NewLabel(ciliumio.NamedPortsIdentityLabelName, "http.TCP.80", labels.LabelSourceGenerated),
			ciliumio.NamedPortsIdentityLabelNameForIndex(1): labels.NewLabel(
				ciliumio.NamedPortsIdentityLabelNameForIndex(1), "https.TCP.443", labels.LabelSourceGenerated),
		}
		e := newEndpoint(t, identity.NewIdentity(12345, nil), current)

		e.UpdateLabels(t.Context(), labels.LabelSourceAny, incoming(), nil, false)

		assertNamedPortsLabels(t, e, "http.TCP.80", "https.TCP.443")
	})

	t.Run("real identity preserves generated label on source any metadata refresh", func(t *testing.T) {
		current := labels.Labels{
			"app":                                labels.NewLabel("app", "backend", labels.LabelSourceK8s),
			ciliumio.NamedPortsIdentityLabelName: labels.NewLabel(ciliumio.NamedPortsIdentityLabelName, "http.TCP.80", labels.LabelSourceGenerated),
			ciliumio.NamedPortsIdentityLabelNameForIndex(1): labels.NewLabel(
				ciliumio.NamedPortsIdentityLabelNameForIndex(1), "https.TCP.443", labels.LabelSourceGenerated),
		}
		e := newEndpoint(t, identity.NewIdentity(12345, nil), current)

		e.SetK8sMetadata(ciliumTypes.NamedPortMap{
			"http": {Proto: u8proto.TCP, Port: 8080},
		})
		e.UpdateLabels(t.Context(), labels.LabelSourceAny, incoming(), nil, false)

		assertNamedPortsLabels(t, e, "http.TCP.80", "https.TCP.443")
	})

	t.Run("real identity does not preserve disabled generated label", func(t *testing.T) {
		e := newEndpoint(t, identity.NewIdentity(12345, nil), incoming())
		e.labels.Disabled[ciliumio.NamedPortsIdentityLabelName] = labels.NewLabel(ciliumio.NamedPortsIdentityLabelName, "http.TCP.80", labels.LabelSourceGenerated)
		e.labels.Disabled[ciliumio.NamedPortsIdentityLabelNameForIndex(1)] = labels.NewLabel(ciliumio.NamedPortsIdentityLabelNameForIndex(1), "https.TCP.443", labels.LabelSourceGenerated)

		e.UpdateLabels(t.Context(), labels.LabelSourceAny, incoming(), nil, false)

		assertNoNamedPortsLabels(t, e.labels.Disabled)
		assertNoNamedPortsLabels(t, e.labels.IdentityLabels())
	})

	t.Run("real identity ignores changed named ports", func(t *testing.T) {
		current := labels.Labels{
			"app":                                labels.NewLabel("app", "backend", labels.LabelSourceK8s),
			ciliumio.NamedPortsIdentityLabelName: labels.NewLabel(ciliumio.NamedPortsIdentityLabelName, "http.TCP.80", labels.LabelSourceGenerated),
			ciliumio.NamedPortsIdentityLabelNameForIndex(1): labels.NewLabel(
				ciliumio.NamedPortsIdentityLabelNameForIndex(1), "https.TCP.443", labels.LabelSourceGenerated),
		}
		e := newEndpoint(t, identity.NewIdentity(12345, nil), current)

		e.SetK8sMetadata(ciliumTypes.NamedPortMap{
			"http": {Proto: u8proto.TCP, Port: 8080},
		})
		e.UpdateLabels(t.Context(), labels.LabelSourceK8s, incoming(), nil, false)

		assertNamedPortsLabels(t, e, "http.TCP.80", "https.TCP.443")
	})
}

func TestEndpointState(t *testing.T) {
	s := setupEndpointSuite(t)

	model := newTestEndpointModel(100, StateWaitingForIdentity)
	p := createEndpointParams(t, s.orchestrator, s.repo, s.fetcher)
	e, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
	require.NoError(t, err)
	e.Start(uint16(model.ID))
	t.Cleanup(e.Stop)

	e.unconditionalLock()
	defer e.unlock()

	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateWaitingForIdentity, false)

	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateReady, true)

	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateDisconnecting, true)

	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateDisconnected, false)

	assertStateTransition(t, e, e.setState, StateReady, StateWaitingForIdentity, true)
	assertStateTransition(t, e, e.setState, StateReady, StateReady, false)
	assertStateTransition(t, e, e.setState, StateReady, StateWaitingToRegenerate, true)
	assertStateTransition(t, e, e.setState, StateReady, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateReady, StateDisconnecting, true)
	assertStateTransition(t, e, e.setState, StateReady, StateDisconnected, false)

	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateWaitingForIdentity, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateReady, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateDisconnecting, true)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateDisconnected, false)

	assertStateTransition(t, e, e.setState, StateRegenerating, StateWaitingForIdentity, true)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateReady, false)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateWaitingToRegenerate, true)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateDisconnecting, true)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateDisconnected, false)

	assertStateTransition(t, e, e.setState, StateDisconnecting, StateWaitingForIdentity, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateReady, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateDisconnecting, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateDisconnected, true)

	assertStateTransition(t, e, e.setState, StateDisconnected, StateWaitingForIdentity, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateReady, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateDisconnecting, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateDisconnected, false)

	// State transitions involving the "Invalid" state
	assertStateTransition(t, e, e.setState, "", StateInvalid, false)
	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateInvalid, true)
	assertStateTransition(t, e, e.setState, StateInvalid, StateInvalid, false)

	// Builder-specific transitions

	// Builder can't transition to ready from waiting-to-regenerate
	// as (another) build is pending
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateReady, false)
	// Only builder knows when bpf regeneration starts
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateRegenerating, false)
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateRegenerating, true)

	// Builder does not trigger the need for regeneration
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateRegenerating, StateWaitingToRegenerate, false)
	// Builder transitions to ready state after build is done
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateRegenerating, StateReady, true)

	// Check that direct transition from restoring --> regenerating is valid.
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateRestoring, StateRegenerating, true)

	// Typical lifecycle
	assertStateTransition(t, e, e.setState, "", StateWaitingForIdentity, true)
	// Initial build does not change the state
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingForIdentity, StateRegenerating, false)
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingForIdentity, StateReady, false)
	// identity arrives
	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateReady, true)
	// a build is triggered after the identity is set
	assertStateTransition(t, e, e.setState, StateReady, StateWaitingToRegenerate, true)
	// build starts
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateRegenerating, true)
	// another change arrives while building
	assertStateTransition(t, e, e.setState, StateRegenerating, StateWaitingToRegenerate, true)
	// Builder's transition to ready fails due to the queued build
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateReady, false)
	// second build starts
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateRegenerating, true)
	// second build finishes
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateRegenerating, StateReady, true)
	// endpoint is being deleted
	assertStateTransition(t, e, e.setState, StateReady, StateDisconnecting, true)
	// parallel disconnect fails
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateDisconnecting, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateDisconnected, true)

	// Restoring state
	assertStateTransition(t, e, e.setState, StateRestoring, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateRestoring, StateDisconnecting, true)

	assertStateTransition(t, e, e.setState, StateRestoring, StateRestoring, true)

	// Invalid state
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateInvalid, StateReady, false)
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateInvalid, false)
}

func assertStateTransition(t *testing.T,
	e *Endpoint, stateSetter func(toState State, reason string) bool,
	from, to State,
	success bool,
) {
	e.state = from

	currStateOldMetric := getMetricValue(e.state)
	newStateOldMetric := getMetricValue(to)
	got := stateSetter(to, "test")
	currStateNewMetric := getMetricValue(from)
	newStateNewMetric := getMetricValue(e.state)

	require.Equal(t, success, got)

	// Do not assert on metrics if the endpoint is not expected to transition.
	if !success {
		return
	}

	// If the state transition moves from itself to itself, we expect the
	// metrics to be unchanged.
	if from == to {
		require.Equal(t, currStateNewMetric, currStateOldMetric)
		require.Equal(t, newStateNewMetric, newStateOldMetric)
	} else {
		// Blank states don't have metrics so we skip over that; metric should
		// be unchanged.
		if from != "" {
			require.Equal(t, currStateNewMetric, currStateOldMetric-1)
		} else {
			require.Equal(t, currStateNewMetric, currStateOldMetric)
		}

		// Don't assert on state transition that ends up in a final state, as
		// the metric is not incremented in this case; metric should be
		// unchanged.
		if !isFinalState(to) {
			require.Equal(t, newStateNewMetric, newStateOldMetric+1)
		} else {
			require.Equal(t, newStateNewMetric, newStateOldMetric)
		}
	}
}

func isFinalState(state State) bool {
	return state == StateDisconnected || state == StateInvalid
}

func getMetricValue(state State) int64 {
	return int64(metrics.GetGaugeValue(metrics.EndpointStateCount.WithLabelValues(string(state))))
}

func TestWaitForPolicyRevision(t *testing.T) {
	setupEndpointSuite(t)

	e := &Endpoint{policyRevision: 0}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(1*time.Second))

	cbRan := false
	<-e.WaitForPolicyRevision(ctx, 0, func(time.Time) { cbRan = true })
	// shouldn't get a timeout when waiting for policy revision already reached
	require.NoError(t, ctx.Err())
	// Should see a callback when waiting for a policy revision already reached
	require.True(t, cbRan)

	cancel()

	e.policyRevision = 1

	ctx, cancel = context.WithTimeout(context.Background(), time.Duration(1*time.Second))
	cbRan = false

	<-e.WaitForPolicyRevision(ctx, 0, func(time.Time) { cbRan = true })
	// shouldn't get a timeout when waiting for policy revision already reached
	require.NoError(t, ctx.Err())
	// Should see a callback because the channel returned
	require.True(t, cbRan)

	cancel()

	e.policyRevision = 1

	ctx, cancel = context.WithCancel(context.Background())
	cbRan = false

	ch := e.WaitForPolicyRevision(ctx, 2, func(time.Time) { cbRan = true })
	cancel()
	// context was prematurely closed on purpose the error should be nil
	require.Equal(t, context.Canceled, ctx.Err())
	// Should not see a callback when we don't close the channel
	require.False(t, cbRan)

	e.setPolicyRevision(3)

	select {
	case <-ch:
	default:
		t.Fatalf("channel should have been closed since the wanted policy revision was reached")
	}

	// Number of policy revision signals should be 0
	require.Empty(t, e.policyRevisionSignals)

	e.state = StateDisconnected

	ctx, cancel = context.WithCancel(context.Background())
	cbRan = false
	ch = e.WaitForPolicyRevision(ctx, 99, func(time.Time) { cbRan = true })
	cancel()
	select {
	case <-ch:
	default:
		t.Fatalf("channel should have been closed since the endpoint is in disconnected state")
	}
	// Should see a callback because the channel was closed
	require.True(t, cbRan)

	// Number of policy revision signals should be 0
	require.Empty(t, e.policyRevisionSignals)

	e.state = StateWaitingForIdentity
	ctx, cancel = context.WithCancel(context.Background())
	ch = e.WaitForPolicyRevision(ctx, 99, func(time.Time) { cbRan = true })

	e.cleanPolicySignals()

	select {
	case <-ch:
	default:
		t.Fatalf("channel should have been closed since all policy signals were closed")
	}
	// Should see a callback because the channel was closed
	require.True(t, cbRan)
	cancel()

	// Number of policy revision signals should be 0
	require.Empty(t, e.policyRevisionSignals)
}

func TestDeleteRemovesNetworkPolicyWhenIdentityReleaseIsSkipped(t *testing.T) {
	p := createTestEndpointParams(t)
	proxy := &recordingRemoveNetworkPolicyProxy{}

	ep, err := NewEndpointFromChangeModel(p, noopDNSRulesAPI{}, proxy, newTestEndpointModel(1234, StateReady), nil)
	require.NoError(t, err)

	ep.Start(uint16(ep.ID))

	errs := ep.Delete(DeleteConfig{
		NoIdentityRelease: true,
		NoIPRelease:       true,
	})
	require.Empty(t, errs)
	require.Equal(t, 1, proxy.calls)
	require.Equal(t, uint64(ep.ID), proxy.lastEndpointID)
}

type proxyIDResult struct {
	id   string
	port uint16
}

func collectProxyIDs(seq iter.Seq2[string, uint16]) []proxyIDResult {
	var results []proxyIDResult
	for id, port := range seq {
		results = append(results, proxyIDResult{id: id, port: port})
	}
	return results
}

type testSelectorPolicy struct {
	portMap          map[identity.NumericIdentity]uint16
	redirectL4       *policy.L4Filter
	redirectPolicies []policy.PerSelectorPolicyTuple
}

func (sp *testSelectorPolicy) RedirectFilters() iter.Seq2[*policy.L4Filter, policy.PerSelectorPolicyTuple] {
	return func(yield func(*policy.L4Filter, policy.PerSelectorPolicyTuple) bool) {
		for _, tuple := range sp.redirectPolicies {
			if !yield(sp.redirectL4, tuple) {
				return
			}
		}
	}
}

func (sp *testSelectorPolicy) DistillPolicy(logger *slog.Logger, owner policy.PolicyOwner, redirects map[string]uint16) *policy.EndpointPolicy {
	return nil
}

func (sp *testSelectorPolicy) GetSelectorSnapshot() policy.SelectorSnapshot {
	return policy.SelectorSnapshot{}
}

func (sp *testSelectorPolicy) GetEgressNamedPorts(name string, proto u8proto.U8proto, idents iter.Seq[identity.NumericIdentity]) ciliumTypes.NidPortSeq {
	return func(yield func(identity.NumericIdentity, uint16) bool) {
		for nid := range idents {
			if port, ok := sp.portMap[nid]; ok {
				if !yield(nid, port) {
					return
				}
			}
		}
	}
}

func (sp *testSelectorPolicy) AddHold() bool { return true }

func (sp *testSelectorPolicy) ReleaseHold() {}

func (sp *testSelectorPolicy) Detach() {}

func (sp *testSelectorPolicy) Supersede() {}

func (sp *testSelectorPolicy) GetRevision() uint64 { return 0 }

func TestProxyID(t *testing.T) {
	e := &Endpoint{ID: 123, policyRevision: 0}
	e.UpdateLogger(nil)

	mockSelectorPolicy := &testSelectorPolicy{portMap: map[identity.NumericIdentity]uint16{
		101: 8080,
		102: 9090,
	}}

	resolved := collectProxyIDs(e.proxyIDs(mockSelectorPolicy, &policy.L4Filter{Port: 8080, Protocol: api.ProtoTCP, U8Proto: u8proto.TCP, Ingress: true}, policy.ParserTypeHTTP, "", policy.SelectorSnapshot{}))
	require.Len(t, resolved, 1)
	id, port := resolved[0].id, resolved[0].port
	require.NotEmpty(t, id)
	require.Equal(t, uint16(8080), port)

	endpointID, ingress, protocol, port, parser, listener, err := policy.ParseProxyID(id)
	require.Equal(t, uint16(123), endpointID)
	require.True(t, ingress)
	require.Equal(t, "TCP", protocol)
	require.Equal(t, uint16(8080), port)
	require.Empty(t, listener)
	require.Equal(t, policy.ParserTypeHTTP, parser)
	require.NoError(t, err)

	resolved = collectProxyIDs(e.proxyIDs(mockSelectorPolicy, &policy.L4Filter{Port: 8080, Protocol: api.ProtoTCP, U8Proto: u8proto.TCP, Ingress: true}, policy.ParserTypeHTTP, "test-listener", policy.SelectorSnapshot{}))
	require.Len(t, resolved, 1)
	id, port = resolved[0].id, resolved[0].port
	require.NotEmpty(t, id)
	require.Equal(t, uint16(8080), port)
	endpointID, ingress, protocol, port, parser, listener, err = policy.ParseProxyID(id)
	require.Equal(t, uint16(123), endpointID)
	require.True(t, ingress)
	require.Equal(t, "TCP", protocol)
	require.Equal(t, uint16(8080), port)
	require.Equal(t, "test-listener", listener)
	require.Equal(t, policy.ParserTypeHTTP, parser)
	require.NoError(t, err)

	// Undefined named port
	resolved = collectProxyIDs(e.proxyIDs(mockSelectorPolicy, &policy.L4Filter{PortName: "foobar", Protocol: api.ProtoTCP, U8Proto: u8proto.TCP, Ingress: true}, policy.ParserTypeHTTP, "", policy.SelectorSnapshot{}))
	require.Empty(t, resolved)

	resolved = collectProxyIDs(e.proxyIDs(mockSelectorPolicy, &policy.L4Filter{Protocol: api.ProtoTCP, U8Proto: u8proto.TCP, Ingress: true}, policy.ParserTypeHTTP, "", policy.SelectorSnapshot{}))
	require.Len(t, resolved, 1)
	id, port = resolved[0].id, resolved[0].port
	require.NotEmpty(t, id)
	require.Equal(t, uint16(0), port)
	endpointID, ingress, protocol, port, parser, listener, err = policy.ParseProxyID(id)
	require.Equal(t, uint16(123), endpointID)
	require.True(t, ingress)
	require.Equal(t, "TCP", protocol)
	require.Equal(t, uint16(0), port)
	require.Empty(t, listener)
	require.Equal(t, policy.ParserTypeHTTP, parser)
	require.NoError(t, err)

	resolved = collectProxyIDs(e.proxyIDs(mockSelectorPolicy, &policy.L4Filter{Protocol: api.ProtoTCP, U8Proto: u8proto.TCP}, policy.ParserTypeHTTP, "test-listener", policy.SelectorSnapshot{}))
	require.Len(t, resolved, 1)
	id, port = resolved[0].id, resolved[0].port
	require.NotEmpty(t, id)
	require.Equal(t, uint16(0), port)
	endpointID, ingress, protocol, port, parser, listener, err = policy.ParseProxyID(id)
	require.Equal(t, uint16(123), endpointID)
	require.False(t, ingress)
	require.Equal(t, "TCP", protocol)
	require.Equal(t, uint16(0), port)
	require.Equal(t, "test-listener", listener)
	require.Equal(t, policy.ParserTypeHTTP, parser)
	require.NoError(t, err)

	e.SetK8sMetadata(ciliumTypes.NamedPortMap{
		"http": {Proto: u8proto.TCP, Port: 7070},
	})
	backendSelector, selectorSnapshot := endpointCachedSelectorForIdentities(t, "id=backend", 101, 102)
	defer selectorSnapshot.Invalidate()
	resolved = collectProxyIDs(e.proxyIDs(mockSelectorPolicy, &policy.L4Filter{
		PortName: "http",
		Protocol: api.ProtoTCP,
		U8Proto:  u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			backendSelector: nil,
		},
	}, policy.ParserTypeHTTP, "", selectorSnapshot))
	require.Len(t, resolved, 2)
	require.Equal(t, uint16(8080), resolved[0].port)
	require.Equal(t, uint16(9090), resolved[1].port)
}

func TestMixedParserRedirects(t *testing.T) {
	l4 := &policy.L4Filter{Port: 443, Protocol: api.ProtoTCP, U8Proto: u8proto.TCP}
	http := policy.PerSelectorPolicyTuple{Policy: &policy.PerSelectorPolicy{L7Parser: policy.ParserTypeHTTP}}
	tls := policy.PerSelectorPolicyTuple{Policy: &policy.PerSelectorPolicy{L7Parser: policy.ParserTypeTLS}}

	for _, tc := range []struct {
		name     string
		policies []policy.PerSelectorPolicyTuple
	}{
		{name: "HTTP first", policies: []policy.PerSelectorPolicyTuple{http, tls}},
		{name: "TLS first", policies: []policy.PerSelectorPolicyTuple{tls, http}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy := &RedirectSuiteProxy{
				parserProxyPortMap: map[string]uint16{"http": 19001, "tls": 19003},
				redirects:          map[string]uint16{},
			}
			e := &Endpoint{ID: 123, proxy: proxy}
			e.UpdateLogger(nil)
			sp := &testSelectorPolicy{redirectL4: l4, redirectPolicies: tc.policies}

			desired, skipped, _ := e.addNewRedirects(sp, nil)
			require.Zero(t, skipped)
			require.Equal(t, map[string]uint16{
				policy.ProxyID(123, false, "TCP", 443, policy.ParserTypeHTTP, ""): 19001,
				policy.ProxyID(123, false, "TCP", 443, policy.ParserTypeTLS, ""):  19003,
			}, desired)
			require.Equal(t, desired, proxy.redirects)

			epPolicy := &policy.EndpointPolicy{PolicyOwner: e, Redirects: desired}
			for parser, want := range map[policy.L7ParserType]uint16{
				policy.ParserTypeHTTP: 19001,
				policy.ParserTypeTLS:  19003,
			} {
				port, err := epPolicy.LookupRedirectPort(false, "TCP", 443, parser, "")
				require.NoError(t, err)
				require.Equal(t, want, port)
			}
		})
	}
}

func endpointCachedSelectorForIdentities(t testing.TB, selectorLabel string, identities ...identity.NumericIdentity) (policy.CachedSelector, policy.SelectorSnapshot) {
	identityMap := make(identity.IdentityMap, len(identities))
	for _, nid := range identities {
		identityMap[nid] = labels.ParseSelectLabels(selectorLabel)
	}

	selectorCache := policy.NewSelectorCache(hivetest.Logger(t), identityMap)
	selector, _ := selectorCache.AddIdentitySelectorForTest(&testpolicy.DummySelectorCacheUser{}, api.NewESFromLabels(labels.ParseSelectLabel(selectorLabel)))
	return selector, selectorCache.GetSelectorSnapshot()
}

func TestEndpoint_GetK8sPodLabels(t *testing.T) {
	tests := []struct {
		name   string
		labels labels.OpLabels
		want   labels.Labels
	}{
		{
			name: "has all k8s labels",
			labels: labels.OpLabels{
				OrchestrationInfo: labels.Map2Labels(map[string]string{"foo": "bar"}, labels.LabelSourceK8s),
			},
			want: labels.Map2Labels(map[string]string{"foo": "bar"}, labels.LabelSourceK8s),
		},
		{
			name: "the namespace labels, service account and namespace should be ignored as they don't belong to pod labels",
			labels: labels.OpLabels{
				OrchestrationInfo: labels.Map2Labels(map[string]string{
					"foo":                                    "bar",
					ciliumio.PodNamespaceMetaLabels + ".env": "prod",
					ciliumio.PolicyLabelServiceAccount:       "default",
					ciliumio.PodNamespaceLabel:               "default",
				}, labels.LabelSourceK8s),
			},
			want: labels.Map2Labels(map[string]string{"foo": "bar"}, labels.LabelSourceK8s),
		},
		{
			name: "labels with other source than k8s should also be ignored",
			labels: labels.OpLabels{
				OrchestrationInfo: labels.Map2Labels(map[string]string{
					"foo":                                    "bar",
					ciliumio.PodNamespaceMetaLabels + ".env": "prod",
				}, labels.LabelSourceK8s),
				OrchestrationIdentity: labels.Map2Labels(map[string]string{
					"foo2":                                   "bar",
					ciliumio.PodNamespaceMetaLabels + ".env": "prod2",
				}, labels.LabelSourceAny),
			},
			want: labels.Map2Labels(map[string]string{"foo": "bar"}, labels.LabelSourceK8s),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &Endpoint{
				mutex:  lock.RWMutex{},
				labels: tt.labels,
			}
			got := e.getK8sPodLabels()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestK8sPodNameIsSet(t *testing.T) {
	e := Endpoint{}
	require.False(t, e.K8sNamespaceAndPodNameIsSet())
	e.K8sPodName = "foo"
	e.K8sNamespace = "default"
	require.True(t, e.K8sNamespaceAndPodNameIsSet())
}

func TestGetK8sPodUID(t *testing.T) {
	tests := []struct {
		name   string
		cniUID string
		podUID string
		want   string
	}{
		{
			name:   "CNI UID takes precedence",
			cniUID: "cni-pod-uid",
			podUID: "cached-pod-uid",
			want:   "cni-pod-uid",
		},
		{
			name:   "cached Pod UID fallback",
			podUID: "cached-pod-uid",
			want:   "cached-pod-uid",
		},
		{
			name: "unknown Pod UID",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &Endpoint{K8sUID: tt.cniUID}
			if tt.podUID != "" {
				e.SetPod(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
					UID: k8sTypes.UID(tt.podUID),
				}})
			}
			require.Equal(t, tt.want, e.GetK8sPodUID())
		})
	}
}

type EndpointDeadlockEvent struct {
	ep           *Endpoint
	deadlockChan chan struct{}
}

var (
	deadlockTimeout     = 2 * time.Second
	deadlockTestTimeout = 3*deadlockTimeout + 1*time.Second
)

func (n *EndpointDeadlockEvent) Handle(ifc chan any) {
	// We need to sleep here so that we are consuming an event off the queue,
	// but not acquiring the lock yet.
	// There isn't much of a better way to ensure that an Event is being
	// processed off of the EventQueue, but hasn't acquired the Endpoint's
	// lock *before* we call deleteEndpointQuiet (see below test).
	close(n.deadlockChan)
	time.Sleep(deadlockTimeout)
	n.ep.unconditionalLock()
	n.ep.unlock()
}

// This unit test is a bit weird - see
// https://github.com/cilium/cilium/pull/8687 .
func TestEndpointEventQueueDeadlockUponStop(t *testing.T) {
	s := setupEndpointSuite(t)

	// Need to modify global configuration (hooray!), change back when test is
	// done.
	oldQueueSize := option.Config.EndpointQueueSize
	option.Config.EndpointQueueSize = 1
	defer func() {
		option.Config.EndpointQueueSize = oldQueueSize
	}()

	model := newTestEndpointModel(12345, StateReady)
	p := createEndpointParams(t, s.orchestrator, s.repo, s.fetcher)
	ep, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
	require.NoError(t, err)

	ep.Start(uint16(model.ID))
	t.Cleanup(ep.Stop)

	ep.properties[endpoint.PropertyFakeEndpoint] = true
	ep.properties[endpoint.PropertySkipBPFPolicy] = true

	// In case deadlock occurs, provide a timeout of 3 (number of events) *
	// deadlockTimeout + 1 seconds to ensure that we are actually testing for
	// deadlock, and not prematurely exiting, and also so the test suite doesn't
	// hang forever.
	ctx, cancel := context.WithTimeout(context.Background(), deadlockTestTimeout)
	defer cancel()

	// Create three events that go on the endpoint's EventQueue. We need three
	// events because the first event enqueued immediately is consumed off of
	// the queue; the second event is put onto the queue (which has length of
	// one), and the third queue is waiting for the queue's buffer to not be
	// full (e.g., the first event is finished processing). If the first event
	// gets stuck processing forever due to deadlock, then the third event
	// will never be consumed, and the endpoint's EventQueue will never be
	// closed because Enqueue gets stuck.
	ev1Ch := make(chan struct{})
	ev2Ch := make(chan struct{})
	ev3Ch := make(chan struct{})

	ev := eventqueue.NewEvent(&EndpointDeadlockEvent{
		ep:           ep,
		deadlockChan: ev1Ch,
	})

	ev2 := eventqueue.NewEvent(&EndpointDeadlockEvent{
		ep:           ep,
		deadlockChan: ev2Ch,
	})

	ev3 := eventqueue.NewEvent(&EndpointDeadlockEvent{
		ep:           ep,
		deadlockChan: ev3Ch,
	})

	ev2EnqueueCh := make(chan struct{})

	go func() {
		_, err := ep.eventQueue.Enqueue(ev)
		require.NoError(t, err)
		_, err = ep.eventQueue.Enqueue(ev2)
		require.NoError(t, err)
		close(ev2EnqueueCh)
		_, err = ep.eventQueue.Enqueue(ev3)
		require.NoError(t, err)
	}()

	// Ensure that the second event is enqueued before proceeding further, as
	// we need to assume that at least one event is being processed, and another
	// one is pushed onto the endpoint's EventQueue.
	<-ev2EnqueueCh
	epStopComplete := make(chan struct{})

	// Launch endpoint deletion async so that we do not deadlock (which is what
	// this unit test is designed to test).
	go func(ch chan struct{}) {
		ep.Stop()
		epStopComplete <- struct{}{}
	}(epStopComplete)

	select {
	case <-ctx.Done():
		t.Log("endpoint deletion did not complete in time")
		t.Fail()
	case <-epStopComplete:
		// Success, do nothing.
	}
}

func BenchmarkEndpointGetModel(b *testing.B) {
	s := setupEndpointSuite(b)

	model := newTestEndpointModel(100, StateWaitingForIdentity)
	p := createEndpointParams(b, s.orchestrator, s.repo, s.fetcher)
	e, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
	require.NoError(b, err)

	e.Start(uint16(model.ID))
	b.Cleanup(e.Stop)

	for range 256 {
		e.LogStatusOK(BPF, "Hello World!")
	}

	b.ReportAllocs()

	for b.Loop() {
		e.GetModel()
	}
}

// getK8sPodLabels returns all labels that exist in the endpoint and were
// derived from k8s pod.
func (e *Endpoint) getK8sPodLabels() labels.Labels {
	e.unconditionalRLock()
	defer e.runlock()
	allLabels := e.labels.AllLabels()
	if allLabels == nil {
		return nil
	}

	allLabelsFromK8s := allLabels.GetFromSource(labels.LabelSourceK8s)

	k8sEPPodLabels := labels.Labels{}
	for k, v := range allLabelsFromK8s {
		if !strings.HasPrefix(v.Key, ciliumio.PodNamespaceMetaLabels) &&
			!strings.HasPrefix(v.Key, ciliumio.PolicyLabelServiceAccount) &&
			!strings.HasPrefix(v.Key, ciliumio.PodNamespaceLabel) {
			k8sEPPodLabels[k] = v
		}
	}
	return k8sEPPodLabels
}

func TestMetadataResolver(t *testing.T) {
	s := setupEndpointSuite(t)
	logger := hivetest.Logger(t)

	tests := []struct {
		name            string
		resolveMetadata MetadataResolverCB
		assert          assert.ErrorAssertionFunc
	}{
		{
			name: "pod not found",
			resolveMetadata: func(ns, podName, uid string, newPod bool) (pod *corev1.Pod, k8sMetadata *K8sMetadata, err error) {
				return nil, nil, k8sErrors.NewNotFound(schema.GroupResource{Group: "core", Resource: "pod"}, "foo")
			},
			assert: assert.Error,
		},
		{
			name: "pod uid mismatch",
			resolveMetadata: func(ns, podName, uid string, newPod bool) (pod *corev1.Pod, k8sMetadata *K8sMetadata, err error) {
				return nil, nil, errors.New("uid mismatch")
			},
			assert: assert.Error,
		},
		{
			name: "pod uid match",
			resolveMetadata: func(ns, podName, uid string, newPod bool) (pod *corev1.Pod, k8sMetadata *K8sMetadata, err error) {
				return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
					Namespace: "bar", Name: "foo", UID: "uid",
				}}, &K8sMetadata{IdentityLabels: labels.NewLabelsFromSortedList("k8s:foo=bar;k8s:qux=fred;")}, nil
			},
			assert: assert.NoError,
		},
	}

	for _, restored := range []bool{false, true} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s (restored=%t)", tt.name, restored), func(t *testing.T) {
				model := newTestEndpointModel(100, StateWaitingForIdentity)
				kvstoreSync := ipcache.NewIPIdentitySynchronizer(logger, kvstore.SetupDummy(t, kvstore.DisabledBackendName))
				p := createEndpointParams(t, s.orchestrator, s.repo, s.fetcher)
				p.KVStoreSynchronizer = kvstoreSync
				ep, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
				require.NoError(t, err)

				ep.K8sNamespace, ep.K8sPodName, ep.K8sUID = "bar", "foo", "uid"

				_, err = ep.metadataResolver(t.Context(), restored, true, labels.Labels{}, tt.resolveMetadata)
				tt.assert(t, err)
			})
		}
	}
}

type blockingTestEvent struct {
	started chan struct{}
	release chan struct{}
}

func (ev *blockingTestEvent) Handle(res chan any) {
	close(ev.started)
	<-ev.release
	res <- &EndpointRegenerationResult{}
}

type hookedBuildQueue struct {
	onQueue func()
}

func (h *hookedBuildQueue) QueueEndpointBuild(ctx context.Context, epID uint64) (func(), error) {
	if h.onQueue != nil {
		h.onQueue()
	}
	return nil, nil
}

func TestMetadataResolverConcurrentPodLabelUpdate(t *testing.T) {
	logger := hivetest.Logger(t)
	idmgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, idmgr, testpolicy.NewPolicyMetricsNoop())
	fetcher := testcompute.InstantiateCellForTesting(t, logger, "endpoint", "TestMetadataResolverConcurrentPodLabelUpdate", repo, idmgr)
	require.NoError(t, labelsfilter.ParseLabelPrefixCfg(logger, nil, nil, ""))

	newTestEP := func(t *testing.T) *Endpoint {
		t.Helper()
		model := newTestEndpointModel(101, StateWaitingForIdentity)
		p := createEndpointParams(t, &fakeendpoint.FakeOrchestrator{}, repo, fetcher)
		ep, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
		require.NoError(t, err)
		t.Cleanup(func() {
			ep.controllers.RemoveAllAndWait()
			ep.Stop()
		})

		ep.K8sNamespace, ep.K8sPodName, ep.K8sUID = "bar", "foo", "uid"
		ep.unconditionalLock()
		ep.updateLabelsLocked(labels.LabelSourceK8s, labels.NewLabelsFromSortedList("k8s:mode=a;"), nil)
		ep.unlock()
		return ep
	}

	t.Run("concurrent pod label update during metadata resolution preserves newer labels and info labels", func(t *testing.T) {
		ep := newTestEP(t)

		resolveStarted := make(chan struct{})
		podUpdated := make(chan struct{})
		var resolveCalls atomic.Int32

		resolveMetadata := func(ns, podName, uid string, newPod bool) (*corev1.Pod, *K8sMetadata, error) {
			call := resolveCalls.Add(1)
			if call == 1 {
				close(resolveStarted)
				<-podUpdated
				return &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: ns,
						Name:      podName,
						UID:       k8sTypes.UID(uid),
					},
				}, &K8sMetadata{
					IdentityLabels: labels.NewLabelsFromSortedList("k8s:mode=a;"),
					InfoLabels:     labels.NewLabelsFromSortedList("k8s:info=old;"),
				}, nil
			}
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: ns,
					Name:      podName,
					UID:       k8sTypes.UID(uid),
				},
			}, &K8sMetadata{
				IdentityLabels: labels.NewLabelsFromSortedList("k8s:mode=b;"),
				InfoLabels:     labels.NewLabelsFromSortedList("k8s:info=new;"),
			}, nil
		}

		baseLabels := labels.NewLabelsFromSortedList("container:base=val;")
		resolverErrCh := make(chan error, 1)
		go func() {
			_, err := ep.metadataResolver(t.Context(), true, false, baseLabels, resolveMetadata)
			resolverErrCh <- err
		}()

		<-resolveStarted
		err := ep.UpdateLabelsFrom(
			map[string]string{"mode": "a"},
			map[string]string{"mode": "b"},
			labels.LabelSourceK8s,
		)
		require.NoError(t, err)
		close(podUpdated)

		require.NoError(t, <-resolverErrCh)
		require.Equal(t, int32(2), resolveCalls.Load())

		ep.unconditionalLock()
		modeLbl, ok := ep.labels.IdentityLabels()["mode"]
		baseLbl, baseOK := ep.labels.IdentityLabels()["base"]
		infoLbl, infoOK := ep.labels.OrchestrationInfo["info"]
		ep.unlock()
		require.True(t, ok)
		require.Equal(t, "b", modeLbl.Value)
		require.True(t, baseOK)
		require.Equal(t, "val", baseLbl.Value)
		require.True(t, infoOK)
		require.Equal(t, "new", infoLbl.Value)
	})

	t.Run("normal restore without concurrent update applies resolved labels", func(t *testing.T) {
		ep := newTestEP(t)

		resolveMetadata := func(ns, podName, uid string, newPod bool) (*corev1.Pod, *K8sMetadata, error) {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: ns,
					Name:      podName,
					UID:       k8sTypes.UID(uid),
				},
			}, &K8sMetadata{
				IdentityLabels: labels.NewLabelsFromSortedList("k8s:mode=b;"),
			}, nil
		}

		_, err := ep.metadataResolver(t.Context(), true, false, nil, resolveMetadata)
		require.NoError(t, err)

		ep.unconditionalLock()
		modeLbl, ok := ep.labels.IdentityLabels()["mode"]
		ep.unlock()
		require.True(t, ok)
		require.Equal(t, "b", modeLbl.Value)
	})

	t.Run("concurrent pod label update while eventQueue is blocked preserves newer labels", func(t *testing.T) {
		ep := newTestEP(t)
		ep.Start(uint16(101))

		ev := &blockingTestEvent{
			started: make(chan struct{}),
			release: make(chan struct{}),
		}
		_, err := ep.eventQueue.Enqueue(eventqueue.NewEvent(ev))
		require.NoError(t, err)
		<-ev.started

		resolveDone := make(chan struct{})
		var resolveCalls atomic.Int32
		resolveMetadata := func(ns, podName, uid string, newPod bool) (*corev1.Pod, *K8sMetadata, error) {
			call := resolveCalls.Add(1)
			if call == 1 {
				close(resolveDone)
				return &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: ns,
						Name:      podName,
						UID:       k8sTypes.UID(uid),
					},
				}, &K8sMetadata{
					IdentityLabels: labels.NewLabelsFromSortedList("k8s:mode=a;"),
					InfoLabels:     labels.NewLabelsFromSortedList("k8s:info=old;"),
				}, nil
			}
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: ns,
					Name:      podName,
					UID:       k8sTypes.UID(uid),
				},
			}, &K8sMetadata{
				IdentityLabels: labels.NewLabelsFromSortedList("k8s:mode=b;"),
				InfoLabels:     labels.NewLabelsFromSortedList("k8s:info=new;"),
			}, nil
		}

		resolverErrCh := make(chan error, 1)
		go func() {
			_, err := ep.metadataResolver(t.Context(), true, false, nil, resolveMetadata)
			resolverErrCh <- err
		}()

		<-resolveDone
		err = ep.UpdateLabelsFrom(
			map[string]string{"mode": "a"},
			map[string]string{"mode": "b"},
			labels.LabelSourceK8s,
		)
		require.NoError(t, err)
		close(ev.release)

		require.NoError(t, <-resolverErrCh)
		require.Equal(t, int32(2), resolveCalls.Load())

		ep.unconditionalLock()
		modeLbl, ok := ep.labels.IdentityLabels()["mode"]
		infoLbl, infoOK := ep.labels.OrchestrationInfo["info"]
		ep.unlock()
		require.True(t, ok)
		require.Equal(t, "b", modeLbl.Value)
		require.True(t, infoOK)
		require.Equal(t, "new", infoLbl.Value)
	})

	t.Run("notrack update is applied before regeneration", func(t *testing.T) {
		model := newTestEndpointModel(102, StateReady)
		p := createEndpointParams(t, &fakeendpoint.FakeOrchestrator{}, repo, fetcher)

		var ep *Endpoint
		var noTrackPortAtRegen uint16
		regenQueuedCh := make(chan struct{})
		var once sync.Once
		p.EPBuildQueue = &hookedBuildQueue{
			onQueue: func() {
				once.Do(func() {
					if err := ep.rlockAlive(); err == nil {
						noTrackPortAtRegen = ep.noTrackPort
						ep.runlock()
					}
					close(regenQueuedCh)
				})
			},
		}

		var err error
		ep, err = NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
		require.NoError(t, err)
		t.Cleanup(func() {
			ep.controllers.RemoveAllAndWait()
			ep.Stop()
		})

		ep.K8sNamespace, ep.K8sPodName, ep.K8sUID = "bar", "foo", "uid"
		ep.unconditionalLock()
		ep.state = StateReady
		ep.unlock()
		close(ep.initialEnvoyPolicyComputed)
		ep.Start(uint16(102))

		resolveMetadata := func(ns, podName, uid string, newPod bool) (*corev1.Pod, *K8sMetadata, error) {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: ns,
					Name:      podName,
					UID:       k8sTypes.UID(uid),
					Annotations: map[string]string{
						annotation.NoTrack: "8080",
					},
				},
			}, &K8sMetadata{
				IdentityLabels: labels.NewLabelsFromSortedList("k8s:mode=b;"),
			}, nil
		}

		regenTriggered, err := ep.metadataResolver(t.Context(), false, true, nil, resolveMetadata)
		require.NoError(t, err)
		require.True(t, regenTriggered)
		select {
		case <-regenQueuedCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for regeneration build queue")
		}
		require.Equal(t, uint16(8080), noTrackPortAtRegen)
	})
}

func newTestEndpointModel(id int, state State) *models.EndpointChangeRequest {
	return &models.EndpointChangeRequest{
		ID:    int64(id),
		State: ptr.To(models.EndpointState(state)),
		Properties: map[string]any{
			endpoint.PropertyFakeEndpoint: true,
		},
	}
}

type noopDNSRulesAPI struct {
	onRead func()
}

func (api noopDNSRulesAPI) GetDNSRules(uint16) fqdnrestore.DNSRules {
	if api.onRead != nil {
		api.onRead()
	}
	return nil
}

func (noopDNSRulesAPI) RemoveRestoredDNSRules(uint16) {}

type recordingRemoveNetworkPolicyProxy struct {
	FakeEndpointProxy
	calls          int
	lastEndpointID uint64
}

func (p *recordingRemoveNetworkPolicyProxy) RemoveNetworkPolicy(ctx context.Context, ep proxyendpoint.EndpointInfoSource) {
	p.calls++
	p.lastEndpointID = ep.GetID()
}

func (g fakeNodeGetter) Get(ctx context.Context) (node.LocalNode, error) {
	return node.LocalNode{}, nil
}

type fakeNodeGetter struct{}

type mockIPCache struct {
	labels map[string]labels.Labels
}

func (m *mockIPCache) GetMetadataLabels(ip netip.Addr) labels.Labels {
	if m.labels == nil {
		return nil
	}
	return m.labels[ip.String()]
}

func TestComputeCIDRLabels(t *testing.T) {
	// Backup and restore configuration
	originalMode := option.Config.PolicyCIDRMatchMode
	defer func() {
		option.Config.PolicyCIDRMatchMode = originalMode
	}()

	ipv4 := netip.MustParseAddr("10.0.0.1")
	ipv6 := netip.MustParseAddr("fd00::1")

	lblGroup := labels.NewLabel("groupA", "", labels.LabelSourceCIDRGroup)
	lblCIDR := labels.NewLabel("10.0.0.0/24", "", labels.LabelSourceCIDR)

	tests := []struct {
		name         string
		matchMode    []string
		ipv4         netip.Addr
		ipv6         netip.Addr
		ipcache      map[string]labels.Labels
		expectLabels labels.Labels
	}{
		{
			name:         "PolicyCIDRMatchesPods disabled",
			matchMode:    nil,
			ipv4:         ipv4,
			expectLabels: labels.Labels{},
		},
		{
			name:      "No labels in ipcache (IPv4 only)",
			matchMode: []string{"pods"},
			ipv4:      ipv4,
			expectLabels: labels.Labels{
				"cidr:0.0.0.0/0": labels.ParseLabel("cidr:0.0.0.0/0"),
			},
		},
		{
			name:      "No labels in ipcache (dual stack)",
			matchMode: []string{"pods"},
			ipv4:      ipv4,
			ipv6:      ipv6,
			expectLabels: labels.Labels{
				"cidr:0.0.0.0/0": labels.ParseLabel("cidr:0.0.0.0/0"),
				"cidr:::/0":      labels.ParseLabel("cidr:::/0"),
			},
		},
		{
			name:      "Solely cidrgroup labels in ipcache",
			matchMode: []string{"pods"},
			ipv4:      ipv4,
			ipcache: map[string]labels.Labels{
				ipv4.String(): {lblGroup.GetExtendedKey(): lblGroup},
			},
			expectLabels: labels.Labels{
				lblGroup.GetExtendedKey(): lblGroup,
				"cidr:0.0.0.0/0":          labels.ParseLabel("cidr:0.0.0.0/0"),
			},
		},
		{
			name:      "Specific cidr labels in ipcache",
			matchMode: []string{"pods"},
			ipv4:      ipv4,
			ipcache: map[string]labels.Labels{
				ipv4.String(): {lblCIDR.GetExtendedKey(): lblCIDR},
			},
			expectLabels: labels.Labels{
				lblCIDR.GetExtendedKey(): lblCIDR,
			},
		},
		{
			name:      "Both cidr and cidrgroup labels in ipcache",
			matchMode: []string{"pods"},
			ipv4:      ipv4,
			ipcache: map[string]labels.Labels{
				ipv4.String(): {
					lblCIDR.GetExtendedKey():  lblCIDR,
					lblGroup.GetExtendedKey(): lblGroup,
				},
			},
			expectLabels: labels.Labels{
				lblCIDR.GetExtendedKey():  lblCIDR,
				lblGroup.GetExtendedKey(): lblGroup,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			option.Config.PolicyCIDRMatchMode = tt.matchMode
			ep := &Endpoint{
				IPv4:    tt.ipv4,
				IPv6:    tt.ipv6,
				ipcache: &mockIPCache{labels: tt.ipcache},
			}
			assert.Equal(t, tt.expectLabels, ep.computeCIDRLabelsRLocked())
		})
	}
}

// TestComputeCIDRLabelsAfterRestore ensures that endpoints restored from disk
// are wired up with the ipcache, so that they keep resolving their CIDR labels
// across an agent restart.
func TestComputeCIDRLabelsAfterRestore(t *testing.T) {
	originalMode := option.Config.PolicyCIDRMatchMode
	defer func() {
		option.Config.PolicyCIDRMatchMode = originalMode
	}()
	option.Config.PolicyCIDRMatchMode = []string{"pods"}

	logger := hivetest.Logger(t)
	do := &DummyOwner{repo: policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop())}
	p := createEndpointParams(t, nil, do.repo, do.fetcher)

	podIP := netip.MustParseAddr("10.244.1.7")
	lblCIDR := labels.NewLabel("10.244.1.0/24", "", labels.LabelSourceCIDR)
	expected := labels.Labels{lblCIDR.GetExtendedKey(): lblCIDR}
	p.IPCache = &mockIPCache{labels: map[string]labels.Labels{
		podIP.String(): expected,
	}}

	ep, err := NewEndpointFromChangeModel(p, nil, nil, newTestEndpointModel(12345, StateReady), nil)
	require.NoError(t, err)
	ep.IPv4 = podIP
	require.Equal(t, expected, ep.computeCIDRLabelsRLocked())

	ep.unconditionalRLock()
	epJSON, err := json.Marshal(ep)
	ep.runlock()
	require.NoError(t, err)

	restoredEP, err := ParseEndpoint(p, nil, nil, epJSON, nil)
	require.NoError(t, err)
	require.Equal(t, podIP, restoredEP.IPv4)
	require.Equal(t, expected, restoredEP.computeCIDRLabelsRLocked())
}

func TestSkipMasqueradeAfterEndpointRestore(t *testing.T) {
	tests := []struct {
		name             string
		skipMasqueradeV4 bool
		skipMasqueradeV6 bool
	}{
		{name: "none"},
		{name: "v4", skipMasqueradeV4: true},
		{name: "v6", skipMasqueradeV6: true},
		{name: "v4 and v6", skipMasqueradeV4: true, skipMasqueradeV6: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := hivetest.Logger(t)
			do := &DummyOwner{repo: policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop())}
			p := createEndpointParams(t, nil, do.repo, do.fetcher)

			model := newTestEndpointModel(12345, StateReady)
			if tt.skipMasqueradeV4 {
				model.Properties[endpoint.PropertySkipMasqueradeV4] = true
			}
			if tt.skipMasqueradeV6 {
				model.Properties[endpoint.PropertySkipMasqueradeV6] = true
			}

			ep, err := NewEndpointFromChangeModel(p, nil, nil, model, nil)
			require.NoError(t, err)
			require.Equal(t, tt.skipMasqueradeV4, ep.SkipMasqueradeV4())
			require.Equal(t, tt.skipMasqueradeV6, ep.SkipMasqueradeV6())

			ep.unconditionalRLock()
			epJSON, err := json.Marshal(ep)
			ep.runlock()
			require.NoError(t, err)

			restoredEP, err := ParseEndpoint(p, nil, nil, epJSON, nil)
			require.NoError(t, err)
			require.Equal(t, tt.skipMasqueradeV4, restoredEP.SkipMasqueradeV4())
			require.Equal(t, tt.skipMasqueradeV6, restoredEP.SkipMasqueradeV6())
		})
	}
}

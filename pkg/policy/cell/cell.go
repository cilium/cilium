// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package policycell

import (
	"log/slog"
	"sync"

	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/crypto/certificatemanager"
	"github.com/cilium/cilium/pkg/endpointmanager"
	envoypolicy "github.com/cilium/cilium/pkg/envoy/policy"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	policyapi "github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/compute"
	"github.com/cilium/cilium/pkg/policy/testutils"
	"github.com/cilium/cilium/pkg/policy/types"
)

// Cell provides the PolicyRepository and PolicyUpdater.
var Cell = cell.Module(
	"policy",
	"Contains policy rules",

	cell.ProvidePrivate(newPolicyRepo),
	cell.Provide(func(r *policy.Repository) policy.PolicyRepository { return r }),
	cell.Provide(newPolicyUpdater),
	cell.Provide(newPolicyImporter),
	cell.Provide(newIdentityUpdater),
	cell.Provide(newIPCacher),
	cell.Config(defaultConfig),
	metrics.Metric(newIdentityUpdaterMetrics),

	// Conditionally register the test-only selector provider when explicitly enabled.
	testutils.TestGroupRefProviderCell,
)

type Config struct {
	EnableWellKnownIdentities bool `mapstructure:"enable-well-known-identities"`
	PolicyQueueSize           uint `mapstructure:"policy-queue-size"`
}

var defaultConfig = Config{
	// EnableWellKnownIdentities is enabled by default as this is the
	// original behavior. New default Helm templates will disable this.
	EnableWellKnownIdentities: true,
	PolicyQueueSize:           100,
}

func (def Config) Flags(flags *pflag.FlagSet) {
	flags.Bool("enable-well-known-identities", def.EnableWellKnownIdentities, "Enable well-known identities for known Kubernetes components")
	flags.Uint("policy-queue-size", def.PolicyQueueSize, "Size of queue for policy-related events")
}

type policyRepoParams struct {
	cell.In

	Logger            *slog.Logger
	Lifecycle         cell.Lifecycle
	Config            Config
	DaemonConfig      *option.DaemonConfig
	CertManager       certificatemanager.CertificateManager
	IdentityManager   identitymanager.IDManager
	ClusterInfo       cmtypes.ClusterInfo
	MetricsManager    types.PolicyMetrics
	L7RulesTranslator envoypolicy.EnvoyL7RulesTranslator
}

var initEntitiesOnce sync.Once

func newPolicyRepo(params policyRepoParams) *policy.Repository {
	// Must be done before calling policy.NewPolicyRepository() below.
	if params.Config.EnableWellKnownIdentities {
		num := identity.InitWellKnownIdentities(params.DaemonConfig.K8sNamespace, params.ClusterInfo)
		metrics.Identity.WithLabelValues(identity.WellKnownIdentityType).Add(float64(num))
		identity.WellKnown.ForEach(func(i *identity.Identity) {
			for labelSource := range i.Labels.CollectSources() {
				metrics.IdentityLabelSources.WithLabelValues(labelSource).Inc()
			}
		})
	}

	// Do this once so parallel test hives do not race on the global map it
	// writes.
	initEntitiesOnce.Do(func() {
		policyapi.InitEntities(params.ClusterInfo.Name)
	})

	// policy repository: maintains list of active Rules and their subject
	// security identities. Also constructs the SelectorCache, a precomputed
	// cache of label selector -> identities for policy peers.
	policyRepo := policy.NewPolicyRepository(
		params.Logger,
		params.ClusterInfo,
		identity.ListReservedIdentities(), // Load SelectorCache with reserved identities
		params.CertManager,
		params.L7RulesTranslator,
		params.IdentityManager,
		params.MetricsManager,
	)

	params.Lifecycle.Append(cell.Hook{
		OnStart: func(hc cell.HookContext) error {
			policyRepo.GetSelectorCache().RegisterMetrics()
			return nil
		},
	})

	return policyRepo
}

type policyUpdaterParams struct {
	cell.In

	Logger           *slog.Logger
	PolicyRepository *policy.Repository
	PolicyComputer   compute.PolicyRecomputer
	EndpointManager  endpointmanager.EndpointManager
}

func newPolicyUpdater(params policyUpdaterParams) *policy.Updater {
	// policyUpdater: forces policy recalculation on all endpoints.
	// Called for various events, such as named port changes
	// or certain identity updates.
	return policy.NewUpdater(params.Logger, params.PolicyRepository, params.PolicyComputer, params.EndpointManager)
}

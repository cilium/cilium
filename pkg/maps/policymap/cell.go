// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package policymap

import (
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"os"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/spf13/pflag"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/logging/logfields"
	mapregistry "github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
	policyTypes "github.com/cilium/cilium/pkg/policy/types"
)

var Cell = cell.Module(
	"policymap",
	"Policymap provides access to the datapath policy maps",
	cell.Config(DefaultPolicyConfig),
	cell.Provide(newStatsMap),
	cell.Provide(createFactory),
	cell.Invoke(configurePolicyMaps),
	cell.Invoke(configureSharedPolicyMaps),
)

type PolicyConfig struct {
	// BpfPolicyMapMax is the maximum number of peer identities that an
	// endpoint may allow traffic to exchange traffic with.
	BpfPolicyMapMax int

	// PolicyStatsMapMax is the maximum number of entries allowed in a BPF policy map.
	BpfPolicyStatsMapMax int

	// BpfPolicySharedMapMax is the maximum number of entries allowed in the shared BPF policy map.
	BpfPolicySharedMapMax int

	// BpfPolicySharedMapEndpointMax is the maximum number of entries that the policy of an
	// endpoint may have in the shared BPF policy map, or 0 for no limit.
	BpfPolicySharedMapEndpointMax int
}

var DefaultPolicyConfig = PolicyConfig{
	BpfPolicyMapMax:       16384,
	BpfPolicyStatsMapMax:  1 << 16,
	BpfPolicySharedMapMax: 1 << 21,
	// Match the default per-endpoint policy map size to bound any single endpoint's
	// share of the shared policy map.
	BpfPolicySharedMapEndpointMax: 16384,
}

func (cfg PolicyConfig) Validate() error {
	if cfg.BpfPolicySharedMapEndpointMax < 0 {
		return fmt.Errorf("--%s (%d) must not be negative",
			PolicySharedMapEndpointMaxName, cfg.BpfPolicySharedMapEndpointMax)
	}
	if cfg.BpfPolicySharedMapEndpointMax > 0 && cfg.BpfPolicySharedMapEndpointMax > cfg.BpfPolicySharedMapMax {
		return fmt.Errorf("--%s (%d) cannot be greater than --%s (%d)",
			PolicySharedMapEndpointMaxName, cfg.BpfPolicySharedMapEndpointMax,
			PolicySharedMapMaxName, cfg.BpfPolicySharedMapMax)
	}
	return nil
}

const (
	PolicyMapMaxName               = "bpf-policy-map-max"
	PolicyStatsMapMaxName          = "bpf-policy-stats-map-max"
	PolicySharedMapMaxName         = "bpf-policy-shared-map-max"
	PolicySharedMapEndpointMaxName = "bpf-policy-shared-map-endpoint-max"

	// DefaultPolicyMapPressureMetricsThreshold is the default utilization ratio above which
	// policy map pressure metrics are emitted.
	DefaultPolicyMapPressureMetricsThreshold = 0.1
)

// PressureMetricThreshold configures the utilization ratio above which the shared policy map
// pressure metric is emitted, matching --bpf-policy-map-pressure-metrics-threshold.
type PressureMetricThreshold float64

func (def PolicyConfig) Flags(flags *pflag.FlagSet) {
	flags.Int(PolicyMapMaxName, def.BpfPolicyMapMax, "Maximum number of entries in endpoint policy map (per endpoint)")
	flags.Int(PolicyStatsMapMaxName, def.BpfPolicyStatsMapMax, "Maximum number of entries in bpf policy stats map")
	flags.Int(PolicySharedMapMaxName, def.BpfPolicySharedMapMax, "Maximum number of entries in shared BPF policy map")
	flags.Int(PolicySharedMapEndpointMaxName, def.BpfPolicySharedMapEndpointMax, "Maximum number of entries of an endpoint's policy in shared BPF policy map, 0 for no limit")
}

type Factory interface {
	OpenEndpoint(id uint16) (PolicyMap, error)
	// RemoveEndpoint removes the endpoint's policy program from the global policy
	// call maps, and its policy map pin, or with the shared policy map, its overlay
	// entry and its reference to its rule set.
	RemoveEndpoint(id uint16) error

	PolicyMaxEntries() int
	StatsMaxEntries() int

	SharedPolicyEnabled() bool
	// SharedPolicyEndpointMaxEntries returns the maximum number of entries that the policy
	// of an endpoint may have in the shared policy map, or 0 for no limit.
	SharedPolicyEndpointMaxEntries() int
	SyncEndpointOverlay(epID uint16, entries iter.Seq2[policyTypes.Key, policyTypes.MapStateEntry]) error
	// PrepareEndpointOverlay prepares the endpoint's policy entries to be synced to the
	// shared policy map with SyncEndpointOverlays. It must be called with the endpoint
	// locked, as each sync of an endpoint supersedes the ones prepared before it.
	PrepareEndpointOverlay(epID uint16, entries iter.Seq2[policyTypes.Key, policyTypes.MapStateEntry]) *EndpointOverlay
	// SyncEndpointOverlays syncs prepared endpoint policies to the shared policy map
	// together, and returns an error for each of them.
	SyncEndpointOverlays(overlays []*EndpointOverlay) []error
	// LockdownEndpoint makes the datapath deny all traffic of the endpoint until its next
	// successful SyncEndpointOverlay.
	LockdownEndpoint(epID uint16) error
	DumpEndpointSharedEntries(epID uint16) (PolicyEntriesDump, error)
	HasEndpointOverlay(epID uint16) bool
	RemoveStaleEndpointOverlays(exists func(uint16) bool) error
}

type factory struct {
	logger      *slog.Logger
	mapRegistry *mapregistry.MapRegistry

	// policyMapEntries is the upper limit of entries in the per endpoint policy
	// table ie the maximum number of peer identities that the endpoint could
	// send/receive traffic to/from.
	policyMapEntries int

	statsMapEntries int

	stats *StatsMap

	sharedMap  policyBPFMap
	overlayMap policyBPFMap
	allocator  *RuleSetAllocator
	// overlayGen orders the syncs of each endpoint to the shared policy map, see
	// RuleSetAllocator.epGen.
	overlayGen atomic.Uint64
	// sharedMapMaxEntries is the maximum number of entries of the shared policy map.
	sharedMapMaxEntries uint32
	// sharedMapEndpointMaxEntries is the maximum number of entries that the policy of an
	// endpoint may have in the shared policy map, or 0 for no limit.
	sharedMapEndpointMaxEntries int
	// sharedMapPressure is the pressure metric of the shared policy map, or nil if it is
	// disabled.
	sharedMapPressure metricsGauge
	// sharedMapPressurePrev is the last pressure value reported for the shared policy map,
	// used to log capacity warnings only when thresholds are crossed.
	sharedMapPressurePrev float64
}

func newFactory(logger *slog.Logger, mapRegistry *mapregistry.MapRegistry, stats *StatsMap,
	policyMapEntries int, statsMapEntries int) *factory {
	return &factory{
		logger:           logger,
		mapRegistry:      mapRegistry,
		policyMapEntries: policyMapEntries,
		statsMapEntries:  statsMapEntries,
		stats:            stats,
	}
}

// OpenEndpoint opens (or creates) a policy for the specified endpoint, which
// is used to govern which peer identities can communicate with the endpoint
// protected by this map.
func (f *factory) OpenEndpoint(id uint16) (PolicyMap, error) {
	m, err := newPolicyMap(id, f.mapRegistry, f.stats)
	if err != nil {
		return nil, err
	}
	err = m.OpenOrCreate()
	if err != nil {
		return nil, err
	}
	return m, nil
}

// RemoveEndpoint removes the policy state of the specified endpoint. All steps are
// attempted even if some fail, and the errors are joined.
func (f *factory) RemoveEndpoint(id uint16) error {
	var errs error
	if err := RemoveGlobalMapping(f.logger, uint32(id)); err != nil {
		errs = errors.Join(errs, fmt.Errorf("removing endpoint program from global policymap: %w", err))
	}
	if f.SharedPolicyEnabled() {
		errs = errors.Join(errs, f.removeEndpointOverlay(id))
	} else if err := os.RemoveAll(bpf.LocalMapPath(f.logger, MapName, id)); err != nil {
		errs = errors.Join(errs, fmt.Errorf("removing policy map pin: %w", err))
	}
	return errs
}

func (f *factory) PolicyMaxEntries() int {
	return f.policyMapEntries
}

func (f *factory) StatsMaxEntries() int {
	return f.statsMapEntries
}

func (f *factory) SharedPolicyEndpointMaxEntries() int {
	return f.sharedMapEndpointMaxEntries
}

type createFactoryParams struct {
	cell.In

	Lifecycle   cell.Lifecycle
	Log         *slog.Logger
	MapRegistry *mapregistry.MapRegistry
	Stats       *StatsMap
	PolicyConfig
	DaemonConfig *option.DaemonConfig
	// JobGroup runs the periodic reconciliation of the shared policy map. It is optional
	// so that tests can create the factory without a job registry.
	JobGroup job.Group `optional:"true"`
	// MetricsRegistry reports the pressure of the shared policy map. It is optional so
	// that tests can create the factory without a metrics registry.
	MetricsRegistry *metrics.Registry `optional:"true"`
	// PressureMetricThreshold sets the threshold for emitting the shared policy map
	// pressure metric. It is optional so that tests can create the factory without
	// endpointmanager.
	PressureMetricThreshold *PressureMetricThreshold `optional:"true"`
}

func createFactory(in createFactoryParams) (Factory, error) {
	if err := in.PolicyConfig.Validate(); err != nil {
		return nil, err
	}

	if in.BpfPolicyMapMax < option.PolicyMapMin {
		in.Log.Warn("specified PolicyMap max entries too low, using minimum value instead",
			logfields.Entries, in.BpfPolicyMapMax,
			logfields.Minimum, option.PolicyMapMin)
		in.BpfPolicyMapMax = option.PolicyMapMin
	}
	if in.BpfPolicyMapMax > option.PolicyMapMax {
		in.Log.Warn("specified PolicyMap max entries too high, using maximum value instead",
			logfields.Entries, in.BpfPolicyMapMax,
			logfields.Maximum, option.PolicyMapMax)
		in.BpfPolicyMapMax = option.PolicyMapMax
	}

	if in.BpfPolicyStatsMapMax < option.LimitTableMin {
		in.Log.Warn("specified policy stats map max entries too low, using minimum value instead",
			logfields.Entries, in.BpfPolicyStatsMapMax,
			logfields.Minimum, option.LimitTableMin)
		in.BpfPolicyStatsMapMax = option.LimitTableMin
	}
	if in.BpfPolicyStatsMapMax > option.LimitTableMax {
		in.Log.Warn("specified policy stats map max entries too high, using maximum value instead",
			logfields.Entries, in.BpfPolicyStatsMapMax,
			logfields.Maximum, option.LimitTableMax)
		in.BpfPolicyStatsMapMax = option.LimitTableMax
	}

	nCPU := possibleCPU(in.Log)
	roundDown := in.BpfPolicyStatsMapMax % nCPU
	in.BpfPolicyStatsMapMax -= roundDown

	newCallMaps(in.Lifecycle, in.MapRegistry)

	f := newFactory(in.Log, in.MapRegistry, in.Stats, in.BpfPolicyMapMax, in.BpfPolicyStatsMapMax)
	f.sharedMapEndpointMaxEntries = in.BpfPolicySharedMapEndpointMax
	if in.DaemonConfig.EnableSharedPolicy {
		pressureThreshold := DefaultPolicyMapPressureMetricsThreshold
		if in.PressureMetricThreshold != nil {
			pressureThreshold = float64(*in.PressureMetricThreshold)
		}
		f.registerSharedPolicy(in.Lifecycle, in.MapRegistry, in.JobGroup, in.DaemonConfig.PolicyMapFullReconciliationInterval, in.MetricsRegistry, pressureThreshold)
	}
	return f, nil
}

func configurePolicyMaps(reg *mapregistry.MapRegistry, factory Factory) error {
	flags := bpf.GetMapMemoryFlags(ebpf.LPMTrie) | unix.BPF_F_RDONLY_PROG
	maxEntries := uint32(factory.PolicyMaxEntries())
	if err := reg.Modify(maps.CiliumPolicy, func(patch *mapregistry.MapSpecPatch) {
		patch.Flags = flags
		patch.MaxEntries = maxEntries
	}); err != nil {
		return fmt.Errorf("error setting %s map flags and max entries: %w",
			maps.CiliumPolicy, err)
	}

	if err := reg.Modify(maps.CiliumPolicystats, func(patch *mapregistry.MapSpecPatch) {
		patch.MaxEntries = uint32(factory.StatsMaxEntries())
	}); err != nil {
		return fmt.Errorf("error setting %s map max entries: %w",
			maps.CiliumPolicystats, err)
	}

	return configureCallMaps(reg)
}

func configureSharedPolicyMaps(reg *mapregistry.MapRegistry, cfg PolicyConfig, daemonConfig *option.DaemonConfig) error {
	if !daemonConfig.EnableSharedPolicy {
		return nil
	}
	if cfg.BpfPolicySharedMapMax > 0 {
		if err := reg.Modify(SharedPolicyMapName, func(m *mapregistry.MapSpecPatch) {
			m.MaxEntries = uint32(cfg.BpfPolicySharedMapMax)
		}); err != nil && !errors.Is(err, mapregistry.ErrMapNotFound) {
			return err
		}
	}
	if err := reg.Modify(PolicyOverlayMapName, func(m *mapregistry.MapSpecPatch) {
		m.MaxEntries = defaults.MaxEndpointID
	}); err != nil && !errors.Is(err, mapregistry.ErrMapNotFound) {
		return err
	}
	return nil
}

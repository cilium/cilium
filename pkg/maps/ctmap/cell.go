// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"fmt"
	"slices"

	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/ebpf"
	"github.com/cilium/cilium/pkg/maps/nat"
	mapregistry "github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
)

// Cell provides the ctmap.Map which contains the connection tracking state.
var Cell = cell.Module(
	"ct-map",
	"eBPF map which manages connection tracking",

	cell.Config(defaultStatsConfig),
	cell.Provide(newCTMaps),
	cell.Invoke(configure),
	cell.Invoke(registerStatsCollector),
)

func newCTMapFromRegistry(
	reg *mapregistry.MapRegistry,
	mapName string,
	statsName string,
	m mapType,
	statsEnabled bool,
	metrics *metrics.Registry,
) (*Map, error) {
	bpfMap, err := bpf.NewMapFromRegistry(reg, mapName, m.key(), m.value())
	if err != nil {
		return nil, fmt.Errorf("create CT map %s from registry: %w", mapName, err)
	}
	bpfMap.WithPressureMetric(metrics)
	result := &Map{Map: bpfMap, mapType: m}

	if statsEnabled {
		sm := statsMapType(m)
		statsBPF, err := bpf.NewMapFromRegistry(reg, statsName, sm.key(), sm.value())
		if err != nil {
			return nil, fmt.Errorf("create CT stats map %s from registry: %w", statsName, err)
		}
		result.stats = &statsMap{Map: statsBPF, mapType: sm}
	}
	return result, nil
}

func newCTMaps(
	lifecycle cell.Lifecycle,
	daemonConfig *option.DaemonConfig,
	metrics *metrics.Registry,
	reg *mapregistry.MapRegistry,
	natMap4 nat.NatMap4,
	natMap6 nat.NatMap6,
) bpf.MapOut[CTMaps] {
	InitMapInfo(natMap4, natMap6)

	ctMaps := &ctMaps{}

	lifecycle.Append(cell.Hook{
		OnStart: func(context cell.HookContext) error {
			if daemonConfig.IPv4Enabled() {
				var err error
				ctMaps.v4AnyMap, err = newCTMapFromRegistry(reg, maps.CiliumCTAny4Global, maps.CiliumGlobalCTStatsAny4, mapTypeIPv4AnyGlobal, daemonConfig.BPFConntrackTelemetry, metrics)
				if err != nil {
					return err
				}
				ctMaps.v4TCPMap, err = newCTMapFromRegistry(reg, maps.CiliumCT4Global, maps.CiliumGlobalCTStatsTCP4, mapTypeIPv4TCPGlobal, daemonConfig.BPFConntrackTelemetry, metrics)
				if err != nil {
					return err
				}
			}

			if daemonConfig.IPv6Enabled() {
				var err error
				ctMaps.v6AnyMap, err = newCTMapFromRegistry(reg, maps.CiliumCTAny6Global, maps.CiliumGlobalCTStatsAny6, mapTypeIPv6AnyGlobal, daemonConfig.BPFConntrackTelemetry, metrics)
				if err != nil {
					return err
				}
				ctMaps.v6TCPMap, err = newCTMapFromRegistry(reg, maps.CiliumCT6Global, maps.CiliumGlobalCTStatsTCP6, mapTypeIPv6TCPGlobal, daemonConfig.BPFConntrackTelemetry, metrics)
				if err != nil {
					return err
				}
			}
			return ctMaps.init()
		},
		OnStop: func(context cell.HookContext) error {
			return ctMaps.close()
		},
	})

	return bpf.NewMapOut(CTMaps(ctMaps))
}

func configure(daemonConfig *option.DaemonConfig, reg *mapregistry.MapRegistry) error {
	tcpMapSize := option.CTMapEntriesGlobalTCPDefault
	if daemonConfig.CTMapEntriesGlobalTCP != 0 {
		tcpMapSize = daemonConfig.CTMapEntriesGlobalTCP
	}
	anyMapSize := option.CTMapEntriesGlobalAnyDefault
	if daemonConfig.CTMapEntriesGlobalAny != 0 {
		anyMapSize = daemonConfig.CTMapEntriesGlobalAny
	}

	for _, patch := range []struct {
		name       string
		statsName  string
		maxEntries int
	}{
		{name: maps.CiliumCTAny4Global, statsName: maps.CiliumGlobalCTStatsAny4, maxEntries: anyMapSize},
		{name: maps.CiliumCTAny6Global, statsName: maps.CiliumGlobalCTStatsAny6, maxEntries: anyMapSize},
		{name: maps.CiliumCT4Global, statsName: maps.CiliumGlobalCTStatsTCP4, maxEntries: tcpMapSize},
		{name: maps.CiliumCT6Global, statsName: maps.CiliumGlobalCTStatsTCP6, maxEntries: tcpMapSize},
	} {
		if err := reg.Modify(patch.name, func(m *mapregistry.MapSpecPatch) {
			m.MaxEntries = uint32(patch.maxEntries)
			m.Flags = bpf.GetMapMemoryFlags(ebpf.LRUHash)
		}); err != nil {
			return fmt.Errorf("configure %s inner map: %w", patch.name, err)
		}
		if daemonConfig.BPFConntrackTelemetry {
			if err := reg.Modify(patch.statsName, func(m *mapregistry.MapSpecPatch) {
				m.MaxEntries = uint32(patch.maxEntries)
				m.Flags = bpf.GetMapMemoryFlags(ebpf.LRUHash)
			}); err != nil {
				return fmt.Errorf("configure %s stats map: %w", patch.statsName, err)
			}
		}
	}
	return nil
}

type statsConfig struct {
	ConntrackTelemetryCacheTTL time.Duration `mapstructure:"bpf-conntrack-telemetry-cache-ttl"`
}

var defaultStatsConfig = statsConfig{ConntrackTelemetryCacheTTL: 30 * time.Second}

func (c statsConfig) Flags(flags *pflag.FlagSet) {
	flags.Duration("bpf-conntrack-telemetry-cache-ttl", c.ConntrackTelemetryCacheTTL,
		"Duration for which the connection tracking telemetry metrics are cached")
	flags.MarkHidden("bpf-conntrack-telemetry-cache-ttl")
}

// CTMaps provides access to the active connection tracking BPF maps.
type CTMaps interface {
	// ActiveMaps returns a slice of global CT maps that are used, depending
	// on whether IPv4 and/or IPv6 is configured.
	ActiveMaps() []*Map
}

type ctMaps struct {
	v4AnyMap *Map
	v4TCPMap *Map
	v6AnyMap *Map
	v6TCPMap *Map
}

var _ CTMaps = (*ctMaps)(nil)

func (r *ctMaps) ActiveMaps() []*Map {
	return slices.DeleteFunc([]*Map{r.v4TCPMap, r.v4AnyMap, r.v6TCPMap, r.v6AnyMap}, func(m *Map) bool { return m == nil })
}

func (r *ctMaps) init() error {
	for _, m := range r.ActiveMaps() {
		if err := m.OpenOrCreate(); err != nil {
			return fmt.Errorf("failed to open and create %s map: %w", m.Name(), err)
		}
		if m.stats != nil {
			if err := m.stats.OpenOrCreate(); err != nil {
				return fmt.Errorf("failed to open and create stats map for %s: %w", m.Name(), err)
			}
		}
	}

	return nil
}

func (r *ctMaps) close() error {
	for _, m := range r.ActiveMaps() {
		if err := m.Close(); err != nil {
			return fmt.Errorf("failed to close %s map: %w", m.Name(), err)
		}
		if m.stats != nil {
			if err := m.stats.Close(); err != nil {
				return fmt.Errorf("failed to close stats map for %s: %w", m.Name(), err)
			}
		}
	}

	return nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package qosmap

import (
	"fmt"
	"log/slog"

	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/qos/config"
)

// Cell manages the cilium_qos_ep BPF map, which holds the per-endpoint QoS
// markings. The cell provides RWTable[Endpoint], whose entries are reconciled
// to the map. The table can be inspected with
// "cilium-dbg shell -- db/show qos-endpoints".
var Cell = cell.Module(
	"qosmap",
	"Manages the endpoint QoS marking BPF map",

	cell.Provide(
		NewTable,
		statedb.RWTable[Endpoint].ToTable,
		provide,
	),
	cell.Invoke(
		configure,
		start,
		bpf.MaybeTablePressureMetrics[Endpoint, *qosMap],
	),
)

func provide(log *slog.Logger, cfg config.Config) bpf.MaybeMapOut[*qosMap] {
	if !cfg.EnableQoS {
		// Remove the map pin if QoS has been disabled.
		bpf.Remove(bpf.MapPath(log, MapName))

		return bpf.NoneMap[*qosMap]()
	}

	return bpf.SomeMap(&qosMap{})
}

// configure configures the MapSpec of the map in the MapRegistry. It must run
// whether the map is enabled or not.
func configure(reg *registry.MapRegistry) error {
	return reg.Modify(MapName, func(m *registry.MapSpecPatch) {
		m.MaxEntries = uint32(MapSize)
	})
}

// start opens the map and starts the reconciler if the map is enabled. The map
// registry can only be read from an OnStart hook, so both happen there.
func start(lc cell.Lifecycle, reg *registry.MapRegistry,
	mi bpf.MaybeMap[*qosMap], endpoints statedb.RWTable[Endpoint], params reconciler.Params) {
	qm, ok := mi.Get()
	if !ok {
		return
	}

	lc.Append(cell.Hook{
		OnStart: func(cell.HookContext) error {
			m, err := bpf.NewMapFromRegistry(reg, MapName, &QoSEPKey{}, &QoSEPInfo{})
			if err != nil {
				return fmt.Errorf("create QoS map: %w", err)
			}

			if err := startReconciler(m, endpoints, params); err != nil {
				return fmt.Errorf("start QoS map reconciler: %w", err)
			}

			if err := m.OpenOrCreate(); err != nil {
				return fmt.Errorf("open QoS map: %w", err)
			}

			qm.m = m

			return nil
		},
		OnStop: func(cell.HookContext) error {
			return qm.m.Close()
		},
	})
}

func startReconciler(m *bpf.Map, endpoints statedb.RWTable[Endpoint], params reconciler.Params) error {
	ops := bpf.NewMapOps[Endpoint](m)
	if _, err := reconciler.Register(
		params,
		endpoints,
		func(e Endpoint) Endpoint { return e },
		func(e Endpoint, s reconciler.Status) Endpoint {
			e.Status = s
			return e
		},
		func(e Endpoint) reconciler.Status {
			return e.Status
		},
		ops,
		nil,
	); err != nil {
		return fmt.Errorf("register QoS map reconciler: %w", err)
	}

	return nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package encrypt

import (
	"errors"
	"fmt"

	"github.com/cilium/hive/cell"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/option"
)

// StrictEgressCell creates and populates the map used for strict egress encryption.
var StrictEgressCell = cell.Module(
	"strict-egress-encryption-map",
	"Strict egress encryption CIDR map",

	cell.Provide(newStrictEgressManager),
	cell.Invoke(configureStrictEgressMap),
)

// StrictEgressManager owns the strict egress encryption map.
type StrictEgressManager struct {
	m *bpf.Map
}

// configureStrictEgressMap sizes the map to hold exactly the configured CIDRs.
func configureStrictEgressMap(cfg *option.DaemonConfig, reg *registry.MapRegistry) error {
	if !cfg.EnableEncryptionStrictModeEgress {
		return nil
	}
	return reg.Modify(StrictEgressMapName, func(spec *registry.MapSpecPatch) {
		spec.MaxEntries = uint32(len(cfg.EncryptionStrictEgressCIDRs))
	})
}

func newStrictEgressManager(lifecycle cell.Lifecycle, cfg *option.DaemonConfig, reg *registry.MapRegistry) bpf.MapOut[*StrictEgressManager] {
	manager := &StrictEgressManager{}
	if !cfg.EnableEncryptionStrictModeEgress {
		return bpf.NewMapOut(manager)
	}

	lifecycle.Append(cell.Hook{
		// The CIDRs only change across agent restarts, so the map is
		// recreated and populated once on start.
		OnStart: func(cell.HookContext) error {
			m, err := bpf.NewMapFromRegistry(reg, StrictEgressMapName, &StrictEgressKey{}, &StrictEgressValue{})
			if err != nil {
				return fmt.Errorf("create strict egress encryption map: %w", err)
			}
			if err := m.Recreate(); err != nil {
				return fmt.Errorf("recreate strict egress encryption map: %w", err)
			}
			for _, prefix := range cfg.EncryptionStrictEgressCIDRs {
				if err := m.Update(newStrictEgressKey(prefix), &StrictEgressValue{}); err != nil {
					return errors.Join(fmt.Errorf("populate strict egress encryption map with %s: %w", prefix, err), m.Close())
				}
			}
			manager.m = m
			return nil
		},
		OnStop: func(cell.HookContext) error {
			if manager.m == nil {
				return nil
			}
			err := manager.m.Close()
			manager.m = nil
			return err
		},
	})

	return bpf.NewMapOut(manager)
}

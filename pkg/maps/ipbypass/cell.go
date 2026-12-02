// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipbypass

import (
	"fmt"

	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/option"
)

// Cell creates the IP bypass maps, which list host addresses that bpf_host
// does not process on native devices. External tooling writes the maps.
var Cell = cell.Module(
	"ip-bypass-maps",
	"Initializes IP bypass bpf maps",

	cell.Config(defaultConfig),
	// Provided to init at startup (The Loader depends on all maps via bpf.MapOut)
	cell.Provide(newMaps),
)

type Config struct {
	EnableIPBypass bool
}

func (def Config) Flags(flags *pflag.FlagSet) {
	flags.Bool("enable-ip-bypass", def.EnableIPBypass,
		"Skip processing on native devices for host addresses in the IP bypass BPF maps")
}

var defaultConfig = Config{
	EnableIPBypass: false,
}

type ipBypassMaps struct {
	bpfMapV4 *bpf.Map
	bpfMapV6 *bpf.Map
}

func newMaps(lifecycle cell.Lifecycle, cfg Config, daemonConfig *option.DaemonConfig, reg *registry.MapRegistry) bpf.MaybeMapOut[Map] {
	if !cfg.EnableIPBypass {
		return bpf.NoneMap[Map]()
	}

	m := &ipBypassMaps{}
	lifecycle.Append(cell.Hook{
		OnStart: func(cell.HookContext) (err error) {
			if daemonConfig.IPv4Enabled() {
				if m.bpfMapV4, err = create(reg, MapNameV4, &Key4{}); err != nil {
					return err
				}
			}
			if daemonConfig.IPv6Enabled() {
				if m.bpfMapV6, err = create(reg, MapNameV6, &Key6{}); err != nil {
					return err
				}
			}
			return nil
		},
	})

	return bpf.SomeMap(Map(m))
}

func create(reg *registry.MapRegistry, name string, key bpf.MapKey) (*bpf.Map, error) {
	m, err := bpf.NewMapFromRegistry(reg, name, key, &Value{})
	if err != nil {
		return nil, fmt.Errorf("create %s from registry: %w", name, err)
	}
	// The agent doesn't access the map, so don't retain an open handle.
	if err := m.Create(); err != nil {
		return nil, fmt.Errorf("create %s: %w", name, err)
	}
	return m, nil
}

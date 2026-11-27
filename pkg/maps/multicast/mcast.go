// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicast

import (
	"fmt"

	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"

	"github.com/cilium/cilium/pkg/bpf"
	datapathmaps "github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/ebpf"
	"github.com/cilium/cilium/pkg/maps/registry"
)

const (
	// Multicast is the name of the flag to enable synthetic multicast.
	Multicast = "multicast-enabled"
)

var Cell = cell.Module(
	"multicastmaps",
	"Multicast Maps provides interfaces to the multicast data-path maps",
	cell.Provide(NewGroupV4Map),
	cell.Config(defaultConfig),
	cell.Invoke(configure),
)

type Config struct {
	MulticastEnabled bool `mapstructure:"multicast-enabled"`
}

// Flags implements cell.Flagger interface.
func (cfg Config) Flags(flags *pflag.FlagSet) {
	flags.Bool(Multicast, cfg.MulticastEnabled, "Enables multicast in Cilium")
}

var defaultConfig = Config{
	MulticastEnabled: false,
}

func configure(reg *registry.MapRegistry) error {
	if err := reg.Modify(datapathmaps.CiliumMcastGroupOuterV4Map, func(m *registry.MapSpecPatch) {
		m.Flags = bpf.GetMapMemoryFlags(ebpf.HashOfMaps)
		m.InnerMap.Flags = bpf.GetMapMemoryFlags(ebpf.Hash)
	}); err != nil {
		return fmt.Errorf("configure map %s: %w", datapathmaps.CiliumMcastGroupOuterV4Map, err)
	}
	return nil
}

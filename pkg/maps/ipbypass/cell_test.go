// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipbypass

import (
	"context"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	datapathmaps "github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
)

func TestPrivilegedMapsHive(t *testing.T) {
	testutils.PrivilegedTest(t)

	specs, err := datapathmaps.LoadMapSpecs()
	require.NoError(t, err)

	tests := []struct {
		name       string
		enabled    bool
		enableIPv4 bool
		enableIPv6 bool
		prealloc   bool
	}{
		{"ipv4-and-ipv6", true, true, true, false},
		{"ipv4-and-ipv6-prealloc", true, true, true, true},
		{"ipv4-only", true, true, false, false},
		{"ipv6-only", true, false, true, false},
		{"disabled", false, true, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.prealloc {
				bpf.EnableMapPreAllocation()
				t.Cleanup(bpf.DisableMapPreAllocation)
			}

			daemonConfig := option.DaemonConfig{
				EnableIPv4: tt.enableIPv4,
				EnableIPv6: tt.enableIPv6,
			}
			ctx := context.Background()
			logger := hivetest.Logger(t)
			startStop := func() {
				h := hive.New(
					registry.Cell,
					Cell,
					cell.Provide(func() *option.DaemonConfig { return &daemonConfig }),
					cell.Invoke(func(bpf.MaybeMap[Map]) {}),
				)
				h.Viper().Set("enable-ip-bypass", tt.enabled)
				require.NoError(t, h.Start(logger, ctx))
				require.NoError(t, h.Stop(logger, ctx))
			}
			startStop()

			maps := map[string]bool{
				MapNameV4: tt.enabled && tt.enableIPv4,
				MapNameV6: tt.enabled && tt.enableIPv6,
			}
			for name, enabled := range maps {
				path := bpf.MapPath(logger, name)
				if !enabled {
					require.NoFileExists(t, path)
					continue
				}

				m, err := ebpf.LoadPinnedMap(path, nil)
				require.NoError(t, err)
				t.Cleanup(func() {
					require.NoError(t, m.Unpin())
					require.NoError(t, m.Close())
				})

				// The datapath replaces pinned maps that differ from its
				// own definition, which drops the entries.
				spec := specs[name]
				require.Equal(t, spec.Type, m.Type())
				require.Equal(t, spec.KeySize, m.KeySize())
				require.Equal(t, spec.ValueSize, m.ValueSize())
				require.Equal(t, spec.MaxEntries, m.MaxEntries())
				require.Equal(t, spec.Flags, m.Flags())

				require.NoError(t, m.Put(make([]byte, m.KeySize()), uint8(1)))
			}

			// A restarted agent reuses the pinned maps, so the entries
			// survive.
			startStop()
			for name, enabled := range maps {
				if !enabled {
					continue
				}

				m, err := ebpf.LoadPinnedMap(bpf.MapPath(logger, name), nil)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, m.Close()) })

				var value uint8
				require.NoError(t, m.Lookup(make([]byte, m.KeySize()), &value))
			}
		})
	}
}

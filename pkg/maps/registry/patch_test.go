// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package registry

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/ebpf"
)

func TestMapSpecPatch(t *testing.T) {
	spec := &ebpf.MapSpec{
		MaxEntries: 1024,
		Flags:      unix.BPF_F_NO_PREALLOC,
		ValueSize:  4,
		InnerMap: &ebpf.MapSpec{
			MaxEntries: 256,
			Flags:      0,
			ValueSize:  8,
		},
	}

	patch := newMapSpecPatch(spec)
	mod := patch.copy()

	assert.Equal(t, spec.MaxEntries, mod.MaxEntries)
	assert.Equal(t, spec.Flags, mod.Flags)
	assert.Equal(t, spec.ValueSize, mod.ValueSize)
	require.NotNil(t, mod.InnerMap)
	assert.Equal(t, spec.InnerMap.MaxEntries, mod.InnerMap.MaxEntries)
	assert.Equal(t, spec.InnerMap.Flags, mod.InnerMap.Flags)
	assert.Equal(t, spec.InnerMap.ValueSize, mod.InnerMap.ValueSize)

	mod.MaxEntries = 2048
	mod.Flags = 0
	mod.ValueSize = 8
	mod.InnerMap.MaxEntries = 512
	mod.InnerMap.Flags = unix.BPF_F_NO_PREALLOC
	mod.InnerMap.ValueSize = 16

	diff := patch.diff(mod)
	assert.Contains(t, diff, "MaxEntries: 1024 -> 2048")
	assert.Contains(t, diff, "Flags: 1 -> 0")
	assert.Contains(t, diff, "ValueSize: 4 -> 8")
	assert.Contains(t, diff, "InnerMap: {MaxEntries: 256 -> 512, Flags: 0 -> 1, ValueSize: 8 -> 16}")

	mod.Apply(spec)
	assert.Equal(t, uint32(2048), spec.MaxEntries)
	assert.Equal(t, uint32(0), spec.Flags)
	assert.Equal(t, uint32(8), spec.ValueSize)
	require.NotNil(t, spec.InnerMap)
	assert.Equal(t, uint32(512), spec.InnerMap.MaxEntries)
	assert.Equal(t, uint32(unix.BPF_F_NO_PREALLOC), spec.InnerMap.Flags)
	assert.Equal(t, uint32(16), spec.InnerMap.ValueSize)
}

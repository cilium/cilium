// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/datapath/bpf/testprogs"
)

// collectionSpecDiff compares loader-visible data, including instructions and
// map and variable values. It does not compare collection and map BTF types or
// instruction metadata, and therefore is not a complete immutability check.
func collectionSpecDiff(want, got *ebpf.CollectionSpec) string {
	return cmp.Diff(want, got,
		cmp.Comparer(func(a, b bytes.Reader) bool { return reflect.DeepEqual(a, b) }),
		cmp.Comparer(func(a, b binary.ByteOrder) bool { return reflect.DeepEqual(a, b) }),
		// Types contains BTF decoder internals. Ignoring it means changes
		// to these types are not detected.
		cmpopts.IgnoreFields(ebpf.CollectionSpec{}, "Types"),
		// Key and Value describe BTF types. In particular, copying a
		// *btf.Void can turn a non-nil pointer into a typed nil pointer.
		// Ignoring these fields means mutations to these types are not detected.
		cmpopts.IgnoreFields(ebpf.MapSpec{}, "Key", "Value"),
		// Instruction metadata is held in unexported fields
		cmpopts.IgnoreUnexported(asm.Metadata{}),
	)
}

func requireCollectionSpecEqual(t testing.TB, want, got *ebpf.CollectionSpec) {
	t.Helper()
	if diff := collectionSpecDiff(want, got); diff != "" {
		t.Errorf("collection spec changed (-want +got):\n%s", diff)
	}
}

// TestCollectionSpecDiff verifies collectionSpecDiff helper test, not production code.
// It ensures that changes to relevant fields are detected and ignored fields are properly excluded from the diff.
func TestCollectionSpecDiff(t *testing.T) {
	newSpec := func() *ebpf.CollectionSpec {
		return &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"map": {Name: "map", MaxEntries: 1, Contents: []ebpf.MapKV{{Key: uint32(0), Value: []byte{1}}}},
			},
			Programs: map[string]*ebpf.ProgramSpec{
				"program": {Name: "program", ByteOrder: binary.LittleEndian, Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 1)}},
			},
			Variables: map[string]*ebpf.VariableSpec{
				"variable": {Name: "variable", Value: []byte{1}, Type: &btf.Var{Name: "variable", Type: &btf.Int{Name: "int", Size: 4}}},
			},
			ByteOrder: binary.LittleEndian,
		}
	}

	tests := []struct {
		name     string
		mutate   func(*ebpf.CollectionSpec)
		wantDiff bool
	}{
		{name: "collection byte order", mutate: func(s *ebpf.CollectionSpec) { s.ByteOrder = binary.BigEndian }, wantDiff: true},
		{name: "program byte order", mutate: func(s *ebpf.CollectionSpec) { s.Programs["program"].ByteOrder = binary.BigEndian }, wantDiff: true},
		{name: "instruction", mutate: func(s *ebpf.CollectionSpec) { s.Programs["program"].Instructions[0].Constant++ }, wantDiff: true},
		{name: "map property", mutate: func(s *ebpf.CollectionSpec) { s.Maps["map"].MaxEntries++ }, wantDiff: true},
		{name: "map contents", mutate: func(s *ebpf.CollectionSpec) { s.Maps["map"].Contents[0].Value.([]byte)[0]++ }, wantDiff: true},
		{name: "variable value", mutate: func(s *ebpf.CollectionSpec) { s.Variables["variable"].Value[0]++ }, wantDiff: true},
		{name: "variable BTF type", mutate: func(s *ebpf.CollectionSpec) { s.Variables["variable"].Type.Name = "changed" }, wantDiff: true},
		{name: "collection BTF types ignored", mutate: func(s *ebpf.CollectionSpec) { s.Types = &btf.Spec{} }},
		{name: "map BTF key ignored", mutate: func(s *ebpf.CollectionSpec) { s.Maps["map"].Key = &btf.Int{Name: "key"} }},
		{name: "map BTF value ignored", mutate: func(s *ebpf.CollectionSpec) { s.Maps["map"].Value = &btf.Int{Name: "value"} }},
		{name: "instruction metadata ignored", mutate: func(s *ebpf.CollectionSpec) {
			p := s.Programs["program"]
			p.Instructions[0] = p.Instructions[0].WithSymbol("symbol")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want, got := newSpec(), newSpec()
			tt.mutate(got)
			diff := collectionSpecDiff(want, got)
			if tt.wantDiff {
				require.NotEmpty(t, diff)
			} else {
				require.Empty(t, diff)
			}
		})
	}
}

// TestCollectionSpecDiffEmbedded performs a basic sanity check on embedded specs.
func TestCollectionSpecDiffEmbedded(t *testing.T) {
	tests := []struct {
		name string
		load func() (*ebpf.CollectionSpec, error)
	}{
		{"endpoint", func() (*ebpf.CollectionSpec, error) { return loadEmbeddedSpec(endpointObj) }},
		{"host", func() (*ebpf.CollectionSpec, error) { return loadEmbeddedSpec(hostEndpointObj) }},
		{"plugin", testprogs.LoadPluginsBase},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := tt.load()
			require.NoError(t, err)
			requireCollectionSpecEqual(t, spec.Copy(), spec)

			snapshot, err := tt.load()
			require.NoError(t, err)
			requireCollectionSpecEqual(t, snapshot, spec)
		})
	}
}

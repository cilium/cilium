// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipbypass

import (
	"log/slog"

	"github.com/cilium/cilium/pkg/bpf"
	datapathmaps "github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/types"
)

const (
	MapNameV4 = datapathmaps.CiliumIPBypassV4
	MapNameV6 = datapathmaps.CiliumIPBypassV6
)

// Map is a marker interface for the IP bypass maps.
// It doesn't provide any functionality to the Cilium Agent because
// the maps are written by external tooling and only created by the
// Cilium Agent. It's still provided to be picked up as dependency by
// the Loader and initialized at startup.
type Map any

// Key4 must match 'union v4addr' in "bpf/lib/ipv4_core.h".
type Key4 struct {
	IP types.IPv4
}

func (k *Key4) String() string  { return k.IP.String() }
func (k *Key4) New() bpf.MapKey { return &Key4{} }

// Key6 must match 'union v6addr' in "bpf/lib/ipv6_core.h".
type Key6 struct {
	IP types.IPv6
}

func (k *Key6) String() string  { return k.IP.String() }
func (k *Key6) New() bpf.MapKey { return &Key6{} }

type Value struct {
	Pad uint8 // not used
}

func (v *Value) String() string    { return "" }
func (v *Value) New() bpf.MapValue { return &Value{} }

// OpenMap4 opens the IPv4 IP bypass map created by the Cilium Agent.
// This should only be used from cilium-dbg.
func OpenMap4(logger *slog.Logger) (*bpf.Map, error) {
	return bpf.OpenMap(bpf.MapPath(logger, MapNameV4), &Key4{}, &Value{})
}

// OpenMap6 opens the IPv6 IP bypass map created by the Cilium Agent.
// This should only be used from cilium-dbg.
func OpenMap6(logger *slog.Logger) (*bpf.Map, error) {
	return bpf.OpenMap(bpf.MapPath(logger, MapNameV6), &Key6{}, &Value{})
}

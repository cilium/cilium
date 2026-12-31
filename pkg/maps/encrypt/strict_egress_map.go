// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package encrypt

import (
	"net/netip"
	"unsafe"

	"github.com/cilium/cilium/pkg/bpf"
	datapathmaps "github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/types"
)

const StrictEgressMapName = datapathmaps.CiliumEncryptStrictEgress

// StrictEgressKey must stay in sync with struct strict_egress_key in bpf/lib/encrypt.h.
type StrictEgressKey struct {
	PrefixLen uint32   `align:"lpm"`
	Family    uint8    `align:"family"`
	Pad       [3]uint8 `align:"pad"`
	// Holds both IPv6 and IPv4 (in the first four bytes) addresses.
	Address types.IPv6 `align:"$union0"`
}

const strictEgressStaticPrefixBits = uint32(unsafe.Sizeof(StrictEgressKey{})-
	unsafe.Sizeof(StrictEgressKey{}.PrefixLen)-
	unsafe.Sizeof(StrictEgressKey{}.Address)) * 8

func newStrictEgressKey(prefix netip.Prefix) *StrictEgressKey {
	prefix = prefix.Masked()
	key := &StrictEgressKey{
		PrefixLen: strictEgressStaticPrefixBits + uint32(prefix.Bits()),
		Family:    bpf.EndpointKeyIPv6,
	}
	if prefix.Addr().Is4() {
		key.Family = bpf.EndpointKeyIPv4
	}
	copy(key.Address[:], prefix.Addr().AsSlice())
	return key
}

func (k *StrictEgressKey) New() bpf.MapKey { return &StrictEgressKey{} }

func (k *StrictEgressKey) String() string {
	addr := netip.AddrFrom16(k.Address)
	if k.Family == bpf.EndpointKeyIPv4 {
		addr = netip.AddrFrom4([4]byte(k.Address[:4]))
	}
	return netip.PrefixFrom(addr, int(k.PrefixLen-strictEgressStaticPrefixBits)).String()
}

// StrictEgressValue is a membership marker. Its contents are intentionally unused.
type StrictEgressValue struct {
	Flags uint8 `align:"flags"`
}

func (v *StrictEgressValue) New() bpf.MapValue { return &StrictEgressValue{} }
func (v *StrictEgressValue) String() string    { return "" }

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package features

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func FuzzSameSubnetLongestPrefix(f *testing.F) {
	f.Add(uint32(0x0a010101), uint32(0x0a020101), uint8(8), uint8(16), false, false)
	f.Add(uint32(0x0a010101), uint32(0x0a020101), uint8(8), uint8(16), true, false)
	f.Add(uint32(0x01010101), uint32(0x02010101), uint8(0), uint8(8), false, true)
	f.Fuzz(func(t *testing.T, a, b uint32, broad, narrow uint8, reverse, ipv6 bool) {
		address := func(v uint32) netip.Addr {
			var raw [4]byte
			binary.BigEndian.PutUint32(raw[:], v)
			if !ipv6 {
				return netip.AddrFrom4(raw)
			}
			var raw6 [16]byte
			raw6[0] = 0xfd
			copy(raw6[4:8], raw[:])
			return netip.AddrFrom16(raw6)
		}
		ip1, ip2 := address(a), address(b)
		bits1, bits2 := int(broad)%33, int(narrow)%33
		if bits1 > bits2 {
			bits1, bits2 = bits2, bits1
		}
		if ipv6 {
			bits1 += 32
			bits2 += 32
		}
		p1 := netip.PrefixFrom(ip1, bits1).Masked()
		p2 := netip.PrefixFrom(ip1, bits2).Masked()
		if reverse {
			p1, p2 = p2, p1
		}
		// Resolve from most-specific to least-specific, independently of the implementation's scan.
		groups := map[netip.Prefix]uint32{}
		groups[p1] = 1
		groups[p2] = 2
		lookup := func(ip netip.Addr) uint32 {
			for bits := ip.BitLen(); bits >= 0; bits-- {
				if group := groups[netip.PrefixFrom(ip, bits).Masked()]; group != 0 {
					return group
				}
			}
			return 0
		}
		g1, g2 := lookup(ip1), lookup(ip2)
		want := g1 != 0 && g1 == g2
		topology := p1.String() + ";" + p2.String()
		if got := SameSubnet(ip1.String(), ip2.String(), topology); got != want {
			t.Fatalf("SameSubnet(%s, %s, %q) = %t, want %t", ip1, ip2, topology, got, want)
		}
	})
}

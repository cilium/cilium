// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resourceippool

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGetContainingCIDR(t *testing.T) {
	ipv4CIDR1 := netip.MustParsePrefix("10.20.0.0/16")
	ipv4CIDR2 := netip.MustParsePrefix("10.0.0.0/8")
	ipv4CIDR3 := netip.MustParsePrefix("11.0.0.0/8")
	ipv6CIDR1 := netip.MustParsePrefix("fd00:20::/32")
	ipv6CIDR2 := netip.MustParsePrefix("fd00::/16")
	ipv6CIDR3 := netip.MustParsePrefix("fd01::/16")
	pool := LocalResourceIPPool{
		IPv4CIDRs: []netip.Prefix{ipv4CIDR1, ipv4CIDR2, ipv4CIDR3},
		IPv6CIDRs: []netip.Prefix{ipv6CIDR1, ipv6CIDR2, ipv6CIDR3},
	}
	ipv4OnlyPool := LocalResourceIPPool{IPv4CIDRs: pool.IPv4CIDRs}
	ipv6OnlyPool := LocalResourceIPPool{IPv6CIDRs: pool.IPv6CIDRs}

	tests := []struct {
		name     string
		pool     LocalResourceIPPool
		addr     netip.Addr
		wantCIDR netip.Prefix
	}{
		{"ipv4, containing CIDR 1", pool, netip.MustParseAddr("11.1.2.3"), ipv4CIDR3},
		{"ipv4, containing CIDR 2", pool, netip.MustParseAddr("10.0.0.1"), ipv4CIDR2},
		{"ipv4, first containing CIDR", pool, netip.MustParseAddr("10.20.1.5"), ipv4CIDR1},
		{"ipv4, no containing CIDR", pool, netip.MustParseAddr("192.168.0.1"), netip.Prefix{}},
		{"ipv6, containing CIDR 1", pool, netip.MustParseAddr("fd01:2::3"), ipv6CIDR3},
		{"ipv6, containing CIDR 2", pool, netip.MustParseAddr("fd00:1::1"), ipv6CIDR2},
		{"ipv6, first containing CIDR", pool, netip.MustParseAddr("fd00:20::5"), ipv6CIDR1},
		{"ipv6, no containing CIDR", pool, netip.MustParseAddr("fe80::1"), netip.Prefix{}},
		{"ipv4-only pool, no containing ipv6 CIDR", ipv4OnlyPool, netip.MustParseAddr("fd00:20::5"), netip.Prefix{}},
		{"ipv6-only pool, no containing ipv4 CIDR", ipv6OnlyPool, netip.MustParseAddr("192.168.0.1"), netip.Prefix{}},
		{"invalid address", pool, netip.Addr{}, netip.Prefix{}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cidr, found := tc.pool.GetContainingCIDR(tc.addr)
			if !tc.wantCIDR.IsValid() {
				assert.False(t, found)
				return
			}
			assert.True(t, found)
			assert.Equal(t, tc.wantCIDR, cidr)
		})
	}
}

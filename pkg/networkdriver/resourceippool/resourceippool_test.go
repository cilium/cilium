// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resourceippool

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLongestPrefixCIDRMatch(t *testing.T) {
	pool := LocalResourceIPPool{
		IPv4CIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.20.0.0/16"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("10.20.1.0/24"),
		},
		IPv6CIDRs: []netip.Prefix{netip.MustParsePrefix("fd00::/16")},
	}
	ipv4Only := LocalResourceIPPool{IPv4CIDRs: pool.IPv4CIDRs}

	tests := []struct {
		name     string
		pool     LocalResourceIPPool
		addr     netip.Addr
		wantCIDR string
	}{
		{"ipv4, most specific CIDR", pool, netip.MustParseAddr("10.20.1.5"), "10.20.1.0/24"},
		{"ipv4, less specific CIDR", pool, netip.MustParseAddr("10.20.2.5"), "10.20.0.0/16"},
		{"ipv4, least specific CIDR", pool, netip.MustParseAddr("10.99.0.1"), "10.0.0.0/8"},
		{"ipv4, no matching CIDR", pool, netip.MustParseAddr("192.168.0.1"), ""},
		{"ipv6, matching CIDR", pool, netip.MustParseAddr("fd00:20::5"), "fd00::/16"},
		{"ipv6, no matching CIDR", pool, netip.MustParseAddr("fe80::1"), ""},
		{"ipv6 address, only ipv4 CIDRs", ipv4Only, netip.MustParseAddr("fd00:20::5"), ""},
		{"invalid address", pool, netip.Addr{}, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cidr, found := tc.pool.LongestPrefixCIDRMatch(tc.addr)
			if tc.wantCIDR == "" {
				assert.False(t, found)
				return
			}
			assert.True(t, found)
			assert.Equal(t, netip.MustParsePrefix(tc.wantCIDR), cidr)
		})
	}
}

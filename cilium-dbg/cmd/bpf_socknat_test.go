// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"net/netip"
	"testing"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/byteorder"
	lbmap "github.com/cilium/cilium/pkg/loadbalancer/maps"
)

// TestDumpReverseSKEntries verifies that the CLI tool can correctly display socket NAT entries
func TestDumpReverseSKEntries(t *testing.T) {
	// Create mock map
	mockMap := lbmap.NewFakeLBMaps()
	t.Log("Created empty FakeLBMaps")

	// Add one IPv4 and one IPv6 entry to test both address families
	err := mockMap.UpdateSockRevNat(1234, netip.MustParseAddr("10.0.2.100"), 80, 1) // IPv4
	if err != nil {
		t.Fatalf("Failed to add IPv4 entry: %v", err)
	}
	err = mockMap.UpdateSockRevNat(2345, netip.MustParseAddr("2001:db8::1"), 443, 2) // IPv6
	if err != nil {
		t.Fatalf("Failed to add IPv6 entry: %v", err)
	}
	t.Log("Added test entries")

	// Test that entries exist
	t.Run("IPv4 entry exists", func(t *testing.T) {
		if !mockMap.ExistsSockRevNat(1234, netip.MustParseAddr("10.0.2.100"), 80) {
			t.Error("Expected IPv4 entry to exist")
		}
	})

	t.Run("IPv6 entry exists", func(t *testing.T) {
		if !mockMap.ExistsSockRevNat(2345, netip.MustParseAddr("2001:db8::1"), 443) {
			t.Error("Expected IPv6 entry to exist")
		}
	})

	// Test that non-existent entries don't exist
	t.Run("Non-existent entries", func(t *testing.T) {
		if mockMap.ExistsSockRevNat(9999, netip.MustParseAddr("192.168.1.1"), 8080) {
			t.Error("Expected non-existent entry to not exist")
		}
	})
}

// TestFormatReverseSKEntry verifies that ports and the reverse NAT index,
// both stored in network byte order, are printed in host byte order.
func TestFormatReverseSKEntry(t *testing.T) {
	frontend4 := netip.MustParseAddr("10.96.0.1")
	backend4 := netip.MustParseAddr("10.0.2.100")
	frontend6 := netip.MustParseAddr("2001:db8::1")
	backend6 := netip.MustParseAddr("2001:db8::2")

	v4 := &lbmap.SockRevNat4Value{Port: byteorder.HostToNetwork16(8080), RevNatIndex: byteorder.HostToNetwork16(3)}
	v4.Address.FromAddr(backend4)
	v6 := &lbmap.SockRevNat6Value{Port: byteorder.HostToNetwork16(8443), RevNatIndex: byteorder.HostToNetwork16(3)}
	v6.Address.FromAddr(backend6)

	tests := []struct {
		name       string
		key        bpf.MapKey
		value      bpf.MapValue
		wantCookie string
		wantEntry  string
		wantOK     bool
	}{
		{"IPv4", lbmap.NewSockRevNat4Key(1234, frontend4, 80), v4,
			"1234", "10.96.0.1:80 -> 10.0.2.100:8080 (revnat=3)", true},
		{"IPv6", lbmap.NewSockRevNat6Key(2345, frontend6, 443), v6,
			"2345", "[2001:db8::1]:443 -> [2001:db8::2]:8443 (revnat=3)", true},
		{"mismatch", lbmap.NewSockRevNat4Key(1234, frontend4, 80), v6, "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cookie, entry, ok := formatReverseSKEntry(tt.key, tt.value)
			if cookie != tt.wantCookie || entry != tt.wantEntry || ok != tt.wantOK {
				t.Errorf("formatReverseSKEntry(%v, %v) = %q, %q, %v, want %q, %q, %v",
					tt.key, tt.value, cookie, entry, ok, tt.wantCookie, tt.wantEntry, tt.wantOK)
			}
		})
	}
}

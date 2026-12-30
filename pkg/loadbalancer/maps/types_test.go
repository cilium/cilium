// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package maps

import (
	"net/netip"
	"testing"

	"github.com/cilium/cilium/pkg/byteorder"
)

func TestSockRevNatValueString(t *testing.T) {
	v4 := &SockRevNat4Value{Port: byteorder.HostToNetwork16(8080), RevNatIndex: byteorder.HostToNetwork16(3)}
	v4.Address.FromAddr(netip.MustParseAddr("10.0.2.100"))
	if got, want := v4.String(), "[10.0.2.100]:8080, 3"; got != want {
		t.Errorf("SockRevNat4Value.String() = %q, want %q", got, want)
	}

	v6 := &SockRevNat6Value{Port: byteorder.HostToNetwork16(8080), RevNatIndex: byteorder.HostToNetwork16(3)}
	v6.Address.FromAddr(netip.MustParseAddr("2001:db8::2"))
	if got, want := v6.String(), "[2001:db8::2]:8080, 3"; got != want {
		t.Errorf("SockRevNat6Value.String() = %q, want %q", got, want)
	}
}

func TestFakeUpdateSockRevNatByteOrder(t *testing.T) {
	f := NewFakeLBMaps().(*FakeLBMaps)

	addr4 := netip.MustParseAddr("10.0.2.100")
	addr6 := netip.MustParseAddr("2001:db8::1")
	if err := f.UpdateSockRevNat(1, addr4, 80, 3); err != nil {
		t.Fatal(err)
	}
	if err := f.UpdateSockRevNat(2, addr6, 443, 3); err != nil {
		t.Fatal(err)
	}

	// The datapath copies rev_nat_index from the service entry, which is in
	// network byte order.
	v4, err := f.sockRevNat.lookup(NewSockRevNat4Key(1, addr4, 80))
	if err != nil {
		t.Fatal(err)
	}
	got4, ok := v4.(*SockRevNat4Value)
	if !ok {
		t.Fatalf("lookup returned %T, want *SockRevNat4Value", v4)
	}
	if want := byteorder.HostToNetwork16(3); got4.RevNatIndex != want {
		t.Errorf("IPv4 RevNatIndex = %#x, want %#x", got4.RevNatIndex, want)
	}

	v6, err := f.sockRevNat.lookup(NewSockRevNat6Key(2, addr6, 443))
	if err != nil {
		t.Fatal(err)
	}
	got6, ok := v6.(*SockRevNat6Value)
	if !ok {
		t.Fatalf("lookup returned %T, want *SockRevNat6Value", v6)
	}
	if want := byteorder.HostToNetwork16(3); got6.RevNatIndex != want {
		t.Errorf("IPv6 RevNatIndex = %#x, want %#x", got6.RevNatIndex, want)
	}
}

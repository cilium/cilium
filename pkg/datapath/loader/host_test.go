// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/maps/callsmap"
	"github.com/cilium/cilium/pkg/testutils"
)

func TestNetdevMapRenamesIfIndex(t *testing.T) {
	ep := testutils.NewTestHostEndpoint(t)

	tests := []struct {
		name  string
		index int
		want  string
	}{
		{
			name:  "normal interface index",
			index: 4,
			want:  callsmap.NetdevMapName + "00004",
		},
		{
			name:  "interface index exceeds uint16",
			index: 65540,
			want:  callsmap.NetdevMapName + "65540",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link := &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Index: tt.index},
			}

			got := defaultNetdevMapRenames(&ep, nil, link)

			require.Equal(t, tt.want, got["cilium_calls"])
		})
	}
}

func TestCiliumNetMapRenamesIfIndex(t *testing.T) {
	ep := testutils.NewTestHostEndpoint(t)

	tests := []struct {
		name  string
		index int
		want  string
	}{
		{
			name:  "normal interface index",
			index: 4,
			want:  callsmap.NetdevMapName + "00004",
		},
		{
			name:  "interface index exceeds uint16",
			index: 65540,
			want:  callsmap.NetdevMapName + "65540",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link := &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Index: tt.index},
			}

			got := defaultCiliumNetMapRenames(&ep, nil, link)

			require.Equal(t, tt.want, got["cilium_calls"])
		})
	}
}

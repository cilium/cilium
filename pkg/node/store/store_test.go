// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package store

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	iputil "github.com/cilium/cilium/pkg/ip"
	ipamOption "github.com/cilium/cilium/pkg/ipam/option"
	"github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/option"
)

func TestCopyForRemoteNodesWithLocalIPv4Egress(t *testing.T) {
	previousIPAM, previousCIDR := option.Config.IPAM, option.Config.IPv4EgressLocalCIDR
	t.Cleanup(func() {
		option.Config.IPAM, option.Config.IPv4EgressLocalCIDR = previousIPAM, previousCIDR
	})
	option.Config.IPAM = ipamOption.IPAMKubernetes
	option.Config.IPv4EgressLocalCIDR = netip.MustParsePrefix("192.168.254.0/24")

	want := &types.Node{
		IPv6AllocCIDR: types.PrefixFrom(netip.MustParsePrefix("fd00::/96")),
		IPv6HealthIP:  iputil.AddrFrom(netip.MustParseAddr("fd00::2")),
		IPv6IngressIP: iputil.AddrFrom(netip.MustParseAddr("fd00::3")),
	}
	want.SetCiliumInternalIP(netip.MustParseAddr("fd00::1"))
	want.SetNodeInternalIP(netip.MustParseAddr("10.0.0.1"))

	local := want.DeepCopy()
	local.IPv4AllocCIDR = types.PrefixFrom(option.Config.IPv4EgressLocalCIDR)
	local.IPv4SecondaryAllocCIDRs = []types.Prefix{types.PrefixFrom(netip.MustParsePrefix("192.168.253.0/24"))}
	local.SetCiliumInternalIP(netip.MustParseAddr("192.168.254.1"))
	original := local.DeepCopy()

	require.Equal(t, want, copyForRemoteNodes(local))
	require.Equal(t, original, local)
}

func TestValidatingNode(t *testing.T) {
	tests := []struct {
		name      string
		key       string
		node      types.Node
		validator nodeValidator
		errstr    string
	}{
		{
			name:      "valid cluster name",
			node:      types.Node{Cluster: "foo", Name: "qux"},
			validator: ClusterNameValidator("foo"),
		},
		{
			name: "health IPs round-trip",
			node: types.Node{
				Cluster:      "foo",
				Name:         "qux",
				IPv4HealthIP: iputil.AddrFrom(netip.MustParseAddr("10.0.0.5")),
				IPv6HealthIP: iputil.AddrFrom(netip.MustParseAddr("f00d::5")),
			},
			validator: ClusterNameValidator("foo"),
		},
		{
			name:      "invalid cluster name",
			node:      types.Node{Cluster: "foo", Name: "qux"},
			validator: ClusterNameValidator("fred"),
			errstr:    "unexpected cluster name: got foo, expected fred",
		},
		{
			name:      "valid name name",
			key:       "qux",
			node:      types.Node{Cluster: "foo", Name: "qux"},
			validator: NameValidator(),
		},
		{
			name:      "invalid namespaced name",
			key:       "fred",
			node:      types.Node{Cluster: "foo", Name: "qux"},
			validator: NameValidator(),
			errstr:    "name does not match key: got qux, expected fred",
		},
		{
			name: "ingress IPs round-trip",
			node: types.Node{
				Cluster:       "foo",
				Name:          "qux",
				IPv4IngressIP: iputil.AddrFrom(netip.MustParseAddr("10.0.0.5")),
				IPv6IngressIP: iputil.AddrFrom(netip.MustParseAddr("f00d::5")),
			},
			validator: ClusterNameValidator("foo"),
		},
		{
			name:      "valid cluster ID",
			node:      types.Node{Cluster: "foo", Name: "qux", ClusterID: 10},
			validator: ClusterIDValidator(ptr.To[uint32](10)),
		},
		{
			name:      "invalid cluster ID",
			node:      types.Node{Cluster: "foo", Name: "qux", ClusterID: 10},
			validator: ClusterIDValidator(ptr.To[uint32](15)),
			errstr:    "unexpected cluster ID: got 10, expected 15",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := tt.node.Marshal()
			require.NoError(t, err)

			got := ValidatingKeyCreator(tt.validator)()
			err = got.Unmarshal(tt.key, data)
			if tt.errstr != "" {
				require.EqualError(t, err, tt.errstr)
				return
			}

			require.NoError(t, err)
			require.EqualExportedValues(t, tt.node, got.(*ValidatingNode).Node)
		})
	}
}

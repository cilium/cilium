// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package peer

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cilium/statedb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	peerpb "github.com/cilium/cilium/api/v1/peer"
	"github.com/cilium/cilium/pkg/hubble/peer/serviceoption"
	"github.com/cilium/cilium/pkg/hubble/testutils"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/node/addressing"
	"github.com/cilium/cilium/pkg/node/types"
)

func TestService_Notify(t *testing.T) {
	type args struct {
		init   []types.Node
		add    []types.Node
		update []types.Node
		del    []types.Node
	}
	tests := []struct {
		name       string
		svcOptions []serviceoption.Option
		args       args
		want       []*peerpb.ChangeNotification
	}{
		{
			name:       "add 4 nodes with TLS info disabled",
			svcOptions: []serviceoption.Option{serviceoption.WithoutTLSInfo()},
			args: args{
				init: []types.Node{
					{
						Name: "zero",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.1.1"))},
						},
					},
				},
				add: []types.Node{
					{
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name:    "one",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.5"))},
						},
					}, {
						Name:    "two",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.6"))},
						},
					},
				},
			},
			want: []*peerpb.ChangeNotification{
				{
					Name:    "zero",
					Address: "192.0.1.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "test/one",
					Address: "10.0.10.5",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "test/two",
					Address: "10.0.10.6",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				},
			},
		}, {
			name:       "delete 3 nodes with TLS info disabled",
			svcOptions: []serviceoption.Option{serviceoption.WithoutTLSInfo()},
			args: args{
				init: []types.Node{
					{
						Name: "zero",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.1.1"))},
						},
					}, {
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name:    "one",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.5"))},
						},
					}, {
						Name:    "two",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.6"))},
						},
					},
				},
				del: []types.Node{
					{
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name:    "one",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.5"))},
						},
					}, {
						Name:    "two",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.6"))},
						},
					},
				},
			},
			want: []*peerpb.ChangeNotification{
				{
					Name:    "zero",
					Address: "192.0.1.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "test/one",
					Address: "10.0.10.5",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "test/two",
					Address: "10.0.10.6",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
				}, {
					Name:    "test/one",
					Address: "10.0.10.5",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
				}, {
					Name:    "test/two",
					Address: "10.0.10.6",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
				},
			},
		}, {
			name:       "update 2 nodes with TLS info disabled",
			svcOptions: []serviceoption.Option{serviceoption.WithoutTLSInfo()},
			args: args{
				init: []types.Node{
					{
						Name: "zero",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.1.1"))},
						},
					}, {
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					},
				},
				update: []types.Node{
					{
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.2"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::65"))},
						},
					},
				},
			},
			want: []*peerpb.ChangeNotification{
				{
					Name:    "zero",
					Address: "192.0.1.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "one",
					Address: "192.0.2.2",
					Type:    peerpb.ChangeNotificationType_PEER_UPDATED,
				}, {
					Name:    "two",
					Address: "2001:db8::65",
					Type:    peerpb.ChangeNotificationType_PEER_UPDATED,
				},
			},
		}, {
			name:       "rename 2 nodes with TLS info disabled",
			svcOptions: []serviceoption.Option{serviceoption.WithoutTLSInfo()},
			args: args{
				init: []types.Node{
					{
						Name: "zero",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.1.1"))},
						},
					}, {
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					},
				},
				update: []types.Node{
					{
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "1",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name: "2",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					},
				},
			},
			want: []*peerpb.ChangeNotification{
				{
					Name:    "zero",
					Address: "192.0.1.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
				}, {
					Name:    "1",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
				}, {
					Name:    "2",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
				},
			},
		}, {
			name: "add 4 nodes",
			args: args{
				init: []types.Node{
					{
						Name: "zero",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.1.1"))},
						},
					},
				},
				add: []types.Node{
					{
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name:    "one",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.5"))},
						},
					}, {
						Name:    "two",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.6"))},
						},
					},
				},
			},
			want: []*peerpb.ChangeNotification{
				{
					Name:    "zero",
					Address: "192.0.1.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "zero.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "one.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "two.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "test/one",
					Address: "10.0.10.5",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "one.test.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "test/two",
					Address: "10.0.10.6",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "two.test.hubble-grpc.cilium.io",
					},
				},
			},
		}, {
			name: "delete 3 nodes",
			args: args{
				init: []types.Node{
					{
						Name: "zero",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.1.1"))},
						},
					}, {
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name:    "one",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.5"))},
						},
					}, {
						Name:    "two",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.6"))},
						},
					},
				},
				del: []types.Node{
					{
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name:    "one",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.5"))},
						},
					}, {
						Name:    "two",
						Cluster: "test",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.6"))},
						},
					},
				},
			},
			want: []*peerpb.ChangeNotification{
				{
					Name:    "zero",
					Address: "192.0.1.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "zero.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "one.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "two.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "test/one",
					Address: "10.0.10.5",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "one.test.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "test/two",
					Address: "10.0.10.6",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "two.test.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
					Tls: &peerpb.TLS{
						ServerName: "one.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
					Tls: &peerpb.TLS{
						ServerName: "two.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "test/one",
					Address: "10.0.10.5",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
					Tls: &peerpb.TLS{
						ServerName: "one.test.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "test/two",
					Address: "10.0.10.6",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
					Tls: &peerpb.TLS{
						ServerName: "two.test.hubble-grpc.cilium.io",
					},
				},
			},
		}, {
			name: "update 2 nodes",
			args: args{
				init: []types.Node{
					{
						Name: "zero",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.1.1"))},
						},
					}, {
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					},
				},
				update: []types.Node{
					{
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.2"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::65"))},
						},
					},
				},
			},
			want: []*peerpb.ChangeNotification{
				{
					Name:    "zero",
					Address: "192.0.1.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "zero.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "one.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "two.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "one",
					Address: "192.0.2.2",
					Type:    peerpb.ChangeNotificationType_PEER_UPDATED,
					Tls: &peerpb.TLS{
						ServerName: "one.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "two",
					Address: "2001:db8::65",
					Type:    peerpb.ChangeNotificationType_PEER_UPDATED,
					Tls: &peerpb.TLS{
						ServerName: "two.default.hubble-grpc.cilium.io",
					},
				},
			},
		}, {
			name: "rename 2 nodes",
			args: args{
				init: []types.Node{
					{
						Name: "zero",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.1.1"))},
						},
					}, {
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					},
				},
				update: []types.Node{
					{
						Name: "one",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "1",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
						},
					}, {
						Name: "two",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					}, {
						Name: "2",
						IPAddresses: []types.Address{
							{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
						},
					},
				},
			},
			want: []*peerpb.ChangeNotification{
				{
					Name:    "zero",
					Address: "192.0.1.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "zero.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "one.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "two.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "one",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
					Tls: &peerpb.TLS{
						ServerName: "one.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "1",
					Address: "192.0.2.1",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "1.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "two",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_DELETED,
					Tls: &peerpb.TLS{
						ServerName: "two.default.hubble-grpc.cilium.io",
					},
				}, {
					Name:    "2",
					Address: "2001:db8::68",
					Type:    peerpb.ChangeNotificationType_PEER_ADDED,
					Tls: &peerpb.TLS{
						ServerName: "2.default.hubble-grpc.cilium.io",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []*peerpb.ChangeNotification
			var wg sync.WaitGroup
			fakeServer := &testutils.FakePeerNotifyServer{
				FakeGRPCServerStream: &testutils.FakeGRPCServerStream{
					OnContext: t.Context,
				},
				OnSend: func(resp *peerpb.ChangeNotification) error {
					got = append(got, resp)
					wg.Done()
					return nil
				},
			}
			fixture := newNodeTableFixture(t, tt.args.init)
			// The initial nodes are followed by PEER_LIST_DONE.
			wg.Add(len(tt.args.init) + 1)
			want := slices.Insert(slices.Clone(tt.want), len(tt.args.init),
				&peerpb.ChangeNotification{Type: peerpb.ChangeNotificationType_PEER_LIST_DONE})
			svc := NewService(fixture.db, fixture.nodes, tt.svcOptions...)
			done := make(chan struct{})
			go func() {
				err := svc.Notify(&peerpb.NotifyRequest{}, fakeServer)
				assert.NoError(t, err)
				close(done)
			}()
			// Initial table contents are delivered as peer additions. Waiting for
			// them also ensures that the change iterator is running before the
			// table is mutated below.
			wg.Wait()
			for _, n := range tt.args.add {
				wg.Add(1)
				fixture.notifyAdd(t, n)
			}
			for _, n := range tt.args.del {
				wg.Add(1)
				fixture.notifyDelete(t, n)
			}
			// the update slice shall always be even with odd entry
			// corresponding to the old node and following even entries to the
			// updated one
			var o types.Node
			for i, n := range tt.args.update {
				if i%2 == 0 {
					n := n
					o = n
					continue
				}
				// the number of notifications we expect depends on the change
				// - identical: no notification
				// - name change: 2 notifications
				// - other change: 1 notification
				switch {
				case o.DeepEqual(&n):
					// no-op
				case o.Name != n.Name:
					wg.Add(2)
				default:
					wg.Add(1)
				}
				fixture.notifyUpdate(t, o, n)
			}
			wg.Wait()
			svc.Close()
			assert.Equal(t, want, got)
			// wait for the notify call routine to finish
			<-done
		})
	}
}

func TestService_NotifyPeerListDoneAfterInitialization(t *testing.T) {
	fixture := newNodeTableFixture(t, []types.Node{{Name: "one"}})
	txn := fixture.db.WriteTxn(fixture.nodes)
	initDone := fixture.nodes.RegisterInitializer(txn, "test")
	txn.Commit()

	sent := make(chan *peerpb.ChangeNotification, 10)
	fakeServer := &testutils.FakePeerNotifyServer{
		FakeGRPCServerStream: &testutils.FakeGRPCServerStream{
			OnContext: t.Context,
		},
		OnSend: func(resp *peerpb.ChangeNotification) error {
			sent <- resp
			return nil
		},
	}
	svc := NewService(fixture.db, fixture.nodes, serviceoption.WithoutTLSInfo())
	done := make(chan error, 1)
	go func() {
		done <- svc.Notify(&peerpb.NotifyRequest{}, fakeServer)
	}()

	requireNext := func(name string, typ peerpb.ChangeNotificationType) {
		t.Helper()
		select {
		case cn := <-sent:
			require.Equal(t, &peerpb.ChangeNotification{Name: name, Type: typ}, cn)
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for %s %q", typ, name)
		}
	}

	// The table is still being filled: nodes are sent, but the list isn't done.
	requireNext("one", peerpb.ChangeNotificationType_PEER_ADDED)
	fixture.notifyAdd(t, types.Node{Name: "two"})
	requireNext("two", peerpb.ChangeNotificationType_PEER_ADDED)

	// A node added by the commit that completes the initialization is still
	// part of the list.
	txn = fixture.db.WriteTxn(fixture.nodes)
	_, _, err := fixture.nodes.Insert(txn, &node.Node{Node: types.Node{Name: "three"}})
	require.NoError(t, err)
	initDone(txn)
	txn.Commit()
	requireNext("three", peerpb.ChangeNotificationType_PEER_ADDED)
	requireNext("", peerpb.ChangeNotificationType_PEER_LIST_DONE)

	// PEER_LIST_DONE is sent only once.
	fixture.notifyAdd(t, types.Node{Name: "four"})
	requireNext("four", peerpb.ChangeNotificationType_PEER_ADDED)

	svc.Close()
	require.NoError(t, <-done)
	require.Empty(t, sent)
}

func TestService_NotifyWithBlockedSend(t *testing.T) {
	fakeServer := &testutils.FakePeerNotifyServer{
		FakeGRPCServerStream: &testutils.FakeGRPCServerStream{
			OnContext: t.Context,
		},
		OnSend: func(resp *peerpb.ChangeNotification) error {
			<-time.After(100 * time.Millisecond)
			return nil
		},
	}
	init := []types.Node{
		{
			Name: "one",
			IPAddresses: []types.Address{
				{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("192.0.2.1"))},
			},
		}, {
			Name: "two",
			IPAddresses: []types.Address{
				{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("2001:db8::68"))},
			},
		}, {
			Name:    "one",
			Cluster: "test",
			IPAddresses: []types.Address{
				{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.5"))},
			},
		}, {
			Name:    "two",
			Cluster: "test",
			IPAddresses: []types.Address{
				{Type: addressing.NodeInternalIP, IP: iputil.AddrFrom(netip.MustParseAddr("10.0.10.6"))},
			},
		},
	}
	fixture := newNodeTableFixture(t, init)
	svc := NewService(fixture.db, fixture.nodes, serviceoption.WithMaxSendBufferSize(2), serviceoption.WithoutTLSInfo())
	done := make(chan struct{})
	go func() {
		err := svc.Notify(&peerpb.NotifyRequest{}, fakeServer)
		assert.Equal(t, ErrStreamSendBlocked, err)
		close(done)
	}()
	// wait for the notify call routine to finish
	<-done
	svc.Close()
}

func TestService_NotifyStopsWhenStreamContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	fakeServer := &testutils.FakePeerNotifyServer{
		FakeGRPCServerStream: &testutils.FakeGRPCServerStream{
			OnContext: func() context.Context { return ctx },
		},
		OnSend: func(*peerpb.ChangeNotification) error {
			return nil
		},
	}
	fixture := newNodeTableFixture(t, nil)
	svc := NewService(fixture.db, fixture.nodes)
	defer svc.Close()

	done := make(chan error, 1)
	go func() {
		done <- svc.Notify(&peerpb.NotifyRequest{}, fakeServer)
	}()
	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("Notify did not stop after its stream context was cancelled")
	}
}

type nodeTableFixture struct {
	db    *statedb.DB
	nodes statedb.RWTable[*node.Node]
}

func newNodeTableFixture(t testing.TB, nodes []types.Node) *nodeTableFixture {
	t.Helper()
	db := statedb.New()
	table, err := node.NewNodeTable(db)
	require.NoError(t, err)

	txn := db.WriteTxn(table)
	for _, n := range nodes {
		_, _, err := table.Insert(txn, &node.Node{Node: n})
		require.NoError(t, err)
	}
	txn.Commit()

	return &nodeTableFixture{db: db, nodes: table}
}

func (f *nodeTableFixture) notifyAdd(t testing.TB, n types.Node) {
	t.Helper()
	txn := f.db.WriteTxn(f.nodes)
	_, _, err := f.nodes.Insert(txn, &node.Node{Node: n})
	require.NoError(t, err)
	txn.Commit()
}

func (f *nodeTableFixture) notifyDelete(t testing.TB, n types.Node) {
	t.Helper()
	txn := f.db.WriteTxn(f.nodes)
	_, _, err := f.nodes.Delete(txn, &node.Node{Node: n})
	require.NoError(t, err)
	txn.Commit()
}

func (f *nodeTableFixture) notifyUpdate(t testing.TB, old, updated types.Node) {
	t.Helper()
	txn := f.db.WriteTxn(f.nodes)
	if old.Fullname() != updated.Fullname() {
		_, _, err := f.nodes.Delete(txn, &node.Node{Node: old})
		require.NoError(t, err)
	}
	_, _, err := f.nodes.Insert(txn, &node.Node{Node: updated})
	require.NoError(t, err)
	txn.Commit()
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package egressgateway

import (
	"log/slog"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/pkg/datapath/tunnel"
	iputil "github.com/cilium/cilium/pkg/ip"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	egressmapfake "github.com/cilium/cilium/pkg/maps/egressmap/fake"
	"github.com/cilium/cilium/pkg/node/addressing"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/policy/api"
	policyTypes "github.com/cilium/cilium/pkg/policy/types"
)

func getAsPolicyLabelSelectors(k8sLss []*slimv1.LabelSelector) (lss []*policyTypes.LabelSelector) {
	for _, ls := range k8sLss {
		lss = append(lss, policyTypes.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, ls)))
	}
	return lss
}

func TestPolicyConfig_updateMatchedEndpointIDs(t *testing.T) {
	type fields struct {
		id                types.NamespacedName
		endpointSelectors []*slimv1.LabelSelector
		nodeSelectors     []*slimv1.LabelSelector
		dstCIDRs          []netip.Prefix
		excludedCIDRs     []netip.Prefix
		policyGwConfigs   []policyGatewayConfig
		matchedEndpoints  map[endpointID]*endpointMetadata
		gatewayConfigs    []gatewayConfig
	}
	type args struct {
		epDataStore           map[endpointID]*endpointMetadata
		nodesAddresses2Labels map[string]map[string]string
	}
	tests := []struct {
		name           string
		fields         fields
		args           args
		want           int
		wantEndpointID endpointID
	}{
		{
			name: "Test updateMatchedEndpointIDs with endpoints and nodes",
			fields: fields{
				id: types.NamespacedName{
					Name: "test",
				},
				endpointSelectors: []*slimv1.LabelSelector{{
					MatchLabels: map[string]string{
						"app": "test",
					},
				}},
				nodeSelectors: []*slimv1.LabelSelector{{
					MatchLabels: map[string]string{
						"node-name": "node1",
					},
				}},
			},
			args: args{
				epDataStore: map[endpointID]*endpointMetadata{
					"123456": {
						id: "123456",
						labels: map[string]string{
							"app": "test",
						},
						nodeIP: "192.168.1.10",
					},
				},
				nodesAddresses2Labels: map[string]map[string]string{
					"192.168.1.10": {
						"node-name": "node1",
					},
				},
			},
			want:           1,
			wantEndpointID: endpointID("123456"),
		},
		{
			name: "Test updateMatchedEndpointIDs with namespaced endpoints and nodes",
			fields: fields{
				id: types.NamespacedName{
					Name: "test",
				},
				endpointSelectors: []*slimv1.LabelSelector{{
					MatchLabels: map[string]string{
						"io.kubernetes.pod.namespace": "default",
						"app":                         "test",
					},
				}},
				nodeSelectors: []*slimv1.LabelSelector{{
					MatchLabels: map[string]string{
						"node-name": "node1",
					},
				}},
			},
			args: args{
				epDataStore: map[endpointID]*endpointMetadata{
					"123456": {
						id: "123456",
						labels: map[string]string{
							"io.kubernetes.pod.namespace": "default",
							"app":                         "test",
						},
						nodeIP: "192.168.1.10",
					},
				},
				nodesAddresses2Labels: map[string]map[string]string{
					"192.168.1.10": {
						"node-name": "node1",
					},
				},
			},
			want:           1,
			wantEndpointID: endpointID("123456"),
		},
		{
			name: "Test updateMatchedEndpointIDs endpoints and nodes with no match",
			fields: fields{
				id: types.NamespacedName{
					Name: "test",
				},
				endpointSelectors: []*slimv1.LabelSelector{{
					MatchLabels: map[string]string{
						"app": "test",
					},
				}},
				nodeSelectors: []*slimv1.LabelSelector{{
					MatchLabels: map[string]string{
						"node-name": "node1",
					},
				}},
			},
			args: args{
				epDataStore: map[endpointID]*endpointMetadata{
					"123456": {
						id: "123456",
						labels: map[string]string{
							"app": "test",
						},
						nodeIP: "192.168.1.10",
					},
				},
				nodesAddresses2Labels: map[string]map[string]string{
					"192.168.1.11": {
						"node-name": "node1",
					},
				},
			},
			want:           0,
			wantEndpointID: "",
		},
		{
			name: "Test updateMatchedEndpointIDs endpoints and nodes with no match label",
			fields: fields{
				id: types.NamespacedName{
					Name: "test",
				},
				endpointSelectors: []*slimv1.LabelSelector{{
					MatchLabels: map[string]string{
						"app": "test",
					},
				}},
				nodeSelectors: []*slimv1.LabelSelector{{
					MatchLabels: map[string]string{
						"node-name": "node1",
					},
				}},
			},
			args: args{
				epDataStore: map[endpointID]*endpointMetadata{
					"123456": {
						id: "123456",
						labels: map[string]string{
							"app": "test",
						},
						nodeIP: "192.168.1.10",
					},
				},
				nodesAddresses2Labels: map[string]map[string]string{
					"192.168.1.10": {
						"bar": "bar",
					},
				},
			},
			want:           0,
			wantEndpointID: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &PolicyConfig{
				id:                tt.fields.id,
				endpointSelectors: getAsPolicyLabelSelectors(tt.fields.endpointSelectors),
				nodeSelectors:     getAsPolicyLabelSelectors(tt.fields.nodeSelectors),
				dstCIDRs:          tt.fields.dstCIDRs,
				excludedCIDRs:     tt.fields.excludedCIDRs,
				policyGwConfigs:   tt.fields.policyGwConfigs,
				matchedEndpoints:  tt.fields.matchedEndpoints,
				gatewayConfigs:    tt.fields.gatewayConfigs,
			}
			config.updateMatchedEndpointIDs(tt.args.epDataStore, tt.args.nodesAddresses2Labels)
			assert.Len(t, config.matchedEndpoints, tt.want)
			if tt.want > 0 {
				assert.Contains(t, config.matchedEndpoints, endpointID(tt.wantEndpointID))
			}
		})
	}
}

func makeTestNode(name string, nodeLabels map[string]string, ipv4, ipv6 string) nodeTypes.Node {
	var addrs []nodeTypes.Address
	if ipv4 != "" {
		addrs = append(addrs, nodeTypes.Address{
			Type: addressing.NodeInternalIP,
			IP:   iputil.AddrFrom(netip.MustParseAddr(ipv4)),
		})
	}
	if ipv6 != "" {
		addrs = append(addrs, nodeTypes.Address{
			Type: addressing.NodeInternalIP,
			IP:   iputil.AddrFrom(netip.MustParseAddr(ipv6)),
		})
	}
	return nodeTypes.Node{
		Name:        name,
		Labels:      nodeLabels,
		IPAddresses: addrs,
	}
}

func TestPolicyConfig_regenerateGatewayConfig(t *testing.T) {
	gw1Selector := policyTypes.NewLabelSelector(api.NewESFromK8sLabelSelector(
		labels.LabelSourceK8sKeyPrefix,
		&slimv1.LabelSelector{MatchLabels: map[string]string{"gw": "1"}},
	))
	gw2Selector := policyTypes.NewLabelSelector(api.NewESFromK8sLabelSelector(
		labels.LabelSourceK8sKeyPrefix,
		&slimv1.LabelSelector{MatchLabels: map[string]string{"gw": "2"}},
	))

	tests := []struct {
		name             string
		underlay         tunnel.UnderlayProtocol
		nodes            []nodeTypes.Node
		policyGwConfigs  []policyGatewayConfig
		wantGatewayAddrs []netip.Addr
	}{
		{
			name:     "IPv4 underlay selects IPv4 node IP",
			underlay: tunnel.IPv4,
			nodes: []nodeTypes.Node{
				makeTestNode("node1", map[string]string{"gw": "1"}, "192.168.1.1", "fd00::1"),
			},
			policyGwConfigs:  []policyGatewayConfig{{nodeSelector: gw1Selector}},
			wantGatewayAddrs: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
		},
		{
			name:     "IPv6 underlay selects IPv6 node IP",
			underlay: tunnel.IPv6,
			nodes: []nodeTypes.Node{
				makeTestNode("node1", map[string]string{"gw": "1"}, "192.168.1.1", "fd00::1"),
			},
			policyGwConfigs:  []policyGatewayConfig{{nodeSelector: gw1Selector}},
			wantGatewayAddrs: []netip.Addr{netip.MustParseAddr("fd00::1")},
		},
		{
			name:     "IPv6 underlay skips node without IPv6 IP",
			underlay: tunnel.IPv6,
			nodes: []nodeTypes.Node{
				makeTestNode("node1", map[string]string{"gw": "1"}, "192.168.1.1", ""),
				makeTestNode("node2", map[string]string{"gw": "1"}, "192.168.1.2", "fd00::2"),
			},
			policyGwConfigs:  []policyGatewayConfig{{nodeSelector: gw1Selector}},
			wantGatewayAddrs: []netip.Addr{netip.MustParseAddr("fd00::2")},
		},
		{
			name:     "IPv6 underlay falls back to GatewayNotFoundIPv4 when no node has IPv6 IP",
			underlay: tunnel.IPv6,
			nodes: []nodeTypes.Node{
				makeTestNode("node1", map[string]string{"gw": "1"}, "192.168.1.1", ""),
			},
			policyGwConfigs:  []policyGatewayConfig{{nodeSelector: gw1Selector}},
			wantGatewayAddrs: []netip.Addr{GatewayNotFoundIPv4},
		},
		{
			name:     "IPv6 underlay multigateway selects all IPv6 gateway IPs",
			underlay: tunnel.IPv6,
			nodes: []nodeTypes.Node{
				makeTestNode("node1", map[string]string{"gw": "1"}, "192.168.1.1", "fd00::2"),
				makeTestNode("node2", map[string]string{"gw": "2"}, "192.168.1.2", "fd00::1"),
			},
			policyGwConfigs: []policyGatewayConfig{
				{nodeSelector: gw1Selector},
				{nodeSelector: gw2Selector},
			},
			wantGatewayAddrs: []netip.Addr{
				netip.MustParseAddr("fd00::1"),
				netip.MustParseAddr("fd00::2"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := &Manager{
				underlayProtocol: tt.underlay,
				nodes:            tt.nodes,
			}
			pc := &PolicyConfig{
				policyGwConfigs: tt.policyGwConfigs,
			}

			pc.regenerateGatewayConfig(mgr)

			require.Len(t, pc.gatewayConfigs, len(tt.wantGatewayAddrs))
			for i, want := range tt.wantGatewayAddrs {
				assert.Equal(t, want, pc.gatewayConfigs[i].gatewayIP)
			}
		})
	}
}

func TestManager_updateEgressRules_IPv6Underlay(t *testing.T) {
	gwSelector := policyTypes.NewLabelSelector(api.NewESFromK8sLabelSelector(
		labels.LabelSourceK8sKeyPrefix,
		&slimv1.LabelSelector{MatchLabels: map[string]string{"gw": "1"}},
	))

	policyMap4 := egressmapfake.NewFakePolicyMap4V2()
	policyMap6 := egressmapfake.NewFakePolicyMap6()

	epIP4 := netip.MustParseAddr("10.0.0.1")
	epIP6 := netip.MustParseAddr("fd01::1")
	dstCIDR4 := netip.MustParsePrefix("1.1.1.0/24")
	exclCIDR4 := netip.MustParsePrefix("1.1.1.22/32")
	dstCIDR6 := netip.MustParsePrefix("2001:db8::/64")
	exclCIDR6 := netip.MustParsePrefix("2001:db8::22/128")
	gwIP6 := netip.MustParseAddr("fd00::1")

	pc := &PolicyConfig{
		id:              types.NamespacedName{Name: "test-v6-underlay"},
		policyGwConfigs: []policyGatewayConfig{{nodeSelector: gwSelector}},
		dstCIDRs:        []netip.Prefix{dstCIDR4, dstCIDR6},
		excludedCIDRs:   []netip.Prefix{exclCIDR4, exclCIDR6},
		v4Needed:        true,
		v6Needed:        true,
		matchedEndpoints: map[endpointID]*endpointMetadata{
			"ep1": {
				id:  "ep1",
				ips: []netip.Addr{epIP4, epIP6},
			},
		},
	}

	mgr := &Manager{
		logger:           slog.New(slog.DiscardHandler),
		underlayProtocol: tunnel.IPv6,
		nodes: []nodeTypes.Node{
			makeTestNode("node1", map[string]string{"gw": "1"}, "192.168.1.1", gwIP6.String()),
		},
		policyConfigs: map[policyID]*PolicyConfig{pc.id: pc},
		policyMap4V2:  policyMap4,
		policyMap6:    policyMap6,
	}

	mgr.regenerateGatewayConfigs()
	mgr.updateEgressRules()

	val4, err := policyMap4.Lookup(epIP4, dstCIDR4)
	require.NoError(t, err)
	require.NotNil(t, val4)
	assert.Equal(t, gwIP6, val4.GetGatewayAddr())

	exclVal4, err := policyMap4.Lookup(epIP4, exclCIDR4)
	require.NoError(t, err)
	require.NotNil(t, exclVal4)
	assert.Equal(t, ExcludedCIDRIPv4, exclVal4.GetGatewayAddr())

	val6, err := policyMap6.Lookup(epIP6, dstCIDR6)
	require.NoError(t, err)
	require.NotNil(t, val6)
	assert.Equal(t, gwIP6, val6.GetGatewayAddr())

	exclVal6, err := policyMap6.Lookup(epIP6, exclCIDR6)
	require.NoError(t, err)
	require.NotNil(t, exclVal6)
	assert.Equal(t, ExcludedCIDRIPv4, exclVal6.GetGatewayAddr())
}

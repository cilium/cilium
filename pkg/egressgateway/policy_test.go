// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package egressgateway

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"

	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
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
			selectors := make([]policySelector, len(tt.fields.endpointSelectors))
			for i, selector := range getAsPolicyLabelSelectors(tt.fields.endpointSelectors) {
				selectors[i].endpointSelector = selector
			}
			for i, selector := range getAsPolicyLabelSelectors(tt.fields.nodeSelectors) {
				selectors[i].nodeSelector = selector
			}
			config := &PolicyConfig{
				id:               tt.fields.id,
				selectors:        selectors,
				dstCIDRs:         tt.fields.dstCIDRs,
				excludedCIDRs:    tt.fields.excludedCIDRs,
				policyGwConfigs:  tt.fields.policyGwConfigs,
				matchedEndpoints: tt.fields.matchedEndpoints,
				gatewayConfigs:   tt.fields.gatewayConfigs,
			}
			config.updateMatchedEndpointIDs(tt.args.epDataStore, tt.args.nodesAddresses2Labels)
			assert.Len(t, config.matchedEndpoints, tt.want)
			if tt.want > 0 {
				assert.Contains(t, config.matchedEndpoints, endpointID(tt.wantEndpointID))
			}
		})
	}
}

func TestPolicyConfigSelectorPairs(t *testing.T) {
	node1Selector := &slimv1.LabelSelector{MatchLabels: map[string]string{"node": "node1"}}
	node2Selector := &slimv1.LabelSelector{MatchLabels: map[string]string{"node": "node2"}}
	nodes := map[string]map[string]string{
		"192.168.1.1": {"node": "node1"},
		"192.168.1.2": {"node": "node2"},
	}
	endpoints := map[endpointID]*endpointMetadata{
		"a-node1": {id: "a-node1", labels: map[string]string{"app": "a"}, nodeIP: "192.168.1.1"},
		"a-node2": {id: "a-node2", labels: map[string]string{"app": "a"}, nodeIP: "192.168.1.2"},
		"b-node1": {id: "b-node1", labels: map[string]string{"app": "b"}, nodeIP: "192.168.1.1"},
		"b-node2": {id: "b-node2", labels: map[string]string{"app": "b"}, nodeIP: "192.168.1.2"},
		"c-node1": {id: "c-node1", labels: map[string]string{"app": "c"}, nodeIP: "192.168.1.1"},
	}

	for _, tt := range []struct {
		name          string
		nodeSelectors [2]*slimv1.LabelSelector
		want          []endpointID
	}{
		{
			name:          "paired node selectors",
			nodeSelectors: [2]*slimv1.LabelSelector{node1Selector, node2Selector},
			want:          []endpointID{"a-node1", "b-node2"},
		},
		{
			name:          "first node selector omitted",
			nodeSelectors: [2]*slimv1.LabelSelector{nil, node2Selector},
			want:          []endpointID{"a-node1", "a-node2", "b-node2"},
		},
		{
			name:          "second node selector omitted",
			nodeSelectors: [2]*slimv1.LabelSelector{node1Selector, nil},
			want:          []endpointID{"a-node1", "b-node1", "b-node2"},
		},
		{
			name:          "first node selector empty",
			nodeSelectors: [2]*slimv1.LabelSelector{{}, node2Selector},
			want:          []endpointID{"a-node1", "a-node2", "b-node2"},
		},
		{
			name:          "second node selector empty",
			nodeSelectors: [2]*slimv1.LabelSelector{node1Selector, {}},
			want:          []endpointID{"a-node1", "b-node1", "b-node2"},
		},
		{
			name: "both node selectors omitted",
			want: []endpointID{"a-node1", "a-node2", "b-node1", "b-node2"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cegp, _ := newCEGP(&policyParams{
				name:             "selector-pairs",
				destinationCIDRs: []string{"0.0.0.0/0"},
				policyGwParams:   []policyGatewayParams{{nodeLabels: map[string]string{"node": "node1"}}},
			})
			cegp.Spec.Selectors = []v2.EgressRule{
				{
					PodSelector:  &slimv1.LabelSelector{MatchLabels: map[string]string{"app": "a"}},
					NodeSelector: tt.nodeSelectors[0],
				},
				{
					PodSelector:  &slimv1.LabelSelector{MatchLabels: map[string]string{"app": "b"}},
					NodeSelector: tt.nodeSelectors[1],
				},
			}
			config, err := ParseCEGP(cegp)
			require.NoError(t, err)

			config.updateMatchedEndpointIDs(endpoints, nodes)
			want := make(map[endpointID]*endpointMetadata, len(tt.want))
			for _, id := range tt.want {
				want[id] = endpoints[id]
			}
			assert.Equal(t, want, config.matchedEndpoints)
		})
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package policy

import (
	"fmt"
	"os"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/testutils"
	"github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/policy/utils"
	"github.com/cilium/cilium/pkg/u8proto"
)

func TestL4Policy(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))

	rule1 := &api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
						{Port: "8080", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
		Egress: []api.EgressRule{
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "3000", Protocol: api.ProtoAny},
					},
				}},
			},
		},
	}

	// Transform to PolicyEntries and set priority level to 0.5
	require.NoError(t, rule1.ValidateAndSanitize())
	entries := utils.RulesToPolicyEntries(api.Rules{rule1})
	require.Len(t, entries, 2)
	for i := range entries {
		entries[i].Priority = 0.5
		entries[i].Tier = 0
	}

	l7rules := api.L7Rules{
		HTTP: []api.PortRuleHTTP{{Path: "/", Method: "GET"}},
	}
	l7map := L7DataMap{
		td.wildcardCachedSelector: &PerSelectorPolicy{
			Verdict:          types.Allow,
			L7Parser:         ParserTypeHTTP,
			ListenerPriority: ListenerPriorityHTTP,
			L7Rules:          l7rules,
			Priority:         0, // will still be zero, since there is only one "tier" of entry priorities
		},
	}
	l7mapLevelOnly := L7DataMap{
		td.wildcardCachedSelector: nil, // allow priority zero is compressed to nil
	}

	expected := NewL4Policy(0)
	expected.Ingress.PortRules[0].upsert(&L4Filter{
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		wildcard:            td.wildcardCachedSelector,
		PerSelectorPolicies: l7map, Ingress: true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	})
	expected.Ingress.PortRules[0].upsert(&L4Filter{
		Port: 8080, Protocol: api.ProtoTCP, U8Proto: 6,
		wildcard:            td.wildcardCachedSelector,
		PerSelectorPolicies: l7map, Ingress: true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	})

	expected.Egress.PortRules[0].upsert(&L4Filter{
		Port: 3000, Protocol: api.ProtoTCP, U8Proto: 6, Ingress: false,
		wildcard:            td.wildcardCachedSelector,
		PerSelectorPolicies: l7mapLevelOnly,
		RuleOrigin:          OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	})
	expected.Egress.PortRules[0].upsert(&L4Filter{
		Port: 3000, Protocol: api.ProtoUDP, U8Proto: 17, Ingress: false,
		wildcard:            td.wildcardCachedSelector,
		PerSelectorPolicies: l7mapLevelOnly,
		RuleOrigin:          OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	})
	expected.Egress.PortRules[0].upsert(&L4Filter{
		Port: 3000, Protocol: api.ProtoSCTP, U8Proto: 132, Ingress: false,
		wildcard:            td.wildcardCachedSelector,
		PerSelectorPolicies: l7mapLevelOnly,
		RuleOrigin:          OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	})

	td.policyMapEqualsPolicyEntries(t, expected.Ingress.PortRules, expected.Egress.PortRules, entries...)

	// This rule actually overlaps with the existing ingress "http" rule,
	// so we'd expect it to merge.
	rule2 := api.Rule{
		Ingress: []api.IngressRule{
			{
				// Note that this allows all on 80, so the result should wildcard HTTP
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
		Egress: []api.EgressRule{
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "3000", Protocol: api.ProtoAny},
					},
				}},
			},
		},
	}

	expected = NewL4Policy(0)
	expected.Ingress.PortRules[0].upsert(&L4Filter{
		Port:     80,
		Protocol: api.ProtoTCP,
		U8Proto:  6,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/", Method: "GET"}, {}},
				},
			},
		},
		Ingress:    true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	})
	expected.Egress.PortRules[0].upsert(&L4Filter{
		Port: 3000, Protocol: api.ProtoTCP, U8Proto: 6, Ingress: false,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
		},
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	})
	expected.Egress.PortRules[0].upsert(&L4Filter{
		Port: 3000, Protocol: api.ProtoUDP, U8Proto: 17, Ingress: false,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
		},
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	})
	expected.Egress.PortRules[0].upsert(&L4Filter{
		Port: 3000, Protocol: api.ProtoSCTP, U8Proto: 132, Ingress: false,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
		},
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	})

	td.policyMapEquals(t, expected.Ingress.PortRules, expected.Egress.PortRules, &rule2)
}

func TestMergePortProtoRejectsDifferentTiers(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))

	existingFilter := &L4Filter{
		Tier:                0,
		PerSelectorPolicies: L7DataMap{},
		RuleOrigin:          OriginForTest(map[CachedSelector]labels.LabelArrayList{}),
	}
	filterToMerge := &L4Filter{
		Tier:                1,
		PerSelectorPolicies: L7DataMap{},
		RuleOrigin:          OriginForTest(map[CachedSelector]labels.LabelArrayList{}),
	}

	err := existingFilter.mergePortProto(td.testPolicyContext, filterToMerge)
	require.ErrorContains(t, err, "cannot merge filters with different tiers")
}

func TestMergePortProtoIdenticalPolicyDifferentPriority(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))
	cs := td.cachedSelectorA

	existingOrigin := OriginForTest(map[CachedSelector]labels.LabelArrayList{
		cs: {labels.LabelArray{labels.ParseLabel("existing")}},
	})
	newOrigin := OriginForTest(map[CachedSelector]labels.LabelArrayList{
		cs: {labels.LabelArray{labels.ParseLabel("new")}},
	})
	expectedOrigin := newOrigin[cs]

	existingFilter := &L4Filter{
		Tier:     0,
		Port:     80,
		Protocol: api.ProtoTCP,
		U8Proto:  u8proto.TCP,
		Ingress:  true,
		PerSelectorPolicies: L7DataMap{
			cs: &PerSelectorPolicy{
				Verdict:  types.Allow,
				Priority: 50,
			},
		},
		RuleOrigin: existingOrigin,
	}
	filterToMerge := &L4Filter{
		Tier:     0,
		Port:     80,
		Protocol: api.ProtoTCP,
		U8Proto:  u8proto.TCP,
		Ingress:  true,
		PerSelectorPolicies: L7DataMap{
			cs: &PerSelectorPolicy{
				Verdict:  types.Allow,
				Priority: 10,
			},
		},
		RuleOrigin: newOrigin,
	}

	err := existingFilter.mergePortProto(td.testPolicyContext, filterToMerge)
	require.NoError(t, err)

	require.Equal(t, types.Priority(10), existingFilter.PerSelectorPolicies[cs].GetPriority())
	require.Equal(t, expectedOrigin, existingFilter.RuleOrigin[cs])
}

func TestMergeL4PolicyIngress(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))

	rule := api.Rule{
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{fooSelector},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{bazSelector},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
		},
	}

	mergedES := L7DataMap{
		td.cachedFooSelector: nil,
		td.cachedBazSelector: nil,
	}
	expected := NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		PerSelectorPolicies: mergedES, Ingress: true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.cachedFooSelector: {nil},
			td.cachedBazSelector: {nil},
		}),
	}})

	td.policyMapEquals(t, expected, nil, &rule)
}

func TestMergeL4PolicyEgress(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))

	// A can access B with TCP on port 80, and C with TCP on port 80.
	rule1 := api.Rule{
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{endpointSelectorB},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
		},
	}

	mergedES := L7DataMap{
		td.cachedSelectorB: nil,
		td.cachedSelectorC: nil,
	}
	expected := NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		PerSelectorPolicies: mergedES, Ingress: false,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.cachedSelectorB: {nil},
			td.cachedSelectorC: {nil},
		}),
	}})

	td.policyMapEquals(t, nil, expected, &rule1)
}

func TestMergeL7PolicyIngress(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))

	rule1 := api.Rule{
		Ingress: []api.IngressRule{
			{
				// Note that this allows all on 80, so the result should wildcard HTTP
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: api.EndpointSelectorSlice{endpointSelectorB},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}

	expected := NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port:     80,
		Protocol: api.ProtoTCP,
		U8Proto:  6,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/", Method: "GET"}, {}},
				},
			},
			td.cachedSelectorB: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/", Method: "GET"}},
				},
			},
		},
		Ingress: true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.cachedSelectorB:        {nil},
			td.wildcardCachedSelector: {nil},
		}),
	}})

	td.policyMapEquals(t, expected, nil, &rule1)
}

func TestMergeL7PolicyEgress(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))

	rule1 := api.Rule{
		Egress: []api.EgressRule{
			{
				// Note that this allows all on 80, so the result should wildcard HTTP
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/public"},
						},
					},
				}},
			},
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{endpointSelectorB},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/private"},
						},
					},
				}},
			},
		},
	}

	expected := NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/public", Method: "GET"}, {}},
				},
			},
			td.cachedSelectorB: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/private", Method: "GET"}},
				},
			},
		},
		Ingress: false,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.wildcardCachedSelector: {nil},
			td.cachedSelectorB:        {nil},
		}),
	}})

	td.policyMapEquals(t, nil, expected, &rule1)
}

func TestRuleWithNoEndpointSelector(t *testing.T) {
	apiRule1 := api.Rule{
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromCIDR: []api.CIDR{
						"10.0.1.0/24",
						"192.168.2.0/32",
						"10.0.3.1/32",
						"2001:db8::1/48",
						"2001:db9::/128",
					},
				},
			},
		},
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToCIDR: []api.CIDR{
						"10.1.0.0/16",
						"2001:dbf::/64",
					},
				},
			}, {
				EgressCommonRule: api.EgressCommonRule{
					ToCIDRSet: []api.CIDRRule{{Cidr: api.CIDR("10.0.0.0/8"), ExceptCIDRs: []api.CIDR{"10.96.0.0/12"}}},
				},
			},
		},
	}

	err := apiRule1.ValidateAndSanitize()
	require.Error(t, err)
}

func TestL3Policy(t *testing.T) {
	apiRule1 := api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),

		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromCIDR: []api.CIDR{
						"10.0.1.0/24",
						"192.168.2.0/32",
						"10.0.3.1/32",
						"2001:db8::1/48",
						"2001:db9::/128",
					},
				},
			},
		},
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToCIDR: []api.CIDR{
						"10.1.0.0/16",
						"2001:dbf::/64",
					},
				},
			}, {
				EgressCommonRule: api.EgressCommonRule{
					ToCIDRSet: []api.CIDRRule{{Cidr: api.CIDR("10.0.0.0/8"), ExceptCIDRs: []api.CIDR{"10.96.0.0/12"}}},
				},
			},
		},
	}

	err := apiRule1.ValidateAndSanitize()
	require.NoError(t, err)

	// Must be parsable, make sure Validate fails when not.
	err = (&api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{{
			IngressCommonRule: api.IngressCommonRule{
				FromCIDR: []api.CIDR{"10.0.1..0/24"},
			},
		}},
	}).Validate()
	require.Error(t, err)

	// Test CIDRRule with no provided CIDR or ExceptionCIDR.
	// Should fail as CIDR is required.
	err = (&api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{{
			IngressCommonRule: api.IngressCommonRule{
				FromCIDRSet: []api.CIDRRule{{Cidr: "", ExceptCIDRs: nil}},
			},
		}},
	}).Validate()
	require.Error(t, err)

	// Test CIDRRule with only CIDR provided; should not fail, as ExceptionCIDR
	// is optional.
	err = (&api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{{
			IngressCommonRule: api.IngressCommonRule{
				FromCIDRSet: []api.CIDRRule{{Cidr: "10.0.1.0/24", ExceptCIDRs: nil}},
			},
		}},
	}).Validate()
	require.NoError(t, err)

	// Cannot provide just an IP to a CIDRRule; Cidr must be of format
	// <IP>/<prefix>.
	err = (&api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{{
			IngressCommonRule: api.IngressCommonRule{
				FromCIDRSet: []api.CIDRRule{{Cidr: "10.0.1.32", ExceptCIDRs: nil}},
			},
		}},
	}).Validate()
	require.Error(t, err)

	// Cannot exclude a range that is not part of the CIDR.
	err = (&api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{{
			IngressCommonRule: api.IngressCommonRule{
				FromCIDRSet: []api.CIDRRule{{Cidr: "10.0.0.0/10", ExceptCIDRs: []api.CIDR{"10.64.0.0/11"}}},
			},
		}},
	}).Validate()
	require.Error(t, err)

	// Must have a contiguous mask, make sure Validate fails when not.
	err = (&api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{{
			IngressCommonRule: api.IngressCommonRule{
				FromCIDR: []api.CIDR{"10.0.1.0/128.0.0.128"},
			},
		}},
	}).Validate()
	require.Error(t, err)

	// Prefix length must be in range for the address, make sure
	// Validate fails if given prefix length is out of range.
	err = (&api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{{
			IngressCommonRule: api.IngressCommonRule{
				FromCIDR: []api.CIDR{"10.0.1.0/34"},
			},
		}},
	}).Validate()
	require.Error(t, err)
}

func TestICMPPolicy(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))

	// A rule for ICMP
	i8 := intstr.FromInt(8)
	i9 := intstr.FromInt(9)

	rule1 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				ICMPs: api.ICMPRules{{
					Fields: []api.ICMPField{{
						Type: &i8,
					}},
				}},
			},
		},
		Egress: []api.EgressRule{
			{
				ICMPs: api.ICMPRules{{
					Fields: []api.ICMPField{{
						Type: &i9,
					}},
				}},
			},
		},
	}

	expectedIn := NewL4PolicyMapWithValues(map[string]*L4Filter{"8/ICMP": {
		Port:     8,
		Protocol: api.ProtoICMP,
		U8Proto:  u8proto.ProtoIDs["icmp"],
		Ingress:  true,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
		},
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	}})

	expectedOut := NewL4PolicyMapWithValues(map[string]*L4Filter{"9/ICMP": {
		Port:     9,
		Protocol: api.ProtoICMP,
		U8Proto:  u8proto.ProtoIDs["icmp"],
		Ingress:  false,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
		},
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	}})

	td.policyMapEquals(t, expectedIn, expectedOut, &rule1)

	// A rule for Ports and ICMP
	rule2 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			}, {
				ICMPs: api.ICMPRules{{
					Fields: []api.ICMPField{{
						Type: &i8,
					}},
				}},
			},
		},
	}

	expected := NewL4PolicyMapWithValues(map[string]*L4Filter{
		"8/ICMP": {
			Port:     8,
			Protocol: api.ProtoICMP,
			U8Proto:  u8proto.ProtoIDs["icmp"],
			Ingress:  true,
			wildcard: td.wildcardCachedSelector,
			PerSelectorPolicies: L7DataMap{
				td.wildcardCachedSelector: nil,
			},
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
		},
		"80/TCP": {
			Port:     80,
			Protocol: api.ProtoTCP,
			U8Proto:  u8proto.ProtoIDs["tcp"],
			Ingress:  true,
			wildcard: td.wildcardCachedSelector,
			PerSelectorPolicies: L7DataMap{
				td.wildcardCachedSelector: nil,
			},
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
		},
	})

	td.policyMapEquals(t, expected, nil, &rule2)

	// A rule for ICMPv6
	icmpV6Type := intstr.FromInt(128)
	rule3 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				ICMPs: api.ICMPRules{{
					Fields: []api.ICMPField{{
						Family: "IPv6",
						Type:   &icmpV6Type,
					}},
				}},
			},
		},
	}

	expected = NewL4PolicyMapWithValues(map[string]*L4Filter{"128/ICMPV6": {
		Port:     128,
		Protocol: api.ProtoICMPv6,
		U8Proto:  u8proto.ICMPv6,
		Ingress:  true,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
		},
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.wildcardCachedSelector: {nil}}),
	}})

	td.policyMapEquals(t, expected, nil, &rule3)
}

func TestIPProtocolsWithNoTransportPorts(t *testing.T) {
	old := option.Config.EnableExtendedIPProtocols
	option.Config.EnableExtendedIPProtocols = true
	t.Cleanup(func() {
		option.Config.EnableExtendedIPProtocols = old
	})
	td := newTestData(t, hivetest.Logger(t))

	rule1 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				ToPorts: []api.PortRule{
					{
						Ports: []api.PortProtocol{
							{
								Protocol: api.ProtoVRRP,
							},
							{
								Protocol: api.ProtoIGMP,
							},
						},
					},
				},
			},
		},
		Egress: []api.EgressRule{
			{
				ToPorts: []api.PortRule{
					{
						Ports: []api.PortProtocol{
							{
								Protocol: api.ProtoVRRP,
							},
						},
					},
				},
			},
		},
	}

	expectedIn := NewL4PolicyMapWithValues(map[string]*L4Filter{
		"0/VRRP": {
			Port:     0,
			Protocol: api.ProtoVRRP,
			U8Proto:  u8proto.ProtoIDs["vrrp"],
			Ingress:  true,
			wildcard: td.wildcardCachedSelector,
			PerSelectorPolicies: L7DataMap{
				td.wildcardCachedSelector: nil,
			},
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
				td.wildcardCachedSelector: {nil},
			}),
		},
		"0/igmp": {
			Port:     0,
			Protocol: api.ProtoIGMP,
			U8Proto:  u8proto.ProtoIDs["igmp"],
			Ingress:  true,
			wildcard: td.wildcardCachedSelector,
			PerSelectorPolicies: L7DataMap{
				td.wildcardCachedSelector: nil,
			},
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
				td.wildcardCachedSelector: {nil},
			}),
		},
	})

	expectedOut := NewL4PolicyMapWithValues(map[string]*L4Filter{"0/VRRP": {
		Port:     0,
		Protocol: api.ProtoVRRP,
		U8Proto:  u8proto.ProtoIDs["vrrp"],
		Ingress:  false,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
		},
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.wildcardCachedSelector: {nil},
		}),
	}})

	td.policyMapEquals(t, expectedIn, expectedOut, &rule1)
}

func TestTunnelProtocolsWithNoTransportPorts(t *testing.T) {
	old := option.Config.EnableExtendedIPProtocols
	option.Config.EnableExtendedIPProtocols = true
	t.Cleanup(func() {
		option.Config.EnableExtendedIPProtocols = old
	})
	td := newTestData(t, hivetest.Logger(t))

	// Test tunnel/encapsulation protocols: GRE, IPIP, IPV6, ESP, AH
	rule1 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				ToPorts: []api.PortRule{
					{
						Ports: []api.PortProtocol{
							{Protocol: api.ProtoGRE},
							{Protocol: api.ProtoIPIP},
							{Protocol: api.ProtoIPv6},
							{Protocol: api.ProtoESP},
							{Protocol: api.ProtoAH},
						},
					},
				},
			},
		},
		Egress: []api.EgressRule{
			{
				ToPorts: []api.PortRule{
					{
						Ports: []api.PortProtocol{
							{Protocol: api.ProtoGRE},
						},
					},
				},
			},
		},
	}

	expectedIn := NewL4PolicyMapWithValues(map[string]*L4Filter{
		"0/gre": {
			Port:     0,
			Protocol: api.ProtoGRE,
			U8Proto:  u8proto.ProtoIDs["gre"],
			Ingress:  true,
			wildcard: td.wildcardCachedSelector,
			PerSelectorPolicies: L7DataMap{
				td.wildcardCachedSelector: nil,
			},
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
				td.wildcardCachedSelector: {nil},
			}),
		},
		"0/ipip": {
			Port:     0,
			Protocol: api.ProtoIPIP,
			U8Proto:  u8proto.ProtoIDs["ipip"],
			Ingress:  true,
			wildcard: td.wildcardCachedSelector,
			PerSelectorPolicies: L7DataMap{
				td.wildcardCachedSelector: nil,
			},
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
				td.wildcardCachedSelector: {nil},
			}),
		},
		"0/ipv6": {
			Port:     0,
			Protocol: api.ProtoIPv6,
			U8Proto:  u8proto.ProtoIDs["ipv6"],
			Ingress:  true,
			wildcard: td.wildcardCachedSelector,
			PerSelectorPolicies: L7DataMap{
				td.wildcardCachedSelector: nil,
			},
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
				td.wildcardCachedSelector: {nil},
			}),
		},
		"0/esp": {
			Port:     0,
			Protocol: api.ProtoESP,
			U8Proto:  u8proto.ProtoIDs["esp"],
			Ingress:  true,
			wildcard: td.wildcardCachedSelector,
			PerSelectorPolicies: L7DataMap{
				td.wildcardCachedSelector: nil,
			},
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
				td.wildcardCachedSelector: {nil},
			}),
		},
		"0/ah": {
			Port:     0,
			Protocol: api.ProtoAH,
			U8Proto:  u8proto.ProtoIDs["ah"],
			Ingress:  true,
			wildcard: td.wildcardCachedSelector,
			PerSelectorPolicies: L7DataMap{
				td.wildcardCachedSelector: nil,
			},
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
				td.wildcardCachedSelector: {nil},
			}),
		},
	})

	expectedOut := NewL4PolicyMapWithValues(map[string]*L4Filter{"0/gre": {
		Port:     0,
		Protocol: api.ProtoGRE,
		U8Proto:  u8proto.ProtoIDs["gre"],
		Ingress:  false,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
		},
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.wildcardCachedSelector: {nil},
		}),
	}})

	td.policyMapEquals(t, expectedIn, expectedOut, &rule1)
}

// Tests the restrictions of combining certain label-based L3 and L4 policies.
// This ensures that the user is informed of policy combinations that are not
// implemented in the datapath.
func TestEgressRuleRestrictions(t *testing.T) {
	fooSelector := []api.EndpointSelector{
		api.NewESFromLabels(labels.ParseSelectLabel("foo")),
	}

	// Cannot combine ToEndpoints and ToCIDR
	apiRule1 := api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToCIDR: []api.CIDR{
						"10.1.0.0/16",
						"2001:dbf::/64",
					},
					ToEndpoints: fooSelector,
				},
			},
		},
	}

	err := apiRule1.Validate()
	require.Error(t, err)
}

func TestPolicyEntityValidationEgress(t *testing.T) {
	r := api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEntities: []api.Entity{api.EntityWorld},
				},
			},
		},
	}
	require.NoError(t, r.ValidateAndSanitize())
	require.Len(t, r.Egress[0].ToEntities, 1)

	r.Egress[0].ToEntities = []api.Entity{api.EntityHost}
	require.NoError(t, r.ValidateAndSanitize())
	require.Len(t, r.Egress[0].ToEntities, 1)

	r.Egress[0].ToEntities = []api.Entity{"trololo"}
	require.Error(t, r.ValidateAndSanitize())
}

func TestPolicyEntityValidationIngress(t *testing.T) {
	r := api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEntities: []api.Entity{api.EntityWorld},
				},
			},
		},
	}
	require.NoError(t, r.ValidateAndSanitize())
	require.Len(t, r.Ingress[0].FromEntities, 1)

	r.Ingress[0].FromEntities = []api.Entity{api.EntityHost}
	require.NoError(t, r.ValidateAndSanitize())
	require.Len(t, r.Ingress[0].FromEntities, 1)

	r.Ingress[0].FromEntities = []api.Entity{"trololo"}
	require.Error(t, r.ValidateAndSanitize())
}

func TestPolicyEntityValidationEntitySelectorsFill(t *testing.T) {
	r := api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("bar")),
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEntities: []api.Entity{api.EntityWorld, api.EntityHost},
				},
			},
		},
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEntities: []api.Entity{api.EntityWorld, api.EntityHost},
				},
			},
		},
	}
	require.NoError(t, r.ValidateAndSanitize())
	require.Len(t, r.Ingress[0].FromEntities, 2)
	require.Len(t, r.Egress[0].ToEntities, 2)
}

func TestL3RuleLabels(t *testing.T) {
	logger := hivetest.Logger(t)

	ruleLabels := map[string]labels.LabelArray{
		"rule0": labels.ParseLabelArray("name=apiRule0"),
		"rule1": labels.ParseLabelArray("name=apiRule1"),
		"rule2": labels.ParseLabelArray("name=apiRule2"),
	}

	rules := map[string]types.PolicyEntries{
		"rule0": {{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule0"],
			L3:          types.Selectors{},
		}, {
			Ingress:     false,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule0"],
			L3:          types.Selectors{},
		}},
		"rule1": {{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule1"],
			L3:          types.ToSelectors(api.CIDR("10.0.1.0/32")),
		}, {
			Ingress:     false,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule1"],
			L3:          types.ToSelectors(api.CIDR("10.1.0.0/32")),
		}},
		"rule2": {{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule2"],
			L3:          types.ToSelectors(api.CIDR("10.0.2.0/32")),
		}, {
			Ingress:     false,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule2"],
			L3:          types.ToSelectors(api.CIDR("10.2.0.0/32")),
		}},
	}

	testCases := []struct {
		description           string                           // the description to print in asserts
		rulesToApply          []string                         // the rules from the rules map to resolve, in order
		expectedIngressLabels map[string]labels.LabelArrayList // the slice of LabelArray we should see, per CIDR prefix
		expectedEgressLabels  map[string]labels.LabelArrayList // the slice of LabelArray we should see, per CIDR prefix

	}{
		{
			description:           "Empty rule that matches. Should not apply labels",
			rulesToApply:          []string{"rule0"},
			expectedIngressLabels: nil,
			expectedEgressLabels:  nil,
		}, {
			description:           "A rule that matches. Should apply labels",
			rulesToApply:          []string{"rule1"},
			expectedIngressLabels: map[string]labels.LabelArrayList{"10.0.1.0/32": {ruleLabels["rule1"]}},
			expectedEgressLabels:  map[string]labels.LabelArrayList{"10.1.0.0/32": {ruleLabels["rule1"]}},
		}, {
			description:  "Multiple matching rules. Should apply labels from all that have rule entries",
			rulesToApply: []string{"rule0", "rule1", "rule2"},
			expectedIngressLabels: map[string]labels.LabelArrayList{
				"10.0.1.0/32": {ruleLabels["rule1"]},
				"10.0.2.0/32": {ruleLabels["rule2"]}},
			expectedEgressLabels: map[string]labels.LabelArrayList{
				"10.1.0.0/32": {ruleLabels["rule1"]},
				"10.2.0.0/32": {ruleLabels["rule2"]}},
		}}

	// endpoint selector for all tests

	for i, test := range testCases {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			td := newTestData(t, logger).withIDs(ruleTestIDs)

			for _, r := range test.rulesToApply {
				td.repo.MustAddPolicyEntries(rules[r])
			}
			finalPolicy, err := td.repo.resolvePolicyLocked(idA)
			require.NoError(t, err)
			require.Len(t, finalPolicy.L4Policy.Ingress.PortRules, 1)
			require.Len(t, finalPolicy.L4Policy.Egress.PortRules, 1)

			type expectedResult map[string]labels.LabelArrayList
			mapDirectionalResultsToExpectedOutput := map[*L4Filter]expectedResult{
				finalPolicy.L4Policy.Ingress.PortRules[0].ExactLookupPortNum(0, 0, u8proto.ANY): test.expectedIngressLabels,
				finalPolicy.L4Policy.Egress.PortRules[0].ExactLookupPortNum(0, 0, u8proto.ANY):  test.expectedEgressLabels,
			}
			for filter, exp := range mapDirectionalResultsToExpectedOutput {
				if len(exp) > 0 {
					for cidr, rule := range exp {
						matches := false
						for _, origin := range filter.RuleOrigin {
							lbls := origin.GetLabelArrayList()
							if lbls.Equals(rule) {
								matches = true
								break
							}
						}
						require.True(t, matches, "%s: expected filter %+v to be derived from rule %s", test.description, filter, rule)

						matches = false
						for sel := range filter.PerSelectorPolicies {
							cidrLabels := labels.ParseLabels("cidr:"+cidr, "reserved:world")
							t.Logf("Testing %+v", cidrLabels)
							cidr, ok := sel.(*identitySelector).source.(*types.CIDRSelector)
							if ok {
								if matches = cidr.Matches(cidrLabels); matches {
									break
								}
							}
						}
						require.True(t, matches, "%s: expected cidr %s to match filter %+v", test.description, cidr, filter)
					}
				}
			}
		})
	}
}

func TestL4RuleLabels(t *testing.T) {
	ruleLabels := map[string]labels.LabelArray{
		"rule0": labels.ParseLabelArray("name=apiRule0"),
		"rule1": labels.ParseLabelArray("name=apiRule1"),
		"rule2": labels.ParseLabelArray("name=apiRule2"),
	}

	rules := map[string]types.PolicyEntries{
		"rule0": {{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule0"],
			L3:          types.Selectors{},
		}, {
			Ingress:     false,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule0"],
			L3:          types.Selectors{},
		}},
		"rule1": {{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule1"],
			L3:          types.Selectors{},
			L4: []api.PortRule{{
				Ports: []api.PortProtocol{{Port: "1010", Protocol: api.ProtoTCP}},
			}},
		}, {
			Ingress:     false,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule1"],
			L3:          types.Selectors{},
			L4: []api.PortRule{{
				Ports: []api.PortProtocol{{Port: "1100", Protocol: api.ProtoTCP}},
			}},
		}},
		"rule2": {{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule2"],
			L3:          types.Selectors{},
			L4: []api.PortRule{{
				Ports: []api.PortProtocol{{Port: "1020", Protocol: api.ProtoTCP}},
			}},
		}, {
			Ingress:     false,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			Labels:      ruleLabels["rule2"],
			L3:          types.Selectors{},
			L4: []api.PortRule{{
				Ports: []api.PortProtocol{{Port: "1200", Protocol: api.ProtoTCP}},
			}},
		}},
	}

	testCases := []struct {
		description           string                           // the description to print in asserts
		rulesToApply          []string                         // the rules from the rules map to resolve, in order
		expectedIngressLabels map[string]labels.LabelArrayList // the slice of LabelArray we should see, in order
		expectedEgressLabels  map[string]labels.LabelArrayList // the slice of LabelArray we should see, in order

	}{
		{
			description:           "Empty rule that matches. Should not apply labels",
			rulesToApply:          []string{"rule0"},
			expectedIngressLabels: map[string]labels.LabelArrayList{},
			expectedEgressLabels:  map[string]labels.LabelArrayList{},
		},
		{
			description:           "A rule that matches. Should apply labels",
			rulesToApply:          []string{"rule1"},
			expectedIngressLabels: map[string]labels.LabelArrayList{"1010/TCP": {ruleLabels["rule1"]}},
			expectedEgressLabels:  map[string]labels.LabelArrayList{"1100/TCP": {ruleLabels["rule1"]}},
		}, {
			description:  "Multiple matching rules. Should apply labels from all that have rule entries",
			rulesToApply: []string{"rule0", "rule1", "rule2"},
			expectedIngressLabels: map[string]labels.LabelArrayList{
				"1010/TCP": {ruleLabels["rule1"]},
				"1020/TCP": {ruleLabels["rule2"]}},
			expectedEgressLabels: map[string]labels.LabelArrayList{
				"1100/TCP": {ruleLabels["rule1"]},
				"1200/TCP": {ruleLabels["rule2"]}},
		}}

	// endpoint selector for all tests

	for i, test := range testCases {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
			for _, r := range test.rulesToApply {
				td.repo.MustAddPolicyEntries(rules[r])
			}

			finalPolicy, err := td.repo.resolvePolicyLocked(idA)
			require.NoError(t, err)

			ingressLen := 0
			if len(finalPolicy.L4Policy.Ingress.PortRules) > 0 {
				ingressLen = finalPolicy.L4Policy.Ingress.PortRules[0].Len()
			}
			require.Equal(t, len(test.expectedIngressLabels), ingressLen, test.description)
			for portProto := range test.expectedIngressLabels {
				var port uint16
				var proto string
				fmt.Sscanf(portProto, "%d/%s", &port, &proto)
				u8p, err := u8proto.ParseProtocol(proto)
				require.NoError(t, err)
				out := finalPolicy.L4Policy.Ingress.PortRules[0].ExactLookupPortNum(port, 0, u8p)
				require.NotNil(t, out, test.description)
				require.Len(t, out.RuleOrigin, 1, test.description)
				lbls := out.RuleOrigin[out.wildcard].GetLabelArrayList()
				require.Equal(t, test.expectedIngressLabels[portProto], lbls, test.description)
			}

			egressLen := 0
			if len(finalPolicy.L4Policy.Egress.PortRules) > 0 {
				egressLen = finalPolicy.L4Policy.Egress.PortRules[0].Len()
			}
			require.Equal(t, len(test.expectedEgressLabels), egressLen, test.description)
			for portProto := range test.expectedEgressLabels {
				var port uint16
				var proto string
				fmt.Sscanf(portProto, "%d/%s", &port, &proto)
				u8p, err := u8proto.ParseProtocol(proto)
				require.NoError(t, err)
				out := finalPolicy.L4Policy.Egress.PortRules[0].ExactLookupPortNum(port, 0, u8p)
				require.NotNil(t, out, test.description)
				require.Len(t, out.RuleOrigin, 1, test.description)
				lbls := out.RuleOrigin[out.wildcard].GetLabelArrayList()
				require.Equal(t, test.expectedEgressLabels[portProto], lbls, test.description)
			}
		})
	}
}

func TestRuleLog(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)

	// test merging on a per-selector basis, as well as for overlapping selectors

	nsDefaultSelector := api.NewESFromLabels(labels.ParseSelectLabel("io.kubernetes.pod.namespace=default"))
	rules := api.Rules{
		// rule1, rule2 selects id=b -- should merge in L4Filter
		// rule3 selects namespace = default -- should merge in MapState
		{
			EndpointSelector: endpointSelectorA,
			Egress: []api.EgressRule{
				{
					EgressCommonRule: api.EgressCommonRule{
						ToEndpoints: []api.EndpointSelector{endpointSelectorB},
					},
					ToPorts: []api.PortRule{{
						Ports: []api.PortProtocol{
							{Port: "80", Protocol: api.ProtoTCP},
						},
					}},
				},
			},
			Log: api.LogConfig{Value: "rule1"},
		},
		{
			EndpointSelector: endpointSelectorA,
			Egress: []api.EgressRule{
				{
					EgressCommonRule: api.EgressCommonRule{
						ToEndpoints: []api.EndpointSelector{endpointSelectorB},
					},
					ToPorts: []api.PortRule{{
						Ports: []api.PortProtocol{
							{Port: "80", Protocol: api.ProtoTCP},
						},
					}},
				},
			},
			Log: api.LogConfig{Value: "rule2"},
		},
		{
			EndpointSelector: endpointSelectorA,
			Egress: []api.EgressRule{
				{
					EgressCommonRule: api.EgressCommonRule{
						ToEndpoints: []api.EndpointSelector{nsDefaultSelector},
					},
					ToPorts: []api.PortRule{{
						Ports: []api.PortProtocol{
							{Port: "80", Protocol: api.ProtoTCP},
						},
					}},
				},
			},
			Log: api.LogConfig{Value: "rule3"},
		},
	}

	// endpoint b should have all 3 rules
	td.repo.MustAddList(rules)
	verdict, egress, _, err := LookupFlow(td.repo.logger, td.repo, td.identityManager, flowAToB)
	require.NoError(t, err)
	require.True(t, verdict.Allowed())
	require.Equal(t, []string{"rule1", "rule2", "rule3"}, egress.Log())

	// endpoint c should have just rule3
	verdict, egress, _, err = LookupFlow(td.repo.logger, td.repo, td.identityManager, flowAToC)
	require.NoError(t, err)
	require.True(t, verdict.Allowed())
	require.Equal(t, []string{"rule3"}, egress.Log())

}

// TestRuleLogSpecificAndAggregateEntries checks that a flow that is allowed by both a rule
// selecting the remote endpoint and a rule selecting all endpoints, but with different L4 matches,
// is attributed to the rule of the policy map entry that the bpf datapath selects: the one with the
// more specific L4 match.
func TestRuleLogSpecificAndAggregateEntries(t *testing.T) {
	flowAToB90 := types.Flow{From: idA, To: idB, Proto: u8proto.TCP, Dport: 90}

	egressRule := func(to api.EndpointSelector, port string, log string) *api.Rule {
		rule := &api.Rule{
			EndpointSelector: endpointSelectorA,
			Egress: []api.EgressRule{{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{to},
				},
			}},
			Log: api.LogConfig{Value: log},
		}
		if port != "" {
			rule.Egress[0].ToPorts = api.PortRules{{
				Ports: []api.PortProtocol{{Port: port, Protocol: api.ProtoTCP}},
			}}
		}
		return rule
	}

	type check struct {
		flow    types.Flow
		wantLog []string
	}
	tests := []struct {
		name   string
		rules  api.Rules
		checks []check
	}{
		{
			// Entries: (b, ANY) and (aggregate, TCP/80)
			name: "rule selecting all endpoints has the more specific L4",
			rules: api.Rules{
				egressRule(endpointSelectorB, "", "b-any-port"),
				egressRule(api.WildcardEndpointSelector, "80", "all-tcp-80"),
			},
			checks: []check{
				{flowAToB, []string{"all-tcp-80"}},
				{flowAToB90, []string{"b-any-port"}},
				{flowAToC, []string{"all-tcp-80"}},
			},
		},
		{
			// Entries: (b, TCP/80) and (aggregate, ANY)
			name: "rule selecting the remote endpoint has the more specific L4",
			rules: api.Rules{
				egressRule(endpointSelectorB, "80", "b-tcp-80"),
				egressRule(api.WildcardEndpointSelector, "", "all-any-port"),
			},
			checks: []check{
				{flowAToB, []string{"b-tcp-80"}},
				{flowAToB90, []string{"all-any-port"}},
				{flowAToC, []string{"all-any-port"}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
			td.repo.MustAddList(tt.rules)

			for _, c := range tt.checks {
				verdict, egress, _, err := LookupFlow(td.repo.logger, td.repo, td.identityManager, c.flow)
				require.NoError(t, err)
				require.True(t, verdict.Allowed(), "flow %d -> %d port %d", c.flow.From.ID, c.flow.To.ID, c.flow.Dport)
				require.Equal(t, c.wantLog, egress.Log(), "flow %d -> %d port %d", c.flow.From.ID, c.flow.To.ID, c.flow.Dport)
			}
		})
	}
}

// TestRuleNegativeSelectorsDoNotSelectAggregates checks that selectors built
// only from negative operators (NotIn, DoesNotExist) do not select the
// aggregate identities. The aggregates carry none of a peer's labels, so a
// negative selector would otherwise match them and its verdict would apply
// to every peer that aggregates to them.
func TestRuleNegativeSelectorsDoNotSelectAggregates(t *testing.T) {
	if os.Getenv("CILIUM_TEST_NEGATIVE_SELECTOR_AGGREGATES") == "" {
		t.Skip("Known failure: set CILIUM_TEST_NEGATIVE_SELECTOR_AGGREGATES=1 to run")
	}
	flowBToA := types.Flow{From: idB, To: idA, Proto: u8proto.TCP, Dport: 80}

	// idB is in namespace "default".
	notInDefault := slim_metav1.LabelSelectorRequirement{
		Key:      "k8s:io.kubernetes.pod.namespace",
		Operator: slim_metav1.LabelSelectorOpNotIn,
		Values:   []string{"default"},
	}
	noHost := slim_metav1.LabelSelectorRequirement{
		Key:      "reserved:host",
		Operator: slim_metav1.LabelSelectorOpDoesNotExist,
	}
	negSelector := func(reqs ...slim_metav1.LabelSelectorRequirement) api.EndpointSelector {
		return api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{MatchExpressions: reqs})
	}
	allowFrom := func(sel api.EndpointSelector) api.IngressRule {
		return api.IngressRule{IngressCommonRule: api.IngressCommonRule{FromEndpoints: []api.EndpointSelector{sel}}}
	}
	denyFrom := func(sel api.EndpointSelector) api.IngressDenyRule {
		return api.IngressDenyRule{IngressCommonRule: api.IngressCommonRule{FromEndpoints: []api.EndpointSelector{sel}}}
	}

	tests := []struct {
		name    string
		rule    *api.Rule
		allowed bool
	}{
		{
			name: "NotIn deny does not override allow for unselected peer",
			rule: &api.Rule{
				EndpointSelector: endpointSelectorA,
				Ingress:          []api.IngressRule{allowFrom(endpointSelectorB)},
				IngressDeny:      []api.IngressDenyRule{denyFrom(negSelector(notInDefault))},
			},
			allowed: true,
		},
		{
			name: "NotIn and DoesNotExist deny does not override allow for unselected peer",
			rule: &api.Rule{
				EndpointSelector: endpointSelectorA,
				Ingress:          []api.IngressRule{allowFrom(endpointSelectorB)},
				IngressDeny:      []api.IngressDenyRule{denyFrom(negSelector(notInDefault, noHost))},
			},
			allowed: true,
		},
		{
			name: "NotIn allow does not allow unselected peer",
			rule: &api.Rule{
				EndpointSelector: endpointSelectorA,
				Ingress:          []api.IngressRule{allowFrom(negSelector(notInDefault))},
			},
			allowed: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Load the aggregate identities as the agent does at startup.
			td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs, aggregateTestIDs)
			td.repo.MustAddList(api.Rules{tt.rule})

			verdict, _, _, err := LookupFlow(td.repo.logger, td.repo, td.identityManager, flowBToA)
			require.NoError(t, err)
			require.Equal(t, tt.allowed, verdict.Ingress == types.DecisionAllowed, "verdict: %s", verdict)
		})
	}
}

// TestRuleEntitySelectorsSelectAggregates checks that entity selectors still
// select the aggregate identities. The cluster-mesh entity selects local pods
// only through the aggregate-cluster identity, so its verdict reaches idB
// only if the aggregate is selected.
func TestRuleEntitySelectorsSelectAggregates(t *testing.T) {
	flowBToA := types.Flow{From: idB, To: idA, Proto: u8proto.TCP, Dport: 80}
	fromClusterMesh := api.IngressCommonRule{FromEntities: api.EntitySlice{api.EntityClusterMesh}}

	tests := []struct {
		name    string
		rule    *api.Rule
		allowed bool
	}{
		{
			name: "entity allow allows peer through aggregate",
			rule: &api.Rule{
				EndpointSelector: endpointSelectorA,
				Ingress:          []api.IngressRule{{IngressCommonRule: fromClusterMesh}},
			},
			allowed: true,
		},
		{
			name: "entity deny denies peer through aggregate",
			rule: &api.Rule{
				EndpointSelector: endpointSelectorA,
				Ingress: []api.IngressRule{{IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorB},
				}}},
				IngressDeny: []api.IngressDenyRule{{IngressCommonRule: fromClusterMesh}},
			},
			allowed: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Load the aggregate identities as the agent does at startup.
			td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs, aggregateTestIDs)
			td.repo.MustAddList(api.Rules{tt.rule})

			verdict, _, _, err := LookupFlow(td.repo.logger, td.repo, td.identityManager, flowBToA)
			require.NoError(t, err)
			require.Equal(t, tt.allowed, verdict.Ingress == types.DecisionAllowed, "verdict: %s", verdict)
		})
	}
}

var (
	labelsA = labels.LabelArray{
		
		labels.NewLabel("id", "a", labels.LabelSourceK8s),
		labels.NewLabel("name", "idA", labels.LabelSourceK8s),
		labels.NewLabel("io.kubernetes.pod.namespace", "default", labels.LabelSourceK8s),
	}
	idA               = identity.NewIdentity(1001, labelsA.Labels())
	endpointSelectorA = api.NewESFromLabels(labels.ParseSelectLabel("id=a"))
	labelSelectorA    = types.NewLabelSelector(endpointSelectorA)

	labelsB = labels.LabelArray{
		labels.NewLabel("id1", "b", labels.LabelSourceK8s),
		labels.NewLabel("id2", "t", labels.LabelSourceK8s),
		labels.NewLabel("name", "idB", labels.LabelSourceK8s),
		labels.NewLabel("io.kubernetes.pod.namespace", "default", labels.LabelSourceK8s),
	}
	idB               = identity.NewIdentity(1002, labelsB.Labels())
	endpointSelectorB = api.NewESFromLabels(labels.ParseSelectLabel("id1=b"))

	labelsC = labels.LabelArray{
		labels.NewLabel("id", "t", labels.LabelSourceK8s),
		labels.NewLabel("name", "idC", labels.LabelSourceK8s),
		labels.NewLabel("io.kubernetes.pod.namespace", "default", labels.LabelSourceK8s),
	}
	idC               = identity.NewIdentity(1003, labelsC.Labels())
	endpointSelectorC = api.NewESFromLabels(labels.ParseSelectLabel("id=t"))
	labelSelectorC    = types.NewLabelSelector(endpointSelectorC)

	flowAToB   = types.Flow{From: idA, To: idB, Proto: u8proto.TCP, Dport: 80}
	flowAToC   = types.Flow{From: idA, To: idC, Proto: u8proto.TCP, Dport: 80}
	flowAToC90 = types.Flow{From: idA, To: idC, Proto: u8proto.TCP, Dport: 90}

	flowAToWorld80 = types.Flow{From: idA, To: identity.LookupReservedIdentity(identity.ReservedIdentityWorld), Proto: u8proto.TCP, Dport: 80}
	flowAToWorld90 = types.Flow{From: idA, To: identity.LookupReservedIdentity(identity.ReservedIdentityWorld), Proto: u8proto.TCP, Dport: 90}

	ruleTestIDs = identity.IdentityMap{
		idA.ID: idA.Labels,
		idB.ID: idB.Labels,
		idC.ID: idC.Labels,
	}

	aggregateTestIDs = identity.IdentityMap{
		identity.ReservedIdentityAggregateCluster:     labels.LabelsAggregateCluster,
		identity.ReservedIdentityAggregateClusterMesh: labels.LabelsAggregateClusterMesh,
		identity.ReservedIdentityAggregateWorld:       labels.LabelsAggregateWorld,
		identity.ReservedIdentityAggregateRemoteNode:  labels.LabelsAggregateRemoteNode,
	}

	defaultDenyIngress = &types.PolicyEntry{
		Subject:     types.WildcardSelector,
		Ingress:     true,
		DefaultDeny: true,
		Verdict:     types.Allow,
	}
	namedPorts = map[string]uint16{
		"port-80": 80,
		"port-90": 90,
	}
)

func checkFlow(t *testing.T, repo *Repository, idManager identitymanager.IDManager, flow types.Flow, allowed bool) {
	t.Helper()
	flow.NamedPortsTCP = namedPorts

	actual, _, _, err := LookupFlow(hivetest.Logger(t), repo, idManager, flow)
	require.NoError(t, err)
	require.Equal(t, allowed, actual.Allowed())

	// Verify that the iterative policy engine matches.
	// This is to test that the policy iteration system is in aggrement. If this assertion fails,
	// it means the iterative simulator has a bug.
	entries := repo.searchRLocked()
	simulateVerdict, _, _ := testutils.IteratePolicy(entries, flow)
	require.Equal(t, actual.Allowed(), simulateVerdict.Allowed(), "Validation of the policy simulator failed.")
}

func TestIngressAllowAll(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{
		defaultDenyIngress,
		&types.PolicyEntry{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorC,
			// Allow all L3&L4 ingress rule
			L3: types.ToSelectors(api.WildcardEndpointSelector),
		}})

	checkFlow(t, repo, td.identityManager, flowAToB, false)
	checkFlow(t, repo, td.identityManager, flowAToC, true)

	checkFlow(t, repo, td.identityManager, flowAToC90, true)
}

func TestIngressAllowAllL4Overlap(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{
		defaultDenyIngress,
		&types.PolicyEntry{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorC,
			// Allow all L3&L4 ingress rule
			L3: types.ToSelectors(api.WildcardEndpointSelector),
		}, &types.PolicyEntry{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorC,
			// This rule is a subset of the above
			// rule and should *NOT* restrict to
			// port 80 only
			L4: []api.PortRule{{
				Ports: []api.PortProtocol{
					{Port: "80", Protocol: api.ProtoTCP},
				},
			}},
		},
	})

	checkFlow(t, repo, td.identityManager, flowAToC, true)
	checkFlow(t, repo, td.identityManager, flowAToC90, true)
}

func TestIngressAllowAllNamedPort(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{
		defaultDenyIngress,
		&types.PolicyEntry{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorC,
			// Allow all L3&L4 ingress rule
			L3: types.ToSelectors(api.WildcardEndpointSelector),
			L4: []api.PortRule{{
				Ports: []api.PortProtocol{
					{Port: "port-80", Protocol: api.ProtoTCP},
				},
			}},
		},
	})

	checkFlow(t, repo, td.identityManager, flowAToC, true)
	checkFlow(t, repo, td.identityManager, flowAToB, false)
	checkFlow(t, repo, td.identityManager, flowAToC90, false)
}

func TestIngressAllowAllL4OverlapNamedPort(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{
		defaultDenyIngress,
		&types.PolicyEntry{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorC,
			// Allow all L3&L4 ingress rule
			L3: types.ToSelectors(api.WildcardEndpointSelector),
		}, &types.PolicyEntry{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorC,
			// This rule is a subset of the above
			// rule and should *NOT* restrict to
			// port 80 only
			L4: []api.PortRule{{
				Ports: []api.PortProtocol{
					{Port: "port-80", Protocol: api.ProtoTCP},
				},
			}},
		},
	})
	checkFlow(t, repo, td.identityManager, flowAToC, true)
	checkFlow(t, repo, td.identityManager, flowAToC90, true)
}

func TestIngressL4AllowAll(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{
		defaultDenyIngress,
		&types.PolicyEntry{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorC,
			L3:          types.Selectors{},
			L4: []api.PortRule{{
				Ports: []api.PortProtocol{
					{Port: "80", Protocol: api.ProtoTCP},
				},
			}},
		},
	})
	checkFlow(t, repo, td.identityManager, flowAToC, true)
	checkFlow(t, repo, td.identityManager, flowAToC90, false)

	pol, err := repo.resolvePolicyLocked(idC)
	require.NoError(t, err)
	defer pol.Detach()

	filter := pol.L4Policy.Ingress.PortRules[0].ExactLookupPortNum(80, 0, u8proto.TCP)
	require.NotNil(t, filter)
	require.Equal(t, uint16(80), filter.Port)
	require.True(t, filter.Ingress)

	require.Len(t, filter.PerSelectorPolicies, 1)
	require.Nil(t, filter.PerSelectorPolicies[td.wildcardCachedSelector])
}

func TestIngressL4AllowAllNamedPort(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{{
		Ingress:     true,
		DefaultDeny: true,
		Verdict:     types.Allow,
		Subject:     labelSelectorC,
		L3:          types.Selectors{},
		L4: []api.PortRule{{
			Ports: []api.PortProtocol{
				{Port: "port-80", Protocol: api.ProtoTCP},
			},
		}},
	}})

	checkFlow(t, repo, td.identityManager, flowAToC, true)
	checkFlow(t, repo, td.identityManager, flowAToC90, false)

	pol, err := repo.resolvePolicyLocked(idC)
	require.NoError(t, err)
	defer pol.Detach()

	require.Len(t, pol.L4Policy.Ingress.PortRules, 1)
	filter := pol.L4Policy.Ingress.PortRules[0].ExactLookupPortName("port-80", u8proto.TCP)
	require.NotNil(t, filter)
	require.Equal(t, uint16(0), filter.Port)
	require.Equal(t, "port-80", filter.PortName)
	require.True(t, filter.Ingress)

	require.Len(t, filter.PerSelectorPolicies, 1)
	require.Nil(t, filter.PerSelectorPolicies[td.wildcardCachedSelector])
}

func TestEgressAllowAll(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
	repo := td.repo
	repo.MustAddList(api.Rules{
		&api.Rule{
			EndpointSelector: endpointSelectorA,
			Egress: []api.EgressRule{
				{
					EgressCommonRule: api.EgressCommonRule{
						ToEndpoints: []api.EndpointSelector{
							api.WildcardEndpointSelector,
						},
					},
				},
			},
		},
	})

	checkFlow(t, repo, td.identityManager, flowAToB, true)
	checkFlow(t, repo, td.identityManager, flowAToC, true)
	checkFlow(t, repo, td.identityManager, flowAToC90, true)

}

func TestEgressL4AllowAll(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs)
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{{
		Ingress:     false,
		DefaultDeny: true,
		Verdict:     types.Allow,
		Subject:     labelSelectorA,
		L3:          types.Selectors{},
		L4: []api.PortRule{{
			Ports: []api.PortProtocol{
				{Port: "80", Protocol: api.ProtoTCP},
			},
		}},
	}})

	checkFlow(t, repo, td.identityManager, flowAToB, true)
	checkFlow(t, repo, td.identityManager, flowAToC, true)
	checkFlow(t, repo, td.identityManager, flowAToC90, false)

	pol, err := repo.resolvePolicyLocked(idA)
	require.NoError(t, err)
	defer pol.Detach()

	t.Log(pol.L4Policy.Egress.PortRules)
	require.Len(t, pol.L4Policy.Egress.PortRules, 1)
	filter := pol.L4Policy.Egress.PortRules[0].ExactLookupPortNum(80, 0, u8proto.TCP)
	require.NotNil(t, filter)
	require.Equal(t, uint16(80), filter.Port)
	require.False(t, filter.Ingress)

	require.Len(t, filter.PerSelectorPolicies, 1)
	require.Nil(t, filter.PerSelectorPolicies[td.wildcardCachedSelector])
}

func TestEgressL4AllowWorld(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs, identity.ListReservedIdentities())
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{{
		Ingress:     false,
		DefaultDeny: true,
		Verdict:     types.Allow,
		Subject:     labelSelectorA,
		L3:          types.ToSelectors(api.EntitySelectorMapping[api.EntityWorld]...),
		L4: []api.PortRule{{
			Ports: []api.PortProtocol{
				{Port: "80", Protocol: api.ProtoTCP},
			},
		}},
	}})

	checkFlow(t, repo, td.identityManager, flowAToWorld80, true)
	checkFlow(t, repo, td.identityManager, flowAToWorld90, false)

	// Pod to pod must be denied on port 80 and 90, only world was whitelisted
	checkFlow(t, repo, td.identityManager, flowAToC, false)
	checkFlow(t, repo, td.identityManager, flowAToC90, false)

	pol, err := repo.resolvePolicyLocked(idA)
	require.NoError(t, err)
	defer pol.Detach()

	require.Len(t, pol.L4Policy.Egress.PortRules, 1)
	filter := pol.L4Policy.Egress.PortRules[0].ExactLookupPortNum(80, 0, u8proto.TCP)
	require.NotNil(t, filter)
	require.Equal(t, uint16(80), filter.Port)
	require.False(t, filter.Ingress)

	require.Len(t, filter.PerSelectorPolicies, 4)
}

func TestEgressL4AllowAllEntity(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs, identity.ListReservedIdentities())
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{{
		Ingress:     false,
		DefaultDeny: true,
		Verdict:     types.Allow,
		Subject:     labelSelectorA,
		L3:          types.ToSelectors(api.WildcardEndpointSelector),
		L4: []api.PortRule{{
			Ports: []api.PortProtocol{
				{Port: "80", Protocol: api.ProtoTCP},
			},
		}},
	}})

	checkFlow(t, repo, td.identityManager, flowAToWorld80, true)
	checkFlow(t, repo, td.identityManager, flowAToWorld90, false)

	// Pod to pod must be allowed on port 80, denied on port 90 (all identity)
	checkFlow(t, repo, td.identityManager, flowAToC, true)
	checkFlow(t, repo, td.identityManager, flowAToC90, false)

	pol, err := repo.resolvePolicyLocked(idA)
	require.NoError(t, err)
	defer pol.Detach()

	require.Len(t, pol.L4Policy.Egress.PortRules, 1)
	filter := pol.L4Policy.Egress.PortRules[0].ExactLookupPortNum(80, 0, u8proto.TCP)
	require.NotNil(t, filter)
	require.Equal(t, uint16(80), filter.Port)
	require.False(t, filter.Ingress)

	require.Len(t, filter.PerSelectorPolicies, 1)
}

func TestEgressL3AllowWorld(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs, identity.ListReservedIdentities())
	repo := td.repo
	repo.MustAddList(api.Rules{
		&api.Rule{
			EndpointSelector: endpointSelectorA,
			Egress: []api.EgressRule{
				{
					EgressCommonRule: api.EgressCommonRule{
						ToEntities: []api.Entity{api.EntityWorld},
					},
				},
			},
		},
	})

	checkFlow(t, repo, td.identityManager, flowAToWorld80, true)
	checkFlow(t, repo, td.identityManager, flowAToWorld90, true)

	// Pod to pod must be denied on port 80 and 90, only world was whitelisted
	checkFlow(t, repo, td.identityManager, flowAToC, false)
	checkFlow(t, repo, td.identityManager, flowAToC90, false)
}

func TestEgressL3AllowAllEntity(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t)).withIDs(ruleTestIDs, identity.ListReservedIdentities())
	repo := td.repo
	repo.MustAddList(api.Rules{
		&api.Rule{
			EndpointSelector: endpointSelectorA,
			Egress: []api.EgressRule{
				{
					EgressCommonRule: api.EgressCommonRule{
						ToEntities: []api.Entity{api.EntityAll},
					},
				},
			},
		},
	})

	checkFlow(t, repo, td.identityManager, flowAToWorld80, true)
	checkFlow(t, repo, td.identityManager, flowAToWorld90, true)

	// Pod to pod must be allowed on both port 80 and 90 (L3 only rule)
	checkFlow(t, repo, td.identityManager, flowAToC, true)
	checkFlow(t, repo, td.identityManager, flowAToC90, true)
}

func TestL4WildcardMerge(t *testing.T) {
	// First, test implicit case.
	//
	// Test the case where if we have rules that select the same endpoint on the
	// same port-protocol tuple with one that is L4-only, and the other applying
	// at L4 and L7, that the L4-only rule shadows the L4-L7 rule. This is because
	// L4-only rule implicitly allows all traffic at L7, so the L7-related
	// parts of the L4-L7 rule are useless.
	td := newTestData(t, hivetest.Logger(t))

	rule1 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "7000", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "7000", Protocol: api.ProtoTCP},
					},
				}},
			},
		},
	}

	expected := NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
			td.cachedSelectorC: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/", Method: "GET"}},
				},
			},
		},
		Ingress: true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.cachedSelectorC:        {nil},
			td.wildcardCachedSelector: {nil},
		}),
	},
		"7000/TCP": {
			Port: 7000, Protocol: api.ProtoTCP, U8Proto: 6,
			PerSelectorPolicies: L7DataMap{
				td.cachedSelectorC: &PerSelectorPolicy{
					Verdict:          types.Allow,
					L7Parser:         ParserTypeHTTP,
					ListenerPriority: ListenerPriorityHTTP,
					L7Rules: api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{},
							{Path: "/", Method: "GET"},
						},
					},
				},
			},
			Ingress:    true,
			RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{td.cachedSelectorC: {nil}}),
		},
	})

	td.policyMapEquals(t, expected, nil, &rule1)

	// Test the reverse order as well; ensure that we check both conditions
	// for if L4-only policy is in the L4Filter for the same port-protocol tuple,
	// and L7 metadata exists in the L4Filter we are adding; expect to resolve
	// to L4-only policy without any L7-metadata.
	rule2 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "7000", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "7000", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Path: "/", Method: "GET"},
						},
					},
				}},
			},
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}

	td.policyMapEquals(t, expected, nil, &rule2)

	// Second, test the explicit allow at L3.
	rule3 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{api.WildcardEndpointSelector},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
		},
	}

	expected = NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
			td.cachedSelectorC: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/", Method: "GET"}},
				},
			},
		},
		Ingress: true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.cachedSelectorC:        {nil},
			td.wildcardCachedSelector: {nil},
		}),
	}})

	td.policyMapEquals(t, expected, nil, &rule3)

	// Test the reverse order as well; ensure that we check both conditions
	// for if L4-only policy is in the L4Filter for the same port-protocol tuple,
	// and L7 metadata exists in the L4Filter we are adding; expect to resolve
	// to L4-only policy without any L7-metadata.
	rule4 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{api.WildcardEndpointSelector},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}

	expected = NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.wildcardCachedSelector: nil,
			td.cachedSelectorC: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/", Method: "GET"}},
				},
			},
		},
		Ingress: true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.cachedSelectorC:        {nil},
			td.wildcardCachedSelector: {nil},
		}),
	}})

	td.policyMapEquals(t, expected, nil, &rule4)
}

func TestL3L4L7Merge(t *testing.T) {
	// First rule allows ingress from all endpoints to port 80 only on
	// GET to "/". However, second rule allows all traffic on port 80 only to a
	// specific endpoint. When these rules are merged, it equates to allowing
	// all traffic from port 80 from any endpoint.
	//
	// TODO: This comment can't be correct, the resulting policy
	// should allow all on port 80 only from endpoint C, traffic
	// from all other endpoints should still only allow only GET
	// on "/".
	td := newTestData(t, hivetest.Logger(t))

	rule1 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
		},
	}

	expected := NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.cachedSelectorC: nil,
			td.wildcardCachedSelector: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/", Method: "GET"}},
				},
			},
		},
		Ingress: true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.cachedSelectorC:        {nil},
			td.wildcardCachedSelector: {nil},
		}),
	}})

	td.policyMapEquals(t, expected, nil, &rule1)

	rule2 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}

	expected = NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		wildcard: td.wildcardCachedSelector,
		PerSelectorPolicies: L7DataMap{
			td.cachedSelectorC: nil,
			td.wildcardCachedSelector: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Path: "/", Method: "GET"}},
				},
			},
		},
		Ingress: true,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.cachedSelectorC:        {nil},
			td.wildcardCachedSelector: {nil},
		}),
	}})
	td.policyMapEquals(t, expected, nil, &rule2)
}

func TestMatches(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))
	repo := td.repo
	repo.MustAddPolicyEntries(types.PolicyEntries{
		&types.PolicyEntry{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject:     labelSelectorA,
			L3:          types.Selectors{labelSelectorC},
		},
		&types.PolicyEntry{
			Ingress:     true,
			DefaultDeny: true,
			Verdict:     types.Allow,
			Subject: types.NewLabelSelectorFromLabels(
				labels.ParseSelectLabel("id=a"),
				labels.NewLabel(labels.IDNameHost, "", labels.LabelSourceReserved),
			),
			Node: true,
			L3:   types.Selectors{labelSelectorC},
		},
	})

	epRule := repo.rules[ruleKey{idx: 0}]
	hostRule := repo.rules[ruleKey{idx: 1}]

	selectedEpLabels := labels.ParseSelectLabel("id=a")
	selectedIdentity := identity.NewIdentity(54321, labels.Labels{selectedEpLabels.Key: selectedEpLabels})
	td.addIdentity(selectedIdentity)

	notSelectedEpLabels := labels.ParseSelectLabel("id=b")
	notSelectedIdentity := identity.NewIdentity(9876, labels.Labels{notSelectedEpLabels.Key: notSelectedEpLabels})
	td.addIdentity(notSelectedIdentity)

	hostLabels := labels.Labels{selectedEpLabels.Key: selectedEpLabels}
	hostLabels.MergeLabels(labels.LabelHost)
	hostIdentity := identity.NewIdentity(identity.ReservedIdentityHost, hostLabels)
	td.addIdentity(hostIdentity)

	// notSelectedEndpoint is not selected by rule, so we it shouldn't be added
	// to EndpointsSelected.
	require.False(t, epRule.matchesSubject(notSelectedIdentity))

	// selectedEndpoint is selected by rule, so we it should be added to
	// EndpointsSelected.
	require.True(t, epRule.matchesSubject(selectedIdentity))

	// Test again to check for caching working correctly.
	require.True(t, epRule.matchesSubject(selectedIdentity))

	// Possible scenario where an endpoint is deleted, and soon after another
	// endpoint is added with the same ID, but with a different identity. Matching
	// needs to handle this case correctly.
	require.False(t, epRule.matchesSubject(notSelectedIdentity))

	// host endpoint is not selected by rule, so we it shouldn't be added to EndpointsSelected.
	require.False(t, epRule.matchesSubject(hostIdentity))

	// selectedEndpoint is not selected by rule, so we it shouldn't be added to EndpointsSelected.
	require.False(t, hostRule.matchesSubject(selectedIdentity))

	// host endpoint is selected by rule, but host labels are mutable, so don't cache them
	require.True(t, hostRule.matchesSubject(hostIdentity))

	// Assert that mutable host identities are handled
	// First, add an additional label, ensure that match succeeds
	hostLabels.MergeLabels(labels.NewLabelsFromModel([]string{"foo=bar"}))
	hostIdentity = identity.NewIdentity(identity.ReservedIdentityHost, hostLabels)
	td.addIdentity(hostIdentity)
	require.True(t, hostRule.matchesSubject(hostIdentity))

	// Then, change host to id=c, which is not selected, and ensure match is correct
	hostIdentity = identity.NewIdentity(identity.ReservedIdentityHost, labels.NewLabelsFromModel([]string{"id=c"}))
	td.addIdentity(hostIdentity)
	require.False(t, hostRule.matchesSubject(hostIdentity))
}

// Test merging of L7 rules when the same rules apply to multiple selectors.
// This was added to prevent regression of a bug where the merging of l7 rules for "foo"
// also affected the rules for "baz".
func TestMergeL7PolicyEgressWithMultipleSelectors(t *testing.T) {
	td := newTestData(t, hivetest.Logger(t))

	rule1 := api.Rule{
		EndpointSelector: endpointSelectorA,
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{endpointSelectorB},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
				}},
			},
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Method: "GET"},
						},
					},
				}},
			},
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{endpointSelectorC},
				},
				ToPorts: []api.PortRule{{
					Ports: []api.PortProtocol{
						{Port: "80", Protocol: api.ProtoTCP},
					},
					Rules: &api.L7Rules{
						HTTP: []api.PortRuleHTTP{
							{Host: "foo"},
						},
					},
				}},
			},
		},
	}

	expected := NewL4PolicyMapWithValues(map[string]*L4Filter{"80/TCP": {
		Port: 80, Protocol: api.ProtoTCP, U8Proto: 6,
		PerSelectorPolicies: L7DataMap{
			td.cachedSelectorB: nil,
			td.cachedSelectorC: &PerSelectorPolicy{
				Verdict:          types.Allow,
				L7Parser:         ParserTypeHTTP,
				ListenerPriority: ListenerPriorityHTTP,
				L7Rules: api.L7Rules{
					HTTP: []api.PortRuleHTTP{{Method: "GET"}, {Host: "foo"}},
				},
			},
		},
		Ingress: false,
		RuleOrigin: OriginForTest(map[CachedSelector]labels.LabelArrayList{
			td.cachedSelectorB: {nil},
			td.cachedSelectorC: {nil},
		}),
	}})

	td.policyMapEquals(t, nil, expected, &rule1)
}

func TestMergeListenerReference(t *testing.T) {
	// No listener remains a no listener
	ps := &PerSelectorPolicy{Verdict: types.Allow}
	err := ps.mergeRedirect(ps)
	require.NoError(t, err)
	require.Empty(t, ps.Listener)
	require.Equal(t, ListenerPriority(0), ps.ListenerPriority)

	// Listener reference remains when the other has none
	ps0 := &PerSelectorPolicy{Verdict: types.Allow, Listener: "listener0"}
	err = ps0.mergeRedirect(ps)
	require.NoError(t, err)
	require.Equal(t, "listener0", ps0.Listener)
	require.Equal(t, ListenerPriority(0), ps0.ListenerPriority)

	// Listener reference is propagated when there is none to begin with
	err = ps.mergeRedirect(ps0)
	require.NoError(t, err)
	require.Equal(t, "listener0", ps.Listener)
	require.Equal(t, ListenerPriority(0), ps.ListenerPriority)

	// A listener is not changed when there is no change
	err = ps0.mergeRedirect(ps0)
	require.NoError(t, err)
	require.Equal(t, "listener0", ps0.Listener)
	require.Equal(t, ListenerPriority(0), ps0.ListenerPriority)

	// Cannot merge two different listeners with the default (zero) priority
	ps0a := &PerSelectorPolicy{Verdict: types.Allow, Listener: "listener0a"}
	err = ps0.mergeRedirect(ps0a)
	require.Error(t, err)

	err = ps0a.mergeRedirect(ps0)
	require.Error(t, err)

	// Listener with a defined (non-zero) priority takes precedence over
	// a listener with an undefined (zero) priority
	ps1 := &PerSelectorPolicy{Verdict: types.Allow, Listener: "listener1", ListenerPriority: 1}
	err = ps1.mergeRedirect(ps0)
	require.NoError(t, err)
	require.Equal(t, "listener1", ps1.Listener)
	require.Equal(t, ListenerPriority(1), ps1.ListenerPriority)

	err = ps0.mergeRedirect(ps1)
	require.NoError(t, err)
	require.Equal(t, "listener1", ps0.Listener)
	require.Equal(t, ListenerPriority(1), ps0.ListenerPriority)

	// Listener with the lower priority value takes precedence
	ps2 := &PerSelectorPolicy{Verdict: types.Allow, Listener: "listener2", ListenerPriority: 2}
	err = ps1.mergeRedirect(ps2)
	require.NoError(t, err)
	require.Equal(t, "listener1", ps1.Listener)
	require.Equal(t, ListenerPriority(1), ps1.ListenerPriority)

	err = ps2.mergeRedirect(ps1)
	require.NoError(t, err)
	require.Equal(t, "listener1", ps2.Listener)
	require.Equal(t, ListenerPriority(1), ps2.ListenerPriority)

	// Cannot merge two different listeners with the same priority
	ps12 := &PerSelectorPolicy{Verdict: types.Allow, Listener: "listener1", ListenerPriority: 2}
	ps2 = &PerSelectorPolicy{Verdict: types.Allow, Listener: "listener2", ListenerPriority: 2}
	err = ps12.mergeRedirect(ps2)
	require.Error(t, err)
	err = ps2.mergeRedirect(ps12)
	require.Error(t, err)

	// Lower priority is propagated also when the listeners are the same
	ps23 := &PerSelectorPolicy{Verdict: types.Allow, Listener: "listener2", ListenerPriority: 3}
	err = ps2.mergeRedirect(ps23)
	require.NoError(t, err)
	require.Equal(t, "listener2", ps2.Listener)
	require.Equal(t, ListenerPriority(2), ps2.ListenerPriority)

	err = ps23.mergeRedirect(ps2)
	require.NoError(t, err)
	require.Equal(t, "listener2", ps23.Listener)
	require.Equal(t, ListenerPriority(2), ps23.ListenerPriority)
}

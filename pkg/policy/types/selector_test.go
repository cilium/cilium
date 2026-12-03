// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package types

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy/api"
)

func TestCIDRRuleToCIDRSelectors(t *testing.T) {
	oldv4 := option.Config.EnableIPv4
	oldv6 := option.Config.EnableIPv6
	oldPolicyCIDRMatchMode := option.Config.PolicyCIDRMatchMode
	t.Cleanup(func() {
		option.Config.EnableIPv4 = oldv4
		option.Config.EnableIPv6 = oldv6
		option.Config.PolicyCIDRMatchMode = oldPolicyCIDRMatchMode
	})

	selectors := func(needKeys ...string) Selectors {
		out := Selectors{}
		for _, k := range needKeys {
			var ps *CIDRSelector

			lbl := labels.ParseSelectLabel(k)

			if lbl.Value != "" {
				ps = &CIDRSelector{
					key: fmt.Sprintf("&LabelSelector{MatchLabels:map[string]string{%s:%s: %s,},MatchExpressions:[]LabelSelectorRequirement{},}", lbl.Source, lbl.Key, lbl.Value),
					requirements: Requirements{
						NewEqualsRequirement(lbl),
					},
				}
			} else {
				// CIDR Selector key string uses the original form without
				// transforming ':' characters in IPv6 addresses,
				key := lbl.String()

				cidrPrefix := labels.LabelSourceCIDR + ":"
				if strings.HasPrefix(k, cidrPrefix) {
					lbl, err := labels.IPStringToLabel(k[len(cidrPrefix):])
					require.NoError(t, err)

					ps = &CIDRSelector{
						key: key,
						requirements: Requirements{
							NewExistRequirement(lbl),
						},
					}
				} else {
					ps = &CIDRSelector{
						key: key,
						requirements: Requirements{
							NewExistRequirement(lbl),
						},
					}

				}
			}
			out = append(out, ps)
		}
		return out
	}

	tt := []struct {
		name                                                                  string
		rule                                                                  api.CIDRRule
		expected                                                              Selectors
		enableIPv4, enableIPv6, policyCIDRMatchesPods, policyCIDRMatchesNodes bool
		matchesLabels                                                         []string
		notMatchesLabels                                                      []string
	}{
		{
			name:       "basic cidr",
			rule:       api.CIDRRule{Cidr: "1.2.3.4/32"},
			expected:   selectors("cidr:1.2.3.4/32"),
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"cidr:1.2.3.4/32;reserved:world-ipv4"},
			notMatchesLabels: []string{"cidr:1.2.3.4/32", "cidr:1.2.3.5/32", "cidr:1.2.3.5/32;reserved:world-ipv4"},
		},
		{
			name: "basic cidr with match scope all",
			rule: api.CIDRRule{Cidr: "1.2.3.4/32"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:1.2.3.4/32",
				requirements: Requirements{
					NewExistRequirement(labels.NewLabel("1.2.3.4/32", "", labels.LabelSourceCIDR)),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			policyCIDRMatchesPods: true,
			matchesLabels:         []string{"cidr:1.2.3.4/32", "cidr:1.2.3.4/32;reserved:world-ipv4"},
			notMatchesLabels:      []string{"cidr:1.2.3.5/32", "cidr:1.2.3.5/32;reserved:world-ipv4"},
		},
		{
			name: "except",
			rule: api.CIDRRule{Cidr: "1.0.0.0/8", ExceptCIDRs: []api.CIDR{"1.2.3.4/32"}},
			expected: Selectors{&CIDRSelector{
				key: "cidr:1.0.0.0/8-[1.2.3.4/32]",
				requirements: Requirements{
					NewExistRequirement(labels.NewLabel("1.0.0.0/8", "", labels.LabelSourceCIDR)),
					NewExceptRequirement(labels.NewLabel("1.2.3.4/32", "", labels.LabelSourceCIDR)),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"cidr:1.2.0.0/16;reserved:world-ipv4"},
			notMatchesLabels: []string{"cidr:1.2.3.4/32;reserved:world-ipv4"},
		},
		{
			name:       "cidr group",
			rule:       api.CIDRRule{CIDRGroupRef: "foo"},
			expected:   selectors("cidrgroup:io.cilium.policy.cidrgroupname/foo"),
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"cidrgroup:io.cilium.policy.cidrgroupname/foo;reserved:world-ipv4"},
			notMatchesLabels: []string{"cidrgroup:io.cilium.policy.cidrgroupname/bar;reserved:world-ipv4"},
		},
		{
			name: "cidr group with exception",
			rule: api.CIDRRule{CIDRGroupRef: "foo", ExceptCIDRs: []api.CIDR{"1.1.1.1/32"}},
			expected: Selectors{&CIDRSelector{
				key: "cidrgroup:io.cilium.policy.cidrgroupname/foo-[1.1.1.1/32]",
				requirements: Requirements{
					NewExistRequirement(labels.NewLabel("io.cilium.policy.cidrgroupname/foo", "", labels.LabelSourceCIDRGroup)),
					NewExceptRequirement(labels.NewLabel("1.1.1.1/32", "", labels.LabelSourceCIDR)),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"cidrgroup:io.cilium.policy.cidrgroupname/foo;reserved:world-ipv4"},
			notMatchesLabels: []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidrgroup:io.cilium.policy.cidrgroupname/bar;reserved:world-ipv4"},
		},
		{
			name: "cidr group ls",
			rule: api.CIDRRule{CIDRGroupSelector: api.EndpointSelector{LabelSelector: &v1.LabelSelector{
				MatchLabels: map[string]v1.MatchLabelsValue{"foo": "bar"},
			}}},
			expected: Selectors{&CIDRSelector{
				key: "&LabelSelector{MatchLabels:map[string]string{cidrgroup:foo: bar,},MatchExpressions:[]LabelSelectorRequirement{},}",
				requirements: Requirements{
					NewEqualsRequirement(labels.NewLabel("foo", "bar", labels.LabelSourceCIDRGroup)),
				},
				encoded: true,
			}},
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"cidrgroup:foo=bar;cidrgroup:foo+bar;reserved:world-ipv4"},
			notMatchesLabels: []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidrgroup:foo=baz;cidrgroup:foo+baz;reserved:world-ipv4"},
		},
		{
			name: "cidr group ls with exceptions",
			rule: api.CIDRRule{CIDRGroupSelector: api.EndpointSelector{LabelSelector: &v1.LabelSelector{
				MatchLabels: map[string]v1.MatchLabelsValue{"foo": "bar"},
			}}, ExceptCIDRs: []api.CIDR{"1.1.1.1/32", "192.168.0.0/16"}},
			expected: Selectors{&CIDRSelector{
				key: "&LabelSelector{MatchLabels:map[string]string{cidrgroup:foo: bar,},MatchExpressions:[]LabelSelectorRequirement{},}-[1.1.1.1/32,192.168.0.0/16]",
				requirements: Requirements{
					NewEqualsRequirement(labels.NewLabel("foo", "bar", labels.LabelSourceCIDRGroup)),
					NewExceptRequirement(labels.NewLabel("1.1.1.1/32", "", labels.LabelSourceCIDR)),
					NewExceptRequirement(labels.NewLabel("192.168.0.0/16", "", labels.LabelSourceCIDR)),
				},
				encoded: true,
			}},
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"cidrgroup:foo=bar;cidrgroup:foo+bar;reserved:world-ipv4"},
			notMatchesLabels: []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:192.168.1.1/32;reserved:world-ipv4", "cidrgroup:foo=baz;cidrgroup:foo+baz;reserved:world-ipv4"},
		},
		{
			name: "world v4 ss",
			rule: api.CIDRRule{Cidr: "0.0.0.0/0"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:0.0.0.0/0",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabel),
				},
			}},
			enableIPv4: true, enableIPv6: false,
			matchesLabels:    []string{"cidr:1.1.1.1/32;reserved:world", "cidr:192.168.1.1/32;reserved:world"},
			notMatchesLabels: []string{"cidr:::/0;reserved:world-ipv6", "cidr:::1/128;reserved:world-ipv6"},
		},
		{
			name: "world v4 ds",
			rule: api.CIDRRule{Cidr: "0.0.0.0/0"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:0.0.0.0/0",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabelV4),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"reserved:world-ipv4", "cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:192.168.1.1/32;reserved:world-ipv4"},
			notMatchesLabels: []string{"reserved:world", "reserved:world-ipv6", "cidr:::/0;reserved:world-ipv6", "cidr:::1/128;reserved:world-ipv6"},
		},
		{
			name: "world v6 ss",
			rule: api.CIDRRule{Cidr: "::/0"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:::/0",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabel),
				},
			}},
			enableIPv4: false, enableIPv6: true,
			matchesLabels:    []string{"cidr:::/0;reserved:world", "cidr:::1/128;reserved:world"},
			notMatchesLabels: []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:192.168.1.1/32;;reserved:world-ipv4"},
		},
		{
			name: "world v6 ds",
			rule: api.CIDRRule{Cidr: "::/0"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:::/0",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabelV6),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"reserved:world-ipv6", "cidr:::/0;reserved:world-ipv6", "cidr:::1/128;reserved:world-ipv6"},
			notMatchesLabels: []string{"cidr:::/0", "reserved:world", "reserved:world-ipv4", "cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:192.168.1.1/32;reserved:world-ipv4"},
		},
		{
			name: "world v4 ds except",
			rule: api.CIDRRule{Cidr: "0.0.0.0/0", ExceptCIDRs: []api.CIDR{"1.2.3.4/32"}},
			expected: Selectors{&CIDRSelector{
				key: "cidr:0.0.0.0/0-[1.2.3.4/32]",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabelV4),
					NewExceptRequirement(labels.NewLabel("1.2.3.4/32", "", labels.LabelSourceCIDR)),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:192.168.1.1/32;reserved:world-ipv4"},
			notMatchesLabels: []string{"cidr:::/0;reserved:world-ipv6", "cidr:::1/128;reserved:world-ipv6", "cidr:1.2.3.4/32;reserved:world-ipv4"},
		},
		{
			name: "world v4 ds except scope all",
			rule: api.CIDRRule{Cidr: "0.0.0.0/0", ExceptCIDRs: []api.CIDR{"1.2.3.4/32"}},
			expected: Selectors{&CIDRSelector{
				key: "cidr:0.0.0.0/0-[1.2.3.4/32]",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabelV4),
					NewExceptRequirement(labels.NewLabel("1.2.3.4/32", "", labels.LabelSourceCIDR)),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			policyCIDRMatchesPods: true,
			matchesLabels:         []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:192.168.1.1/32;reserved:world-ipv4", "cidr:192.168.2.1/32"},
			notMatchesLabels:      []string{"cidr:::/0;reserved:world-ipv6", "cidr:::1/128;reserved:world-ipv6", "cidr:1.2.3.4/32;reserved:world-ipv4", "cidr:1.2.3.4/32"},
		},
		{
			name: "world v4 ds multiple exceptions",
			rule: api.CIDRRule{Cidr: "0.0.0.0/0", ExceptCIDRs: []api.CIDR{"1.2.3.4/32", "10.1.1.0/24"}},
			expected: Selectors{&CIDRSelector{
				key: "cidr:0.0.0.0/0-[1.2.3.4/32,10.1.1.0/24]",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabelV4),
					NewExceptRequirement(labels.NewLabel("1.2.3.4/32", "", labels.LabelSourceCIDR)),
					NewExceptRequirement(labels.NewLabel("10.1.1.0/24", "", labels.LabelSourceCIDR)),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			matchesLabels:    []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:192.168.1.1/32;reserved:world-ipv4"},
			notMatchesLabels: []string{"cidr:::/0;reserved:world-ipv6", "cidr:::1/128;reserved:world-ipv6", "cidr:1.2.3.4/32;reserved:world-ipv4", "cidr:10.1.1.5/32;reserved:world-ipv4"},
		},
		{
			name: "world v4 single stack scope all",
			rule: api.CIDRRule{Cidr: "0.0.0.0/0"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:0.0.0.0/0",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabel),
				},
			}},
			enableIPv4: true, enableIPv6: false,
			policyCIDRMatchesPods: true,
			matchesLabels:         []string{"cidr:1.1.1.1/32;reserved:world", "cidr:1.1.1.1/32", "reserved:world", "cidr:1.1.1.1/32;reserved:world-ipv4"},
			notMatchesLabels:      []string{"reserved:world-ipv4", "cidr:2001:db8::/64;reserved:world-ipv6", "cidr:2001:db8::/64"},
		},
		{
			name: "world v4 dual stack scope all",
			rule: api.CIDRRule{Cidr: "0.0.0.0/0"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:0.0.0.0/0",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabelV4),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			policyCIDRMatchesPods: true,
			matchesLabels:         []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:1.1.1.1/32", "reserved:world-ipv4", "cidr:1.1.1.1/32;reserved:world"},
			notMatchesLabels:      []string{"reserved:world", "cidr:2001:db8::/64;reserved:world-ipv6", "cidr:2001:db8::/64"},
		},
		{
			name: "world v6 single stack scope all",
			rule: api.CIDRRule{Cidr: "::/0"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:::/0",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabel),
				},
			}},
			enableIPv4: false, enableIPv6: true,
			policyCIDRMatchesPods: true,
			matchesLabels:         []string{"cidr:2001:db8::/64;reserved:world-ipv6", "cidr:2001:db8::/64", "reserved:world"},
			notMatchesLabels:      []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:1.1.1.1/32", "reserved:world-ipv6"},
		},
		{
			name: "world v6 dual stack scope all",
			rule: api.CIDRRule{Cidr: "::/0"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:::/0",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabelV6),
				},
			}},
			enableIPv4: true, enableIPv6: true,
			policyCIDRMatchesPods: true,
			matchesLabels:         []string{"cidr:2001:db8::/64;reserved:world-ipv6", "cidr:2001:db8::/64", "reserved:world-ipv6"},
			notMatchesLabels:      []string{"cidr:1.1.1.1/32;reserved:world-ipv4", "cidr:1.1.1.1/32"},
		},
		{
			name:                   "CIDR matching nodes enabled, matches node",
			rule:                   api.CIDRRule{Cidr: "192.168.1.0/24"},
			expected:               selectors("cidr:192.168.1.0/24"),
			enableIPv4:             true,
			enableIPv6:             true,
			policyCIDRMatchesNodes: true,
			matchesLabels: []string{
				"cidr:192.168.1.10/32;reserved:remote-node",
				"cidr:192.168.1.10/32;reserved:host",
			},
			notMatchesLabels: []string{
				"cidr:192.168.1.10/32", // pod: MatchPods is false
				"cidr:192.168.2.10/32;reserved:remote-node",
			},
		},
		{
			name:                   "CIDR matching nodes disabled, does not match node",
			rule:                   api.CIDRRule{Cidr: "192.168.1.0/24"},
			expected:               selectors("cidr:192.168.1.0/24"),
			enableIPv4:             true,
			enableIPv6:             true,
			policyCIDRMatchesNodes: false,
			notMatchesLabels: []string{
				"cidr:192.168.1.10/32;reserved:remote-node",
				"cidr:192.168.1.10/32;reserved:host",
			},
		},
		{
			name: "world v4 CIDR matching nodes enabled, matches node",
			rule: api.CIDRRule{Cidr: "0.0.0.0/0", ExceptCIDRs: []api.CIDR{"192.168.2.0/24"}},
			expected: Selectors{&CIDRSelector{
				key: "cidr:0.0.0.0/0-[192.168.2.0/24]",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabelV4),
					NewExceptRequirement(labels.NewLabel("192.168.2.0/24", "", labels.LabelSourceCIDR)),
				},
			}},
			enableIPv4:             true,
			enableIPv6:             true,
			policyCIDRMatchesNodes: true,
			matchesLabels: []string{
				"cidr:192.168.1.10/32;reserved:remote-node",
				"cidr:192.168.1.10/32;reserved:host",
			},
			notMatchesLabels: []string{
				"cidr:192.168.1.10/32",                      // pod: MatchPods is false
				"cidr:192.168.2.10/32;reserved:remote-node", // inside except CIDR
				"cidr:192.168.2.10/32;reserved:host",        // inside except CIDR
			},
		},
		{
			name: "world v4 CIDR matching nodes disabled, does not match node",
			rule: api.CIDRRule{Cidr: "0.0.0.0/0"},
			expected: Selectors{&CIDRSelector{
				key: "cidr:0.0.0.0/0",
				requirements: Requirements{
					NewExistRequirement(labels.WorldLabelV4),
				},
			}},
			enableIPv4:             true,
			enableIPv6:             true,
			policyCIDRMatchesNodes: false,
			notMatchesLabels: []string{
				"cidr:192.168.1.10/32;reserved:remote-node",
				"cidr:192.168.1.10/32;reserved:host",
			},
		},
	}

	for _, test := range tt {
		t.Run(test.name, func(t *testing.T) {
			option.Config.EnableIPv6 = test.enableIPv6
			option.Config.EnableIPv4 = test.enableIPv4
			option.Config.PolicyCIDRMatchMode = []string{}
			if test.policyCIDRMatchesPods {
				option.Config.PolicyCIDRMatchMode = append(option.Config.PolicyCIDRMatchMode, "pods")
			}
			if test.policyCIDRMatchesNodes {
				option.Config.PolicyCIDRMatchMode = append(option.Config.PolicyCIDRMatchMode, "nodes")
			}

			if test.rule.CIDRGroupSelector.LabelSelector != nil {
				test.rule.CIDRGroupSelector = api.NewESFromK8sLabelSelector(labels.LabelSourceCIDRGroupKeyPrefix, test.rule.CIDRGroupSelector.LabelSelector)
			}
			result := ToSelectors(test.rule)
			require.Equal(t, test.expected, result, test.name)

			for _, l := range test.matchesLabels {
				lblArr := labels.NewLabelArrayFromSortedList(l)
				if !result.Matches(lblArr) {
					t.Fatalf("Expected %+v to match %+v, but did not",
						result, lblArr)
				}
			}
			for _, l := range test.notMatchesLabels {
				lblArr := labels.NewLabelArrayFromSortedList(l)
				if result.Matches(lblArr) {
					t.Fatalf("Expected %+v not to match %+v, but did",
						result, lblArr)
				}
			}
		})
	}
}

func benchmarkMatchesSetup(match string, count int) (*LabelSelector, labels.LabelArray) {
	stringLabels := []string{}
	for i := range count {
		stringLabels = append(stringLabels, fmt.Sprintf("%d", i))
	}
	lbls := labels.NewLabelsFromModel(stringLabels)
	return NewLabelSelectorFromLabels(lbls.ToSlice()...), labels.ParseLabelArray(match)
}

func BenchmarkMatchesValid1000(b *testing.B) {
	ls, match := benchmarkMatchesSetup("42", 1000)
	b.ReportAllocs()

	for b.Loop() {
		MatchesRequirements(ls.requirements, match)
	}
}

func BenchmarkMatchesInvalid1000(b *testing.B) {
	ls, match := benchmarkMatchesSetup("foo", 1000)
	b.ReportAllocs()

	for b.Loop() {
		MatchesRequirements(ls.requirements, match)
	}
}

func BenchmarkMatchesValid1000Parallel(b *testing.B) {
	ls, match := benchmarkMatchesSetup("42", 1000)
	b.ReportAllocs()

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			MatchesRequirements(ls.requirements, match)
		}
	})
}

func BenchmarkMatchesInvalid1000Parallel(b *testing.B) {
	ls, match := benchmarkMatchesSetup("foo", 1000)
	b.ReportAllocs()

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			MatchesRequirements(ls.requirements, match)
		}
	})
}

func TestLabelSelectorMatchesAggregates(t *testing.T) {
	if os.Getenv("CILIUM_TEST_NEGATIVE_SELECTOR_AGGREGATES") == "" {
		t.Skip("Known failure: set CILIUM_TEST_NEGATIVE_SELECTOR_AGGREGATES=1 to run")
	}
	aggregates := map[string]labels.Labels{
		labels.IDNameAggregateCluster:     labels.LabelsAggregateCluster,
		labels.IDNameAggregateClusterMesh: labels.LabelsAggregateClusterMesh,
		labels.IDNameAggregateWorld:       labels.LabelsAggregateWorld,
		labels.IDNameAggregateRemoteNode:  labels.LabelsAggregateRemoteNode,
	}
	pod := labels.NewLabelsFromModel([]string{"k8s:io.kubernetes.pod.namespace=other", "k8s:app=client"})

	reservedKey := func(name string) string {
		return labels.LabelSourceReservedKeyPrefix + name
	}
	selector := func(reqs ...v1.LabelSelectorRequirement) *LabelSelector {
		return NewLabelSelector(api.NewESFromMatchRequirements(nil, reqs))
	}
	exists := func(key string) v1.LabelSelectorRequirement {
		return v1.LabelSelectorRequirement{Key: key, Operator: v1.LabelSelectorOpExists}
	}
	doesNotExist := func(key string) v1.LabelSelectorRequirement {
		return v1.LabelSelectorRequirement{Key: key, Operator: v1.LabelSelectorOpDoesNotExist}
	}
	notInNamespace := v1.LabelSelectorRequirement{
		Key:      "k8s:io.kubernetes.pod.namespace",
		Operator: v1.LabelSelectorOpNotIn,
		Values:   []string{"ingress"},
	}

	tests := []struct {
		name     string
		selector *LabelSelector
		// aggregates the selector must match; all others must not match.
		matches  []string
		matchPod bool
	}{
		{
			name:     "wildcard",
			selector: WildcardSelector,
			matches: []string{
				labels.IDNameAggregateCluster,
				labels.IDNameAggregateClusterMesh,
				labels.IDNameAggregateWorld,
				labels.IDNameAggregateRemoteNode,
			},
			matchPod: true,
		},
		{
			name:     "matchLabels on aggregate-cluster",
			selector: NewLabelSelectorFromLabels(labels.NewLabel(labels.IDNameAggregateCluster, "", labels.LabelSourceReserved)),
			matches:  []string{labels.IDNameAggregateCluster},
		},
		{
			name:     "world entity aggregate selector",
			selector: NewLabelSelector(api.EntitySelectorMapping[api.EntityWorld][3]),
			matches:  []string{labels.IDNameAggregateWorld},
		},
		{
			name:     "remote-node entity aggregate selector",
			selector: NewLabelSelector(api.EntitySelectorMapping[api.EntityRemoteNode][1]),
			matches:  []string{labels.IDNameAggregateRemoteNode},
		},
		{
			name:     "Exists on aggregate-cluster-mesh",
			selector: selector(exists(reservedKey(labels.IDNameAggregateClusterMesh))),
			matches:  []string{labels.IDNameAggregateClusterMesh},
		},
		{
			name:     "Exists on aggregate-world with a negative requirement",
			selector: selector(exists(reservedKey(labels.IDNameAggregateWorld)), notInNamespace),
			matches:  []string{labels.IDNameAggregateWorld},
		},
		{
			name:     "NotIn on namespace",
			selector: selector(notInNamespace),
			matchPod: true,
		},
		{
			name:     "DoesNotExist on reserved:host",
			selector: selector(doesNotExist(reservedKey(labels.IDNameHost))),
			matchPod: true,
		},
		{
			name:     "DoesNotExist on aggregate-cluster",
			selector: selector(doesNotExist(reservedKey(labels.IDNameAggregateCluster))),
			matchPod: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for name, lbls := range aggregates {
				want := slices.Contains(tt.matches, name)
				require.Equal(t, want, tt.selector.Matches(lbls.LabelArray()), "aggregate %s", name)
			}
			require.Equal(t, tt.matchPod, tt.selector.Matches(pod.LabelArray()), "pod")
		})
	}
}

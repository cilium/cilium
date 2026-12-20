// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/cilium/cilium/api/v1/models"
	k8sconst "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
)

func TestSelectorLines(t *testing.T) {
	m := &models.SelectorIdentityMapping{Selector: "legacy"}
	require.Equal(t, []string{"legacy"}, selectorLines(m))
	m.LabelSelector = &slim_metav1.LabelSelector{}
	require.Equal(t, []string{"- {}"}, selectorLines(m))
	m.LabelSelector = &slim_metav1.LabelSelector{
		MatchLabels: map[string]string{"any:org": "empire", "reserved:host": ""},
		MatchExpressions: []slim_metav1.LabelSelectorRequirement{
			{Key: "any:env", Operator: slim_metav1.LabelSelectorOpNotIn, Values: []string{"dev", "test"}},
			{Key: "any:team", Operator: slim_metav1.LabelSelectorOpExists},
		},
	}
	require.Equal(t, []string{
		"- matchLabels:",
		"    any:org = empire",
		`    reserved:host = ""`,
		"  matchExpressions:",
		"    any:env NotIn [dev, test]",
		"    any:team Exists",
	}, selectorLines(m))

	m.LabelSelector.MatchLabels = nil
	m.LabelSelector.MatchExpressions[0].Values = []string{""}
	require.Equal(t, []string{
		"- matchExpressions:",
		`    any:env NotIn [""]`,
		"    any:team Exists",
	}, selectorLines(m))
}

func TestWriteSelectorRows(t *testing.T) {
	var out strings.Builder
	m := &models.SelectorIdentityMapping{Users: 2, LabelSelector: &slim_metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}
	writeSelectorRows(&out, m, []string{"ns/policy"})
	require.Equal(t, "- matchLabels:\tns/policy\t2\t\n    app = web\t\t\t\n", out.String())
	out.Reset()
	m.Identities = []int64{1, 2, 3}
	writeSelectorRows(&out, m, []string{"labels"})
	require.Equal(t, "- matchLabels:\tlabels\t2\t1\n    app = web\t\t\t2\n\t\t\t3\n", out.String())
}

func TestWriteSelectorTable(t *testing.T) {
	name := &models.Label{Source: labels.LabelSourceK8s, Key: k8sconst.PolicyLabelName, Value: "allow"}
	ns := &models.Label{Source: labels.LabelSourceK8s, Key: k8sconst.PolicyLabelNamespace, Value: "default"}
	other := &models.Label{Source: labels.LabelSourceK8s, Key: k8sconst.PolicyLabelName, Value: "web"}
	mappings := models.SelectorCache{{
		Selector: "legacy", Users: 3, Identities: []int64{42},
		Labels: models.LabelArrayList{{other, ns}, {name}, {name, ns}, {name, ns}, {ns}},
	}}
	var out strings.Builder
	writeSelectorTable(&out, mappings, false)
	require.Equal(t, "SELECTOR\tPOLICIES\tSUBSCRIBERS\tIDENTITIES\n"+
		"legacy\tdefault/\t3\t42\n"+
		"\tdefault/allow\t\t\n"+
		"\tdefault/web\t\t\n", out.String())

	out.Reset()
	mappings[0].Labels = models.LabelArrayList{{other, ns}, {name, ns}}
	writeSelectorTable(&out, mappings, true)
	require.Equal(t, "SELECTOR\tPOLICY LABELS\tSUBSCRIBERS\tIDENTITIES\n"+
		"legacy\t- k8s:io.cilium.k8s.policy.name=allow\t3\t42\n"+
		"\t  k8s:io.cilium.k8s.policy.namespace=default\t\t\n"+
		"\t- k8s:io.cilium.k8s.policy.name=web\t\t\n"+
		"\t  k8s:io.cilium.k8s.policy.namespace=default\t\t\n", out.String())
}

func TestSelectorCacheOutputYAML(t *testing.T) {
	cache := selectorCacheOutput{
		{Selector: "key", Identities: []int64{10551}, LabelSelector: &slim_metav1.LabelSelector{
			MatchLabels: map[string]string{"any:org": "empire"},
			MatchExpressions: []slim_metav1.LabelSelectorRequirement{
				{Key: "any:team", Operator: slim_metav1.LabelSelectorOpExists},
			},
		}},
		{Selector: "wildcard", Identities: []int64{}, LabelSelector: &slim_metav1.LabelSelector{}},
		{Selector: "legacy", Identities: []int64{}},
	}
	data, err := yaml.Marshal(cache)
	require.NoError(t, err)
	require.YAMLEq(t, `
- selector: key
  identities: [10551]
  labelSelector:
    matchLabels:
      "any:org": empire
    matchExpressions:
      - key: "any:team"
        operator: Exists
- selector: wildcard
  identities: []
  labelSelector: {}
- selector: legacy
  identities: []
`, string(data))
}

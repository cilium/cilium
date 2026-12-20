// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	k8sjson "k8s.io/apimachinery/pkg/util/json"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/command"
	k8sconst "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	"github.com/cilium/cilium/pkg/labels"
)

var verbosePolicySelectors bool

type selectorCacheOutput models.SelectorCache

// YAML lowercases struct field names by default, so we convert the data
// to maps via JSON to preserve the original JSON field names.
func (cache selectorCacheOutput) MarshalYAML() (any, error) {
	data, err := k8sjson.Marshal(cache)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	if err := k8sjson.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// policyCacheGetCmd represents the policy selectors commands
var policyCacheGetCmd = func(name, description string, f func() (models.SelectorCache, error)) *cobra.Command {
	return &cobra.Command{
		Use:   name,
		Short: description,
		Run: func(cmd *cobra.Command, args []string) {
			if resp, err := f(); err != nil {
				Fatalf("Cannot get policy: %s\n", err)
			} else if command.OutputOption() {
				if err := command.PrintOutput(selectorCacheOutput(resp)); err != nil {
					os.Exit(1)
				}
			} else if resp != nil {
				w := tabwriter.NewWriter(os.Stdout, 5, 0, 3, ' ', 0)
				// Sort to keep output stable
				sort.Slice(resp, func(i, j int) bool {
					return resp[i].Selector < resp[j].Selector
				})
				fmt.Fprintf(w, "SELECTOR\tLABELS\tUSERS\tIDENTITIES\n")

				for _, mapping := range resp {
					lbls := constructLabelArrayListFromAPIType(mapping.Labels)

					var labelText string
					if verbosePolicySelectors {
						if len(lbls) != 0 {
							labelText = lbls.Sort().String()
						}
					} else {
						labelText = getNameAndNamespaceFromLabels(lbls)
					}
					writeSelectorRows(w, mapping, labelText)
				}

				w.Flush()
			}
		},
	}
}

// selectorLines formats the selector in a models.SelectorIdentityMapping
// as a []string with one entry per line of the SELECTOR column. For example,
//
//	[]string{
//		"- matchLabels:",
//		"    any:org = empire",
//		"  matchExpressions:",
//		"    any:class In [tiefighter, deathstar]",
//	}
func selectorLines(mapping *models.SelectorIdentityMapping) []string {
	sel := mapping.LabelSelector
	if sel == nil {
		// Older agents and non-label selectors only provide the cache key.
		return []string{mapping.Selector}
	}
	if len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 0 {
		return []string{"- {}"}
	}

	var lines []string
	prefix := "- "
	if len(sel.MatchLabels) > 0 {
		lines = append(lines, prefix+"matchLabels:")
		for _, key := range slices.Sorted(maps.Keys(sel.MatchLabels)) {
			lines = append(lines, "    "+key+" = "+selectorValue(sel.MatchLabels[key]))
		}
		prefix = "  "
	}
	if len(sel.MatchExpressions) > 0 {
		lines = append(lines, prefix+"matchExpressions:")
		for _, expr := range sel.MatchExpressions {
			line := "    " + expr.Key + " " + string(expr.Operator)
			if len(expr.Values) > 0 {
				values := make([]string, len(expr.Values))
				for i, value := range expr.Values {
					values[i] = selectorValue(value)
				}
				line += " [" + strings.Join(values, ", ") + "]"
			}
			lines = append(lines, line)
		}
	}
	return lines
}

func selectorValue(value string) string {
	if value == "" {
		return `""`
	}
	return value
}

func writeSelectorRows(w io.Writer, mapping *models.SelectorIdentityMapping, labelText string) {
	lines := selectorLines(mapping)
	users := strconv.FormatInt(mapping.Users, 10)
	for i := range max(len(lines), len(mapping.Identities)) {
		var line, id string
		if i < len(lines) {
			line = lines[i]
		}
		if i < len(mapping.Identities) {
			id = strconv.FormatInt(mapping.Identities[i], 10)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", line, labelText, users, id)
		labelText, users = "", ""
	}
}

func getNameAndNamespaceFromLabels(list labels.LabelArrayList) string {
	var sb strings.Builder
	for _, lbls := range list {
		ns := lbls.Get(labels.LabelSourceK8sKeyPrefix + k8sconst.PolicyLabelNamespace)
		if ns != "" {
			if sb.Len() > 0 {
				sb.WriteString(",")
			}
			sb.WriteString(ns)
			sb.WriteRune('/')
			sb.WriteString(lbls.Get(labels.LabelSourceK8sKeyPrefix + k8sconst.PolicyLabelName))
		}
	}
	return sb.String()
}

func constructLabelArrayListFromAPIType(in models.LabelArrayList) labels.LabelArrayList {
	list := make(labels.LabelArrayList, 0, len(in))
	for _, la := range in {
		lbls := make(labels.LabelArray, 0, len(la))
		for _, l := range la {
			lbls = append(lbls, labels.Label{
				Key:    l.Key,
				Value:  l.Value,
				Source: l.Source,
			})
		}
		list = append(list, lbls)
	}
	return list
}

func init() {
	for _, c := range []struct {
		name        string
		description string
		f           func() (models.SelectorCache, error)
	}{
		{
			name:        "selectors",
			description: "Display cached information about selectors",
			f:           func() (models.SelectorCache, error) { return client.PolicyCacheGet() },
		},
		{
			name:        "subject-selectors",
			description: "Display cached information about subject selectors",
			f:           func() (models.SelectorCache, error) { return client.SubjectPolicySelectorsGet() },
		},
	} {
		cmd := policyCacheGetCmd(c.name, c.description, c.f)
		cmd.Flags().BoolVarP(&verbosePolicySelectors, "verbose", "v", false, "Show the full labels")
		PolicyCmd.AddCommand(cmd)
		command.AddOutputOption(cmd)
	}
}

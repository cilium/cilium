// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"fmt"
	"slices"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
	k8sLabels "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/labels"
	ciliumLabels "github.com/cilium/cilium/pkg/labels"
)

// flowLabels are the labels of a flow as the flow holds them, strings of the
// form "source:key=value". It implements k8sLabels.Labels, and parses a label
// only when a lookup reaches it: evaluating a selector then neither copies
// nor sorts the flow's labels, and doesn't parse those after the one it looks
// up.
type flowLabels []string

// Lookup returns the value of the first label whose key matches key, a
// selector key with '.' as the source delimiter, such as "k8s.app" or
// "any.app".
func (ls flowLabels) Lookup(key string) (value string, exists bool) {
	keyLabel := ciliumLabels.ParseSelectDotLabel(key)
	for _, label := range ls {
		l := ciliumLabels.ParseLabel(label)
		if l.HasKey(&keyLabel) {
			return l.Value, true
		}
	}
	return "", false
}

// Has returns whether a label's key matches key, as Lookup does.
func (ls flowLabels) Has(key string) bool {
	_, exists := ls.Lookup(key)
	return exists
}

// Get returns the value of the first label whose key matches key, as Lookup
// does.
func (ls flowLabels) Get(key string) string {
	value, _ := ls.Lookup(key)
	return value
}

func sourceLabels(ev *v1.Event) k8sLabels.Labels {
	return flowLabels(ev.GetFlow().GetSource().GetLabels())
}

func destinationLabels(ev *v1.Event) k8sLabels.Labels {
	return flowLabels(ev.GetFlow().GetDestination().GetLabels())
}

func nodeLabels(ev *v1.Event) k8sLabels.Labels {
	return flowLabels(ev.GetFlow().GetNodeLabels())
}

func parseSelector(selector string) (k8sLabels.Selector, error) {
	// ciliumLabels.LabelArray extends the k8sLabels.Selector logic with
	// support for Cilium source prefixes such as "k8s:foo" or "any:bar".
	// It does this by treating the string before the first dot as the source
	// prefix, i.e. `k8s.foo` is treated like `k8s:foo`. This translation is
	// needed because k8sLabels.Selector does not support colons in label names.
	//
	// We do not want to expose this implementation detail to the user,
	// therefore we translate any user-specified source prefixes by
	// replacing colon-based source prefixes in labels with dot-based prefixes,
	// i.e. "k8s:foo in (bar, baz)" becomes "k8s.foo in (bar, baz)".
	//
	// We also prefix any key that doesn ot specify with "any."
	// i.e. "example.com in (bar, buzz)" becomes "any.example.com in (bar, buzz)"
	translated, err := translateSelector(selector)
	if err != nil {
		return nil, err
	}
	return k8sLabels.Parse(translated)
}

// endpointLabelCount and nodeLabelCount are the numbers of labels the cost of
// the label filter assumes a flow's endpoint and node have. A lookup scans the
// flow's labels, and the request cannot bound their number. An
// endpoint has 10 to 17 labels of its security identity in a typical
// cluster, and a node about 35 on EKS, mostly set by its cloud provider and
// its autoscaler.
const (
	endpointLabelCount = 20
	nodeLabelCount     = 40
)

// labelScanCost is the cost of a lookup scanning one label of the flow:
// parsing it and comparing its key. It takes about 2.75 units.
const labelScanCost Cost = 4

// labelRequirementCost is the cost of a selector's requirement besides
// scanning the flow's labels: its lookup parses its key on each evaluation.
// It takes about 6.4 units.
const labelRequirementCost Cost = 10

// labelSelectorsCost returns the cost of evaluating selectors against a flow
// with flowLabels labels. Each requirement looks its key up among the flow's
// labels, one label at a time, and compares the label's value with each of
// its values. Charge a full scan for each requirement, as a key the flow
// lacks is only found missing after the last label.
func labelSelectorsCost(selectors []k8sLabels.Selector, flowLabels int) Cost {
	var cost Cost
	for _, selector := range selectors {
		requirements, _ := selector.Requirements()
		for _, requirement := range requirements {
			// Parsing the requirement's key.
			cost += labelRequirementCost
			// Scanning every label of the flow for that key.
			cost += labelScanCost * Cost(flowLabels)
			// Comparing the label's value with each of the requirement's
			// values.
			cost += CheapCost(len(requirement.ValuesUnsorted()))
		}
	}
	return cost
}

// parseSelectors parses each of labelSelectors.
func parseSelectors(labelSelectors []string) ([]k8sLabels.Selector, error) {
	selectors := make([]k8sLabels.Selector, 0, len(labelSelectors))
	for _, selector := range labelSelectors {
		s, err := parseSelector(selector)
		if err != nil {
			return nil, err
		}
		selectors = append(selectors, s)
	}
	return selectors, nil
}

// filterByLabelSelectors returns a FilterFunc. The FilterFunc returns true if and only if any of the
// specified selectors select the event. The caller specifies how to extract labels from the event.
func filterByLabelSelectors(selectors []k8sLabels.Selector, getLabels func(*v1.Event) k8sLabels.Labels) FilterFunc {
	return func(ev *v1.Event) bool {
		labels := getLabels(ev)
		return slices.ContainsFunc(selectors, func(selector k8sLabels.Selector) bool {
			return selector.Matches(labels)
		})
	}
}

// LabelsFilter implements filtering based on labels
type LabelsFilter struct{}

// OnBuildFilter builds a labels filter
func (l *LabelsFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	// labelFields are the FlowFilter fields of label selectors, each with
	// the labels of the flow it selects.
	labelFields := []struct {
		// name is the name of the field in error messages.
		name      string
		selectors []string
		getLabels func(*v1.Event) k8sLabels.Labels
		// flowLabels is the number of labels the cost assumes the flow has.
		flowLabels int
	}{
		{name: "source label",
			selectors:  ff.GetSourceLabel(),
			getLabels:  sourceLabels,
			flowLabels: endpointLabelCount,
		},
		{name: "destination label",
			selectors:  ff.GetDestinationLabel(),
			getLabels:  destinationLabels,
			flowLabels: endpointLabelCount,
		},
		{name: "node label",
			selectors:  ff.GetNodeLabels(),
			getLabels:  nodeLabels,
			flowLabels: nodeLabelCount,
		},
	}

	var fs []FilterFunc
	for _, field := range labelFields {
		if field.selectors == nil {
			continue
		}
		selectors, err := parseSelectors(field.selectors)
		if err != nil {
			return nil, fmt.Errorf("invalid %s filter: %w", field.name, err)
		}
		if err := b.Charge(labelSelectorsCost(selectors, field.flowLabels)); err != nil {
			return nil, err
		}
		fs = append(fs, filterByLabelSelectors(selectors, field.getLabels))
	}

	return fs, nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	ciliumDefaults "github.com/cilium/cilium/pkg/defaults"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

// nodeNameLength is the length of a node name with its cluster name,
// cluster/node, the cost of the node name filter assumes. A pattern's cost
// grows with the name it matches, and the request cannot bound it: a node
// name is a DNS name, of up to 253 characters, and a typical one has 30 to 60
// with its cluster name, so assume about twice that.
const nodeNameLength = 128

// filterByNodeNames returns a function that filters flow events based on the
// node name. The filter function returns true if and only if the node name,
// with a cluster name, matches one of patterns.
func filterByNodeNames(patterns nodeNamePatterns) FilterFunc {
	return func(ev *v1.Event) bool {
		nodeName := ev.GetFlow().GetNodeName()
		if nodeName == "" {
			return false
		}
		// ensure that the node name always includes a cluster name
		if !strings.Contains(nodeName, "/") {
			nodeName = ciliumDefaults.ClusterName + "/" + nodeName
		}
		return patterns.matches(nodeName)
	}
}

// A NodeNameFilter filters on node name.
type NodeNameFilter struct{}

// OnBuildFilter builds a node name filter.
func (n *NodeNameFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc

	if patterns := ff.GetNodeName(); patterns != nil {
		compiled, err := parseNodeNamePatterns(patterns)
		if err != nil {
			return nil, err
		}
		if err := b.Charge(compiled.cost(nodeNameLength)); err != nil {
			return nil, err
		}
		fs = append(fs, filterByNodeNames(compiled))
	}

	return fs, nil
}

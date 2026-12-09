// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"regexp"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	ciliumDefaults "github.com/cilium/cilium/pkg/defaults"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

// filterByNodeNames returns a function that filters flow events based on the
// node name. The filter function returns true if and only if the node name,
// with a cluster name, matches nodeNameRegexp.
func filterByNodeNames(nodeNameRegexp *regexp.Regexp) FilterFunc {
	return func(ev *v1.Event) bool {
		nodeName := ev.GetFlow().GetNodeName()
		if nodeName == "" {
			return false
		}
		// ensure that the node name always includes a cluster name
		if !strings.Contains(nodeName, "/") {
			nodeName = ciliumDefaults.ClusterName + "/" + nodeName
		}
		return nodeNameRegexp.MatchString(nodeName)
	}
}

// A NodeNameFilter filters on node name.
type NodeNameFilter struct{}

// OnBuildFilter builds a node name filter.
func (n *NodeNameFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter) ([]FilterFunc, error) {
	var fs []FilterFunc

	if patterns := ff.GetNodeName(); patterns != nil {
		nodeNameRegexp, err := compileNodeNamePattern(patterns)
		if err != nil {
			return nil, err
		}
		fs = append(fs, filterByNodeNames(nodeNameRegexp))
	}

	return fs, nil
}

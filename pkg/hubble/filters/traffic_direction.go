// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"slices"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

func filterByTrafficDirection(directions []flowpb.TrafficDirection) FilterFunc {
	return func(ev *v1.Event) bool {
		flow := ev.GetFlow()
		if flow == nil {
			return false
		}
		return slices.Contains(directions, flow.GetTrafficDirection())
	}
}

// TrafficDirectionFilter implements filtering based on flow traffic direction
// (e.g. ingress or egress).
type TrafficDirectionFilter struct{}

// OnBuildFilter builds a flow traffic direction filter.
func (e *TrafficDirectionFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc

	if directions := ff.GetTrafficDirection(); len(directions) > 0 {
		if err := b.Charge(CheapCost(len(directions))); err != nil {
			return nil, err
		}
		fs = append(fs, filterByTrafficDirection(directions))
	}

	return fs, nil
}

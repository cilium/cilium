// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"slices"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

func filterByIPTraceID(tids []uint64) FilterFunc {
	return func(ev *v1.Event) bool {
		trace := ev.GetFlow().GetIpTraceId().GetTraceId()
		return slices.Contains(tids, trace)
	}
}

// TraceIDFilter implements filtering based on IP trace IDs.
type IPTraceIDFilter struct{}

// OnBuildFilter builds a IP trace ID filter.
func (t *IPTraceIDFilter) OnBuildFilter(_ context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc
	if ids := ff.GetIpTraceId(); len(ids) > 0 {
		if err := b.Charge(CheapCost(len(ids))); err != nil {
			return nil, err
		}
		fs = append(fs, filterByIPTraceID(ids))
	}
	return fs, nil
}

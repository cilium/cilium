// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"log/slog"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

// FilterFunc is the function will be used to filter the given data.
// Should return true if the filter is hit, false otherwise.
type FilterFunc func(ev *v1.Event) bool

// FilterFuncs is a combination of multiple filters, typically applied together.
type FilterFuncs []FilterFunc

// MatchAll returns true if all the filters match the provided data, i.e. AND.
func (fs FilterFuncs) MatchAll(ev *v1.Event) bool {
	for _, f := range fs {
		if !f(ev) {
			return false
		}
	}
	return true
}

// MatchOne returns true if at least one of the filters match the provided data or
// if no filters are specified, i.e. OR.
func (fs FilterFuncs) MatchOne(ev *v1.Event) bool {
	if len(fs) == 0 {
		return true
	}

	for _, f := range fs {
		if f(ev) {
			return true
		}
	}
	return false
}

// MatchNone returns true if none of the filters match the provided data or
// if no filters are specified, i.e. NOR
func (fs FilterFuncs) MatchNone(ev *v1.Event) bool {
	if len(fs) == 0 {
		return true
	}

	for _, f := range fs {
		if f(ev) {
			return false
		}
	}
	return true
}

// OnBuildFilter is invoked while building a flow filter, with the budget of
// the filters being built.
type OnBuildFilter interface {
	OnBuildFilter(context.Context, *flowpb.FlowFilter, *Budget) ([]FilterFunc, error)
}

// OnBuildFilterFunc implements OnBuildFilter for a single function
type OnBuildFilterFunc func(context.Context, *flowpb.FlowFilter, *Budget) ([]FilterFunc, error)

// OnBuildFilter is invoked while building a flow filter
func (f OnBuildFilterFunc) OnBuildFilter(ctx context.Context, flow *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	return f(ctx, flow, b)
}

// buildFilter builds a filter based on a FlowFilter. It returns:
//   - the FilterFunc to be used to filter packets based on the requested
//     FlowFilter;
//   - an error in case something went wrong.
func buildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget, auxFilters []OnBuildFilter) (FilterFuncs, error) {
	var fs FilterFuncs

	for _, f := range auxFilters {
		fl, err := f.OnBuildFilter(ctx, ff, b)
		if err != nil {
			return nil, err
		}
		// A filter may ignore an error from Charge and build successfully
		// anyway, so check the budget before building the next filter.
		if err := b.Err(); err != nil {
			return nil, err
		}
		if fl != nil {
			fs = append(fs, fl...)
		}
	}

	return fs, nil
}

// buildFilterList constructs a list of filter functions representing the list
// of FlowFilter. It returns:
//   - the FilterFunc to be used to filter packets based on the requested
//     FlowFilter;
//   - an error in case something went wrong.
func buildFilterList(ctx context.Context, ff []*flowpb.FlowFilter, b *Budget, auxFilters []OnBuildFilter) (FilterFuncs, error) {
	filterList := make(FilterFuncs, 0, len(ff))

	for _, flowFilter := range ff {
		// Build filter matching on all requirements of the FlowFilter
		tf, err := buildFilter(ctx, flowFilter, b, auxFilters)
		if err != nil {
			return nil, err
		}

		// All filters representing a FlowFilter must match
		filterFunc := func(ev *v1.Event) bool {
			return tf.MatchAll(ev)
		}

		filterList = append(filterList, filterFunc)
	}

	return filterList, nil
}

// DefaultFilters is the list of default filters
func DefaultFilters(log *slog.Logger) []OnBuildFilter {
	return []OnBuildFilter{
		&UUIDFilter{},
		&EventTypeFilter{},
		&VerdictFilter{},
		&DropReasonDescFilter{},
		&ReplyFilter{},
		&EncryptedFilter{},
		&IdentityFilter{},
		&ProtocolFilter{},
		&IPFilter{},
		&PodFilter{},
		&WorkloadFilter{},
		&ServiceFilter{},
		&FQDNFilter{},
		&LabelsFilter{},
		&PortFilter{},
		&HTTPFilter{},
		&TCPFilter{},
		&NodeNameFilter{},
		&ClusterNameFilter{},
		&IPVersionFilter{},
		&TraceIDFilter{},
		&TrafficDirectionFilter{},
		&CELExpressionFilter{log: log},
		&NetworkInterfaceFilter{},
		&IPTraceIDFilter{},
	}
}

// BoundedFilters is a combination of allow and deny lists built from a flow
// request or config.
type BoundedFilters struct {
	allow FilterFuncs
	deny  FilterFuncs
}

// FromProto builds the allow and deny lists from the given FlowFilters, using
// auxFilters to turn each FlowFilter into filter functions. It returns an
// error if any FlowFilter fails to build, or ErrOverBudget if the cost of
// evaluating all of them against a flow exceeds limit, NoLimit for none.
func FromProto(ctx context.Context, allow, deny []*flowpb.FlowFilter, auxFilters []OnBuildFilter, limit Cost) (*BoundedFilters, error) {
	budget := &Budget{limit: limit}

	allowList, err := buildFilterList(ctx, allow, budget, auxFilters)
	if err != nil {
		return nil, err
	}
	denyList, err := buildFilterList(ctx, deny, budget, auxFilters)
	if err != nil {
		return nil, err
	}
	// buildFilter already stops once the budget is exceeded, check it again
	// as a safety net before returning the filters.
	if err := budget.Err(); err != nil {
		return nil, err
	}

	filters := &BoundedFilters{
		allow: allowList,
		deny:  denyList,
	}
	return filters, nil
}

// Match returns true if the flow should be included in the result, false
// otherwise.
func (f *BoundedFilters) Match(ev *v1.Event) bool {
	// A nil or zero-value BoundedFilters matches every flow.
	return f == nil || (f.allow.MatchOne(ev) && f.deny.MatchNone(ev))
}

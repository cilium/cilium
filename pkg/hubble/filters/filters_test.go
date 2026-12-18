// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

func TestBoundedFiltersMatch(t *testing.T) {
	ffyes := FilterFuncs{func(_ *v1.Event) bool {
		return true
	}}
	ffno := FilterFuncs{func(_ *v1.Event) bool {
		return false
	}}

	type args struct {
		whitelist FilterFuncs
		blacklist FilterFuncs
		ev        *v1.Event
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{args: args{whitelist: ffyes}, want: true},
		{args: args{whitelist: ffno}, want: false},
		{args: args{blacklist: ffno}, want: true},
		{args: args{blacklist: ffyes}, want: false},
		{args: args{whitelist: ffyes, blacklist: ffyes}, want: false},
		{args: args{whitelist: ffyes, blacklist: ffno}, want: true},
		{args: args{whitelist: ffno, blacklist: ffyes}, want: false},
		{args: args{whitelist: ffno, blacklist: ffno}, want: false},
		{args: args{}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &BoundedFilters{allow: tt.args.whitelist, deny: tt.args.blacklist}
			if got := f.Match(tt.args.ev); got != tt.want {
				t.Errorf("Match() = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("nil BoundedFilters matches every flow", func(t *testing.T) {
		var f *BoundedFilters
		if got := f.Match(&v1.Event{}); !got {
			t.Errorf("Match() on nil = %v, want true", got)
		}
	})
}

func TestMatch(t *testing.T) {
	fyes := func(_ *v1.Event) bool {
		return true
	}
	fno := func(_ *v1.Event) bool {
		return false
	}
	fs := FilterFuncs{fyes, fno}
	assert.False(t, fs.MatchAll(nil))
	assert.True(t, fs.MatchOne(nil))
	assert.False(t, fs.MatchNone(nil))

	// When no filter is specified, MatchAll(), MatchOne() and MatchNone() must
	// all return true
	fs = FilterFuncs{}
	assert.True(t, fs.MatchAll(nil))
	assert.True(t, fs.MatchOne(nil))
	assert.True(t, fs.MatchNone(nil))
}

type testFilterTrue struct{}

func (t *testFilterTrue) OnBuildFilter(_ context.Context, ff *flowpb.FlowFilter, _ *Budget) ([]FilterFunc, error) {
	return []FilterFunc{func(ev *v1.Event) bool { return true }}, nil
}

type testFilterFalse struct{}

func (t *testFilterFalse) OnBuildFilter(_ context.Context, ff *flowpb.FlowFilter, _ *Budget) ([]FilterFunc, error) {
	return []FilterFunc{func(ev *v1.Event) bool { return false }}, nil
}

// testFilterIgnoringBudget charges cost to the budget and ignores the error
// from Charge, like a filter that forgets to check it.
type testFilterIgnoringBudget struct {
	cost Cost
}

func (t *testFilterIgnoringBudget) OnBuildFilter(_ context.Context, _ *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	_ = b.Charge(t.cost)
	return []FilterFunc{func(ev *v1.Event) bool { return true }}, nil
}

// testFilterCounting counts how many times it is built.
type testFilterCounting struct {
	built int
}

func (t *testFilterCounting) OnBuildFilter(_ context.Context, _ *flowpb.FlowFilter, _ *Budget) ([]FilterFunc, error) {
	t.built++
	return nil, nil
}

func TestBuildFilterListStopsOverBudget(t *testing.T) {
	counting := &testFilterCounting{}

	_, err := buildFilterList(t.Context(),
		[]*flowpb.FlowFilter{{}, {}},
		&Budget{limit: 1},
		[]OnBuildFilter{&testFilterIgnoringBudget{cost: 2}, counting})

	assert.ErrorIs(t, err, ErrOverBudget, "buildFilterList() error")
	assert.Equal(t, 0, counting.built, "filters built after the budget was exceeded")
}

func TestOnBuildFilter(t *testing.T) {
	fl, err := buildFilterList(t.Context(),
		[]*flowpb.FlowFilter{{SourceIdentity: []uint32{1, 2, 3}}}, // true
		unlimitedBudget(),
		[]OnBuildFilter{&testFilterTrue{}}) // true
	assert.NoError(t, err)
	assert.True(t, fl.MatchAll(&v1.Event{Event: &flowpb.Flow{
		Source: &flowpb.Endpoint{Identity: 3},
	}}))

	fl, err = buildFilterList(t.Context(),
		[]*flowpb.FlowFilter{{SourceIdentity: []uint32{1, 2, 3}}}, // true
		unlimitedBudget(),
		[]OnBuildFilter{&testFilterFalse{}}) // false
	assert.NoError(t, err)
	assert.False(t, fl.MatchAll(&v1.Event{Event: &flowpb.Flow{
		Source: &flowpb.Endpoint{Identity: 3},
	}}))

	fl, err = buildFilterList(t.Context(),
		[]*flowpb.FlowFilter{{SourceIdentity: []uint32{1, 2, 3}}}, // true
		unlimitedBudget(),
		[]OnBuildFilter{
			&testFilterFalse{}, // false
			&testFilterTrue{}}) // true
	assert.NoError(t, err)
	assert.False(t, fl.MatchAll(&v1.Event{Event: &flowpb.Flow{
		Source: &flowpb.Endpoint{Identity: 3},
	}}))
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

var (
	matchingEvent    = &v1.Event{Event: &flowpb.Flow{L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 20222, DestinationPort: 80}}}}}
	nonMatchingEvent = &v1.Event{Event: &flowpb.Flow{L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_UDP{UDP: &flowpb.UDP{SourcePort: 30222, DestinationPort: 53}}}}}
)

func runFilterBenchmark(b *testing.B, ff *flowpb.FlowFilter, events []*v1.Event) {
	filterFuncs, err := buildFilter(b.Context(), ff, unlimitedBudget(), DefaultFilters(hivetest.Logger(b)))
	require.NoError(b, err)

	for b.Loop() {
		for _, ev := range events {
			filterFuncs.MatchAll(ev)
		}
	}
}

func duplicateEvent(ev *v1.Event, n int) []*v1.Event {
	evs := make([]*v1.Event, n)
	for i := range n {
		evs[i] = ev
	}
	return evs
}

func BenchmarkEmptyFlowFilter1(b *testing.B) {
	runFilterBenchmark(b, &flowpb.FlowFilter{}, []*v1.Event{matchingEvent})
}

func BenchmarkEmptyFlowFilter100(b *testing.B) {
	evs := duplicateEvent(matchingEvent, 100)
	runFilterBenchmark(b, &flowpb.FlowFilter{}, evs)
}

var basicL4Filter = &flowpb.FlowFilter{
	Protocol:        []string{"tcp"},
	DestinationPort: []string{"80", "443"},
}

func BenchmarkBasicL4ProtocolPortFlowFilterMatching1(b *testing.B) {
	runFilterBenchmark(b, basicL4Filter, []*v1.Event{matchingEvent})
}

func BenchmarkBasicL4ProtocolPortFlowFilterMatching100(b *testing.B) {
	evs := duplicateEvent(matchingEvent, 100)
	runFilterBenchmark(b, basicL4Filter, evs)
}

func BenchmarkBasicL4ProtocolPortFlowFilterNonMatching1(b *testing.B) {
	runFilterBenchmark(b, basicL4Filter, []*v1.Event{nonMatchingEvent})
}

func BenchmarkBasicL4ProtocolPortFlowFilterNonMatching100(b *testing.B) {
	evs := duplicateEvent(nonMatchingEvent, 100)
	runFilterBenchmark(b, basicL4Filter, evs)
}

var celL4Filter = &flowpb.FlowFilter{
	Experimental: &flowpb.FlowFilter_Experimental{
		CelExpression: []string{"has(_flow.l4.TCP) && (_flow.l4.TCP.destination_port == uint(80) || _flow.l4.TCP.destination_port == uint(443))"},
	},
}

func BenchmarkCELL4ProtocolPortFlowFilterMatching1(b *testing.B) {
	runFilterBenchmark(b, celL4Filter, []*v1.Event{matchingEvent})
}

func BenchmarkCELL4ProtocolPortFlowFilterMatching100(b *testing.B) {
	evs := duplicateEvent(matchingEvent, 100)
	runFilterBenchmark(b, celL4Filter, evs)
}

func BenchmarkCELL4ProtocolPortFlowFilterNonMatching1(b *testing.B) {
	runFilterBenchmark(b, celL4Filter, []*v1.Event{nonMatchingEvent})
}

func BenchmarkCELL4ProtocolPortFlowFilterNonMatching100(b *testing.B) {
	evs := duplicateEvent(nonMatchingEvent, 100)
	runFilterBenchmark(b, celL4Filter, evs)
}

func TestBenchmarkFiltersAreEquivalent(t *testing.T) {
	log := hivetest.Logger(t)
	basicFuncs, err := buildFilter(t.Context(), basicL4Filter, unlimitedBudget(), DefaultFilters(log))
	require.NoError(t, err)
	celFuncs, err := buildFilter(t.Context(), celL4Filter, unlimitedBudget(), DefaultFilters(log))
	require.NoError(t, err)

	gotBasic := basicFuncs.MatchAll(matchingEvent)
	gotCel := celFuncs.MatchAll(matchingEvent)
	assert.Equal(t, gotBasic, gotCel, "expected basic L4 filter and CEL L4 filter to be the same")

	gotBasic = basicFuncs.MatchAll(nonMatchingEvent)
	gotCel = celFuncs.MatchAll(nonMatchingEvent)
	assert.Equal(t, gotBasic, gotCel, "expected basic L4 filter and CEL L4 filter to be the same")
}

// httpStatusCodeEvent is the flow of BenchmarkHTTPStatusCodeFilter, with an
// HTTP response code that none of its status code filters match.
var httpStatusCodeEvent = &v1.Event{Event: &flowpb.Flow{
	Verdict: flowpb.Verdict_FORWARDED,
	L7:      &flowpb.Layer7{Record: &flowpb.Layer7_Http{Http: &flowpb.HTTP{Code: 503}}},
}}

// BenchmarkHTTPStatusCodeFilter measures the HTTP status code filter with a
// code, a prefix and ten codes against httpStatusCodeEvent, and the verdict
// filter with one entry for reference.
func BenchmarkHTTPStatusCodeFilter(b *testing.B) {
	filters := []struct {
		name   string
		filter *flowpb.FlowFilter
	}{
		{name: "verdict", filter: &flowpb.FlowFilter{Verdict: []flowpb.Verdict{flowpb.Verdict_DROPPED}}},
		{name: "code", filter: &flowpb.FlowFilter{HttpStatusCode: []string{"200"}}},
		{name: "prefix", filter: &flowpb.FlowFilter{HttpStatusCode: []string{"4+"}}},
		{name: "codes=10", filter: &flowpb.FlowFilter{HttpStatusCode: []string{"200", "201", "204", "301", "302", "304", "400", "401", "403", "404"}}},
	}
	for _, f := range filters {
		b.Run(f.name, func(b *testing.B) {
			b.ReportAllocs()
			runFilterBenchmark(b, f.filter, []*v1.Event{httpStatusCodeEvent})
		})
	}
}

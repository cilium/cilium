// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"github.com/stretchr/testify/require"

	"github.com/cilium/hive/hivetest"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

func TestCELExpressionFilter(t *testing.T) {
	type args struct {
		f  []*flowpb.FlowFilter
		ev []*v1.Event
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
		want    []bool
	}{
		{
			name: "verdict",
			args: args{
				f: []*flowpb.FlowFilter{
					{Experimental: &flowpb.FlowFilter_Experimental{CelExpression: []string{"_flow.verdict == Verdict.FORWARDED || _flow.verdict == Verdict.TRANSLATED"}}},
				},
				ev: []*v1.Event{
					{Event: &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED}},
					{Event: &flowpb.Flow{Verdict: flowpb.Verdict_DROPPED}},
					{Event: &flowpb.Flow{Verdict: flowpb.Verdict_TRANSLATED}},
				},
			},
			want: []bool{
				true,
				false,
				true,
			},
		},
		{
			name: "ip",
			args: args{
				f: []*flowpb.FlowFilter{
					{Experimental: &flowpb.FlowFilter_Experimental{CelExpression: []string{"_flow.IP.source == '1.1.1.1' || _flow.IP.destination == '8.8.8.8'"}}},
				},
				ev: []*v1.Event{
					{Event: &flowpb.Flow{IP: &flowpb.IP{Source: "1.1.1.1", Destination: "10.0.0.2"}}},
					{Event: &flowpb.Flow{IP: &flowpb.IP{Source: "10.0.0.2", Destination: "1.1.1.1"}}},
					{Event: &flowpb.Flow{IP: &flowpb.IP{Source: "10.0.0.2", Destination: "8.8.8.8"}}},
				},
			},
			want: []bool{
				true,
				false,
				true,
			},
		},
		{
			name: "l4 protocol",
			args: args{
				f: []*flowpb.FlowFilter{
					{Experimental: &flowpb.FlowFilter_Experimental{CelExpression: []string{"has(_flow.l4.TCP)"}}},
				},
				ev: []*v1.Event{
					{Event: &flowpb.Flow{L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 20222, DestinationPort: 80}}}}},
					{Event: &flowpb.Flow{L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_UDP{UDP: &flowpb.UDP{SourcePort: 30222, DestinationPort: 53}}}}},
					{Event: &flowpb.Flow{L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 20222, DestinationPort: 443}}}}},
				},
			},
			want: []bool{
				true,
				false,
				true,
			},
		},
		{
			name: "l4 protocol port",
			args: args{
				f: []*flowpb.FlowFilter{
					{Experimental: &flowpb.FlowFilter_Experimental{CelExpression: []string{"has(_flow.l4.TCP) && (_flow.l4.TCP.destination_port == uint(80) || _flow.l4.TCP.destination_port == uint(443))"}}},
				},
				ev: []*v1.Event{
					{Event: &flowpb.Flow{L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 20222, DestinationPort: 80}}}}},
					{Event: &flowpb.Flow{L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_UDP{UDP: &flowpb.UDP{SourcePort: 30222, DestinationPort: 53}}}}},
					{Event: &flowpb.Flow{L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 20222, DestinationPort: 443}}}}},
				},
			},
			want: []bool{
				true,
				false,
				true,
			},
		},
		{
			name: "invalid expression",
			args: args{
				f: []*flowpb.FlowFilter{
					{Experimental: &flowpb.FlowFilter_Experimental{CelExpression: []string{"something-invalid"}}},
				},
			},
			wantErr: true,
		},
		{
			name: "non-boolean expression",
			args: args{
				f: []*flowpb.FlowFilter{
					{Experimental: &flowpb.FlowFilter_Experimental{CelExpression: []string{"_flow"}}},
				},
			},
			wantErr: true,
		},
		{
			name: "empty expression",
			args: args{
				f: []*flowpb.FlowFilter{
					{Experimental: &flowpb.FlowFilter_Experimental{CelExpression: []string{""}}},
				},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := hivetest.Logger(t)
			fl, err := buildFilterList(t.Context(), tt.args.f, unlimitedBudget(), []OnBuildFilter{&CELExpressionFilter{log: log}})
			if (err != nil) != tt.wantErr {
				t.Errorf("error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			for i, ev := range tt.args.ev {
				if filterResult := fl.MatchOne(ev); filterResult != tt.want[i] {
					t.Errorf("filterResult %d = %v, want %v", i, filterResult, tt.want[i])
				}
			}
		})
	}
}

func TestCELExpressionSizeLimit(t *testing.T) {
	buildExpression := func(ipCount int) string {
		const ip = "'10.0.0.1',"
		return "[" + strings.TrimSuffix(strings.Repeat(ip, ipCount), ",") + "].exists(ip, ip == _flow.IP.source)"
	}

	tests := []struct {
		name      string
		ipCount   int
		wantError bool
	}{
		{
			name:      "expression within size limit",
			ipCount:   369,
			wantError: false,
		},
		{
			name:      "expression exceeds size limit",
			ipCount:   370,
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := buildExpression(tt.ipCount)
			programs, err := compileCELFilters([]string{expr}, unlimitedBudget())
			if tt.wantError {
				require.Greater(t, len(expr), celExpressionMaxSize)
				require.ErrorContains(t, err, "expression code point size exceeds limit")
				return
			}
			require.LessOrEqual(t, len(expr), celExpressionMaxSize)
			require.NoError(t, err)
			require.Len(t, programs, 1)
		})
	}
}

func setCELProgramMaxRuntimeCost(cost uint64) func() {
	orig := celProgramMaxRuntimeCost
	celProgramMaxRuntimeCost = cost
	return func() { celProgramMaxRuntimeCost = orig }
}

func TestCELExpressionRuntimeCostLimits(t *testing.T) {
	evalProgram := func(t *testing.T, prg cel.Program, flow *flowpb.Flow) (bool, error) {
		t.Helper()
		out, _, err := prg.ContextEval(t.Context(), map[string]any{flowVariableName: flow})
		if err != nil {
			return false, err
		}
		v, err := out.ConvertToNative(goBoolType)
		if err != nil {
			return false, err
		}
		b, _ := v.(bool)
		return b, nil
	}

	const (
		simpleExpr  = "['10.0.0.1','10.0.0.2','10.0.0.3'].exists(ip, ip == _flow.IP.source)"
		complexExpr = "_flow.source_names.exists(n, ['default','kube-system','production','staging','dev'].exists(ns, n.contains(ns))) && _flow.destination_names.filter(n, n.startsWith('backend')).map(n, n).size() > 0"

		evalErrMsg = "cost limit exceeded"
	)

	tests := []struct {
		name           string
		maxRuntimeCost uint64
		expr           string
		flow           *flowpb.Flow
		wantEvalErrMsg string
		wantResult     bool
	}{
		{
			name:           "simple - runtime cost limit exceeded",
			maxRuntimeCost: 16,
			expr:           simpleExpr,
			flow:           &flowpb.Flow{IP: &flowpb.IP{Source: "9.9.9.9", Destination: "10.0.0.1"}},
			wantEvalErrMsg: evalErrMsg,
		},
		{
			name:           "simple - runtime cost within limit",
			maxRuntimeCost: 64,
			expr:           simpleExpr,
			flow:           &flowpb.Flow{IP: &flowpb.IP{Source: "10.0.0.2", Destination: "10.0.0.9"}},
			wantResult:     true,
		},
		{
			name:           "complex - runtime cost limit exceeded",
			maxRuntimeCost: 32,
			expr:           complexExpr,
			flow: &flowpb.Flow{
				SourceNames:      []string{"frontend.default.svc.cluster.local", "frontend.default"},
				DestinationNames: []string{"backend.production.svc.cluster.local"},
			},
			wantEvalErrMsg: evalErrMsg,
		},
		{
			name:           "complex - runtime cost within limit",
			maxRuntimeCost: 128,
			expr:           complexExpr,
			flow: &flowpb.Flow{
				SourceNames:      []string{"frontend.default.svc.cluster.local", "frontend.default"},
				DestinationNames: []string{"backend.production.svc.cluster.local"},
			},
			wantResult: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(setCELProgramMaxRuntimeCost(tt.maxRuntimeCost))

			programs, err := compileCELFilters([]string{tt.expr}, unlimitedBudget())
			require.NoError(t, err)

			result, evalErr := evalProgram(t, programs[0], tt.flow)
			if tt.wantEvalErrMsg != "" {
				require.ErrorContains(t, evalErr, tt.wantEvalErrMsg)
				return
			}
			require.NoError(t, evalErr)
			require.Equal(t, tt.wantResult, result)
		})
	}
}

// celCostExpressions are CEL expressions of growing runtime cost, against
// costEvent: a comparison of a field, a comprehension over a list of labels,
// and comprehensions nested two and three deep, the last aborted at
// celProgramMaxRuntimeCost.
var celCostExpressions = []struct {
	name string
	expr string
}{
	{name: "comparison", expr: `_flow.verdict == Verdict.FORWARDED`},
	{name: "comprehension", expr: `_flow.source.labels.exists(l, l == "k8s:app=nothing")`},
	{name: "nested-2", expr: `_flow.source.labels.exists(a, _flow.destination.labels.exists(c, a + c == "x"))`},
	{name: "nested-3", expr: `_flow.source.labels.exists(a, _flow.destination.labels.exists(c, _flow.node_labels.exists(d, a + c + d == "x")))`},
}

// overBudgetCELLimit is the budget limit of
// TestCompileCELFiltersChargesBeforeCompiling, below the cost of
// overBudgetCELExpressions' first expression.
const overBudgetCELLimit Cost = 25000

// overBudgetCELExpressions are the expressions of
// TestCompileCELFiltersChargesBeforeCompiling: nested comprehensions, which
// exceed overBudgetCELLimit, then an expression that doesn't compile.
var overBudgetCELExpressions = []string{
	`_flow.source.labels.exists(a, _flow.destination.labels.exists(c, a + c == "x"))`,
	`_flow.source.labels.exists(`,
}

// TestCompileCELFiltersChargesBeforeCompiling checks that compileCELFilters
// charges each expression before compiling the next: expressions whose first
// exceeds the budget fail with ErrOverBudget, rather than with the error of
// compiling the second.
func TestCompileCELFiltersChargesBeforeCompiling(t *testing.T) {
	_, err := compileCELFilters(overBudgetCELExpressions, &Budget{limit: overBudgetCELLimit})
	require.ErrorIs(t, err, ErrOverBudget)
}

// TestCELCostEstimateCoversActualCost checks that celCostEstimator's estimate
// of each of celCostExpressions is at least its actual runtime cost against
// costEvent, whose lists and strings have the sizes the other filters assume.
func TestCELCostEstimateCoversActualCost(t *testing.T) {
	for _, e := range celCostExpressions {
		t.Run(e.name, func(t *testing.T) {
			ast, err := compile(celEnv, e.expr, cel.BoolType)
			require.NoError(t, err)
			estimate, err := celEnv.EstimateCost(ast, celCostEstimator{})
			require.NoError(t, err)
			program, err := celEnv.Program(ast, cel.EvalOptions(cel.OptOptimize, cel.OptTrackCost))
			require.NoError(t, err)
			_, details, err := program.Eval(map[string]any{flowVariableName: costEvent.GetFlow()})
			require.NoError(t, err)
			require.GreaterOrEqual(t, estimate.Max, *details.ActualCost(), "estimated maximum cost of %s", e.expr)
		})
	}
}

// BenchmarkCELExpressionCost measures the CEL filter on each of
// celCostExpressions against costEvent, and reports the time per unit of the
// program's actual runtime cost, at most celProgramMaxRuntimeCost. It backs
// celEvalCost, the time of the comparison, and celCostUnitCost, the time per
// unit of the others. Run it with BenchmarkFieldCost/verdict/entries=1, the
// Cost unit, when changing them.
func BenchmarkCELExpressionCost(b *testing.B) {
	for _, e := range celCostExpressions {
		ast, err := compile(celEnv, e.expr, cel.BoolType)
		require.NoError(b, err)
		tracked, err := celEnv.Program(ast, cel.EvalOptions(cel.OptOptimize, cel.OptTrackCost))
		require.NoError(b, err)
		_, details, err := tracked.Eval(map[string]any{flowVariableName: costEvent.GetFlow()})
		require.NoError(b, err)
		actualCost := min(*details.ActualCost(), celProgramMaxRuntimeCost)
		programs, err := compileCELFilters([]string{e.expr}, unlimitedBudget())
		require.NoError(b, err)
		filter := filterByCELExpression(b.Context(), slog.New(slog.DiscardHandler), programs)
		b.Run(fmt.Sprintf("%s/runtime-cost=%d", e.name, actualCost), func(b *testing.B) {
			for b.Loop() {
				filter(costEvent)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(max(actualCost, 1)), "ns/runtime-cost")
		})
	}
}

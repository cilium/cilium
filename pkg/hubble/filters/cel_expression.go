// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"

	"cel.dev/cel-go/cel"
	celcost "cel.dev/cel-go/common/cost"
	celtypes "cel.dev/cel-go/common/types"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

var (
	// unfortunately, "flow" conflicts with the protobuf package name "flow", so
	// we have to use something else.
	// TODO: what should this be?
	flowVariableName = "_flow"

	celTypes = cel.Types(&flowpb.Flow{})

	goBoolType = reflect.TypeFor[bool]()

	celEnv *cel.Env

	// Limiter to use for logging CEL filter program eval error.
	// 1 log per 10 seconds with a burst of 3.
	celFilterLoggingLimiter = logging.NewLimiter(10*time.Second, 3)

	// celProgramMaxRuntimeCost is the maximum runtime cost budget for a single
	// expression evaluation. Evaluation is aborted with an error if the
	// actual accumulated cost exceeds this value.
	celProgramMaxRuntimeCost uint64 = 100000
)

const (
	// Maximum size of the raw CEL filter expression(4096 characters).
	celExpressionMaxSize int = 4096

	// celProgramInterruptCheckFrequency controls how often (in comprehension
	// iterations) CEL checks for context cancellation. Lower values make
	// cancellation more responsive at the expense of a small throughput cost.
	celProgramInterruptCheckFrequency uint = 100
)

// CEL has a cost of its own, distinct from the Cost of the Hubble filters'
// budget: the runtime cost, which CEL counts as it evaluates a program, about
// one unit per operation, field access and comprehension iteration, more for
// operations on strings and lists, depending on their size. It is the unit of
// celProgramMaxRuntimeCost, at which CEL aborts an evaluation, and of the
// estimate CEL gives for an expression with celCostEstimator. celEvalCost and
// celCostUnitCost convert it to the Hubble filters' Cost.

// celEvalCost is the Hubble filters' Cost of evaluating a CEL program against
// a flow besides the program's runtime cost: about 140 units for an
// expression that only compares a field. BenchmarkCELExpressionCost measures
// it.
const celEvalCost Cost = 200

// celCostUnitCost is the Hubble filters' Cost of one unit of a CEL program's
// runtime cost: up to about 8 units, with the cost limit and the interrupt
// checks the programs run with. BenchmarkCELExpressionCost measures it.
const celCostUnitCost Cost = 10

// celStringLength and celListLength are the sizes celCostEstimator assumes
// for the strings, bytes, lists and maps of a flow: the longest string and the
// longest list the costs of the other filters assume, the HTTP URL and the
// node labels.
const (
	celStringLength = httpURLLength
	celListLength   = nodeLabelCount
)

// celCostEstimator implements celcost.Estimator, which celEnv.EstimateCost
// takes to estimate the maximum runtime cost of an expression, in CEL's
// runtime cost units. It estimates the size of the values of a flow: without
// it, CEL takes every string and list as unbounded.
//
// It sizes values by type rather than by field of the flow, so that a new
// field is covered, but every string gets the length of the longest one, the
// HTTP URL: an expression on labels, of about 40 characters, is estimated as
// if they had 512, and nested comprehensions over them reach
// celProgramMaxRuntimeCost. Sizing the fields whose size is known, such as
// labels and DNS names, from their path, element.Path(), and only the others
// by type, would bring such estimates closer to their runtime cost.
type celCostEstimator struct{}

var _ celcost.Estimator = celCostEstimator{}

// EstimateSize implements celcost.Estimator. It returns the size of a string
// or bytes value as at most celStringLength, and of a list or map as at most
// celListLength. For other values, it returns nil, for CEL to size them
// itself.
func (celCostEstimator) EstimateSize(element celcost.AstNode) *celcost.SizeEstimate {
	switch element.Type().Kind() {
	case celtypes.StringKind, celtypes.BytesKind:
		return &celcost.SizeEstimate{Min: 0, Max: celStringLength}
	case celtypes.ListKind, celtypes.MapKind:
		return &celcost.SizeEstimate{Min: 0, Max: celListLength}
	}
	return nil
}

// EstimateCallCost implements celcost.Estimator. It returns nil for every
// function, for CEL to estimate their cost with its standard costs, from the
// sizes of their arguments.
func (celCostEstimator) EstimateCallCost(function, overloadID string, target *celcost.AstNode, args []celcost.AstNode) *celcost.CallEstimate {
	return nil
}

func init() {
	var err error
	celEnv, err = cel.NewEnv(
		cel.Container("flow"),
		celTypes,
		cel.Variable(flowVariableName, cel.ObjectType("flow.Flow")),
		cel.ParserExpressionSizeLimit(celExpressionMaxSize),
	)
	if err != nil {
		panic(fmt.Sprintf("error creating CEL env %s", err))
	}

}

// compile will parse and check an expression `expr` against a given
// environment `env` and determine whether the resulting type of the expression
// matches the `exprType` provided as input.
// Copied from
// https://github.com/cel-expr/cel-go/blob/338b3c80e688f7f44661d163c0dbc02eb120dcb7/codelab/solution/codelab.go#LL385C1-L399C2
// with modifications
func compile(env *cel.Env, expr string, celType *cel.Type) (*cel.Ast, error) {
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	// Type-check the expression for correctness.
	checked, iss := env.Check(ast)
	// Report semantic errors, if present.
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if checked.OutputType() != celType {
		return nil, fmt.Errorf(
			"got %q, wanted %q result type",
			checked.OutputType(), celType)
	}
	return ast, nil
}

// compileCELFilters compiles exprs into CEL programs, charging b the Hubble
// filters' Cost of evaluating each against a flow before building its
// program: celEvalCost plus its estimated maximum runtime cost, at most
// celProgramMaxRuntimeCost, at which CEL aborts its evaluation, converted
// with celCostUnitCost. Building a program compiles the regular expressions
// of its constant patterns, so an expression over the budget is rejected
// before building it, and before compiling the next expression.
func compileCELFilters(exprs []string, b *Budget) ([]cel.Program, error) {
	var programs []cel.Program
	for _, expr := range exprs {
		// we want filters to be boolean expressions, so check the type of the
		// expression before proceeding
		ast, err := compile(celEnv, expr, cel.BoolType)
		if err != nil {
			return nil, fmt.Errorf("error compiling CEL expression: %w", err)
		}
		estimate, err := celEnv.EstimateCost(ast, celCostEstimator{})
		if err != nil {
			return nil, fmt.Errorf("error estimating CEL expression cost: %w", err)
		}
		// The program below is built with cel.CostLimit, so CEL aborts its
		// evaluation once its runtime cost exceeds celProgramMaxRuntimeCost:
		// no evaluation costs more, whatever the estimate.
		maxRuntimeCost := min(estimate.Max, celProgramMaxRuntimeCost)
		if err := b.Charge(celEvalCost + Cost(maxRuntimeCost)*celCostUnitCost); err != nil {
			return nil, err
		}

		prg, err := celEnv.Program(
			ast,
			cel.EvalOptions(cel.OptOptimize),
			cel.CostLimit(celProgramMaxRuntimeCost),
			cel.InterruptCheckFrequency(celProgramInterruptCheckFrequency),
		)
		if err != nil {
			return nil, fmt.Errorf("error building CEL program: %w", err)
		}
		programs = append(programs, prg)
	}

	return programs, nil
}

// filterByCELExpression returns a FilterFunc that filters a flow by the
// compiled CEL programs. The filter function returns true if and only if one
// of the programs evaluates to true for the flow.
func filterByCELExpression(ctx context.Context, log *slog.Logger, programs []cel.Program) FilterFunc {
	return func(ev *v1.Event) bool {
		for _, prg := range programs {
			out, _, err := prg.ContextEval(ctx, map[string]any{
				flowVariableName: ev.GetFlow(),
			})
			if err != nil {
				if celFilterLoggingLimiter.Allow() {
					log.Error("Error running CEL program", logfields.Error, err)
				} else {
					log.Debug("Error running CEL program", logfields.Error, err)
				}
				return false
			}

			v, err := out.ConvertToNative(goBoolType)
			if err != nil {
				// This branch is unreachable as we already verified boolean result during compilation.
				log.Error("Invalid conversion in CEL program", logfields.Error, err)
				return false
			}
			b, ok := v.(bool)
			if ok && b {
				return true
			}
		}
		return false
	}
}

// CELExpressionFilter implements filtering based on CEL (common expression
// language) expressions
type CELExpressionFilter struct {
	log *slog.Logger
}

// OnBuildFilter builds a CEL expression filter.
func (t *CELExpressionFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	if exprs := ff.GetExperimental().GetCelExpression(); exprs != nil {
		programs, err := compileCELFilters(exprs, b)
		if err != nil {
			return nil, err
		}
		return []FilterFunc{filterByCELExpression(ctx, t.log, programs)}, nil
	}
	return []FilterFunc{}, nil
}

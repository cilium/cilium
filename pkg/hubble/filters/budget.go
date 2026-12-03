// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"errors"
	"fmt"
	"math"
)

// Cost is an estimate of the work a filter does when it is evaluated
// against a flow. Larger filters, such as long regular expressions or long
// lists of values, have a higher cost.
type Cost uint

// NoLimit is a budget limit that accepts any cost, as the cost spent from a
// budget is capped at NoLimit.
const NoLimit Cost = math.MaxUint

// ErrOverBudget is returned when the cost of the filters exceeds the limit of
// their budget.
var ErrOverBudget = errors.New("flow filters exceed the cost budget")

// Budget tracks the cost of filters as they are built against a limit. Its
// zero value has a limit of zero and accepts only zero costs.
type Budget struct {
	limit Cost
	// spent is the total cost charged so far, capped at math.MaxUint. The
	// budget is exceeded when spent is over limit.
	spent Cost
}

// Charge adds cost to the budget and returns an error wrapping ErrOverBudget
// if that exceeds its limit. cost estimates the work of evaluating a filter
// against flows, not the work of building the filter itself.
//
// The cost is added whether or not it exceeds the limit, so once a budget is
// exceeded it stays exceeded, including across a Charge call whose own
// returned error gets ignored. This only guarantees that Err reports the
// failure to a caller that checks it later; it does not by itself stop a
// filter implementation from continuing its own work after a failed Charge.
//
// Call Charge before building the filter, for example before compiling a
// regular expression: once the budget is exceeded, that work is wasted,
// since the filter will never be evaluated.
func (b *Budget) Charge(cost Cost) error {
	if cost > math.MaxUint-b.spent {
		b.spent = math.MaxUint
	} else {
		b.spent += cost
	}
	return b.Err()
}

// Err returns an error wrapping ErrOverBudget if the budget is exceeded, and
// nil otherwise. Do not report spent, since it is not necessarily
// representative of the whole request budget requirement.
func (b *Budget) Err() error {
	if b.spent <= b.limit {
		return nil
	}
	return fmt.Errorf("%w: limit %d", ErrOverBudget, b.limit)
}

// cheapEntryCost is the cost of one entry of a cheap FlowFilter field. A
// Cost unit is the time a verdict filter with one entry takes, the cheapest
// FlowFilter field. A cheap entry takes at most 3 units, to leave room for
// its own function call overhead, so CheapCost charges 3 units for each
// entry, the verdict filter's included.
const cheapEntryCost Cost = 3

// CheapCost returns the cost of a cheap FlowFilter field with the given
// number of entries: a field whose filter only compares each entry with a
// value of the flow, such as a number, an enum or a short string. entries is
// bounded by the size of the request, so the product cannot overflow.
func CheapCost(entries int) Cost {
	return Cost(entries) * cheapEntryCost
}

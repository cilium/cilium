// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
)

// unlimitedBudget returns a budget that accepts any cost, for tests that
// build filters without checking their cost.
func unlimitedBudget() *Budget {
	return &Budget{limit: NoLimit}
}

func TestBudgetCharge(t *testing.T) {
	tests := []struct {
		name      string
		limit     Cost
		spent     Cost
		charge    Cost
		wantErr   error
		wantSpent Cost
	}{
		{name: "zero cost within a zero limit", limit: 0, spent: 0, charge: 0, wantErr: nil, wantSpent: 0},
		{name: "any cost over a zero limit", limit: 0, spent: 0, charge: 1, wantErr: ErrOverBudget, wantSpent: 1},
		{name: "cost under the remaining budget", limit: 10, spent: 0, charge: 5, wantErr: nil, wantSpent: 5},
		{name: "cost equal to the remaining budget", limit: 10, spent: 5, charge: 5, wantErr: nil, wantSpent: 10},
		{name: "cost one over the remaining budget", limit: 10, spent: 5, charge: 6, wantErr: ErrOverBudget, wantSpent: 11},
		{name: "cost that would overflow spent", limit: 10, spent: 5, charge: math.MaxUint, wantErr: ErrOverBudget, wantSpent: math.MaxUint},
		{name: "zero cost after the budget was exceeded", limit: 10, spent: 11, charge: 0, wantErr: ErrOverBudget, wantSpent: 11},
		{name: "maximum cost within no limit", limit: NoLimit, spent: 0, charge: math.MaxUint, wantErr: nil, wantSpent: math.MaxUint},
		{name: "any cost within a full no limit", limit: NoLimit, spent: math.MaxUint, charge: 1, wantErr: nil, wantSpent: math.MaxUint},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &Budget{limit: tt.limit, spent: tt.spent}

			err := b.Charge(tt.charge)

			assert.ErrorIs(t, err, tt.wantErr, "Charge() error")
			assert.ErrorIs(t, b.Err(), tt.wantErr, "Err() after Charge()")
			assert.Equal(t, tt.wantSpent, b.spent, "spent after Charge()")
		})
	}
}

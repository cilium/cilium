// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"testing"

	"github.com/cilium/hive"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testUses are the uses TestParseCostLimits declares, as the components of an
// agent do with ProvideUse.
var testUses = []Use{GRPC, Export, Metrics}

func TestParseCostLimits(t *testing.T) {
	tests := []struct {
		name    string
		values  map[string]string
		want    map[Use]Cost
		wantErr string
	}{
		{
			name:   "defaults",
			values: map[string]string{},
			want:   map[Use]Cost{GRPC: 25000, Export: NoLimit, Metrics: NoLimit},
		},
		{
			name:   "one use set, the others keep their default",
			values: map[string]string{"export": "5000"},
			want:   map[Use]Cost{GRPC: 25000, Export: 5000, Metrics: NoLimit},
		},
		{
			name:   "zero for no limit, over a default",
			values: map[string]string{"grpc": "0"},
			want:   map[Use]Cost{GRPC: NoLimit, Export: NoLimit, Metrics: NoLimit},
		},
		{
			name:    "unknown use",
			values:  map[string]string{"getflows": "100000"},
			wantErr: `unknown use "getflows", must be one of export, grpc, metrics`,
		},
		{
			name:    "negative limit",
			values:  map[string]string{"grpc": "-1"},
			wantErr: `invalid limit "-1" for "grpc"`,
		},
		{
			name:    "non-numeric limit",
			values:  map[string]string{"grpc": "lots"},
			wantErr: `invalid limit "lots" for "grpc"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			limits, err := parseCostLimits(tt.values, testUses)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			for _, use := range testUses {
				assert.Equal(t, tt.want[use], limits.Limit(use), "limit of %q", use)
			}
		})
	}
}

// TestCellAcceptsDeclaredUses checks that Cell accepts a key of the
// hubble-filters-cost-limits flag only when a cell declares its use, as an
// extra component, such as an enterprise one, would declare its own.
func TestCellAcceptsDeclaredUses(t *testing.T) {
	const extraUse Use = "extra"
	tests := []struct {
		name    string
		flag    string
		want    Cost
		wantErr string
	}{
		{name: "declared use", flag: "extra=7000", want: 7000},
		{name: "undeclared use", flag: "other=7000", wantErr: `unknown use "other"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var limits CostLimits
			h := hive.New(
				Cell,
				cell.Provide(ProvideUse(extraUse)),
				cell.Invoke(func(l CostLimits) { limits = l }),
			)
			flags := pflag.NewFlagSet("", pflag.ContinueOnError)
			h.RegisterFlags(flags)
			require.NoError(t, flags.Set("hubble-filters-cost-limits", tt.flag))

			err := h.Populate(hivetest.Logger(t))
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, limits.Limit(extraUse), "limit of %q", extraUse)
		})
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	flowpb "github.com/cilium/cilium/api/v1/flow"
)

func TestRegexpInstructions(t *testing.T) {
	tests := []struct {
		pattern          string
		wantInstructions int
	}{
		{pattern: `.*\.example\.com$`, wantInstructions: 17},
		{pattern: `\A(?:[-.0-9a-z]*\.example\.com)\z`, wantInstructions: 18},
		// A repetition has as many instructions as it repeats.
		{pattern: `[a-z]{10}X`, wantInstructions: 13},
		{pattern: `[a-z]{100}X`, wantInstructions: 103},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			instructions, err := regexpInstructions(tt.pattern)
			require.NoError(t, err)
			assert.Equal(t, tt.wantInstructions, instructions, "instructions of %s", tt.pattern)
		})
	}
}

// overBudgetPatterns are the patterns of TestRegexpFiltersChargeBeforeCompiling:
// one whose cost exceeds regexpFilterTestLimit, then one that doesn't compile.
var overBudgetPatterns = []string{`[a-z]{100}X`, `(`}

// regexpFilterTestLimit is the budget limit of
// TestRegexpFiltersChargeBeforeCompiling, below the cost of
// overBudgetPatterns' first pattern against any input.
const regexpFilterTestLimit Cost = 1000

// TestRegexpFiltersChargeBeforeCompiling checks that the regular expression
// filters charge each pattern before compiling the patterns: a filter whose
// first pattern exceeds the budget fails with ErrOverBudget, rather than with
// the error of compiling its second pattern.
func TestRegexpFiltersChargeBeforeCompiling(t *testing.T) {
	tests := []struct {
		field   string
		filter  *flowpb.FlowFilter
		builder OnBuildFilter
	}{
		{field: "dns_query", filter: &flowpb.FlowFilter{DnsQuery: overBudgetPatterns}, builder: &FQDNFilter{}},
		{field: "http_path", filter: &flowpb.FlowFilter{HttpPath: overBudgetPatterns}, builder: &HTTPFilter{}},
		{field: "http_url", filter: &flowpb.FlowFilter{HttpUrl: overBudgetPatterns}, builder: &HTTPFilter{}},
	}
	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			_, err := tt.builder.OnBuildFilter(t.Context(), tt.filter, &Budget{limit: regexpFilterTestLimit})
			require.ErrorIs(t, err, ErrOverBudget, "error building the %s filter", tt.field)
		})
	}
}

// BenchmarkRegexpCost measures regular expressions of several shapes against
// an input of 512 characters they don't match, and reports the time per
// instruction and character. It backs regexpInstructionCost: Go runs a
// regular expression with a backtracker up to 500 instructions and with an
// NFA above, and a chain of [a-z]* keeps all its instructions active on each
// character, the slowest shape. Run it with BenchmarkFieldCost/verdict/entries=1,
// the Cost unit, when changing regexpInstructionCost.
func BenchmarkRegexpCost(b *testing.B) {
	shapes := []struct {
		name    string
		pattern string
	}{
		{name: "fqdn-pattern", pattern: `\A(?:[-.0-9a-z]*\.example\.com)\z`},
		{name: "dot-star-literal", pattern: `.*\.example\.com$`},
		{name: "nested-optional", pattern: `(?:a?){50}a{50}X`},
		{name: "star-class-chain-backtracker", pattern: strings.Repeat(`[a-z]*`, 100) + `X`},
		{name: "star-class-chain-nfa", pattern: strings.Repeat(`[a-z]*`, 300) + `X`},
	}
	input := strings.Repeat("abcdefg.", 64)[:511] + "x"
	for _, s := range shapes {
		re := regexp.MustCompile(s.pattern)
		if re.MatchString(input) {
			b.Fatalf("%s matches the input", s.name)
		}
		instructions, err := regexpInstructions(s.pattern)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("%s/instructions=%d", s.name, instructions), func(b *testing.B) {
			for b.Loop() {
				re.MatchString(input)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(instructions*len(input)), "ns/instruction-char")
		})
	}
}

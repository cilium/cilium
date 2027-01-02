// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"regexp/syntax"
)

// regexpInstructionCost is the cost of matching one instruction of a regular
// expression's program against one character of the input. Go's regular
// expressions take time linear in their program and in their input, from
// about 0.15 to 1.27 units per instruction and character depending on the
// pattern: a single cost overcharges most patterns several times. One unit
// overcharges the common patterns about 7 times, and undercharges the
// slowest, chains of [a-z]* above 500 instructions, by about 20%, a margin
// of the same order as the flow sizes the other costs assume.
const regexpInstructionCost Cost = 1

// chargeRegexps charges b the cost of matching each of patterns against an
// input of inputLength characters. It counts the instructions of one pattern
// at a time and charges them before counting the next, so that filters over
// the budget are rejected without compiling the rest of their patterns. A
// pattern that doesn't compile costs nothing: compileRegexps rejects it.
func chargeRegexps(b *Budget, patterns []string, inputLength int) error {
	for _, pattern := range patterns {
		instructions, err := regexpInstructions(pattern)
		if err != nil {
			continue
		}
		if err := b.Charge(regexpInstructionCost * Cost(instructions) * Cost(inputLength)); err != nil {
			return err
		}
	}
	return nil
}

// regexpInstructions returns the number of instructions of pattern's program,
// compiled as regexp.Compile compiles it. A repetition such as a{100} has as
// many instructions as it repeats, so the length of the expression doesn't
// bound its cost.
func regexpInstructions(pattern string) (int, error) {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return 0, err
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return 0, err
	}
	return len(prog.Inst), nil
}

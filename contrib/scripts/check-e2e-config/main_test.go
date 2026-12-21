// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"strings"
	"testing"
)

func TestCheckRow(t *testing.T) {
	const strict = "encryption-strict-egress"
	inputs := map[string]any{strict: nil, "encryption": nil}
	stable := step{Name: "stable", With: map[string]string{strict: "${{ matrix.encryption-strict-egress }}"}}
	for _, tt := range []struct {
		name, key, value, argument, want string
	}{
		{name: "workflow setting", key: "kernel", value: "6.18"},
		{name: "stale key", key: "encryption-strict-mode", value: "true", want: "unknown E2E setting"},
		{name: "missing in second call", key: strict, value: "true", want: "newest: E2E setting"},
		{name: "wrong matrix key", key: strict, value: "true", argument: "${{ matrix.encryption }}", want: "newest: E2E setting"},
		{name: "literal reference", key: strict, value: "true", argument: "matrix.encryption-strict-egress", want: "newest: E2E setting"},
		{name: "conditional input", key: strict, value: "true", argument: "${{ env.strict && matrix['encryption-strict-egress'] }}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			newest := step{Name: "newest"}
			if tt.argument != "" {
				newest.With = map[string]string{tt.key: tt.argument}
			}
			err := checkRow(inputs, map[string]string{tt.key: tt.value}, []step{stable, newest})
			if tt.want == "" && err != nil {
				t.Fatal(err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}
}

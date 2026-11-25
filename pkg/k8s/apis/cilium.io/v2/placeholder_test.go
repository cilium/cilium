// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package v2

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// Placeholder objects should still unmarshal - marshal to the same value,
// even if they contain deeply nested fields
func TestPlaceholderRoundtrip(t *testing.T) {

	type testObj struct {
		F1 string             `json:"f1,omitempty"`
		F2 *UnusedPlaceholder `json:"f2,omitempty"`
	}

	cases := []string{
		`{}`,
		`{ "f1": "hello"}`,
		`{ "f1": "hello", "f2": {"foo": "bar"}}`,
		`{ "f1": "hello", "f2": {"foo": {"bar":{"baz":6}}}}`,
	}

	for i, tc := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			o := &testObj{}
			err := json.Unmarshal([]byte(tc), o)
			require.NoError(t, err)

			res, err := json.Marshal(o)
			require.NoError(t, err)

			require.JSONEq(t, tc, string(res), "%s vs %s", tc, res)
		})
	}

	for i, tci := range cases[1:] {
		for j, tcj := range cases[1:] {
			var obji, objj testObj
			err := json.Unmarshal([]byte(tci), &obji)
			require.NoError(t, err)
			err = json.Unmarshal([]byte(tcj), &objj)
			require.NoError(t, err)

			if i == j {
				require.True(t, obji.F2.DeepEqual(objj.F2))
				require.True(t, objj.F2.DeepEqual(obji.F2))
			} else {
				require.False(t, obji.F2.DeepEqual(objj.F2))
				require.False(t, objj.F2.DeepEqual(obji.F2))
			}
		}
	}
}

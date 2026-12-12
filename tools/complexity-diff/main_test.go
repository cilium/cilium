// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadRecords(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:  "correct format",
			input: `[{"kernel":"k1","collection":"lxc","load":"0","program":"p","insns_processed":10},{"kernel":"k2","collection":"lxc","load":"0","program":"p","insns_processed":20}]`,
		},
		{
			// Reject the format used before clang-free rather than ignoring the build field.
			name:    "format with build permutations",
			input:   `[{"kernel":"k1","collection":"lxc","build":"1","load":"0","program":"p"}]`,
			wantErr: true,
		},
		{
			name:    "duplicate record",
			input:   `[{"kernel":"k1","collection":"lxc","load":"0","program":"p"},{"kernel":"k1","collection":"lxc","load":"0","program":"p"}]`,
			wantErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "results.json")
			require.NoError(t, os.WriteFile(path, []byte(tt.input), 0600))
			records, err := loadRecords(path)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, records, 2)
			require.Equal(t, 10, records["k1/lxc/p/0"].InsnsProcessed)
			require.Equal(t, 20, records["k2/lxc/p/0"].InsnsProcessed)
		})
	}
}

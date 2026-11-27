// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/datapath/tables"
)

func TestBaseSysctlsTimerMigration(t *testing.T) {
	hasTimerMigration := func(settings []tables.Sysctl) bool {
		return slices.ContainsFunc(settings, func(s tables.Sysctl) bool {
			return slices.Equal(s.Name, []string{"kernel", "timer_migration"}) && s.Val == "0"
		})
	}

	require.True(t, hasTimerMigration(baseSysctls(false)))
	require.False(t, hasTimerMigration(baseSysctls(true)))
}

func TestHasIsolatedCPUs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		files    map[string]string
		isolated bool
	}{
		{name: "no files"},
		{name: "empty masks", files: map[string]string{"isolated": "\n", "nohz_full": "(null)\n"}},
		{name: "isolcpus", files: map[string]string{"isolated": "2-5\n", "nohz_full": "(null)\n"}, isolated: true},
		{name: "nohz_full", files: map[string]string{"isolated": "\n", "nohz_full": "3,7\n"}, isolated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, mask := range tc.files {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(mask), 0o644))
			}
			require.Equal(t, tc.isolated, hasIsolatedCPUs(dir))
		})
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package probes

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCreateHeaderFilesDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bpf", "include", "bpf")
	require.NoError(t, CreateHeaderFiles(dir, &FeatureProbes{}))
	for _, name := range []string{"features.h", "features_skb.h", "features_xdp.h"} {
		_, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
	}
	require.NoError(t, CreateHeaderFiles(dir, &FeatureProbes{}))
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0644))
	require.Error(t, CreateHeaderFiles(filepath.Join(blocker, "child"), &FeatureProbes{}))
}

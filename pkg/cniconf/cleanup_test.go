// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cniconf

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
)

func TestRemoveCiliumConfigs(t *testing.T) {
	t.Run("removes only active Cilium CNI configurations", func(t *testing.T) {
		confDir := t.TempDir()

		create := map[string]string{
			"05-cilium.conflist":            "conf",
			"10-cilium-cni.conf":            "conf",
			"00-other.conflist":             "conf",
			"99-cilium-cni.conf.cilium_bak": "conf",
			"cilium.txt":                    "other",
			"CILIUM.conf":                   "conf",
		}
		for name, content := range create {
			require.NoError(t, os.WriteFile(filepath.Join(confDir, name), []byte(content), 0o644))
		}
		// Nested configurations are outside the top level of the
		// directory and must not be touched.
		nested := filepath.Join(confDir, "cilium-sub")
		require.NoError(t, os.Mkdir(nested, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(nested, "05-cilium.conflist"), []byte("conf"), 0o644))

		require.NoError(t, RemoveCiliumConfigs(hivetest.Logger(t), confDir))

		remaining := map[string]bool{}
		entries, err := os.ReadDir(confDir)
		require.NoError(t, err)
		for _, entry := range entries {
			remaining[entry.Name()] = true
		}
		require.False(t, remaining["05-cilium.conflist"], "actual cilium configs are removed")
		require.False(t, remaining["10-cilium-cni.conf"], "actual cilium configs are removed")
		require.True(t, remaining["00-other.conflist"], "other configs are not removed")
		require.True(t, remaining["99-cilium-cni.conf.cilium_bak"], "backups are left for post-uninstall-cleanup")
		require.True(t, remaining["cilium.txt"], "non-.conf files are not removed")
		require.True(t, remaining["CILIUM.conf"], "matching is case-sensitive, as in find -name")
		require.True(t, remaining["cilium-sub"], "files with no extension are not removed")

		_, err = os.Stat(filepath.Join(nested, "05-cilium.conflist"))
		require.NoError(t, err, "nested configurations must not be removed")
	})

	t.Run("missing directory", func(t *testing.T) {
		err := RemoveCiliumConfigs(hivetest.Logger(t), filepath.Join(t.TempDir(), "missing"))
		require.Error(t, err)
	})

	t.Run("already removed configuration is not an error", func(t *testing.T) {
		confDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(confDir, "05-cilium.conflist"), []byte("conf"), 0o644))

		var removed []string
		// Simulate the configuration disappearing between listing the
		// directory and removing the file.
		err := removeCiliumConfigs(confDir, func(path string) error {
			removed = append(removed, path)
			return os.ErrNotExist
		}, hivetest.Logger(t))
		require.NoError(t, err, "a concurrently removed configuration must not be an error")
		require.Equal(t, []string{filepath.Join(confDir, "05-cilium.conflist")}, removed)
	})

	t.Run("other removal errors are returned", func(t *testing.T) {
		confDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(confDir, "05-cilium.conflist"), []byte("conf"), 0o644))

		wantErr := errors.New("permission denied")
		err := removeCiliumConfigs(confDir, func(string) error { return wantErr }, hivetest.Logger(t))
		require.ErrorIs(t, err, wantErr)
	})
}

func TestIsCiliumConfig(t *testing.T) {
	for name, want := range map[string]bool{
		"05-cilium.conflist":              true,
		"05-cilium.conf":                  true,
		"10-cilium-cni.conf":              true,
		"com.isolation.cilium-x.conflist": true,
		"00-other.conflist":               false,
		"99-cilium.conflist.cilium_bak":   false,
		"cilium.txt":                      false,
		"CILIUM.conf":                     false,
		"cilium":                          false,
	} {
		require.Equal(t, want, isCiliumConfig(name), name)
	}
}

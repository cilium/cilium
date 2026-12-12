// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package cniconf manages the CNI configuration files Cilium writes on the
// host.
package cniconf

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/cilium/pkg/logging/logfields"
)

// RemoveCiliumConfigs removes the active Cilium CNI configurations from
// confDir.
//
// Only regular files in the top level of the directory whose name contains
// "cilium" and that end in .conf or .conflist are removed: those are the files
// read by the kubelet's CNI implementation. Configurations of other CNI
// implementations are left alone. If the agent manages the CNI configuration
// exclusively (cni-exclusive), they will already have renamed to *.cilium_bak
// at startup and restoring them is left to 'cilium-dbg post-uninstall-cleanup'.
//
// A configuration that is already gone is not an error. Any other failure to
// remove a file stops the walk and is returned.
func RemoveCiliumConfigs(logger *slog.Logger, confDir string) error {
	return removeCiliumConfigs(confDir, os.Remove, logger)
}

// removeCiliumConfigs is RemoveCiliumConfigs with a pluggable removal
// function, so that removal failures can be exercised in tests.
func removeCiliumConfigs(confDir string, remove func(string) error, logger *slog.Logger) error {
	entries, err := os.ReadDir(confDir)
	if err != nil {
		return fmt.Errorf("reading CNI configuration directory %s: %w", confDir, err)
	}

	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		if !isCiliumConfig(name) {
			continue
		}

		path := filepath.Join(confDir, name)
		if err := remove(path); err != nil {
			// The configuration may have been removed concurrently, which
			// means the goal of this call is already reached.
			if errors.Is(err, os.ErrNotExist) {
				logger.Debug("CNI configuration is already gone", logfields.Path, path)
				continue
			}
			return fmt.Errorf("removing %s: %w", path, err)
		}
		logger.Info("Removed CNI configuration", logfields.Path, path)
	}
	return nil
}

// isCiliumConfig tells whether name is an active CNI configuration file
// created by Cilium. Matching is case-sensitive, as was the 'find -name'
// pattern of the cni-uninstall.sh script this replaced.
func isCiliumConfig(name string) bool {
	if !strings.Contains(name, "cilium") {
		return false
	}
	return strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, ".conflist")
}

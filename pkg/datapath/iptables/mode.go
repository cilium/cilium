// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package iptables

import (
	"context"
	"log/slog"

	utilexec "k8s.io/utils/exec"
	"sigs.k8s.io/iptables-wrappers/pkg/xtables"

	"github.com/cilium/cilium/pkg/logging/logfields"
)

// detectModeFunc detects the iptables mode in use on the host. It has the
// signature of xtables.DetectMode, so tests can replace it.
type detectModeFunc func(ctx context.Context, execer utilexec.Interface) (xtables.Mode, error)

// selectMode returns the iptables mode (legacy or nft) the agent programs
// its rules with.
func selectMode(ctx context.Context, logger *slog.Logger, execer utilexec.Interface, detect detectModeFunc) xtables.Mode {
	mode, err := detect(ctx, execer)
	if err == nil {
		logger.Info("Detected iptables mode", logfields.Mode, mode)
		return mode
	}

	if _, lookErr := execer.LookPath(progName("iptables", xtables.DefaultMode)); lookErr != nil {
		logger.Warn("Unable to detect iptables mode and no mode-specific iptables binaries found, using the iptables binaries from PATH",
			logfields.Error, err,
		)
		return xtables.UnknownMode
	}

	logger.Warn("Unable to detect iptables mode, using the default mode",
		logfields.Error, err,
		logfields.Mode, xtables.DefaultMode,
	)
	return xtables.DefaultMode
}

// progName returns the name of the prog binary ("iptables" or "ip6tables")
// for mode, e.g. "ip6tables-nft". It returns the plain binary name for
// xtables.UnknownMode.
func progName(prog string, mode xtables.Mode) string {
	if mode == xtables.UnknownMode {
		return prog
	}
	return prog + "-" + string(mode)
}

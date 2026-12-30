// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/linux/tc"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
)

// attachSKBProgram attaches prog to device using tcx if available and enabled,
// or legacy tc as a fallback.
func attachSKBProgram(logger *slog.Logger, device netlink.Link, prog *ebpf.Program, progName, bpffsDir string, parent uint32, tcxEnabled bool) error {
	if prog == nil {
		return fmt.Errorf("program %s is nil", progName)
	}

	if tcxEnabled {
		// If the device is a netkit device, we know that netkit links are
		// supported, therefore use netkit instead of tcx. For all others like
		// host devices, rely on tcx.
		if device.Type() == "netkit" {
			if err := upsertNetkitProgram(logger, device, prog, progName, bpffsDir, parent); err != nil {
				return fmt.Errorf("attaching netkit program %s: %w", progName, err)
			}
			return nil
		}

		// Attach using tcx if available. This is seamless on interfaces with
		// existing tc programs since attaching tcx disables legacy tc evaluation.
		err := upsertTCXProgram(logger, device, prog, progName, bpffsDir, parent)
		if err == nil {
			// Created tcx link, clean up any leftover legacy tc attachments.
			if err := tc.RemoveFilters(device, parent); err != nil {
				logger.Warn(
					"Cleaning up legacy tc after attaching tcx program",
					logfields.Error, err,
					logfields.ProgName, progName,
				)
			}
			// Don't fall back to legacy tc.
			return nil
		}
		if !errors.Is(err, link.ErrNotSupported) {
			// Unrecoverable error, surface to the caller.
			return fmt.Errorf("attaching tcx program %s: %w", progName, err)
		}
	}

	// tcx not available or disabled, fall back to legacy tc.
	if err := tc.UpsertProgram(logger, device, prog, progName, parent, option.Config.TCFilterPriority); err != nil {
		return fmt.Errorf("attaching legacy tc program %s: %w", progName, err)
	}

	// Legacy tc attached, make sure tcx is detached in case of downgrade.
	// netkit can only be used in combination with tcx, but never legacy tc,
	// hence for netkit detaching here would be irrelevant.
	if err := detachGeneric(logger, bpffsDir, progName, "tcx"); err != nil {
		return fmt.Errorf("tcx cleanup after attaching legacy tc program %s: %w", progName, err)
	}

	return nil
}

func detachGeneric(logger *slog.Logger, bpffsDir, progName, what string) error {
	pin := filepath.Join(bpffsDir, progName)
	err := bpf.UnpinLink(pin)
	if err == nil {
		logger.Info("Removed link",
			logfields.Link, what,
			logfields.Pin, pin,
		)
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	// The pinned link exists, something went wrong unpinning it.
	return fmt.Errorf("unpinning %s link: %w", what, err)
}

// detachSKBProgram attempts to remove an existing tcx, netkit and legacy tc link
// with the given properties. Always attempts to remove all three attachments.
func detachSKBProgram(logger *slog.Logger, device netlink.Link, progName, bpffsDir string, parent uint32) error {
	what := "tcx"
	if device.Type() == "netkit" {
		what = "netkit"
	}
	// Both tcx and netkit have pinned links which only need to be removed.
	// Approach is exactly the same.
	if err := detachGeneric(logger, bpffsDir, progName, what); err != nil {
		return err
	}

	return tc.RemoveFilters(device, parent)
}

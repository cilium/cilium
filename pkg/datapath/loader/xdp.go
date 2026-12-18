// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	xdplink "github.com/cilium/cilium/pkg/datapath/linux/xdp"
	"github.com/cilium/cilium/pkg/datapath/xdp"
	"github.com/cilium/cilium/pkg/maps/registry"

	"github.com/cilium/cilium/pkg/logging/logfields"
)

func init() {
	xdpConfigs.register(config.XDP)
	xdpRenames.register(defaultXDPMapRenames)
}

const (
	symbolFromHostNetdevXDP = "cil_xdp_entry"
)

// xdpConfigs holds functions that yield a BPF configuration object for
// attaching instances of bpf_xdp.c to externally-facing network devices.
var xdpConfigs funcRegistry[func(*config.Config, netlink.Link) any]

// xdpRenames holds functions that yield BPF map renames for
// attaching instances of bpf_xdp.c to externally-facing network devices.
var xdpRenames funcRegistry[func(*config.Config, netlink.Link) map[string]string]

// xdpConfiguration returns a slice of BPF configuration objects yielded
// by all registered config providers of [xdpConfigs].
func xdpConfiguration(lnc *config.Config, link netlink.Link) (configs []any) {
	for f := range xdpConfigs.all() {
		configs = append(configs, f(lnc, link))
	}
	return configs
}

// xdpMapRenames returns the merged map of XDP map renames yielded by all registered rename providers.
func xdpMapRenames(lnc *config.Config, link netlink.Link) (renames []map[string]string) {
	for f := range xdpRenames.all() {
		renames = append(renames, f(lnc, link))
	}
	return renames
}

func defaultXDPMapRenames(lnc *config.Config, iface netlink.Link) (renames map[string]string) {
	return map[string]string{
		"cilium_calls": fmt.Sprintf("cilium_calls_xdp_%d", iface.Attrs().Index),
	}
}

func xdpConfigModeToFlag(xdpMode xdp.Mode) link.XDPAttachFlags {
	switch xdpMode {
	case xdp.ModeLinkDriver:
		return link.XDPDriverMode
	case xdp.ModeLinkGeneric:
		return link.XDPGenericMode
	}
	return 0
}

// These constant values are returned by the kernel when querying the XDP program attach mode.
// Important: they differ from constants that are used when attaching an XDP program to a netlink device.
const (
	xdpAttachedNone uint32 = iota
	xdpAttachedDriver
	xdpAttachedGeneric
)

// xdpAttachedModeToFlag maps the attach mode that is returned in the metadata when
// querying netlink devices to the attach flags that were used to configure the
// xdp program attachement.
func xdpAttachedModeToFlag(mode uint32) link.XDPAttachFlags {
	switch mode {
	case xdpAttachedDriver:
		return link.XDPDriverMode
	case xdpAttachedGeneric:
		return link.XDPGenericMode
	}
	return 0
}

// maybeUnloadObsoleteXDPPrograms removes bpf_xdp.o from previously used
// devices.
//
// bpffsBase is typically set to /sys/fs/bpf/cilium, but can be a temp directory
// during tests.
func maybeUnloadObsoleteXDPPrograms(logger *slog.Logger, keep []string, xdpMode xdp.Mode, bpffsBase string) {
	links, err := safenetlink.LinkList()
	if err != nil {
		logger.Warn("Failed to list links for XDP unload",
			logfields.Error, err,
		)
	}

	for _, link := range links {
		linkxdp := link.Attrs().Xdp
		if linkxdp == nil || !linkxdp.Attached {
			// No XDP program is attached
			continue
		}
		if strings.Contains(link.Attrs().Name, "cilium") {
			// Ignore devices created by cilium-agent
			continue
		}

		used := false
		for _, dev := range keep {
			if link.Attrs().Name == dev &&
				xdpAttachedModeToFlag(linkxdp.AttachMode) == xdpConfigModeToFlag(xdpMode) {
				// XDP mode matches; don't unload, otherwise we might introduce
				// intermittent connectivity problems
				used = true
				break
			}
		}
		if !used {
			if err := xdplink.DetachXDP(link.Attrs().Name, bpffsBase, symbolFromHostNetdevXDP); err != nil {
				logger.Warn("Failed to detach obsolete XDP program",
					logfields.Error, err,
				)
			}
		}
	}
}

// loadXDPProg attaches the XDP object to the given device.
func loadXDPProg(ctx context.Context, logger *slog.Logger,
	reg *registry.MapRegistry, collLoader *bpfCollectionLoader,
	lnc *config.Config, xdpDev string, xdpMode xdp.Mode, spec *ebpf.CollectionSpec) error {
	iface, err := safenetlink.LinkByName(xdpDev)
	if err != nil {
		return fmt.Errorf("retrieving device %s: %w", xdpDev, err)
	}

	if err := loadAssignAttach(ctx, logger, reg, collLoader, xdpMode, iface, spec, lnc); err != nil {
		return err
	}

	return nil
}

// xdpPermutations returns a sequence of CollectionSpecs with all combinations
// of ProgramSpec.AttachType set to AttachXDP or AttachNone, as well the
// BPF_F_XDP_HAS_FRAGS flag in on and off states.
func xdpPermutations(spec *ebpf.CollectionSpec) iter.Seq2[int, *ebpf.CollectionSpec] {
	type xdpPerms struct {
		flipAttach bool
		flipFrags  bool
	}

	perms := []xdpPerms{
		{flipAttach: false, flipFrags: false},
		{flipAttach: true, flipFrags: false},
		{flipAttach: false, flipFrags: true},
		{flipAttach: true, flipFrags: false},
	}

	return func(yield func(int, *ebpf.CollectionSpec) bool) {
		for i, p := range perms {
			for _, prog := range spec.Programs {
				if prog.Type != ebpf.XDP {
					continue
				}

				if p.flipAttach {
					switch prog.AttachType {
					case ebpf.AttachXDP:
						prog.AttachType = ebpf.AttachNone
					case ebpf.AttachNone:
						prog.AttachType = ebpf.AttachXDP
					}
				}

				if p.flipFrags {
					prog.Flags ^= unix.BPF_F_XDP_HAS_FRAGS
				}
			}

			if !yield(i, spec) {
				return
			}
		}
	}
}

func loadAssignAttach(ctx context.Context, logger *slog.Logger, reg *registry.MapRegistry,
	collLoader *bpfCollectionLoader, xdpMode xdp.Mode, iface netlink.Link,
	spec *ebpf.CollectionSpec, lnc *config.Config) error {
	var (
		obj     xdpObjects
		commit  func() error
		cleanup func()
		err     error
	)
	for i, spec := range xdpPermutations(spec) {
		commit, cleanup, err = collLoader.LoadAndAssign(ctx, logger, &obj, spec, &bpf.CollectionOptions{
			MapRegistry: reg,
			Constants:   xdpConfiguration(lnc, iface),
			MapRenames:  xdpMapRenames(lnc, iface),
			CollectionOptions: ebpf.CollectionOptions{
				Maps: ebpf.MapOptions{PinPath: bpf.TCGlobalsPath()},
			},
			ConfigDumpPath: filepath.Join(bpfStateDeviceDir(iface.Attrs().Name), xdpConfig),
		}, lnc, attachmentContextXDP(iface), bpffsDevicePluginPinsXdpDir(bpf.CiliumPath(), iface))
		if err != nil {
			return err
		}
		defer obj.Close()
		defer cleanup()

		err = xdplink.AttachXDPProgram(logger, iface, obj.Entrypoint, symbolFromHostNetdevXDP,
			bpffsDeviceLinksDir(bpf.CiliumPath(), iface), xdpConfigModeToFlag(xdpMode))
		if errors.Is(err, unix.EINVAL) {
			// EINVAL during attachment can have multiple causes. There are two common
			// cases we can handle:
			//
			// * The configured MTU on the device is so large that the driver
			// requires loading XDP programs with BPF_F_XDP_HAS_FRAGS. In that case,
			// retry with the flag set.
			//
			// * The interface has an existing BPF link with a different attach
			// type. Try the other attach type.
			//
			// Neither of these properties can be probed, so try all permutations
			// until they've been exhausted.
			prog := spec.Programs[symbolFromHostNetdevXDP]
			logger.Info("attaching XDP program failed",
				logfields.Error, err,
				logfields.Attempt, i,
				logfields.AttachType, prog.AttachType,
				logfields.WithFrags, prog.Flags&unix.BPF_F_XDP_HAS_FRAGS != 0,
			)
			continue
		}

		// Error is nil or unrecoverable, exit the loop.
		break
	}
	if err != nil {
		return fmt.Errorf("attaching XDP program: %w", err)
	}

	if err := commit(); err != nil {
		return fmt.Errorf("committing bpf pins: %w", err)
	}

	return nil
}

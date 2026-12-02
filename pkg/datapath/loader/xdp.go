// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/datapath/xdp"
	"github.com/cilium/cilium/pkg/maps/registry"

	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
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
			if err := DetachXDP(link.Attrs().Name, bpffsBase, symbolFromHostNetdevXDP); err != nil {
				logger.Warn("Failed to detach obsolete XDP program",
					logfields.Error, err,
				)
			}
		}
	}
}

// compileXDPProg compiles bpf_xdp.c. The object is not specialized per device,
// so one compile serves every XDP device.
func compileXDPProg(ctx context.Context, logger *slog.Logger) (string, error) {
	dirs := &directoryInfo{
		Library: option.Config.BpfDir,
		Runtime: option.Config.StateDir,
		Output:  option.Config.StateDir,
		State:   option.Config.StateDir,
	}
	prog := &progInfo{
		Source:     xdpProg,
		Output:     xdpObj,
		OutputType: outputObject,
		Reusable:   true,
	}

	return compile(ctx, logger, prog, dirs)
}

// loadXDPProg loads the object at objPath and attaches it to the given XDP device.
func loadXDPProg(ctx context.Context, logger *slog.Logger,
	reg *registry.MapRegistry, collLoader *bpfCollectionLoader,
	lnc *config.Config, objPath string, xdpDev string, xdpMode xdp.Mode) error {
	iface, err := safenetlink.LinkByName(xdpDev)
	if err != nil {
		return fmt.Errorf("retrieving device %s: %w", xdpDev, err)
	}

	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		return fmt.Errorf("loading eBPF ELF %s: %w", objPath, err)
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

		err = attachXDPProgram(logger, iface, obj.Entrypoint, symbolFromHostNetdevXDP,
			bpffsDeviceLinksDir(bpf.CiliumPath(), iface), xdpConfigModeToFlag(xdpMode))
		if isXDPAttachRetryable(err) {
			// There are two common causes we can handle:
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

// isXDPAttachRetryable reports whether err, returned while attaching an XDP
// program, may go away when retrying with a different attach type or with
// BPF_F_XDP_HAS_FRAGS toggled.
//
// Drivers don't agree on the error returned when the MTU is too large for a
// program without BPF_F_XDP_HAS_FRAGS. Most return EINVAL, bnxt and ice return
// EOPNOTSUPP and veth returns ERANGE.
//
// EOPNOTSUPP is also returned when the driver has no native XDP support at
// all. Retrying is pointless in that case, but harmless: all permutations fail
// the same way and the last error is returned.
func isXDPAttachRetryable(err error) bool {
	return errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ERANGE)
}

// attachXDPProgram attaches prog with the given progName to link.
//
// bpffsDir should exist and point to the links/ subdirectory in the per-device
// bpffs directory.
func attachXDPProgram(logger *slog.Logger, iface netlink.Link, prog *ebpf.Program, progName, bpffsDir string, flags link.XDPAttachFlags) error {
	if prog == nil {
		return fmt.Errorf("program %s is nil", progName)
	}

	// Attempt to open and update an existing link.
	pin := filepath.Join(bpffsDir, progName)
	err := bpf.UpdateLink(pin, prog)
	switch {
	// Update successful, nothing left to do.
	case err == nil:
		logger.Info("Updated link for program",
			logfields.Link, pin,
			logfields.ProgName, progName,
		)

		return nil

	// Link exists, but is defunct, and needs to be recreated. The program
	// no longer gets triggered at this point and the link needs to be removed
	// to proceed.
	case errors.Is(err, unix.ENOLINK):
		if err := os.Remove(pin); err != nil {
			return fmt.Errorf("unpinning defunct link %s: %w", pin, err)
		}

		logger.Info("Unpinned defunct link for program",
			logfields.Link, pin,
			logfields.ProgName, progName,
		)

	// No existing link found, continue trying to create one.
	case errors.Is(err, os.ErrNotExist):
		logger.Info("No existing link found for program",
			logfields.Link, pin,
			logfields.ProgName, progName,
		)

	default:
		return fmt.Errorf("updating link %s for program %s: %w", pin, progName, err)
	}

	if err := bpf.MkdirBPF(bpffsDir); err != nil {
		return fmt.Errorf("creating bpffs link dir for xdp attachment to device %s: %w", iface.Attrs().Name, err)
	}

	// Create a new link. This will only succeed on nodes that support bpf_link
	// and don't have any XDP programs attached through netlink.
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: iface.Attrs().Index,
		Flags:     flags,
	})
	if err == nil {
		defer func() {
			// The program was successfully attached using bpf_link. Closing a link
			// does not detach the program if the link is pinned.
			if err := l.Close(); err != nil {
				logger.Warn("Failed to close bpf_link for program",
					logfields.ProgName, progName,
				)
			}
		}()

		if err := l.Pin(pin); err != nil {
			return fmt.Errorf("pinning link at %s for program %s : %w", pin, progName, err)
		}

		// Successfully created and pinned bpf_link.
		logger.Info("Program attached using bpf_link",
			logfields.ProgName, progName,
		)

		return nil
	}

	// Kernels before 5.7 don't support bpf_link. In that case link.AttachXDP
	// returns ErrNotSupported.
	//
	// If the kernel supports bpf_link, but an older version of Cilium attached a
	// XDP program, link.AttachXDP will return EBUSY.
	if !errors.Is(err, unix.EBUSY) && !errors.Is(err, link.ErrNotSupported) {
		// Unrecoverable error from AttachRawLink.
		return fmt.Errorf("attaching program %s using bpf_link: %w", progName, err)
	}

	logger.Debug("Performing netlink attach for program",
		logfields.ProgName, progName,
	)

	// Omitting XDP_FLAGS_UPDATE_IF_NOEXIST equals running 'ip' with -force,
	// and will clobber any existing XDP attachment to the interface, including
	// bpf_link attachments created by a different process.
	if err := netlink.LinkSetXdpFdWithFlags(iface, prog.FD(), int(flags)); err != nil {
		return fmt.Errorf("attaching XDP program %s to interface %s using netlink: %w", progName, iface.Attrs().Name, err)
	}

	// Nothing left to do, the netlink device now holds a reference to the prog
	// the program stays active.
	logger.Info("Program was attached using netlink",
		logfields.ProgName, progName,
	)

	return nil
}

// DetachXDP removes an XDP program from a network interface. On kernels before
// 4.15, always removes the XDP program regardless of progName.
//
// bpffsBase is typically /sys/fs/bpf/cilium, but can be overridden to a tempdir
// during tests.
func DetachXDP(ifaceName string, bpffsBase, progName string) error {
	iface, err := safenetlink.LinkByName(ifaceName)
	if err != nil {
		return fmt.Errorf("getting link '%s' by name: %w", ifaceName, err)
	}

	pin := filepath.Join(bpffsDeviceLinksDir(bpffsBase, iface), progName)
	err = bpf.UnpinLink(pin)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		// The pinned link exists, something went wrong unpinning it.
		return fmt.Errorf("unpinning XDP program using bpf_link: %w", err)
	}

	xdp := iface.Attrs().Xdp
	if xdp == nil || !xdp.Attached {
		return nil
	}

	// Inspect the attached program to only remove the intended XDP program.
	id := xdp.ProgId
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(id))
	if err != nil {
		return fmt.Errorf("opening XDP program id %d: %w", id, err)
	}
	info, err := prog.Info()
	if err != nil {
		return fmt.Errorf("getting XDP program info %d: %w", id, err)
	}
	// The program name returned by BPF_PROG_INFO is limited to 20 characters.
	// Treat the kernel-provided program name as a prefix that needs to match
	// against progName. Empty program names (on kernels before 4.15) will always
	// match and be removed.
	if !strings.HasPrefix(progName, info.Name) {
		return nil
	}

	// Pin doesn't exist, fall through to detaching using netlink.
	if err := netlink.LinkSetXdpFdWithFlags(iface, -1, int(link.XDPGenericMode)); err != nil {
		return fmt.Errorf("detaching generic-mode XDP program using netlink: %w", err)
	}

	if err := netlink.LinkSetXdpFdWithFlags(iface, -1, int(link.XDPDriverMode)); err != nil {
		return fmt.Errorf("detaching driver-mode XDP program using netlink: %w", err)
	}

	return nil
}

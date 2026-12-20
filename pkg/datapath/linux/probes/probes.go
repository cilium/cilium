// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package probes

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"text/template"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	bpfgen "github.com/cilium/cilium/pkg/datapath/bpf"
	bigtcp "github.com/cilium/cilium/pkg/datapath/linux/bigtcp/types"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/netns"
)

var tpl = template.New("headerfile")

func init() {
	const content = `
/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

/* THIS FILE WAS GENERATED DURING AGENT STARTUP. */

#pragma once

{{- if not .Common}}
#include "features.h"
{{- end}}

{{- range $key, $value := .Features}}
{{- if $value}}
#define {{$key}} 1
{{end}}
{{- end}}
`
	var err error
	tpl, err = tpl.Parse(content)
	if err != nil {
		// slogloggercheck: it's safe to use the default logger here as it has been initialized by the program up to this point.
		logging.Fatal(logging.DefaultSlogLogger, "could not parse headerfile template", logfields.Error, err)
	}
}

// ErrNotSupported indicates that a feature is not supported by the current kernel.
var ErrNotSupported = errors.New("not supported")

type ProgramHelper struct {
	Program ebpf.ProgramType
	Helper  asm.BuiltinFunc
}

type FeatureProbes struct {
	ProgramHelpers map[ProgramHelper]bool
}

// HaveProgramHelper is a wrapper around features.HaveProgramHelper() to
// check if a certain BPF program/helper combination is supported by the kernel.
// On unexpected probe results this function will terminate with log.Fatal().
func HaveProgramHelper(logger *slog.Logger, pt ebpf.ProgramType, helper asm.BuiltinFunc) error {
	err := features.HaveProgramHelper(pt, helper)
	if errors.Is(err, ebpf.ErrNotSupported) {
		return err
	}
	if err != nil {
		logging.Fatal(logger, "failed to probe helper",
			logfields.Error, err,
			logfields.ProgType, pt,
			logfields.Helper, helper,
		)
	}
	return nil
}

// HaveLargeInstructionLimit is a wrapper around features.HaveLargeInstructions()
// to check if the kernel supports the 1 Million instruction limit.
// On unexpected probe results this function will terminate with log.Fatal().
func HaveLargeInstructionLimit(logger *slog.Logger) error {
	err := features.HaveLargeInstructions()
	if errors.Is(err, ebpf.ErrNotSupported) {
		return err
	}
	if err != nil {
		logging.Fatal(logger, "failed to probe large instruction limit", logfields.Error, err)
	}
	return nil
}

// HaveBoundedLoops is a wrapper around features.HaveBoundedLoops()
// to check if the kernel supports bounded loops in BPF programs.
// On unexpected probe results this function will terminate with log.Fatal().
func HaveBoundedLoops(logger *slog.Logger) error {
	err := features.HaveBoundedLoops()
	if errors.Is(err, ebpf.ErrNotSupported) {
		return err
	}
	if err != nil {
		logging.Fatal(logger, "failed to probe bounded loops", logfields.Error, err)
	}
	return nil
}

// HaveWriteableQueueMapping checks if kernel has 74e31ca850c1 ("bpf: add
// skb->queue_mapping write access from tc clsact") which is 5.1+. This got merged
// in the same kernel as the bpf_skb_ecn_set_ce() helper.
func HaveWriteableQueueMapping() error {
	return features.HaveProgramHelper(ebpf.SchedCLS, asm.FnSkbEcnSetCe)
}

// HaveV2ISA is a wrapper around features.HaveV2ISA() to check if the kernel
// supports the V2 ISA.
// On unexpected probe results this function will terminate with log.Fatal().
func HaveV2ISA(logger *slog.Logger) error {
	err := features.HaveV2ISA()
	if errors.Is(err, ebpf.ErrNotSupported) {
		return err
	}
	if err != nil {
		logging.Fatal(logger, "failed to probe V2 ISA", logfields.Error, err)
	}
	return nil
}

// HaveV3ISA is a wrapper around features.HaveV3ISA() to check if the kernel
// supports the V3 ISA.
// On unexpected probe results this function will terminate with log.Fatal().
func HaveV3ISA(logger *slog.Logger) error {
	err := features.HaveV3ISA()
	if errors.Is(err, ebpf.ErrNotSupported) {
		return err
	}
	if err != nil {
		logging.Fatal(logger, "failed to probe V3 ISA", logfields.Error, err)
	}
	return nil
}

func newProgram(progType ebpf.ProgramType) (*ebpf.Program, error) {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: progType,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		License: "Apache-2.0",
	})
	if err != nil {
		return nil, fmt.Errorf("loading bpf program: %w: %w", err, ErrNotSupported)
	}
	return prog, nil
}

// HaveBPF returns nil if the running kernel supports loading BPF programs.
var HaveBPF = sync.OnceValue(func() error {
	prog, err := newProgram(ebpf.SocketFilter)
	if err != nil {
		return err
	}
	defer prog.Close()

	return nil
})

// HaveBPFJIT returns nil if the running kernel features a BPF JIT and if it is
// enabled in the kernel configuration.
var HaveBPFJIT = sync.OnceValue(func() error {
	prog, err := newProgram(ebpf.SocketFilter)
	if err != nil {
		return err
	}
	defer prog.Close()

	info, err := prog.Info()
	if err != nil {
		return fmt.Errorf("get prog info: %w", err)
	}
	if _, err := info.JitedSize(); err != nil && !errors.Is(err, ebpf.ErrRestrictedKernel) {
		return fmt.Errorf("get JITed prog size: %w", err)
	}

	return nil
})

// HaveTCBPF returns nil if the running kernel supports attaching a bpf filter
// to a clsact qdisc.
var HaveTCBPF = sync.OnceValue(func() error {
	prog, err := newProgram(ebpf.SchedCLS)
	if err != nil {
		return err
	}
	defer prog.Close()

	ns, err := netns.New()
	if err != nil {
		return fmt.Errorf("create netns: %w", err)
	}
	defer ns.Close()

	qdisc := &netlink.Clsact{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: 1, // lo
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
	}

	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: 1, // lo
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    1,
			Protocol:  unix.ETH_P_ALL,
		},
		Fd:           prog.FD(),
		DirectAction: true,
	}

	return ns.Do(func() error {
		if err := netlink.QdiscReplace(qdisc); err != nil {
			return fmt.Errorf("creating clsact qdisc: %w: %w", err, ErrNotSupported)
		}

		if err := netlink.FilterReplace(filter); err != nil {
			return fmt.Errorf("attaching bpf tc filter: %w: %w", err, ErrNotSupported)
		}

		return nil
	})
})

// HaveTCX returns nil if the running kernel supports attaching bpf programs to
// tcx hooks.
var HaveTCX = sync.OnceValue(func() error {
	prog, err := newProgram(ebpf.SchedCLS)
	if err != nil {
		return err
	}
	defer prog.Close()

	ns, err := netns.New()
	if err != nil {
		return fmt.Errorf("create netns: %w", err)
	}
	defer ns.Close()

	// link.AttachTCX already performs its own feature detection and returns
	// ebpf.ErrNotSupported if the host kernel doesn't have tcx.
	return ns.Do(func() error {
		l, err := link.AttachTCX(link.TCXOptions{
			Program:   prog,
			Attach:    ebpf.AttachTCXIngress,
			Interface: 1, // lo
			Anchor:    link.Tail(),
		})
		if err != nil {
			return fmt.Errorf("creating link: %w", err)
		}
		if err := l.Close(); err != nil {
			return fmt.Errorf("closing link: %w", err)
		}

		return nil
	})
})

// HaveNetkit returns nil if the running kernel supports attaching bpf programs
// to netkit devices.
var HaveNetkit = sync.OnceValue(func() error {
	prog, err := newProgram(ebpf.SchedCLS)
	if err != nil {
		return err
	}
	defer prog.Close()

	ns, err := netns.New()
	if err != nil {
		return fmt.Errorf("create netns: %w", err)
	}
	defer ns.Close()

	return ns.Do(func() error {
		l, err := link.AttachNetkit(link.NetkitOptions{
			Program:   prog,
			Attach:    ebpf.AttachNetkitPrimary,
			Interface: math.MaxInt,
		})
		// We rely on this being checked during the syscall. With
		// an otherwise correct payload we expect ENODEV here as
		// an indication that the feature is present.
		if errors.Is(err, unix.ENODEV) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("creating link: %w", err)
		}
		if err := l.Close(); err != nil {
			return fmt.Errorf("closing link: %w", err)
		}

		return fmt.Errorf("unexpected success: %w", err)
	})
})

// HaveNetkitScrub returns nil if the running kernel supports netkit scrub
// attribute.
var HaveNetkitScrub = sync.OnceValue(func() error {
	ns, err := netns.New()
	if err != nil {
		return fmt.Errorf("create netns: %w", err)
	}
	defer ns.Close()

	return ns.Do(func() error {
		hostIfName := "tmpnkscr0"
		peerIfName := "tmpnkscr1"

		var hostMac, peerMac mac.MAC
		netkit := &netlink.Netkit{
			LinkAttrs: netlink.LinkAttrs{
				Name:         hostIfName,
				TxQLen:       1000,
				HardwareAddr: hostMac.HardwareAddr(),
			},
			Mode:       netlink.NETKIT_MODE_L3,
			Policy:     netlink.NETKIT_POLICY_FORWARD,
			PeerPolicy: netlink.NETKIT_POLICY_BLACKHOLE,
			Scrub:      netlink.NETKIT_SCRUB_NONE,
			PeerScrub:  netlink.NETKIT_SCRUB_DEFAULT,
		}
		netkit.SetPeerAttrs(&netlink.LinkAttrs{
			Name:         peerIfName,
			HardwareAddr: peerMac.HardwareAddr(),
		})

		err = netlink.LinkAdd(netkit)
		if err != nil {
			return fmt.Errorf("create link: %w", err)
		}
		hostLink, err := safenetlink.LinkByName(hostIfName)
		if err != nil {
			return fmt.Errorf("query link: %w", err)
		}
		defer func() {
			netlink.LinkDel(hostLink)
		}()

		hostNetkit, ok := hostLink.(*netlink.Netkit)
		if !ok || hostNetkit == nil {
			return fmt.Errorf("expected link of type *netlink.Netkit")
		}

		if !hostNetkit.SupportsScrub() {
			return fmt.Errorf("netkit scrub attribute not supported")
		}

		return nil
	})
})

// HaveNetkitTunableBufferMargins returns nil if the running kernel supports
// configuring tuned buffer margins on netkit devices.
var HaveNetkitTunableBufferMargins = sync.OnceValue(func() error {
	ns, err := netns.New()
	if err != nil {
		return fmt.Errorf("create netns: %w", err)
	}
	defer ns.Close()

	return ns.Do(func() error {
		hostIfName := "tmpnktbm0"
		peerIfName := "tmpnktbm1"
		headroom := uint16(42)
		tailroom := uint16(24)

		var hostMac, peerMac mac.MAC
		netkit := &netlink.Netkit{
			LinkAttrs: netlink.LinkAttrs{
				Name:         hostIfName,
				TxQLen:       1000,
				HardwareAddr: hostMac.HardwareAddr(),
			},
			Mode:            netlink.NETKIT_MODE_L3,
			Policy:          netlink.NETKIT_POLICY_FORWARD,
			PeerPolicy:      netlink.NETKIT_POLICY_BLACKHOLE,
			Scrub:           netlink.NETKIT_SCRUB_NONE,
			PeerScrub:       netlink.NETKIT_SCRUB_DEFAULT,
			DesiredHeadroom: headroom,
			DesiredTailroom: tailroom,
		}
		netkit.SetPeerAttrs(&netlink.LinkAttrs{
			Name:         peerIfName,
			HardwareAddr: peerMac.HardwareAddr(),
		})

		err = netlink.LinkAdd(netkit)
		if err != nil {
			return fmt.Errorf("create link: %w", err)
		}
		hostLink, err := safenetlink.LinkByName(hostIfName)
		if err != nil {
			return fmt.Errorf("query link: %w", err)
		}
		defer func() {
			netlink.LinkDel(hostLink)
		}()

		hostNetkit, ok := hostLink.(*netlink.Netkit)
		if !ok || hostNetkit == nil {
			return fmt.Errorf("expected link of type *netlink.Netkit")
		}

		if hostNetkit.Headroom != headroom || hostNetkit.Tailroom != tailroom {
			return fmt.Errorf("tunable buffer margins not supported")
		}

		return nil
	})
})

// HaveSKBAdjustRoomL2RoomMACSupport tests whether the kernel supports the `bpf_skb_adjust_room` helper
// with the `BPF_ADJ_ROOM_MAC` mode. To do so, we create a program that requests the passed in SKB
// to be expanded by 20 bytes. The helper checks the `mode` argument and will return -ENOSUPP if
// the mode is unknown. Otherwise it should resize the SKB by 20 bytes and return 0.
func HaveSKBAdjustRoomL2RoomMACSupport(logger *slog.Logger) (err error) {
	defer func() {
		if err != nil && !errors.Is(err, ebpf.ErrNotSupported) {
			logging.Fatal(logger, "failed to probe for bpf_skb_adjust_room L2 room MAC support", logfields.Error, err)
		}
	}()

	progSpec := &ebpf.ProgramSpec{
		Name:    "adjust_mac_room",
		Type:    ebpf.SchedCLS,
		License: "GPL",
	}
	progSpec.Instructions = asm.Instructions{
		asm.Mov.Imm(asm.R2, 20), // len_diff
		asm.Mov.Imm(asm.R3, 1),  // mode: BPF_ADJ_ROOM_MAC
		asm.Mov.Imm(asm.R4, 0),  // flags: 0
		asm.FnSkbAdjustRoom.Call(),
		asm.Return(),
	}
	prog, err := ebpf.NewProgram(progSpec)
	if err != nil {
		return err
	}
	defer prog.Close()

	// This is a Eth + IPv4 + UDP + data packet. The helper relies on a valid packet being passed in
	// since it wants to know offsets of the different layers.
	buf := gopacket.NewSerializeBuffer()
	err = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{},
		&layers.Ethernet{
			DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			SrcMAC:       net.HardwareAddr{0x0e, 0xf5, 0x16, 0x3d, 0x6b, 0xab},
			EthernetType: layers.EthernetTypeIPv4,
		},
		&layers.IPv4{
			Version:  4,
			IHL:      5,
			Length:   49,
			Id:       0xCECB,
			TTL:      64,
			Protocol: layers.IPProtocolUDP,
			SrcIP:    net.IPv4(0xc0, 0xa8, 0xb2, 0x56),
			DstIP:    net.IPv4(0xc0, 0xa8, 0xb2, 0xff),
		},
		&layers.UDP{
			SrcPort: 23939,
			DstPort: 32412,
		},
		gopacket.Payload("M-SEARCH * HTTP/1.1\x0d\x0a"),
	)
	if err != nil {
		return fmt.Errorf("craft packet: %w", err)
	}

	ret, _, err := prog.Test(buf.Bytes())
	if err != nil {
		return err
	}
	if ret != 0 {
		return ebpf.ErrNotSupported
	}
	return nil
}

// HaveDeadCodeElim tests whether the kernel supports dead code elimination.
func HaveDeadCodeElim() error {
	spec := ebpf.ProgramSpec{
		Name: "test",
		Type: ebpf.XDP,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R1, 0),
			asm.JEq.Imm(asm.R1, 1, "else"),
			asm.Mov.Imm(asm.R0, 2),
			asm.Ja.Label("end"),
			asm.Mov.Imm(asm.R0, 3).WithSymbol("else"),
			asm.Return().WithSymbol("end"),
		},
	}

	prog, err := ebpf.NewProgram(&spec)
	if err != nil {
		return fmt.Errorf("loading program: %w", err)
	}

	info, err := prog.Info()
	if err != nil {
		return fmt.Errorf("get prog info: %w", err)
	}
	infoInst, err := info.Instructions()
	if errors.Is(err, ebpf.ErrRestrictedKernel) {
		return nil
	} else if err != nil {
		return fmt.Errorf("get instructions: %w", err)
	}

	for _, inst := range infoInst {
		if inst.OpCode.Class().IsJump() && inst.OpCode.JumpOp() != asm.Exit {
			return fmt.Errorf("Jump instruction found in the final program, no dead code elimination performed")
		}
	}

	return nil
}

// HaveBTF checks whether kernel is built with BTF.
//
// The check exercises loading BPF global functions, which rely on BTF.
// An alternative approach would have been to check for /sys/kernel/btf/vmlinux existence. However, some
// distros might put it in different places, or /sys/kernel/btf might be not accessible to Cilium pod.
var HaveBTF = sync.OnceValue(func() error {
	proto := &btf.FuncProto{
		Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed},
		Params: []btf.FuncParam{{
			Name: "ctx",
			Type: &btf.Pointer{Target: &btf.Struct{Name: "__sk_buff"}},
		}},
	}
	entry := &btf.Func{Name: "probe_entry", Type: proto, Linkage: btf.GlobalFunc}
	global := &btf.Func{Name: "probe_global", Type: proto, Linkage: btf.GlobalFunc}

	// int probe_entry(struct __sk_buff *ctx) {
	//   return probe_global(ctx);
	// }
	// int probe_global(struct __sk_buff *ctx) {
	//   return 0;
	// }
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:    ebpf.SchedCLS,
		License: "Apache-2.0",
		Instructions: asm.Instructions{
			btf.WithFuncMetadata(asm.Call.Label(global.Name), entry),
			asm.Return(),
			btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0), global).WithSymbol(global.Name),
			asm.Return(),
		},
	})
	if err != nil {
		return fmt.Errorf("loading program: %w", err)
	}

	prog.Close()
	return nil
})

// HaveIPv6Support tests whether kernel can open an IPv6 socket. This will
// also implicitly auto-load IPv6 kernel module if available and not yet
// loaded.
func HaveIPv6Support() error {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM, 0)
	if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT) {
		return ErrNotSupported
	}
	unix.Close(fd)
	return nil
}

func loadProbesObjects() (*bpfgen.ProbesObjects, error) {
	objs := &bpfgen.ProbesObjects{}

	err := bpfgen.LoadProbesObjects(objs, &ebpf.CollectionOptions{})
	if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
		if _, err := fmt.Fprintf(os.Stderr, "Verifier error: %s\nVerifier log: %+v\n", err, ve); err != nil {
			return nil, fmt.Errorf("writing verifier log to stderr: %w", err)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("loading collection: %w", err)
	}

	return objs, nil
}

// HaveFibLookupSkipNeigh tests whether or not the kernel supports the
// BPF_FIB_LOOKUP_SKIP_NEIGH flag for bpf_fib_lookup.
// https://lore.kernel.org/bpf/20230217205515.3583372-1-martin.lau@linux.dev/
var HaveFibLookupSkipNeigh = sync.OnceValue(func() error {
	objs, err := loadProbesObjects()
	if err != nil {
		return err
	}
	defer objs.Close()

	ret, err := objs.ProbeFibLookupSkipNeigh.Run(&ebpf.RunOptions{
		// Newer kernels require that data is at least 14 bytes:
		// https://github.com/torvalds/linux/commit/6b3d638ca897e099fa99bd6d02189d3176f80a47
		Data:   make([]byte, 14),
		Repeat: 1,
	})
	if err != nil {
		return fmt.Errorf("running probe: %w", err)
	}

	if ret != 0 {
		return ErrNotSupported
	}

	return nil
})

// HaveFibLookupTbid tests whether or not the kernel supports the
// BPF_FIB_LOOKUP_TBID flag for bpf_fib_lookup.
// https://lore.kernel.org/bpf/20230505-bpf-add-tbid-fib-lookup-v1-0-fd99f7162e76@gmail.com/T/#u
var HaveFibLookupTbid = sync.OnceValue(func() error {
	objs, err := loadProbesObjects()
	if err != nil {
		return err
	}
	defer objs.Close()

	ret, err := objs.ProbeFibLookupTbid.Run(&ebpf.RunOptions{
		// Newer kernels require that data is at least 14 bytes:
		// https://github.com/torvalds/linux/commit/6b3d638ca897e099fa99bd6d02189d3176f80a47
		Data:   make([]byte, 14),
		Repeat: 1,
	})
	if err != nil {
		return fmt.Errorf("running probe: %w", err)
	}

	if ret != 0 {
		return ErrNotSupported
	}

	return nil
})

// HaveFibLookupSrc tests whether or not the kernel supports the
// BPF_FIB_LOOKUP_SRC flag for bpf_fib_lookup.
var HaveFibLookupSrc = sync.OnceValue(func() error {
	objs, err := loadProbesObjects()
	if err != nil {
		return err
	}
	defer objs.Close()

	ret, err := objs.ProbeFibLookupSrc.Run(&ebpf.RunOptions{
		// Newer kernels require that data is at least 14 bytes:
		// https://github.com/torvalds/linux/commit/6b3d638ca897e099fa99bd6d02189d3176f80a47
		Data:   make([]byte, 14),
		Repeat: 1,
	})
	if err != nil {
		return fmt.Errorf("running probe: %w", err)
	}

	if ret != 0 {
		return ErrNotSupported
	}

	return nil
})

// CreateHeaderFiles creates C header files with macros indicating which BPF
// features are available in the kernel.
func CreateHeaderFiles(headerDir string, probes *FeatureProbes) error {
	if err := os.MkdirAll(headerDir, 0755); err != nil {
		return fmt.Errorf("could not create features header directory: %w", err)
	}

	common, err := os.Create(filepath.Join(headerDir, "features.h"))
	if err != nil {
		return fmt.Errorf("could not create common features header file: %w", err)
	}
	defer common.Close()
	if err := writeCommonHeader(common, probes); err != nil {
		return fmt.Errorf("could not write common features header file: %w", err)
	}

	skb, err := os.Create(filepath.Join(headerDir, "features_skb.h"))
	if err != nil {
		return fmt.Errorf("could not create skb related features header file: %w", err)
	}
	defer skb.Close()
	if err := writeSkbHeader(skb, probes); err != nil {
		return fmt.Errorf("could not write skb related features header file: %w", err)
	}

	xdp, err := os.Create(filepath.Join(headerDir, "features_xdp.h"))
	if err != nil {
		return fmt.Errorf("could not create xdp related features header file: %w", err)
	}
	defer xdp.Close()
	if err := writeXdpHeader(xdp, probes); err != nil {
		return fmt.Errorf("could not write xdp related features header file: %w", err)
	}

	return nil
}

// ExecuteHeaderProbes probes the kernel for a specific set of BPF features
// which are currently used to generate various feature macros for the datapath.
// The probe results returned in FeatureProbes are then used in the respective
// function that writes the actual C macro definitions.
// Further needed probes should be added here, while new macro strings need to
// be added in the correct `write*Header()` function.
func ExecuteHeaderProbes(logger *slog.Logger) *FeatureProbes {
	probes := FeatureProbes{
		ProgramHelpers: make(map[ProgramHelper]bool),
	}

	return &probes
}

// writeCommonHeader defines macross for bpf/include/bpf/features.h
func writeCommonHeader(writer io.Writer, probes *FeatureProbes) error {
	features := map[string]bool{}

	return writeFeatureHeader(writer, features, true)
}

// writeSkbHeader defines macros for bpf/include/bpf/features_skb.h
func writeSkbHeader(writer io.Writer, probes *FeatureProbes) error {
	featuresSkb := map[string]bool{}

	return writeFeatureHeader(writer, featuresSkb, false)
}

// writeXdpHeader defines macros for bpf/include/bpf/features_xdp.h
func writeXdpHeader(writer io.Writer, probes *FeatureProbes) error {
	featuresXdp := map[string]bool{}

	return writeFeatureHeader(writer, featuresXdp, false)
}

func writeFeatureHeader(writer io.Writer, features map[string]bool, common bool) error {
	input := struct {
		Common   bool
		Features map[string]bool
	}{
		Common:   common,
		Features: features,
	}

	if err := tpl.Execute(writer, input); err != nil {
		return fmt.Errorf("could not write template: %w", err)
	}

	return nil
}

// HaveBatchAPI checks if kernel supports batched bpf map lookup API.
func HaveBatchAPI() error {
	spec := ebpf.MapSpec{
		Type:       ebpf.LRUHash,
		KeySize:    1,
		ValueSize:  1,
		MaxEntries: 2,
	}
	m, err := ebpf.NewMapWithOptions(&spec, ebpf.MapOptions{})
	if err != nil {
		return ErrNotSupported
	}
	defer m.Close()
	var cursor ebpf.MapBatchCursor
	_, err = m.BatchLookup(&cursor, []byte{0}, []byte{0}, nil) // only do one batched lookup
	if err != nil {
		if errors.Is(err, ebpf.ErrNotSupported) {
			return ErrNotSupported
		}
		return nil
	}
	return nil
}

// HaveMapLookupAndDelete checks if the kernel supports the
// BPF_MAP_LOOKUP_AND_DELETE_ELEM command on maps of the given type.
//
// Support depends on the map type: queue and stack maps have it since v4.20,
// all hash variants (including per-CPU and LRU) since v5.14, while array maps
// never support it.
func HaveMapLookupAndDelete(mt ebpf.MapType) error {
	spec := ebpf.MapSpec{
		Type:       mt,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	}

	var (
		key   any = uint32(0)
		value any = new(uint32)
	)
	switch mt {
	case ebpf.PerCPUHash, ebpf.LRUCPUHash, ebpf.PerCPUArray:
		value = new([]uint32)
	case ebpf.Queue, ebpf.Stack:
		spec.KeySize = 0
		key = nil
	}

	m, err := ebpf.NewMapWithOptions(&spec, ebpf.MapOptions{})
	if err != nil {
		return fmt.Errorf("creating %s map: %w", mt, ErrNotSupported)
	}
	defer m.Close()

	// The map is empty, so a supported lookup and delete fails with
	// ErrKeyNotExist. Unsupported map types, or kernels, fail with ENOTSUPP
	// (mapped to ebpf.ErrNotSupported) or EINVAL for an unknown command.
	err = m.LookupAndDelete(key, value)
	switch {
	case err == nil, errors.Is(err, ebpf.ErrKeyNotExist):
		return nil
	case errors.Is(err, ebpf.ErrNotSupported), errors.Is(err, unix.EINVAL):
		return ErrNotSupported
	default:
		return fmt.Errorf("probing lookup and delete on %s map: %w", mt, err)
	}
}

// Probes whether the kernel supports BIG TCP IPv4.
var HaveBIGTCPIPv4 = sync.OnceValue(func() error {
	link, err := safenetlink.LinkByName("lo")
	if err != nil {
		return err
	}
	// Kernel commit 9eefedd58ae1 ("net: add gso_ipv4_max_size and gro_ipv4_max_size per device").
	// Patch 09/10 of the series "net: support ipv4 big tcp".
	if link.Attrs().GROIPv4MaxSize > 0 && link.Attrs().GSOIPv4MaxSize > 0 {
		return nil
	} else {
		return ErrNotSupported
	}
})

// Probes whether the kernel supports BIG TCP IPv6.
var HaveBIGTCPIPv6 = sync.OnceValue(func() error {
	link, err := safenetlink.LinkByName("lo")
	if err != nil {
		return err
	}
	// Kernel commit 89527be8d8d6 ("net: add IFLA_TSO_{MAX_SIZE|SEGS} attributes").
	// Patch 01/13 of the series "tcp: BIG TCP implementation".
	if link.Attrs().TSOMaxSize > 0 {
		return nil
	} else {
		return ErrNotSupported
	}
})

// Probes whether the kernel supports BIG TCP for VXLAN and GENEVE.
var HaveBIGTCPTunnel = sync.OnceValue(func() error {
	ns, err := netns.New()
	if err != nil {
		return fmt.Errorf("create netns: %w", err)
	}
	defer ns.Close()

	var h *netlink.Handle
	if err := ns.Do(func() (err error) {
		h, err = netlink.NewHandle()
		return err
	}); err != nil {
		return fmt.Errorf("create netlink handle: %w", err)
	}
	defer h.Close()

	const probeNetdev = "probe"

	dev := &netlink.Geneve{
		LinkAttrs: netlink.LinkAttrs{
			Name: probeNetdev,
		},
		Dport: defaults.TunnelPortGeneve,
	}

	if err := h.LinkAdd(dev); err != nil {
		return fmt.Errorf("failed to create a probe GENEVE device: %w", err)
	}

	link, err := safenetlink.WithRetryResult(func() (netlink.Link, error) {
		//nolint:forbidigo
		return h.LinkByName(probeNetdev)
	})
	if err != nil {
		return fmt.Errorf("failed to fetch the probe GENEVE device: %w", err)
	}

	// Kernel commit 03ebe91b0f61 ("geneve: Enable BIG TCP packets").
	// Patch 08/09 of the series "BIG TCP for UDP tunnels".
	//
	// VXLAN tunnels are less suitable as a probe, because they may call
	// netif_inherit_tso_max() and inherit tso_max_size from the physical
	// device, which is likely to be bigger than 64k, even before the kernel
	// support for BIG TCP for VXLAN has been added. Setting gso_max_size
	// to a bigger value on such kernels doesn't make it work, but leads to
	// packet drops instead.
	//
	// GENEVE, on the other hand, doesn't do netif_inherit_tso_max(), so we
	// can reliably check its tso_max_size (65536 meaning pre BIG TCP
	// support; 524280 meaning post BIG TCP support).
	if link.Attrs().TSOMaxSize > bigtcp.GROGSOLegacyMaxSize {
		return nil
	} else {
		return ErrNotSupported
	}
})

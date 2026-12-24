// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xdp

import (
	"errors"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
)

func mustXDPProgram(t *testing.T, name string) *ebpf.Program {
	t.Helper()
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.XDP, Name: name, Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}, License: "Apache-2.0"})
	if err != nil {
		t.Skipf("xdp programs not supported: %s", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func getLink(tb testing.TB, l netlink.Link) netlink.Link {
	tb.Helper()
	result, err := netlink.LinkByIndex(l.Attrs().Index)
	require.NoError(tb, err)
	return result
}

// Attach a program to a clean dummy device, no replacing necessary.
func TestPrivilegedAttachXDP(t *testing.T) {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	ns := netns.NewNetNS(t)
	ns.Do(func() error {
		lo, err := netlink.LinkByName("lo")
		require.NoError(t, err)
		prog := mustXDPProgram(t, "test")
		basePath := testutils.TempBPFFS(t)

		require.NoError(t, AttachXDPProgram(logger, lo, prog, "test", basePath, link.XDPGenericMode))

		return nil
	})
}

// Replace an existing program attached using netlink attach.
func TestPrivilegedAttachXDPWithPreviousAttach(t *testing.T) {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	ns := netns.NewNetNS(t)
	ns.Do(func() error {
		lo, err := netlink.LinkByName("lo")
		require.NoError(t, err)
		prog := mustXDPProgram(t, "test")
		basePath := testutils.TempBPFFS(t)

		require.NoError(t, netlink.LinkSetXdpFdWithFlags(lo, prog.FD(), int(link.XDPGenericMode)))
		require.NoError(t, AttachXDPProgram(logger, lo, prog, "test", basePath, link.XDPGenericMode))

		return nil
	})
}

// On kernels that support it, make sure an existing bpf_link can be updated.
func TestPrivilegedAttachXDPWithExistingLink(t *testing.T) {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	ns := netns.NewNetNS(t)
	ns.Do(func() error {
		lo, err := netlink.LinkByName("lo")
		require.NoError(t, err)
		prog := mustXDPProgram(t, "test")

		// Probe XDP bpf_link support by manually attaching a Program and
		// immediately closing the link when it succeeds.
		l, err := link.AttachXDP(link.XDPOptions{
			Program:   prog,
			Interface: lo.Attrs().Index,
			Flags:     link.XDPGenericMode,
		})
		if errors.Is(err, ebpf.ErrNotSupported) {
			t.Skip("bpf_link is not supported")
		}
		require.NoError(t, err)
		require.NoError(t, l.Close())

		basePath := testutils.TempBPFFS(t)
		pinDir := bpf.DeviceLinksDir(basePath, lo.Attrs().Name)
		require.NoError(t, bpf.MkdirBPF(pinDir))

		// At this point, we know bpf_link is supported, so attachXDPProgram should
		// use it.
		require.NoError(t, AttachXDPProgram(logger, lo, prog, "test", pinDir, link.XDPGenericMode))

		// Attach the same program again. This should update the existing link.
		require.NoError(t, AttachXDPProgram(logger, lo, prog, "test", pinDir, link.XDPGenericMode))

		// Detach the program.
		require.NoError(t, DetachXDP(lo.Attrs().Name, basePath, "test"))

		return nil
	})
}

// Detach an XDP program that was attached using netlink.
func TestPrivilegedDetachXDPWithPreviousAttach(t *testing.T) {
	testutils.PrivilegedTest(t)

	ns := netns.NewNetNS(t)
	ns.Do(func() error {
		lo, err := netlink.LinkByName("lo")
		require.NoError(t, err)
		prog := mustXDPProgram(t, "test")
		basePath := testutils.TempBPFFS(t)

		require.NoError(t, netlink.LinkSetXdpFdWithFlags(lo, prog.FD(), int(link.XDPGenericMode)))
		require.True(t, getLink(t, lo).Attrs().Xdp.Attached)

		// Detach with the wrong name, leaving the program attached.
		require.NoError(t, DetachXDP(lo.Attrs().Name, basePath, "foo"))
		require.True(t, getLink(t, lo).Attrs().Xdp.Attached)

		require.NoError(t, DetachXDP(lo.Attrs().Name, basePath, "test"))
		require.False(t, getLink(t, lo).Attrs().Xdp.Attached)

		return nil
	})
}

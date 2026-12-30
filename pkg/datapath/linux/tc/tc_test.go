// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tc

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/hive/hivetest"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
)

func TestIsCiliumFilter(t *testing.T) {
	require.True(t, IsCiliumFilter(&netlink.BpfFilter{Name: "cil_from_netdev"}))
	require.False(t, IsCiliumFilter(&netlink.BpfFilter{Name: "other_cil_program"}))
	require.False(t, IsCiliumFilter(&netlink.BpfFilter{}))
}

func mustTCProgram(tb testing.TB) *ebpf.Program {
	tb.Helper()
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.SchedCLS,
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
		License:      "Apache-2.0",
	})
	if err != nil {
		tb.Skipf("tc programs not supported: %s", err)
	}
	tb.Cleanup(func() { p.Close() })
	return p
}

func TestPrivilegedAttachDetachTCProgram(t *testing.T) {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	ns := netns.NewNetNS(t)
	ns.Do(func() error {
		lo, err := safenetlink.LinkByName("lo")
		require.NoError(t, err)
		prog := mustTCProgram(t)

		require.NoError(t, UpsertProgram(logger, lo, prog, "cil_test", netlink.HANDLE_MIN_EGRESS, 1))
		hasFilters, err := HasCiliumFilters(lo, netlink.HANDLE_MIN_EGRESS)
		require.NoError(t, err)
		require.True(t, hasFilters)

		require.NoError(t, RemoveFilters(lo, netlink.HANDLE_MIN_EGRESS))
		hasFilters, err = HasCiliumFilters(lo, netlink.HANDLE_MIN_EGRESS)
		require.NoError(t, err)
		require.False(t, hasFilters)

		return nil
	})
}

func TestPrivilegedHasCiliumTCFilters(t *testing.T) {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	ns := netns.NewNetNS(t)
	ns.Do(func() error {
		lo, err := safenetlink.LinkByName("lo")
		require.NoError(t, err)
		// Test if function succeeds and returns false if no filters are attached
		hasFilters, err := HasCiliumFilters(lo, netlink.HANDLE_MIN_EGRESS)
		require.NoError(t, err)
		require.False(t, hasFilters)

		prog := mustTCProgram(t)

		err = UpsertProgram(logger, lo, prog, "no_prefix_test", netlink.HANDLE_MIN_EGRESS, 1)
		require.NoError(t, err)

		// Test if function succeeds and return false if no filter with 'cil' prefix is attached
		hasFilters, err = HasCiliumFilters(lo, netlink.HANDLE_MIN_EGRESS)
		require.NoError(t, err)
		require.False(t, hasFilters)

		err = UpsertProgram(logger, lo, prog, "cil_test", netlink.HANDLE_MIN_EGRESS, 1)
		require.NoError(t, err)

		// Test if function succeeds and return true if filter with 'cil' prefix is attached
		hasFilters, err = HasCiliumFilters(lo, netlink.HANDLE_MIN_EGRESS)
		require.NoError(t, err)
		require.True(t, hasFilters)

		return nil
	})
}

func TestPrivilegedCleanupStaleTCFilters(t *testing.T) {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	netns.NewNetNS(t).Do(func() error {
		lo, err := safenetlink.LinkByName("lo")
		require.NoError(t, err)
		prog := mustTCProgram(t)

		// Attach 2 filters with a name that doesn't match the prefix, so they're
		// not implicitly cleaned up.
		require.NoError(t, UpsertProgram(logger, lo, prog, "cil_test_1", netlink.HANDLE_MIN_EGRESS, 1))
		require.NoError(t, UpsertProgram(logger, lo, prog, "cil_test_2", netlink.HANDLE_MIN_EGRESS, 2))

		filters, err := safenetlink.FilterList(lo, netlink.HANDLE_MIN_EGRESS)
		require.NoError(t, err)
		require.Len(t, filters, 1)

		require.EqualValues(t, 2, filters[0].Attrs().Priority)

		return nil
	})
}

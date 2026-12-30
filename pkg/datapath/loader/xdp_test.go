// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"iter"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/bpf"
	xdplink "github.com/cilium/cilium/pkg/datapath/linux/xdp"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
)

func TestPrivilegedMaybeUnloadObsoleteXDPPrograms(t *testing.T) {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	basePath := testutils.TempBPFFS(t)
	prog := mustXDPProgram(t, symbolFromHostNetdevXDP)
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "veth"},
		PeerName:  "peer",
	}

	ns := netns.NewNetNS(t)
	ns.Do(func() error {
		require.NoError(t, netlink.LinkAdd(veth))

		loLinkPath := bpffsDeviceLinksDir(basePath, lo)
		require.NoError(t, bpf.MkdirBPF(loLinkPath))
		vethLinkPath := bpffsDeviceLinksDir(basePath, veth)
		require.NoError(t, bpf.MkdirBPF(vethLinkPath))

		// need to use symbolFromHostNetdevXDP as progName here as maybeUnloadObsoleteXDPPrograms explicitly uses that name.
		require.NoError(t, xdplink.AttachXDPProgram(logger, lo, prog, symbolFromHostNetdevXDP, loLinkPath, link.XDPGenericMode))
		require.NoError(t, xdplink.AttachXDPProgram(logger, veth, prog, symbolFromHostNetdevXDP, vethLinkPath, link.XDPGenericMode))

		// Clean up all interfaces except lo.
		maybeUnloadObsoleteXDPPrograms(logger, []string{lo.Attrs().Name}, option.XDPModeLinkGeneric, basePath)

		// Wait for veth to be detached.
		require.NoError(t, testutils.WaitUntil(func() bool {
			obsolete := getLink(t, veth)
			if obsolete.Attrs().Xdp == nil {
				return false
			}

			return !obsolete.Attrs().Xdp.Attached
		}, time.Second))

		// Wait for lo to be attached.
		attached := getLink(t, lo)
		require.NotNil(t, attached.Attrs().Xdp)
		require.True(t, attached.Attrs().Xdp.Attached)

		return nil
	})
}

func getLink(tb testing.TB, link netlink.Link) netlink.Link {
	tb.Helper()

	req, err := netlink.LinkByIndex(link.Attrs().Index)
	require.NoError(tb, err)

	return req
}

func TestXDPPermutations(t *testing.T) {
	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{
			"xdp": {Type: ebpf.XDP},
			// Make sure non-XDP programs are not modified by the permutations.
			"other": {Type: ebpf.SocketFilter},
		},
	}

	expected := []struct {
		attachType ebpf.AttachType
		flags      uint32
	}{
		{attachType: ebpf.AttachNone, flags: 0},
		{attachType: ebpf.AttachXDP, flags: 0},
		{attachType: ebpf.AttachXDP, flags: unix.BPF_F_XDP_HAS_FRAGS},
		{attachType: ebpf.AttachNone, flags: unix.BPF_F_XDP_HAS_FRAGS},
	}

	next, stop := iter.Pull2(xdpPermutations(spec))
	defer stop()

	for _, exp := range expected {
		_, got, ok := next()
		assert.True(t, ok)

		xdp := got.Programs["xdp"]
		assert.Equal(t, exp.attachType, xdp.AttachType)
		assert.Equal(t, exp.flags, xdp.Flags)

		other := got.Programs["other"]
		assert.Equal(t, ebpf.AttachNone, other.AttachType)
		assert.Equal(t, uint32(0), other.Flags)
	}

	_, _, ok := next()
	assert.False(t, ok)
}

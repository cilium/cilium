// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package dnsproxy

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/datapath/linux/linux_defaults"
	"github.com/cilium/cilium/pkg/fqdn/proxy/ipfamily"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
)

func TestPrivilegedUpstreamSocketOptions(t *testing.T) {
	testutils.PrivilegedTest(t)
	oldMode, oldBPF := option.Config.DNSProxyEnableTransparentMode, option.Config.EnableBPFTProxy
	t.Cleanup(func() {
		option.Config.DNSProxyEnableTransparentMode, option.Config.EnableBPFTProxy = oldMode, oldBPF
	})
	option.Config.DNSProxyEnableTransparentMode = true
	const id = identity.NumericIdentity(12345)
	for _, tt := range []struct {
		name                           string
		transparent, bpf               bool
		wantTransparent, wantReusePort int
	}{
		{"node-local", false, false, 0, 0},
		{"pod", true, false, 1, 1},
		{"node-local-bpf", false, true, 0, 0},
		{"pod-bpf", true, true, 1, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			option.Config.EnableBPFTProxy = tt.bpf
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
			require.NoError(t, err)
			defer unix.Close(fd)
			require.NoError(t, setSoMarks(fd, ipfamily.IPv4(), id, tt.transparent))
			check := func(level, name, want int) {
				t.Helper()
				got, err := unix.GetsockoptInt(fd, level, name)
				require.NoError(t, err)
				require.Equal(t, want, got, "socket option %d", name)
			}
			check(unix.SOL_SOCKET, unix.SO_MARK, int(linux_defaults.MakeMagicMark(linux_defaults.MagicMarkEgress, id)))
			check(unix.IPPROTO_IP, unix.IP_TRANSPARENT, tt.wantTransparent)
			check(unix.SOL_SOCKET, unix.SO_REUSEADDR, tt.wantTransparent)
			check(unix.SOL_SOCKET, unix.SO_REUSEPORT, tt.wantReusePort)
		})
	}
}

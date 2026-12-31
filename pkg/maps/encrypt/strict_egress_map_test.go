// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package encrypt

import (
	"context"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
)

func setupStrictEgressTest(t *testing.T) {
	testutils.PrivilegedTest(t)

	logger := hivetest.Logger(t)
	bpf.CheckOrMountFS(logger, "")
	require.NoError(t, rlimit.RemoveMemlock())

	t.Cleanup(func() {
		os.Remove(bpf.MapPath(logger, StrictEgressMapName))
	})
}

func startStrictEgressHive(t *testing.T, cfg *option.DaemonConfig) (*StrictEgressManager, func(), error) {
	var manager *StrictEgressManager
	h := hive.New(
		registry.Cell,
		cell.Provide(func() *option.DaemonConfig { return cfg }),
		StrictEgressCell,
		cell.Invoke(func(m *StrictEgressManager) { manager = m }),
	)

	logger := hivetest.Logger(t)
	if err := h.Start(logger, context.TODO()); err != nil {
		return nil, nil, err
	}
	return manager, func() { require.NoError(t, h.Stop(logger, context.TODO())) }, nil
}

func dumpStrictEgressMap(t *testing.T, m *bpf.Map) []string {
	var prefixes []string
	require.NoError(t, m.DumpWithCallback(func(key bpf.MapKey, _ bpf.MapValue) {
		prefixes = append(prefixes, key.String())
	}))
	return prefixes
}

func lookupStrictEgressMap(m *bpf.Map, addr string) bool {
	a := netip.MustParseAddr(addr)
	_, err := m.Lookup(newStrictEgressKey(netip.PrefixFrom(a, a.BitLen())))
	return err == nil
}

func TestPrivilegedStrictEgressMap(t *testing.T) {
	setupStrictEgressTest(t)

	cfg := &option.DaemonConfig{
		EnableEncryptionStrictModeEgress: true,
		EncryptionStrictEgressCIDRs: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.42/24"),
			netip.MustParsePrefix("203.0.113.0/24"),
		},
	}
	manager, stop, err := startStrictEgressHive(t, cfg)
	require.NoError(t, err)

	require.FileExists(t, bpf.MapPath(hivetest.Logger(t), StrictEgressMapName))
	require.Equal(t, uint32(2), manager.m.MaxEntries())
	// Host bits are masked.
	require.ElementsMatch(t, []string{"192.0.2.0/24", "203.0.113.0/24"}, dumpStrictEgressMap(t, manager.m))
	require.True(t, lookupStrictEgressMap(manager.m, "192.0.2.1"))
	require.True(t, lookupStrictEgressMap(manager.m, "203.0.113.1"))
	require.False(t, lookupStrictEgressMap(manager.m, "198.51.100.1"))
	stop()

	// The map is recreated on start, so entries from a previous run are gone.
	cfg.EncryptionStrictEgressCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	manager, stop, err = startStrictEgressHive(t, cfg)
	require.NoError(t, err)
	require.Equal(t, uint32(1), manager.m.MaxEntries())
	require.Equal(t, []string{"198.51.100.0/24"}, dumpStrictEgressMap(t, manager.m))
	stop()
}

func TestPrivilegedStrictEgressMapAddressFamilies(t *testing.T) {
	setupStrictEgressTest(t)

	manager, stop, err := startStrictEgressHive(t, &option.DaemonConfig{
		EnableEncryptionStrictModeEgress: true,
		EncryptionStrictEgressCIDRs: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("2001:db8::/64"),
		},
	})
	require.NoError(t, err)
	defer stop()

	require.ElementsMatch(t, []string{"0.0.0.0/0", "2001:db8::/64"}, dumpStrictEgressMap(t, manager.m))
	require.True(t, lookupStrictEgressMap(manager.m, "192.0.2.1"))
	require.True(t, lookupStrictEgressMap(manager.m, "2001:db8::1"))
	require.False(t, lookupStrictEgressMap(manager.m, "2001:db8:1::1"))
	// Entries only match addresses of their own family, even a catch-all
	// IPv4 prefix doesn't match IPv6 addresses.
	require.False(t, lookupStrictEgressMap(manager.m, "::1"))
	require.False(t, lookupStrictEgressMap(manager.m, "c000:201::"))
}

func TestPrivilegedStrictEgressMapDisabled(t *testing.T) {
	setupStrictEgressTest(t)

	manager, stop, err := startStrictEgressHive(t, &option.DaemonConfig{})
	require.NoError(t, err)
	require.Nil(t, manager.m)
	stop()
}

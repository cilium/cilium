// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	dpbpf "github.com/cilium/cilium/bpf"
	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/datapath/loader/metrics"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/testutils"
)

const contextTimeout = 60 * time.Second

func TestMain(m *testing.M) {
	if !testutils.IsPrivileged() {
		os.Exit(m.Run())
	}

	// initBpffs deletes tc/globals, which other privileged test packages pin into concurrently.
	root, err := os.MkdirTemp("", "cilium-loader-bpffs-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to create bpffs mount point:", err)
		os.Exit(1)
	}
	if err := unix.Mount(root, root, "bpf", 0, ""); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to mount bpffs:", err)
		os.Exit(1)
	}
	bpf.CheckOrMountFS(slog.New(slog.NewTextHandler(os.Stderr, nil)), root)

	code := m.Run()

	if err := unix.Unmount(root, unix.MNT_DETACH); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to unmount bpffs:", err)
	}
	if err := os.Remove(root); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to remove bpffs mount point:", err)
	}
	os.Exit(code)
}

func initEndpoint(tb testing.TB, ep *testutils.TestEndpoint) {
	testutils.PrivilegedTest(tb)

	require.NoError(tb, rlimit.RemoveMemlock())

	ep.State = tb.TempDir()
	for _, iface := range []string{ep.InterfaceName(), defaults.SecondHostDevice} {
		link := netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{
				Name: iface,
			},
		}
		if err := netlink.LinkAdd(&link); err != nil {
			if !os.IsExist(err) {
				tb.Fatalf("Failed to add link: %s", err)
			}
		}
		tb.Cleanup(func() {
			if err := netlink.LinkDel(&link); err != nil {
				tb.Fatalf("Failed to delete link: %s", err)
			}
		})
	}
}

func initBpffs(tb testing.TB) {
	testutils.PrivilegedTest(tb)

	tb.Helper()

	require.NoError(tb, bpf.MkdirBPF(bpf.TCGlobalsPath()))
	require.NoError(tb, bpf.MkdirBPF(bpf.CiliumPath()))

	tb.Cleanup(func() {
		require.NoError(tb, os.RemoveAll(bpf.TCGlobalsPath()))
		require.NoError(tb, os.RemoveAll(bpf.CiliumPath()))
	})
}

func testReloadDatapath(t *testing.T, ep *testutils.TestEndpoint) {
	initBpffs(t)

	ctx, cancel := context.WithTimeout(context.Background(), contextTimeout)
	defer cancel()
	stats := &metrics.SpanStat{}

	l := newTestLoader(t)
	// We want to be sure that during loading specs are immutable.
	endpointBefore, err := loadEmbeddedSpec(endpointObj)
	require.NoError(t, err)
	hostBefore, err := loadEmbeddedSpec(hostEndpointObj)
	require.NoError(t, err)
	require.NoError(t, l.ReloadDatapath(ctx, ep, &localNodeConfig, stats))
	requireCollectionSpecEqual(t, endpointBefore, l.objCache.getEndpointSpec())
	requireCollectionSpecEqual(t, hostBefore, l.objCache.getHostEndpointSpec())
}

// TestPrivilegedLoadDefaultEndpoint checks that the embedded datapath can be loaded.
func TestPrivilegedLoadDefaultEndpoint(t *testing.T) {
	ep := testutils.NewTestEndpoint(t)
	initEndpoint(t, &ep)
	testReloadDatapath(t, &ep)
}

// TestPrivilegedLoadHostEndpoint checks that the embedded host datapath can be loaded.
func TestPrivilegedLoadHostEndpoint(t *testing.T) {
	hostEp := testutils.NewTestHostEndpoint(t)
	initEndpoint(t, &hostEp)

	testReloadDatapath(t, &hostEp)
}

// TestPrivilegedReload loads and attaches the embedded datapath twice.
func TestPrivilegedReload(t *testing.T) {
	ep := testutils.NewTestEndpoint(t)
	initEndpoint(t, &ep)

	logger := hivetest.Logger(t)
	l, err := safenetlink.LinkByName(ep.InterfaceName())
	require.NoError(t, err)

	tmp := testutils.TempBPFFS(t)

	object, err := dpbpf.Collections.ReadFile(endpointObj)
	require.NoError(t, err)
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	require.NoError(t, err)

	for range 2 {
		coll, commit, err := bpf.LoadCollection(logger, spec, &bpf.CollectionOptions{
			CollectionOptions: ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: tmp}},
		})
		require.NoError(t, err)

		require.NoError(t, attachSKBProgram(logger, l, coll.Programs[symbolFromEndpoint],
			symbolFromEndpoint, tmp, netlink.HANDLE_MIN_INGRESS, true))
		require.NoError(t, attachSKBProgram(logger, l, coll.Programs[symbolToEndpoint],
			symbolToEndpoint, tmp, netlink.HANDLE_MIN_EGRESS, true))

		require.NoError(t, commit())

		coll.Close()
	}
}

// BenchmarkPrivilegedReplaceDatapath benchmarks loading the embedded program into the kernel.
func BenchmarkPrivilegedReplaceDatapath(b *testing.B) {
	tmp := testutils.TempBPFFS(b)

	ep := testutils.NewTestEndpoint(b)
	initEndpoint(b, &ep)

	logger := hivetest.Logger(b)
	object, err := dpbpf.Collections.ReadFile(endpointObj)
	if err != nil {
		b.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		b.Fatal(err)
	}

	for b.Loop() {
		coll, commit, err := bpf.LoadCollection(logger, spec, &bpf.CollectionOptions{
			CollectionOptions: ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: tmp}},
		})
		if err != nil {
			b.Fatal(err)
		}
		if err := commit(); err != nil {
			b.Fatalf("committing bpf pins: %s", err)
		}
		coll.Close()
	}
}

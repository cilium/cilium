// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	statedbReconciler "github.com/cilium/statedb/reconciler"
	"github.com/spf13/afero"

	"github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/linux/bigtcp"
	fakebigtcp "github.com/cilium/cilium/pkg/datapath/linux/bigtcp/fake"
	linuxConfig "github.com/cilium/cilium/pkg/datapath/linux/config"
	routeReconciler "github.com/cilium/cilium/pkg/datapath/linux/route/reconciler"
	"github.com/cilium/cilium/pkg/datapath/linux/sysctl"
	"github.com/cilium/cilium/pkg/datapath/loader/types"
	plugin "github.com/cilium/cilium/pkg/datapath/plugins/types"
	"github.com/cilium/cilium/pkg/datapath/prefilter"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/endpointstate"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/maps/registry"
	fakenode "github.com/cilium/cilium/pkg/node/fake"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/promise"
)

var (
	templateIPv4 = [4]byte{192, 0, 2, 3}
	templateIPv6 = [16]byte{0x20, 0x01, 0xdb, 0x8, 0x0b, 0xad, 0xca, 0xfe, 0x60, 0x0d, 0xbe, 0xe2, 0x0b, 0xad, 0xca, 0xfe}

	localNodeConfig = config.Config{
		NodeIPv4:            netip.AddrFrom4([4]byte(templateIPv4)),
		CiliumInternalIPv4:  netip.AddrFrom4([4]byte(templateIPv4)),
		ServiceLoopbackIPv4: netip.AddrFrom4(templateIPv4),
		ServiceLoopbackIPv6: netip.AddrFrom16(templateIPv6),
		HostEndpointID:      1,
		EnableIPv4:          true,
	}
)

func configWriterForTest(t testing.TB) linuxConfig.Writer {
	t.Helper()

	cfg, err := linuxConfig.NewHeaderfileWriter(linuxConfig.WriterParams{
		NodeAddressing: fakenode.NewAddressing(),
		Sysctl:         nil,
	})
	if err != nil {
		t.Fatalf("failed to create header file writer: %v", err)
	}
	return cfg
}

func setupLoaderDirectories(tb testing.TB) {
	option.Config.DryMode = true
	option.Config.BpfDir = filepath.Join("..", "..", "..", "bpf")
	option.Config.StateDir = tb.TempDir()
	tb.Cleanup(func() {
		option.Config.DryMode = false
		option.Config.BpfDir = ""
		option.Config.StateDir = ""
	})
}

func newTestLoader(tb testing.TB) *loader {
	setupLoaderDirectories(tb)

	var l *loader
	h := hive.New(
		cell.Invoke(func(ld types.Loader) {
			l = ld.(*loader)
		}),
		Cell,

		routeReconciler.TableCell,
		cell.Provide(func() (_ statedbReconciler.Reconciler[*routeReconciler.DesiredRoute]) {
			return nil
		}),
		cell.Provide(tables.NewDeviceTable), cell.Provide(statedb.RWTable[*tables.Device].ToTable),
		registry.Cell,
		cell.Provide(func() (
			sysctl.Sysctl,
			linuxConfig.Writer,
			*config.NodeConfigNotifier,
			promise.Promise[endpointstate.Restorer],
			prefilter.PreFilter,
		) {
			resolver, promise := promise.New[endpointstate.Restorer]()
			resolver.Resolve(&FakeRestorer{})
			return sysctl.NewDirectSysctl(afero.NewOsFs(), "/proc"),
				configWriterForTest(tb),
				&config.NodeConfigNotifier{},
				promise,
				&FakePreFilter{}
		}),
		cell.Provide(func() bigtcp.Config {
			return &fakebigtcp.Config{}
		}),
		cell.Provide(func() plugin.HooksStatusWriter {
			return &fakeHooksStatusWriter{}
		}),
	)
	log := hivetest.Logger(tb)
	if err := h.Populate(log); err != nil {
		tb.Fatal(err)
	}

	if err := h.Start(log, context.Background()); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := h.Stop(log, context.Background()); err != nil {
			tb.Fatal(err)
		}
	})

	return l
}

type FakeRestorer struct{}

func (fr *FakeRestorer) WaitForEndpointRestoreWithoutRegeneration(ctx context.Context) error {
	return nil
}

func (fr *FakeRestorer) WaitForEndpointRestore(ctx context.Context) error { return nil }

func (fr *FakeRestorer) WaitForInitialPolicy(ctx context.Context) error { return nil }

type FakePreFilter struct{}

func (fpf *FakePreFilter) Enabled() bool { return true }

func (fpf *FakePreFilter) Dump(to []string) ([]string, int64) { return nil, 0 }

func (fpf *FakePreFilter) Insert(revision int64, cidrs []net.IPNet) error { return nil }

func (fpf *FakePreFilter) Delete(revision int64, cidrs []net.IPNet) error { return nil }

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package networkdriver

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	uhive "github.com/cilium/hive"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/networkdriver/networkconfig"
	"github.com/cilium/cilium/pkg/networkdriver/types"
)

// newRoute creates a new static route. An empty gateway means the route is direct.
func newRoute(destination, gateway string) types.StaticRoute {
	return types.StaticRoute(newRouteSpec(destination, gateway))
}

// newRouteSpec creates a new network config route entry. An empty gateway means the route is direct.
func newRouteSpec(destination, gateway string) networkconfig.IPStaticRouteSpec {
	var gw *netip.Addr
	if gateway != "" {
		gw = new(netip.MustParseAddr(gateway))
	}
	return networkconfig.IPStaticRouteSpec{
		Destination: netip.MustParsePrefix(destination),
		Gateway:     gw,
	}
}

// newIPSpec creates a new network config entry.
func newIPSpec(cidr string, prefixLength int, routes ...networkconfig.IPStaticRouteSpec) networkconfig.IPSpec {
	return networkconfig.IPSpec{
		CIDR:         netip.MustParsePrefix(cidr),
		PrefixLength: &prefixLength,
		Routes:       routes,
	}
}

// newNetworkConfig creates a new network config containing the given entries.
func newNetworkConfig(ipv4, ipv6 []networkconfig.IPSpec) networkconfig.LocalResourceNetworkConfig {
	// note: the type of the spec is not exported, so it cannot be used in a composite literal.
	var netConf networkconfig.LocalResourceNetworkConfig
	netConf.Name = "test-network-config"
	netConf.Spec.IPv4 = ipv4
	netConf.Spec.IPv6 = ipv6
	return netConf
}

// newNetworkConfigTable returns an empty network config table, registered in the given database
// without the k8s reflector: the tests add the network configs themselves.
func newNetworkConfigTable(tb testing.TB, db *statedb.DB) statedb.Table[networkconfig.LocalResourceNetworkConfig] {
	tb.Helper()

	var table statedb.Table[networkconfig.LocalResourceNetworkConfig]
	require.NoError(tb, uhive.New(
		cell.Provide(func() *statedb.DB { return db }),
		cell.Provide(
			networkconfig.NewTable,
			statedb.RWTable[networkconfig.LocalResourceNetworkConfig].ToTable,
		),
		cell.Invoke(func(tbl statedb.Table[networkconfig.LocalResourceNetworkConfig]) {
			table = tbl
		}),
	).Populate(hivetest.Logger(tb)))
	return table
}

func TestApplyNetworkConfig(t *testing.T) {
	dualStackConfig := types.DeviceConfig{
		IPv4Addr: netip.MustParsePrefix("10.20.0.5/32"),
		IPv6Addr: netip.MustParsePrefix("fd00:20::5/128"),
	}

	tests := []struct {
		name         string
		netConf      networkconfig.LocalResourceNetworkConfig
		config       types.DeviceConfig
		wantAlloc    allocation
		wantWarnings int
		wantErr      string
	}{
		{
			name: "prefix lengths and routes of both families",
			netConf: newNetworkConfig(
				[]networkconfig.IPSpec{newIPSpec("10.20.0.0/16", 20, newRouteSpec("10.40.0.0/16", "10.20.0.1"))},
				[]networkconfig.IPSpec{newIPSpec("fd00:20::/48", 56, newRouteSpec("fd00:30::/48", "fd00:20::1"))},
			),
			config: dualStackConfig,
			wantAlloc: allocation{
				Config: types.DeviceConfig{
					IPv4Addr: netip.MustParsePrefix("10.20.0.5/20"),
					IPv6Addr: netip.MustParsePrefix("fd00:20::5/56"),
				},
				StaticRoutes: []types.StaticRoute{
					newRoute("10.40.0.0/16", "10.20.0.1"),
					newRoute("fd00:30::/48", "fd00:20::1"),
				},
			},
		},
		{
			name: "no entry contains the addresses",
			netConf: newNetworkConfig(
				[]networkconfig.IPSpec{newIPSpec("10.99.0.0/16", 20, newRouteSpec("10.40.0.0/16", "10.99.0.1"))},
				nil,
			),
			config:       dualStackConfig,
			wantAlloc:    allocation{Config: dualStackConfig},
			wantWarnings: 2,
		},
		{
			name: "no entry contains the ipv6 address",
			netConf: newNetworkConfig(
				[]networkconfig.IPSpec{newIPSpec("10.20.0.0/16", 20, newRouteSpec("10.40.0.0/16", "10.20.0.1"))},
				nil,
			),
			config: dualStackConfig,
			wantAlloc: allocation{
				Config: types.DeviceConfig{
					IPv4Addr: netip.MustParsePrefix("10.20.0.5/20"),
					IPv6Addr: dualStackConfig.IPv6Addr,
				},
				StaticRoutes: []types.StaticRoute{newRoute("10.40.0.0/16", "10.20.0.1")},
			},
			wantWarnings: 1,
		},
		{
			name: "ipv6 entry without routes keeps the ipv4 routes",
			netConf: newNetworkConfig(
				[]networkconfig.IPSpec{newIPSpec("10.20.0.0/16", 20, newRouteSpec("10.40.0.0/16", "10.20.0.1"))},
				[]networkconfig.IPSpec{newIPSpec("fd00:20::/48", 56)},
			),
			config: dualStackConfig,
			wantAlloc: allocation{
				Config: types.DeviceConfig{
					IPv4Addr: netip.MustParsePrefix("10.20.0.5/20"),
					IPv6Addr: netip.MustParsePrefix("fd00:20::5/56"),
				},
				StaticRoutes: []types.StaticRoute{newRoute("10.40.0.0/16", "10.20.0.1")},
			},
		},
		{
			name: "route without gateway",
			netConf: newNetworkConfig(
				[]networkconfig.IPSpec{newIPSpec("10.20.0.0/16", 20, newRouteSpec("10.40.0.0/16", ""))},
				nil,
			),
			config: types.DeviceConfig{IPv4Addr: dualStackConfig.IPv4Addr},
			wantAlloc: allocation{
				Config:       types.DeviceConfig{IPv4Addr: netip.MustParsePrefix("10.20.0.5/20")},
				StaticRoutes: []types.StaticRoute{newRoute("10.40.0.0/16", "")},
			},
		},
		{
			name: "prefix length not valid for the address family",
			netConf: newNetworkConfig(
				[]networkconfig.IPSpec{newIPSpec("10.20.0.0/16", 40)},
				nil,
			),
			config:    dualStackConfig,
			wantAlloc: allocation{Config: dualStackConfig},
			wantErr:   "invalid entry prefix length 40",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			driver := &Driver{logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
			alloc := allocation{Config: tc.config}

			err := driver.applyNetworkConfig(t.Context(), &tc.netConf, &alloc)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, tc.wantAlloc, alloc)
			assert.Equal(t, tc.wantWarnings, strings.Count(logs.String(), "level=WARN"))
		})
	}
}

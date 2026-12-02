// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gc

import (
	"github.com/cilium/hive/cell"

	"github.com/cilium/cilium/pkg/datapath/mapsweeper"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/option"
)

var Cell = cell.Module(
	"ct-nat-map-gc",
	"Garbage collection of CT and NAT maps",

	cell.Provide(
		// Provide the interface uses to start the GC logic. This hack
		// should be removed once all dependencies have been modularized,
		// and we can start the GC through a Start hook.
		// TODO: GH-33557: Add a hook for purge events to replace ctmap.PurgeHook.
		func(gc *GC) ctmap.GCRunner { return gc },

		// Register the CT stats maps for removal when not in use. This lives
		// here as ctmap can't import mapsweeper, which depends on it.
		disabledStatsMapsHook,
	),

	cell.ProvidePrivate(
		newGC,

		// Register the signal handler for CT and NAT fill-up signals.
		newSignalHandler,
		// Provide the reduced interface used by the GC logic.
		func(mgr endpointmanager.EndpointManager) EndpointManager { return mgr },
	),
	cell.Config(config{
		ConntrackGCInterval:    0,
		ConntrackGCMaxInterval: 0,
	}),
)

func disabledStatsMapsHook(cfg *option.DaemonConfig) mapsweeper.DisabledMapsHookOut {
	return mapsweeper.DisabledMapsHookOut{
		DisabledMapsHook: func() []string {
			return ctmap.DisabledStatsMaps(cfg.IPv4Enabled(), cfg.IPv6Enabled(), cfg.BPFConntrackDirAccounting)
		},
	}
}

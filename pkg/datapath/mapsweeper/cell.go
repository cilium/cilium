// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package mapsweeper

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"

	"github.com/cilium/cilium/pkg/datapath/linux/bandwidth"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/endpointstate"
	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/maps/policymap"
	"github.com/cilium/cilium/pkg/promise"
)

var Cell = cell.Module(
	"map-sweeper",
	"Cleanup of stale and disabled BPF maps",
	cell.Invoke(
		registerMapSweeper,
		registerBandwidthEdtInitializer,
	),
)

// DisabledMapsHookOut allows other modules to contribute hooks that return
// additional BPF map names to remove during disabled map cleanup.
type DisabledMapsHookOut struct {
	cell.Out

	DisabledMapsHook DisabledMapsHook `group:"disabled-maps-hooks"`
}

type mapSweeperParams struct {
	cell.In

	Logger   *slog.Logger
	JobGroup job.Group

	EndpointRestorerPromise promise.Promise[endpointstate.Restorer]
	EndpointManager         endpointmanager.EndpointManager
	BandwidthManager        bandwidth.Manager
	LBConfig                loadbalancer.Config
	KPRConfig               kpr.KPRConfig
	DisabledMapsHooks       []DisabledMapsHook `group:"disabled-maps-hooks"`
	PolicyMapFactory        policymap.Factory
}

func registerMapSweeper(params mapSweeperParams) {
	ms := newMapSweeper(
		params.Logger,
		&EndpointMapManager{
			logger:          params.Logger,
			EndpointManager: params.EndpointManager,
		},
		params.LBConfig,
		params.KPRConfig,
		params.PolicyMapFactory)
	ms.disabledMapsHooks = params.DisabledMapsHooks

	params.JobGroup.Add(job.OneShot("cleanup", func(ctx context.Context, health cell.Health) error {
		restorer, err := params.EndpointRestorerPromise.Await(ctx)
		if err != nil {
			return fmt.Errorf("failed to wait for endpoint restorer: %w", err)
		}

		if err := restorer.WaitForEndpointRestore(ctx); err != nil {
			return fmt.Errorf("failed to wait for endpoint restoration: %w", err)
		}

		ms.CollectStaleMapGarbage()
		ms.RemoveDisabledMaps()

		return nil
	}))
}

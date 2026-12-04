// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xds

import (
	"log/slog"

	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/k8s/watchers"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/ztunnel/config"
	"github.com/cilium/cilium/pkg/ztunnel/table"
)

var Cell = cell.Module(
	"ztunnel-xds",
	"ztunnel certificate authority and control plane",
	cell.Provide(NewServer),
	cell.Provide(func(x *Server) chan *EndpointEvent {
		if x == nil {
			return nil
		}
		return x.endpointEventChan
	}),
	metrics.Metric(NewMetrics),
)

type xdsServerParams struct {
	cell.In

	Lifecycle              cell.Lifecycle
	DB                     *statedb.DB
	Logger                 *slog.Logger
	EPManager              endpointmanager.EndpointManager
	LocalNodeStore         *node.LocalNodeStore
	K8sWatcher             *watchers.K8sWatcher
	Config                 config.Config
	EnrolledNamespaceTable statedb.RWTable[*table.EnrolledNamespace]
	Metrics                *Metrics
}

func NewServer(params xdsServerParams) *Server {
	if !params.Config.EnableZTunnel {
		return nil
	}
	params.Metrics.Enable()

	server := newServer(
		params.Logger,
		params.DB,
		params.EPManager,
		params.LocalNodeStore,
		params.K8sWatcher.GetK8sCiliumEndpointsWatcher(),
		params.EnrolledNamespaceTable,
		params.Config.EndpointEventChannelBufferSize,
		params.Metrics,
	)

	params.Lifecycle.Append(cell.Hook{
		OnStart: func(hc cell.HookContext) error {
			if err := server.Serve(hc); err != nil {
				params.Logger.Error("failed to start ztunnel gRPC server", logfields.Error, err)
			}
			return nil
		},
		OnStop: func(_ cell.HookContext) error {
			server.GracefulStop()
			return nil
		},
	})

	return server
}

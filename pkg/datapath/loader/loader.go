// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"log/slog"
	"sync"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/bpf"
	datapathconfig "github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/linux/bigtcp"
	"github.com/cilium/cilium/pkg/datapath/linux/config"
	routeReconciler "github.com/cilium/cilium/pkg/datapath/linux/route/reconciler"
	"github.com/cilium/cilium/pkg/datapath/linux/sysctl"
	"github.com/cilium/cilium/pkg/datapath/loader/types"
	"github.com/cilium/cilium/pkg/datapath/prefilter"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/endpointstate"
	"github.com/cilium/cilium/pkg/maps/callsmap"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/promise"
)

const (
	dirIngress = "ingress"
	dirEgress  = "egress"
)

// loader is a wrapper structure around operations related to compiling,
// loading, and reloading datapath programs.
type loader struct {
	logger *slog.Logger

	registry *registry.MapRegistry

	hostDpInitializedOnce sync.Once
	hostDpInitialized     chan struct{}

	sysctl              sysctl.Sysctl
	prefilter           prefilter.PreFilter
	compilationLock     types.CompilationLock
	configWriter        config.Writer
	nodeConfigNotifier  *datapathconfig.NodeConfigNotifier
	bpfCollectionLoader *bpfCollectionLoader

	db           *statedb.DB
	devices      statedb.Table[*tables.Device]
	routeManager *routeReconciler.DesiredRouteManager

	// We get the specs once during loader initialization and cache them here
	objCache *objectCache
}

type Params struct {
	cell.In

	MapRegistry        *registry.MapRegistry
	JobGroup           job.Group
	Logger             *slog.Logger
	Sysctl             sysctl.Sysctl
	Prefilter          prefilter.PreFilter
	CompilationLock    types.CompilationLock
	ConfigWriter       config.Writer
	NodeConfigNotifier *datapathconfig.NodeConfigNotifier
	RouteManager       *routeReconciler.DesiredRouteManager
	DB                 *statedb.DB
	Devices            statedb.Table[*tables.Device]
	EPRestorer         promise.Promise[endpointstate.Restorer]
	BIGTCPConfig       bigtcp.Config

	// Force map initialisation before loader.
	bpf.MapGroup
}

// newLoader returns a new loader.
func newLoader(p Params) (*loader, error) {
	objCache, err := newObjectCache()
	if err != nil {
		return nil, err
	}

	registerRouteInitializer(p)
	collLoader := newBPFCollectionLoader(
		option.Config.EnableDatapathPlugins,
		bpffsPluginsOperationsDir(bpf.CiliumPath()),
	)
	collLoader.runGC(p.Logger, p.JobGroup)
	return &loader{
		logger:              p.Logger,
		registry:            p.MapRegistry,
		sysctl:              p.Sysctl,
		hostDpInitialized:   make(chan struct{}),
		prefilter:           p.Prefilter,
		compilationLock:     p.CompilationLock,
		configWriter:        p.ConfigWriter,
		nodeConfigNotifier:  p.NodeConfigNotifier,
		routeManager:        p.RouteManager,
		bpfCollectionLoader: collLoader,
		db:                  p.DB,
		objCache:            objCache,
		devices:             p.Devices,
	}, nil
}

// CallsMapPath gets the BPF Calls Map for the endpoint with the specified ID.
func (l *loader) CallsMapPath(id uint16) string {
	return bpf.LocalMapPath(l.logger, callsmap.MapName, id)
}

// HostDatapathInitialized returns a channel which is closed when the
// host datapath has been loaded for the first time.
func (l *loader) HostDatapathInitialized() <-chan struct{} {
	return l.hostDpInitialized
}

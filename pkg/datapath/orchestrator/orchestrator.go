// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"sync/atomic"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/stream"
	"github.com/spf13/pflag"

	"github.com/cilium/cilium/daemon/cmd/cni"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/connector"
	"github.com/cilium/cilium/pkg/datapath/iptables"
	"github.com/cilium/cilium/pkg/datapath/linux/bandwidth"
	"github.com/cilium/cilium/pkg/datapath/linux/bigtcp"
	"github.com/cilium/cilium/pkg/datapath/linux/device"
	ipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/types"
	"github.com/cilium/cilium/pkg/datapath/linux/sysctl"
	"github.com/cilium/cilium/pkg/datapath/loader/metrics"
	loader "github.com/cilium/cilium/pkg/datapath/loader/types"
	plugin "github.com/cilium/cilium/pkg/datapath/plugins/types"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/datapath/xdp"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	endpoint "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/loadbalancer/redirectpolicy"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maglev"
	"github.com/cilium/cilium/pkg/maps/act"
	"github.com/cilium/cilium/pkg/maps/ipbypass"
	"github.com/cilium/cilium/pkg/maps/multicast"
	"github.com/cilium/cilium/pkg/mtu"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/nodediscovery"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/proxy"
	"github.com/cilium/cilium/pkg/rate"
	"github.com/cilium/cilium/pkg/svcrouteconfig"
	"github.com/cilium/cilium/pkg/time"
	wgTypes "github.com/cilium/cilium/pkg/wireguard/types"
)

const (
	// minReinitInterval is the minimum interval to wait between reinitializations.
	minReinitInterval = 500 * time.Millisecond

	// reinitRetryDuration is the time to wait before retrying failed reinitialization.
	reinitRetryDuration = 10 * time.Second

	// datapathInitDeadline matches the default startupProbe budget, failureThreshold 300 at periodSeconds 2.
	datapathInitDeadline = 10 * time.Minute

	// datapathReadyTimeout bounds how long the agent readiness is held back waiting for the endpoint
	// template. It matches the endpoint creation timeout of the CNI plugin, beyond which waiting
	// longer would not help, and it must stay well below datapathInitDeadline.
	datapathReadyTimeout = 90 * time.Second
)

var DefaultConfig = Config{
	// By default the masquerading IP is the primary IP address of the device in
	// question.
	DeriveMasqIPAddrFromDevice: "",
}

type Config struct {
	// DeriveMasqIPAddrFromDevice specifies which device's IP addr is used for BPF masquerade.
	// This is a hidden option and by default not set. Only needed in very specific setups
	// with ECMP and multiple devices.
	// See commit d204d789746b1389cc2ba02fdd55b81a2f55b76e for original context.
	// This can be removed once https://github.com/cilium/cilium/issues/17158 is resolved.
	DeriveMasqIPAddrFromDevice string
}

func (def Config) Flags(flags *pflag.FlagSet) {
	const deriveFlag = "derive-masq-ip-addr-from-device"
	flags.String(
		deriveFlag, def.DeriveMasqIPAddrFromDevice,
		"Device name from which Cilium derives the IP addr for BPF masquerade")
	flags.MarkHidden(deriveFlag)
}

type orchestrator struct {
	params orchestratorParams

	initDone              bool
	dpInitialized         chan struct{}
	trigger               chan reinitializeRequest
	latestLocalNodeConfig atomic.Pointer[config.Config]
}

type reinitializeRequest struct {
	ctx     context.Context
	errChan chan error
}

type orchestratorParams struct {
	cell.In

	Config              Config
	Log                 *slog.Logger
	Loader              loader.Loader
	ClusterInfo         cmtypes.ClusterInfo
	TunnelConfig        tunnel.Config
	OldMTU              mtu.MTU
	MTU                 statedb.Table[mtu.RouteMTU]
	IPTablesManager     iptables.Manager
	Proxy               *proxy.Proxy
	DB                  *statedb.DB
	Devices             statedb.Table[*tables.Device]
	NodeAddresses       statedb.Table[tables.NodeAddress]
	Sysctl              sysctl.Sysctl
	DirectRoutingDevice tables.DirectRoutingDevice
	LocalNodeStore      *node.LocalNodeStore
	NodeDiscovery       *nodediscovery.NodeDiscovery
	JobGroup            job.Group
	Lifecycle           cell.Lifecycle
	EndpointManager     endpointmanager.EndpointManager
	ConfigPromise       promise.Promise[*option.DaemonConfig]
	DatapathReady       promise.Resolver[cni.DatapathReady]
	XDPConfig           xdp.Config
	LBConfig            loadbalancer.Config
	LRPConfig           redirectpolicy.Config
	KPRConfig           kpr.KPRConfig
	SvcRouteConfig      svcrouteconfig.RoutesConfig
	MaglevConfig        maglev.Config
	WgAgent             wgTypes.Agent
	IPsecConfig         ipsec.Config
	BandwidthManager    bandwidth.Manager
	BIGTCPConfig        bigtcp.Config
	ConnectorConfig     connector.Config
	PluginRegistry      plugin.Registry
	MulticastConfig     multicast.Config
	ACTConfig           act.Config
	IPBypassConfig      ipbypass.Config
}

func newOrchestrator(params orchestratorParams) *orchestrator {
	o := &orchestrator{
		params:        params,
		trigger:       make(chan reinitializeRequest, 1),
		dpInitialized: make(chan struct{}),
	}

	params.JobGroup.Add(job.OneShot("datapath-device-reconciler", o.reconcileDatapathDevices))
	params.JobGroup.Add(job.OneShot("datapath-reconciler", o.reconciler, job.WithShutdown()))
	params.JobGroup.Add(job.OneShot("precompile-endpoint-template", o.precompileEndpointTemplate))

	return o
}

func (o *orchestrator) reconcileDatapathDevices(ctx context.Context, health cell.Health) error {
	agentConfig, err := o.params.ConfigPromise.Await(ctx)
	if err != nil {
		return fmt.Errorf("failed to get agent config: %w", err)
	}

	limiter := rate.NewLimiter(5*time.Second, 1)

	for {
		var err error
		rxn := o.params.DB.ReadTxn()
		mtuRoute, _, watch, found := o.params.MTU.GetWatch(rxn, mtu.MTURouteByPrefix(mtu.DefaultPrefixV4))
		if !found {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-watch:
				continue
			}
		}

		// Reinitialize the host device with the current MTU.
		err = o.params.Loader.ReinitializeHostDev(ctx, mtuRoute.DeviceMTU)
		if err != nil {
			health.Degraded("failed to reinitialize host device", err)
			goto errcheck
		}

		// If encap protocol is enabled, setup the tunnel device. If disabled, remove it.
		err = device.SetupTunnelDevice(
			o.params.Log,
			o.params.Sysctl,
			o.params.TunnelConfig.EncapProtocol(),
			o.params.TunnelConfig.Port(),
			o.params.TunnelConfig.SrcPortLow(),
			o.params.TunnelConfig.SrcPortHigh(),
			mtuRoute.DeviceMTU,
			o.params.BIGTCPConfig,
		)
		if err != nil {
			health.Degraded("failed to setup tunnel device", err)
			goto errcheck
		}

		// If IPIP devices are enabled, setup the IPIP devices. If disabled, remove them.
		err = device.SetupIPIPDevices(
			o.params.Log,
			o.params.Sysctl,
			agentConfig.IPv4Enabled() && agentConfig.UnsafeDaemonConfigOption.EnableIPIPDevices,
			agentConfig.IPv6Enabled() && agentConfig.UnsafeDaemonConfigOption.EnableIPIPDevices,
			mtuRoute.DeviceMTU,
		)
		if err != nil {
			health.Degraded("failed to setup IPIP devices", err)
			goto errcheck
		}

	errcheck:
		if err == nil {
			health.OK("datapath devices reconciled")
		}

		// Limit reconciliation rate in both success and error cases.
		if limitErr := limiter.Wait(ctx); limitErr != nil && ctx.Err() != nil {
			return ctx.Err()
		}

		// Retry on error
		if err != nil {
			continue
		}

		// On success wait for MTU changes before reconciling again.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-watch:
			continue
		}
	}
}

// precompileEndpointTemplate compiles the bpf_lxc template as soon as the datapath is initialized.
// Once the compile is over, successfully or not, or datapathReadyTimeout has elapsed, the agent
// may be ready and the CNI configuration may be written.
// todo(ekoops): remove this once BPF objects get pre-compiled.
func (o *orchestrator) precompileEndpointTemplate(ctx context.Context, health cell.Health) error {
	// A canceled job means the agent is stopping, which must not write the CNI configuration.
	resolve := func() {
		if ctx.Err() == nil {
			o.params.DatapathReady.Resolve(cni.DatapathReady{})
		}
	}

	// The compile goes on if it takes longer: only the readiness stops waiting for it.
	timer := time.AfterFunc(datapathReadyTimeout, func() {
		o.params.Log.Info("Endpoint template not compiled in time, no longer holding back the readiness",
			logfields.Timeout, datapathReadyTimeout,
		)
		resolve()
	})
	defer timer.Stop()

	health.OK("Waiting for the datapath")
	select {
	case <-o.dpInitialized:
	case <-ctx.Done():
		return ctx.Err()
	}

	health.OK("Pre-compiling the endpoint template")
	err := o.params.Loader.PrecompileEndpointTemplate(ctx)
	resolve()
	return err
}

func (o *orchestrator) reconciler(ctx context.Context, health cell.Health) error {
	// We depend on settings modified by the Daemon startup. Once the Deamon is initialized this promise
	// is resolved and we are guaranteed to have the correct settings.
	health.OK("Waiting for agent config")
	agentConfig, err := o.params.ConfigPromise.Await(ctx)
	if err != nil {
		return fmt.Errorf("failed to get agent config: %w", err)
	}

	// Wait until the local node has the loopback IP and internal IP (cilium_host) allocated before
	// proceeding. These are needed by the config file writer and we cannot proceed without them.
	health.OK("Waiting for Cilium internal IP")
	localNodes := stream.ToTruncatingChannel(ctx,
		stream.Filter(o.params.LocalNodeStore,
			func(n node.LocalNode) bool {
				if agentConfig.EnableIPv4 {
					loopback := n.Local.ServiceLoopbackIPv4.IsValid()
					ipv4GW := n.GetCiliumInternalIPv4().IsValid()
					ipv4Range := n.IPv4AllocCIDR.IsValid()
					if !ipv4GW || !ipv4Range || !loopback {
						return false
					}
				}
				if agentConfig.EnableIPv6 {
					loopback := n.Local.ServiceLoopbackIPv6.IsValid()
					ipv6GW := n.GetCiliumInternalIPv6().IsValid()
					if !ipv6GW || !loopback {
						return false
					}
				}
				return true
			}))
	localNode, ok := <-localNodes
	if !ok {
		// Context cancelled.
		return nil
	}

	health.OK("Waiting for plugin registry")
	if err := o.params.PluginRegistry.Sync(ctx); err != nil {
		return fmt.Errorf("waiting for plugin registry: %w", err)
	}

	health.OK("Waiting for datapath devices")
	limiter := rate.NewLimiter(minReinitInterval, 1)
	if err := o.waitForDatapathDevices(ctx, health, agentConfig); err != nil {
		return err
	}

	var (
		request          = reinitializeRequest{ctx: ctx}
		retryChan        <-chan time.Time
		firstInitFailure time.Time
		giveUp           error
	)
	for {
		watches, err := o.reconcile(ctx, localNode, health, agentConfig, request)
		if err != nil {
			// Only the first initialization gets a deadline; a later failure keeps the last good config.
			if !o.initDone && !errors.Is(err, context.Canceled) {
				if firstInitFailure.IsZero() {
					firstInitFailure = time.Now()
				} else if waited := time.Since(firstInitFailure); waited > datapathInitDeadline {
					giveUp = fmt.Errorf("datapath not initialized after %s: %w", waited.Round(time.Second), err)
				}
			}
			retryChan = time.After(reinitRetryDuration)
		}

		if request.errChan != nil {
			request.errChan <- err
			close(request.errChan)
		}
		request = reinitializeRequest{ctx: ctx}

		if giveUp != nil {
			return giveUp
		}

		// Wait on all event sources with a single select. The statedb watch
		// channels are variable in number, so the select is built with reflect;
		// the index of each case is derived from the statement that adds it.
		cases := make([]reflect.SelectCase, 0, 4+len(watches))
		add := func(ch any) int {
			cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(ch)})
			return len(cases) - 1
		}
		ctxCase := add(ctx.Done())
		retryCase := add(retryChan)
		localNodesCase := add(localNodes)
		triggerCase := add(o.trigger)
		for _, watch := range watches {
			add(watch)
		}

		chosen, value, ok := reflect.Select(cases)
		switch chosen {
		case ctxCase:
			return ctx.Err()
		case retryCase:
			// Retry immediately after the rate limiter below.
		case localNodesCase:
			if !ok {
				// localNodes is closed when ctx is cancelled.
				return ctx.Err()
			}
			localNode = value.Interface().(node.LocalNode)
		case triggerCase:
			request = value.Interface().(reinitializeRequest)
		}

		// Limit the rate at which we reinitialize and to give the devs&addrs
		// a chance to settle down.
		if err := limiter.Wait(ctx); err != nil {
			return err
		}
	}
}

func (o *orchestrator) reconcile(
	ctx context.Context,
	localNode node.LocalNode,
	health cell.Health,
	agentConfig *option.DaemonConfig,
	request reinitializeRequest,
) ([]<-chan struct{}, error) {
	var (
		prevConfig      *config.Config
		localNodeConfig config.Config
		watches         []<-chan struct{}
	)
	rxn := o.params.DB.ReadTxn()

	localNodeConfig, localNodeConfigWatches, err := newLocalNodeConfig(
		ctx,
		option.Config,
		localNode,
		o.params.Sysctl,
		o.params.ClusterInfo,
		o.params.TunnelConfig,
		rxn,
		o.params.DirectRoutingDevice,
		o.params.Devices,
		o.params.NodeAddresses,
		o.params.Config.DeriveMasqIPAddrFromDevice,
		o.params.XDPConfig,
		o.params.LBConfig,
		o.params.LRPConfig.IsEnabled(),
		o.params.KPRConfig,
		o.params.SvcRouteConfig,
		o.params.MaglevConfig,
		o.params.MTU,
		o.params.WgAgent,
		o.params.IPsecConfig,
		o.params.BandwidthManager.Enabled(),
		o.params.ConnectorConfig,
		o.params.PluginRegistry.Plugins(),
		o.params.MulticastConfig.MulticastEnabled,
		o.params.ACTConfig.EnableActiveConnectionTracking,
		o.params.IPBypassConfig.EnableIPBypass,
	)
	watches = append(watches, localNodeConfigWatches...)
	if err != nil {
		health.Degraded("failed to get local node configuration", err)
		o.params.Log.Warn("Failed to construct local node configuration", logfields.Error, err)
		return watches, err
	}

	// Reinitializing is expensive, only do so if the configuration has changed.
	prevConfig = o.latestLocalNodeConfig.Load()
	if prevConfig != nil && prevConfig.DeepEqual(&localNodeConfig) {
		return watches, nil
	}

	err = o.reinitialize(request.ctx, &localNodeConfig)
	if err != nil {
		o.params.Log.Warn("Failed to initialize datapath, retrying later",
			logfields.Error, err,
			logfields.RetryDelay, reinitRetryDuration,
		)
		health.Degraded("Failed to reinitialize datapath", err)
		return watches, err
	}

	health.OK("OK")
	return watches, nil
}

// waitForDatapathDevices blocks until datapath owned devices (cilium_*) are present in the devices table.
func (o *orchestrator) waitForDatapathDevices(
	ctx context.Context,
	health cell.Health,
	agentConfig *option.DaemonConfig,
) error {
	for {
		var nok bool
		rxt := o.params.DB.ReadTxn()
		watchSet := statedb.NewWatchSet()

		if _, _, watch, ok := o.params.Devices.GetWatch(rxt, tables.DeviceByName(defaults.HostDevice)); !ok {
			nok = true
			watchSet.Add(watch)
		}

		if _, _, watch, ok := o.params.Devices.GetWatch(rxt, tables.DeviceByName(defaults.SecondHostDevice)); !ok {
			nok = true
			watchSet.Add(watch)
		}

		switch o.params.TunnelConfig.EncapProtocol() {
		case tunnel.Geneve:
			if _, _, watch, ok := o.params.Devices.GetWatch(rxt, tables.DeviceByName(defaults.GeneveDevice)); !ok {
				nok = true
				watchSet.Add(watch)
			}
		case tunnel.VXLAN:
			if _, _, watch, ok := o.params.Devices.GetWatch(rxt, tables.DeviceByName(defaults.VxlanDevice)); !ok {
				nok = true
				watchSet.Add(watch)
			}
		}

		if agentConfig.UnsafeDaemonConfigOption.EnableIPIPDevices {
			if agentConfig.IPv4Enabled() {
				if _, _, watch, ok := o.params.Devices.GetWatch(rxt, tables.DeviceByName(defaults.IPIPv4Device)); !ok {
					nok = true
					watchSet.Add(watch)
				}
			}

			if agentConfig.IPv6Enabled() {
				if _, _, watch, ok := o.params.Devices.GetWatch(rxt, tables.DeviceByName(defaults.IPIPv6Device)); !ok {
					nok = true
					watchSet.Add(watch)
				}
			}
		}

		// If all required datapath devices are present, return immediately.
		if !nok {
			return nil
		}

		// Wait for any of the watches to expire, then wait for the minimum reinit interval to settle and rate limit.
		// If ctx is canceled or expires, Wait will return ctx.Err().
		if _, err := watchSet.Wait(ctx, minReinitInterval); err != nil {
			return err
		}
	}
}

func (o *orchestrator) DatapathInitialized() <-chan struct{} {
	return o.dpInitialized
}

// Reinitialize makes one attempt to reinitialize the datapath. If that attempt
// is usuccessful, it returns the error that occurred but the orchestrator will
// continue to attempt datapath (re)initiailization until it is successful.
func (o *orchestrator) Reinitialize(ctx context.Context) error {
	errChan := make(chan error)
	o.trigger <- reinitializeRequest{
		ctx:     ctx,
		errChan: errChan,
	}
	return <-errChan
}

func (o *orchestrator) reinitialize(ctx context.Context, localNodeConfig *config.Config) error {
	err := o.params.Loader.Reinitialize(
		ctx,
		localNodeConfig,
		o.params.TunnelConfig,
		o.params.IPTablesManager,
		o.params.Proxy,
		o.params.BIGTCPConfig,
	)
	if err == nil {
		err = o.params.ConnectorConfig.Reinitialize()
	}
	if err != nil {
		return err
	}

	// Store the latest local node configuration before triggering the regeneration and
	// before closing the dpInitialized channel. This is so the proxy methods called from
	// a different routine have the same info as the latest Reinitialize call.
	o.latestLocalNodeConfig.Store(localNodeConfig)

	if !o.initDone {
		close(o.dpInitialized)
		o.initDone = true
	}

	// Issue a regeneration for all endpoints, including the host endpoint.
	// This will eventually trigger calls to [ReloadDatapath], which will requery
	// the devices and addresses. It's guaranteed that it will use a LoaderContext
	// equal to or newer than what we saw here.
	regenRequest := &regeneration.ExternalRegenerationMetadata{
		Reason:            regeneration.ReasonDeviceConfigurationChanged,
		Message:           "Configuration or devices changed",
		RegenerationLevel: regeneration.RegenerateWithDatapath,
		ParentContext:     ctx,
	}
	o.params.EndpointManager.RegenerateAllEndpoints(regenRequest).Wait()
	return nil
}

func (o *orchestrator) ReloadDatapath(ctx context.Context, ep endpoint.Endpoint, stats *metrics.SpanStat) (string, error) {
	select {
	case <-o.dpInitialized:
	case <-ctx.Done():
		return "", ctx.Err()
	}

	return o.params.Loader.ReloadDatapath(ctx, ep, o.latestLocalNodeConfig.Load(), stats)
}

func (o *orchestrator) EndpointHash(cfg endpoint.Config) (string, error) {
	<-o.dpInitialized
	return o.params.Loader.EndpointHash(cfg, o.latestLocalNodeConfig.Load())
}

func (o *orchestrator) Unload(ep endpoint.Endpoint) {
	<-o.dpInitialized
	o.params.Loader.Unload(ep)
}

func (o *orchestrator) WriteEndpointConfig(w io.Writer, cfg endpoint.Config) error {
	<-o.dpInitialized
	return o.params.Loader.WriteEndpointConfig(w, cfg)
}

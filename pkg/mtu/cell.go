// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package mtu

import (
	"fmt"
	"log/slog"
	"strconv"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/spf13/pflag"

	"github.com/cilium/cilium/daemon/cmd/cni"
	"github.com/cilium/cilium/daemon/k8s"
	ipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/types"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
	wgTypes "github.com/cilium/cilium/pkg/wireguard/types"
)

var Cell = cell.Module(
	"mtu",
	"MTU discovery",

	cell.ProvidePrivate(NewMTUTable),
	cell.Provide(
		statedb.RWTable[RouteMTU].ToTable,
		newForCell,
	),
	cell.Invoke(newEndpointUpdater),
	cell.Config(defaultConfig),
)

type MTU interface {
	GetDeviceMTU() int
	GetRouteMTU() int
	IsEnableRouteMTUForCNIChaining() bool
	// PacketizationLayerPMTUDMode returns valid plpmtud mode as string (empty means: do not set).
	PacketizationLayerPMTUDMode() string
	PacketizationLayerPMTUDProbeFloor() int
}

type mtuParams struct {
	cell.In

	IPsec        ipsec.Agent
	CNI          cni.CNIConfigManager
	TunnelConfig tunnel.Config

	DB              *statedb.DB
	MTUTable        statedb.RWTable[RouteMTU]
	Devices         statedb.Table[*tables.Device]
	JobGroup        job.Group
	Log             *slog.Logger
	DaemonConfig    *option.DaemonConfig
	LocalCiliumNode k8s.LocalCiliumNodeResource
	WgConfig        wgTypes.Config

	Config Config
}

type Config struct {
	// Enable route MTU for pod netns when CNI chaining is used
	EnableRouteMTUForCNIChaining bool
	MTU                          int
	// PacketizationLayerPMTUDMode configures kernel packetization layer path mtu discovery on Pod netns.
	PacketizationLayerPMTUDMode string
	// PacketizationLayerPMTUDProbeFloor configures packetization layer path mtu discovery probe floor on Pod netns.
	PacketizationLayerPMTUDProbeFloor int
}

const (
	// Based on recommendation in https://datatracker.ietf.org/doc/html/rfc4821.
	defaultMTUProbeFloor = 48
)

var defaultConfig = Config{
	EnableRouteMTUForCNIChaining:      false,
	MTU:                               0,
	PacketizationLayerPMTUDMode:       plpmtudModeDisabled.String(),
	PacketizationLayerPMTUDProbeFloor: defaultMTUProbeFloor,
}

func (c Config) Flags(flags *pflag.FlagSet) {
	flags.Bool("enable-route-mtu-for-cni-chaining", c.EnableRouteMTUForCNIChaining, "Enable route MTU for pod netns when CNI chaining is used")
	flags.Int("mtu", c.MTU, "Overwrite auto-detected MTU of underlying network")
	flags.String("packetization-layer-pmtud-mode", plpmtudModeBlackhole.String(), "Enables kernel packetization layer path mtu discovery on Pod netns (if empty will use host setting)")
	flags.Int("packetization-layer-pmtud-probe-floor", c.PacketizationLayerPMTUDProbeFloor, "Configures packetization layer path mtu discovery probe floor on Pod netns (minimum 48)")
}

type plpmtudMode int

func (m plpmtudMode) String() string {
	switch m {
	case plpmtudModeDisabled:
		return "disabled"
	case plpmtudModeBlackhole:
		return "blackhole"
	case plpmtudModeAlways:
		return "always"
	default:
		return ""
	}
}

const (
	plpmtudModeDisabled  plpmtudMode = 0
	plpmtudModeBlackhole plpmtudMode = 1
	plpmtudModeAlways    plpmtudMode = 2
)

// parsePLPMTUDMode translates between valid config values (i.e. always, blackhole, disabled, unset)
// and valid sysctl integer settings - expressed as strings (empty is do not set).
func parsePLPMTUDMode(cc Config) (string, error) {
	switch cc.PacketizationLayerPMTUDMode {
	case plpmtudModeDisabled.String():
		return strconv.Itoa(int(plpmtudModeDisabled)), nil
	case plpmtudModeBlackhole.String():
		return strconv.Itoa(int(plpmtudModeBlackhole)), nil
	case plpmtudModeAlways.String():
		return strconv.Itoa(int(plpmtudModeAlways)), nil
	case "unset", "":
		return "", nil
	default:
		return "", fmt.Errorf("packetization-layer-pmtud-mode value %q must be one of always, blackhole, disabled, unset (or empty)",
			cc.PacketizationLayerPMTUDMode)
	}
}

// warnRouteMTUForCNIChaining warns when CNI chaining is combined with a feature
// adding encapsulation or encryption overhead, but the route MTU is not managed.
func warnRouteMTUForCNIChaining(p mtuParams, cc Config) {
	// With portmap, cilium-cni stays the main plugin and sets the Pod route MTU.
	if mode := p.CNI.GetChainingMode(); mode == "none" || mode == "portmap" || cc.EnableRouteMTUForCNIChaining {
		return
	}
	if netConf := p.CNI.GetCustomNetConf(); netConf != nil && netConf.EnableRouteMTU {
		return
	}
	if p.WgConfig.Enabled() || p.TunnelConfig.ShouldAdaptMTU() {
		p.Log.Warn("Encapsulation or encryption overhead is not accounted for in the Pod MTU, " +
			"which might lead to fragmentation. Consider setting cni.enableRouteMTUForCNIChaining=true")
	}
}

func newForCell(lc cell.Lifecycle, p mtuParams, cc Config) (MTU, error) {
	plpmtudMode, err := parsePLPMTUDMode(cc)
	if err != nil {
		return nil, err
	}

	c := &Configuration{}
	lc.Append(cell.Hook{
		OnStart: func(ctx cell.HookContext) error {
			tunnelOverIPv6 := option.Config.TunnelingEnabled() &&
				p.TunnelConfig.UnderlayProtocol() == tunnel.IPv6
			*c = NewConfiguration(
				p.IPsec.AuthKeySize(),
				p.IPsec.Enabled(),
				p.TunnelConfig.ShouldAdaptMTU(),
				p.WgConfig.Enabled(),
				tunnelOverIPv6,
			)

			warnRouteMTUForCNIChaining(p, cc)

			configuredMTU := cc.MTU
			if mtu := p.CNI.GetMTU(); mtu > 0 {
				configuredMTU = mtu
				p.Log.Info("Overwriting MTU based on CNI configuration", logfields.MTU, configuredMTU)
			}

			if configuredMTU == 0 {
				mgr := &MTUManager{
					mtuParams:     p,
					Config:        c,
					localNodeInit: make(chan struct{}),
				}

				p.JobGroup.Add(job.OneShot("mtu-updater", mgr.Updater))
				if mgr.needLocalCiliumNode() {
					p.JobGroup.Add(job.Observer("local-cilium-node-observer", mgr.observeLocalCiliumNode, p.LocalCiliumNode))
				}
			} else {
				p.Log.Info("Using configured MTU", logfields.MTU, configuredMTU)

				txn := p.DB.WriteTxn(p.MTUTable)
				defer txn.Abort()

				rmtu := c.Calculate(configuredMTU)

				rmtu.Prefix = DefaultPrefixV4
				_, _, err := p.MTUTable.Insert(txn, rmtu)
				if err != nil {
					return err
				}

				rmtu.Prefix = DefaultPrefixV6
				_, _, err = p.MTUTable.Insert(txn, rmtu)
				if err != nil {
					return err
				}

				txn.Commit()
			}

			return nil
		},
	})

	return &LatestMTUGetter{
		tbl:                               p.MTUTable,
		db:                                p.DB,
		isEnableRouteMTUForCNIChaining:    cc.EnableRouteMTUForCNIChaining,
		packetizationLayerPMTUDMode:       plpmtudMode,
		packetizationLayerPMTUDProbeFloor: cc.PacketizationLayerPMTUDProbeFloor,
	}, nil
}

var _ MTU = (*LatestMTUGetter)(nil)

type LatestMTUGetter struct {
	tbl                               statedb.Table[RouteMTU]
	db                                *statedb.DB
	isEnableRouteMTUForCNIChaining    bool
	packetizationLayerPMTUDMode       string
	packetizationLayerPMTUDProbeFloor int
}

func (m *LatestMTUGetter) GetDeviceMTU() int {
	rtx := m.db.ReadTxn()
	mtu, _, _ := m.tbl.Get(rtx, MTURouteByPrefix(DefaultPrefixV4))
	return mtu.DeviceMTU
}

func (m *LatestMTUGetter) GetRouteMTU() int {
	rtx := m.db.ReadTxn()
	mtu, _, _ := m.tbl.Get(rtx, MTURouteByPrefix(DefaultPrefixV4))
	return mtu.RouteMTU
}

func (m *LatestMTUGetter) IsEnableRouteMTUForCNIChaining() bool {
	return m.isEnableRouteMTUForCNIChaining
}

func (m *LatestMTUGetter) PacketizationLayerPMTUDMode() string {
	return m.packetizationLayerPMTUDMode
}

func (m *LatestMTUGetter) PacketizationLayerPMTUDProbeFloor() int {
	return max(defaultMTUProbeFloor, m.packetizationLayerPMTUDProbeFloor)
}

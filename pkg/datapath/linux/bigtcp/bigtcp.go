// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bigtcp

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/datapath/linux/bigtcp/types"
	ipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/types"
	"github.com/cilium/cilium/pkg/datapath/linux/probes"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
)

const (
	defaultMaxSize = types.GROGSOLegacyMaxSize
	bigTCPMaxSize  = 196608
)

var defaultUserConfig = UserConfig{
	EnableIPv6BIGTCP: false,
	EnableIPv4BIGTCP: false,
}

var Cell = cell.Module(
	"bigtcp",
	"BIG TCP support",

	cell.Config(defaultUserConfig),
	cell.Provide(newBIGTCP,
		func(c UserConfig) Features { return c }),
	cell.Invoke(func(Config) {}),
)

// Config will never confuse anyone. After all, it is similar but not
// identical to bigtcp.Config.
type Config interface {
	Features

	GetGROIPv6MaxSize() int
	GetGSOIPv6MaxSize() int
	GetGROIPv4MaxSize() int
	GetGSOIPv4MaxSize() int
}

func newDefaultConfiguration(userConfig UserConfig) *config {
	return &config{
		UserConfig:     userConfig,
		groIPv4MaxSize: 0,
		gsoIPv4MaxSize: 0,
		groIPv6MaxSize: 0,
		gsoIPv6MaxSize: 0,
	}
}

// Configuration is the BIG TCP configuration. The values are finalized after
// BIG TCP has started and must not be read before that.
type config struct {
	UserConfig

	// gsoIPv{4,6}MaxSize is the GSO maximum size used when configuring
	// devices.
	//
	// Note that this is a singleton for the process including this
	// package. This means, for instance, that when using this from the
	// ``pkg/plugins/*`` sources, it will not respect the settings
	// configured inside the ``daemon/``.
	gsoIPv4MaxSize int
	gsoIPv6MaxSize int

	// groIPv{4,6}MaxSize is the GRO maximum size used when configuring
	// devices.
	//
	// Note that this is a singleton for the process including this
	// package. This means, for instance, that when using this from the
	// ``pkg/plugins/*`` sources, it will not respect the settings
	// configured inside the ``daemon/``.
	groIPv4MaxSize int
	groIPv6MaxSize int
}

func (c *config) GetGROIPv6MaxSize() int {
	return c.groIPv6MaxSize
}

func (c *config) GetGSOIPv6MaxSize() int {
	return c.gsoIPv6MaxSize
}

func (c *config) GetGROIPv4MaxSize() int {
	return c.groIPv4MaxSize
}

func (c *config) GetGSOIPv4MaxSize() int {
	return c.gsoIPv4MaxSize
}

// SetGROGSOIPv6MaxSize sets the IPv6 GRO and GSO max sizes of device. It is a
// no-op when both already match, as read by getGROMaxSize and getGSOMaxSize,
// and returns nil when the device does not exist. On error, the GRO max size
// may already have been changed.
func SetGROGSOIPv6MaxSize(log *slog.Logger, device string, GROMaxSize, GSOMaxSize int) error {
	link, err := safenetlink.LinkByName(device)
	if err != nil {
		log.Warn("Link does not exist",
			logfields.Device, device,
			logfields.Error, err,
		)
		return nil
	}

	// The check below is needed to avoid trying to change GSO/GRO max sizes
	// when that is not necessary (the current size matches the target size).
	// Compare against the same values as the ones read at startup.
	gsoMaxSize, _, _ := getGSOMaxSize(link.Attrs())
	groMaxSize, _, _ := getGROMaxSize(link.Attrs())
	if groMaxSize == GROMaxSize && gsoMaxSize == GSOMaxSize {
		return nil
	}

	err = netlink.LinkSetGROMaxSize(link, GROMaxSize)
	if err != nil {
		return err
	}

	return netlink.LinkSetGSOMaxSize(link, GSOMaxSize)
}

// SetGROGSOIPv4MaxSize is the IPv4 counterpart of SetGROGSOIPv6MaxSize.
func SetGROGSOIPv4MaxSize(log *slog.Logger, device string, GROMaxSize, GSOMaxSize int) error {
	link, err := safenetlink.LinkByName(device)
	if err != nil {
		log.Warn("Link does not exist",
			logfields.Device, device,
			logfields.Error, err,
		)
		return nil
	}

	// The check below is needed to avoid trying to change GSO/GRO max sizes
	// when that is not necessary (the current size matches the target size).
	// Compare against the same values as the ones read at startup, which
	// default to 65536 on kernels without gro/gso_ipv4_max_size.
	_, gsoMaxSize, _ := getGSOMaxSize(link.Attrs())
	_, groMaxSize, _ := getGROMaxSize(link.Attrs())
	if groMaxSize == GROMaxSize && gsoMaxSize == GSOMaxSize {
		return nil
	}

	err = netlink.LinkSetGROIPv4MaxSize(link, GROMaxSize)
	if err != nil {
		return err
	}

	return netlink.LinkSetGSOIPv4MaxSize(link, GSOMaxSize)
}

// Probes whether the kernel supports BIG TCP IPv4.
func supportsBIGTCPIPv4(log *slog.Logger) bool {
	if err := probes.HaveBIGTCPIPv4(); err != nil {
		if !errors.Is(err, probes.ErrNotSupported) {
			log.Warn("Failed to probe kernel support for BIG TCP IPv4: " + err.Error())
		}
		return false
	}
	return true
}

// Probes whether the kernel supports BIG TCP IPv6.
func supportsBIGTCPIPv6(log *slog.Logger) bool {
	if err := probes.HaveBIGTCPIPv6(); err != nil {
		if !errors.Is(err, probes.ErrNotSupported) {
			log.Warn("Failed to probe kernel support for BIG TCP IPv6: " + err.Error())
		}
		return false
	}
	return true
}

// Probes whether the kernel supports BIG TCP for VXLAN and GENEVE.
func supportsBIGTCPTunnel(log *slog.Logger) (bool, error) {
	log.Debug("Probing kernel support for BIG TCP for UDP tunnels")
	result := true
	if err := probes.HaveBIGTCPTunnel(); err != nil {
		if !errors.Is(err, probes.ErrNotSupported) {
			log.Warn("Failed to probe kernel support for BIG TCP for UDP tunnels: " + err.Error())
			return false, err
		}
		result = false
	}
	log.Info("Probed kernel support for BIG TCP for UDP tunnels",
		logfields.State, result,
	)
	return result, nil
}

// Returns the current gso_max_size (IPv6), gso_ipv4_max_size (IPv4) and
// tso_max_size (the limit for both) from attrs.
// If gso_ipv4_max_size is not supported, fall back to GSO_LEGACY_MAX_SIZE = 65536.
// If tso_max_size is not supported, fall back to GSO_LEGACY_MAX_SIZE = 65536.
func getGSOMaxSize(attrs *netlink.LinkAttrs) (int, int, int) {
	gsoMaxSizeIPv6 := int(attrs.GSOMaxSize)
	gsoMaxSizeIPv4 := int(attrs.GSOIPv4MaxSize)
	if gsoMaxSizeIPv4 == 0 {
		// IFLA_GSO_IPV4_MAX_SIZE is at least MAX_TCP_HEADER + 1.
		// Assume old kernel without gso_ipv4_max_size.
		gsoMaxSizeIPv4 = defaultMaxSize
	}
	tsoMaxSize := int(attrs.TSOMaxSize)
	if tsoMaxSize == 0 {
		// Assume old kernel without tso_max_size and return its limit.
		tsoMaxSize = defaultMaxSize
	}
	return gsoMaxSizeIPv6, gsoMaxSizeIPv4, tsoMaxSize
}

// Returns the current gro_max_size (IPv6), gro_ipv4_max_size (IPv4) and their
// limit from attrs.
// If gro_ipv4_max_size is not supported, fall back to GRO_LEGACY_MAX_SIZE = 65536.
func getGROMaxSize(attrs *netlink.LinkAttrs) (int, int, int) {
	groMaxSizeIPv6 := int(attrs.GROMaxSize)
	groMaxSizeIPv4 := int(attrs.GROIPv4MaxSize)
	if groMaxSizeIPv4 == 0 && attrs.GSOIPv4MaxSize == 0 {
		// While gro_ipv4_max_size can be set to zero, gso_ipv4_max_size can't, and both
		// were added in the same kernel commit. Check gso_ipv4_max_size to determine
		// whether it's an old kernel without gro_ipv4_max_size.
		groMaxSizeIPv4 = defaultMaxSize
	}
	// The limit for gro_max_size is hardcoded in the kernel as GRO_MAX_SIZE = 8 * 65535.
	return groMaxSizeIPv6, groMaxSizeIPv4, 8 * 65535
}

type params struct {
	cell.In

	Log          *slog.Logger
	DaemonConfig *option.DaemonConfig
	UserConfig   UserConfig
	IPsecConfig  ipsec.Config
	LBConfig     loadbalancer.Config
	TunnelConfig tunnel.Config
	DB           *statedb.DB
	Devices      statedb.Table[*tables.Device]
}

// Formats an error with a clear message distinguishing between a failed kernel
// probe and one that detected missing BIG TCP support.
func formatBIGTCPError(context string, err error) error {
	if err != nil {
		return fmt.Errorf("BIG TCP %s: kernel probe failed: %w", context, err)
	}
	return fmt.Errorf("BIG TCP %s requires kernel 7.3 or newer", context)
}

func validateConfig(
	cfg UserConfig,
	daemonCfg *option.DaemonConfig,
	ipsecCfg ipsec.Config,
	tunnelConfig tunnel.Config,
	dsrDispatch string,
	bigtcpTunnel func() (bool, error),
) error {
	if cfg.EnableIPv6BIGTCP || cfg.EnableIPv4BIGTCP {
		if ipsecCfg.Enabled() {
			return errors.New("BIG TCP is not supported with encryption enabled")
		}
		if daemonCfg.UnsafeDaemonConfigOption.EnableHostLegacyRouting {
			return errors.New("BIG TCP is not supported with legacy host routing")
		}

		// Check all configurations where Cilium creates tunnel devices
		// that don't support BIG TCP.
		if dsrDispatch == loadbalancer.DSRDispatchIPIP {
			return errors.New("bpf-lb-dsr-dispatch ipip creates IPIP tunnels that aren't compatible with BIG TCP")
		}
		if tunnelConfig.EncapProtocol() != tunnel.Disabled {
			if ok, err := bigtcpTunnel(); !ok {
				return formatBIGTCPError("in tunneling mode", err)
			}
		}
		if dsrDispatch != loadbalancer.DSRDispatchOption {
			if ok, err := bigtcpTunnel(); !ok {
				return formatBIGTCPError("with bpf-lb-dsr-dispatch geneve", err)
			}
		}
	}
	return nil
}

func newBIGTCP(lc cell.Lifecycle, p params) (Config, error) {
	bigtcpTunnel := sync.OnceValues(func() (bool, error) {
		return supportsBIGTCPTunnel(p.Log)
	})

	if err := validateConfig(p.UserConfig, p.DaemonConfig, p.IPsecConfig, p.TunnelConfig, p.LBConfig.DSRDispatch, bigtcpTunnel); err != nil {
		return nil, err
	}
	cfg := newDefaultConfiguration(p.UserConfig)
	lc.Append(cell.Hook{
		OnStart: func(cell.HookContext) error {
			startBIGTCP(p, cfg)
			return nil
		},
	})
	return cfg, nil
}

type netdevParams struct {
	name           string
	gsoMaxSizeIPv6 int
	gsoMaxSizeIPv4 int
	groMaxSizeIPv6 int
	groMaxSizeIPv4 int
}

func startBIGTCP(p params, cfg *config) {
	nativeDevices, _ := tables.SelectedDevices(p.Devices, p.DB.ReadTxn())
	deviceNames := tables.DeviceNames(nativeDevices)

	if p.UserConfig.EnableIPv4BIGTCP && !supportsBIGTCPIPv4(p.Log) {
		p.Log.Warn("Cannot enable --" + enableIPv4BIGTCPFlag + ", needs kernel 6.3 or newer")
		p.UserConfig.EnableIPv4BIGTCP = false
	}
	if p.UserConfig.EnableIPv6BIGTCP && !supportsBIGTCPIPv6(p.Log) {
		p.Log.Warn("Cannot enable --" + enableIPv6BIGTCPFlag + ", needs kernel 5.19 or newer")
		p.UserConfig.EnableIPv6BIGTCP = false
	}

	// Apply the following logic to set GSO and GRO max sizes for native
	// devices. Apply it separately for IPv6 and IPv4, IPv6 being first,
	// because backwards compatibility in the kernel adjusts the IPv4 values
	// if the IPv6 ones are set to 65536 or less.
	//
	// * If BIG TCP is enabled, find the smallest GSO/GRO IPv4/IPv6 limits
	// across all devices, additionally cap them at bigTCPMaxSize, and set
	// the max sizes to the resulting limits. Store them to be used by
	// tunnel netdevs later.
	//
	// * If BIG TCP is disabled, ensure that no devices have GSO/GRO
	// IPv4/IPv6 max sizes set to values bigger than 65536. That is, if it's
	// already bigger, lower it to 65536; if it's smaller, keep it at
	// admin's discretion, but find the lowest and store it to be used by
	// tunnel netdevs later.
	//
	// * If enabling BIG TCP fails on any device, disable it for both
	// address families and apply the disabled policy to all devices.

	origParams := []netdevParams{}
	bigtcpGSOLimit := bigTCPMaxSize
	bigtcpGROLimit := bigTCPMaxSize
	lowestGSOMaxSizeIPv6 := defaultMaxSize
	lowestGSOMaxSizeIPv4 := defaultMaxSize
	lowestGROMaxSizeIPv6 := defaultMaxSize
	lowestGROMaxSizeIPv4 := defaultMaxSize
	for _, device := range deviceNames {
		// Skip devices whose sizes can't be read rather than recording
		// placeholder values: those would lower the limits computed below
		// and be written back to the device.
		link, err := safenetlink.LinkByName(device)
		if err != nil {
			p.Log.Warn("Failed to read GRO/GSO max sizes, not configuring BIG TCP on device",
				logfields.Device, device,
				logfields.Error, err,
			)
			continue
		}
		gsoMaxSizeIPv6, gsoMaxSizeIPv4, gsoLimit := getGSOMaxSize(link.Attrs())
		groMaxSizeIPv6, groMaxSizeIPv4, groLimit := getGROMaxSize(link.Attrs())
		orig := netdevParams{
			name:           device,
			gsoMaxSizeIPv6: gsoMaxSizeIPv6,
			gsoMaxSizeIPv4: gsoMaxSizeIPv4,
			groMaxSizeIPv6: groMaxSizeIPv6,
			groMaxSizeIPv4: groMaxSizeIPv4,
		}
		origParams = append(origParams, orig)

		// In case of BIG TCP, calculate the highest max sizes allowed by all devices.
		if gsoLimit < bigtcpGSOLimit {
			bigtcpGSOLimit = gsoLimit
		}
		if groLimit < bigtcpGROLimit {
			bigtcpGROLimit = groLimit
		}

		// In case of non-BIG TCP, store the lowest max sizes to be used by the tunnel.
		if gsoMaxSizeIPv6 < lowestGSOMaxSizeIPv6 {
			lowestGSOMaxSizeIPv6 = gsoMaxSizeIPv6
		}
		if gsoMaxSizeIPv4 < lowestGSOMaxSizeIPv4 {
			lowestGSOMaxSizeIPv4 = gsoMaxSizeIPv4
		}
		if groMaxSizeIPv6 < lowestGROMaxSizeIPv6 {
			lowestGROMaxSizeIPv6 = groMaxSizeIPv6
		}
		if groMaxSizeIPv4 < lowestGROMaxSizeIPv4 {
			lowestGROMaxSizeIPv4 = groMaxSizeIPv4
		}
	}

	if err := configureDevices(p.Log, origParams,
		p.UserConfig.EnableIPv6BIGTCP, p.UserConfig.EnableIPv4BIGTCP,
		bigtcpGROLimit, bigtcpGSOLimit); err != nil {
		p.Log.Warn("Failed to enable BIG TCP, falling back to running without it",
			logfields.Error, err,
		)

		p.UserConfig.EnableIPv6BIGTCP = false
		p.UserConfig.EnableIPv4BIGTCP = false

		// Apply the disabled policy to all devices rather than restoring the
		// sizes read at startup: those may themselves exceed 65536, e.g. when
		// left over by a previous run. This also brings back the devices
		// modified before the failure.
		for _, device := range origParams {
			disableBIGTCPIPv6(p.Log, device)
			disableBIGTCPIPv4(p.Log, device)
		}
	}

	// Store the final values to be used by the tunnel, after it's known
	// whether the feature has been enabled successfully.
	//
	// p is a copy, so the flags cleared above on missing kernel support or
	// on fallback must be written back for Config to report them.
	cfg.UserConfig = p.UserConfig
	if p.UserConfig.EnableIPv6BIGTCP {
		cfg.groIPv6MaxSize = bigtcpGROLimit
		cfg.gsoIPv6MaxSize = bigtcpGSOLimit
	} else {
		cfg.groIPv6MaxSize = lowestGROMaxSizeIPv6
		cfg.gsoIPv6MaxSize = lowestGSOMaxSizeIPv6
	}
	if p.UserConfig.EnableIPv4BIGTCP {
		cfg.groIPv4MaxSize = bigtcpGROLimit
		cfg.gsoIPv4MaxSize = bigtcpGSOLimit
	} else {
		cfg.groIPv4MaxSize = lowestGROMaxSizeIPv4
		cfg.gsoIPv4MaxSize = lowestGSOMaxSizeIPv4
	}
}

// configureDevices sets the GRO/GSO max sizes of devices, IPv6 first. For each
// address family with BIG TCP enabled, it sets them to the given limits and
// stops at the first failure, returning the error and leaving the devices
// processed so far modified. For each address family with BIG TCP disabled,
// it applies the disabled policy, which can't fail.
func configureDevices(log *slog.Logger, devices []netdevParams,
	enableIPv6, enableIPv4 bool, groLimit, gsoLimit int) error {
	for _, device := range devices {
		if enableIPv6 {
			log.Info("Enabling BIG TCP IPv6",
				logfields.Device, device.name,
				logfields.GroMaxSize, groLimit,
				logfields.GsoMaxSize, gsoLimit,
			)
			if err := SetGROGSOIPv6MaxSize(log, device.name, groLimit, gsoLimit); err != nil {
				return fmt.Errorf("setting IPv6 gro_max_size and gso_max_size on %s: %w", device.name, err)
			}
		} else {
			disableBIGTCPIPv6(log, device)
		}

		if enableIPv4 {
			log.Info("Enabling BIG TCP IPv4",
				logfields.Device, device.name,
				logfields.GroMaxSize, groLimit,
				logfields.GsoMaxSize, gsoLimit,
			)
			if err := SetGROGSOIPv4MaxSize(log, device.name, groLimit, gsoLimit); err != nil {
				return fmt.Errorf("setting IPv4 gro_ipv4_max_size and gso_ipv4_max_size on %s: %w", device.name, err)
			}
		} else {
			disableBIGTCPIPv4(log, device)
		}
	}
	return nil
}

// disableBIGTCPIPv6 sets the IPv6 GRO/GSO max sizes of device to the ones read
// at startup, capped at 65536. Sizes up to 65536 are left at the admin's
// discretion. Setting them unconditionally also undoes a failed attempt at
// enabling BIG TCP, and is a no-op when they already match. Failures are only
// logged, as BIG TCP is not being enabled.
func disableBIGTCPIPv6(log *slog.Logger, device netdevParams) {
	groMaxSize := min(device.groMaxSizeIPv6, defaultMaxSize)
	gsoMaxSize := min(device.gsoMaxSizeIPv6, defaultMaxSize)
	if groMaxSize != device.groMaxSizeIPv6 || gsoMaxSize != device.gsoMaxSizeIPv6 {
		log.Info("BIG TCP IPv6 is disabled, but gro_max_size or gso_max_size is bigger than 65536: lowering",
			logfields.Device, device.name,
			logfields.GroMaxSize, device.groMaxSizeIPv6,
			logfields.GsoMaxSize, device.gsoMaxSizeIPv6,
		)
	}
	if err := SetGROGSOIPv6MaxSize(log, device.name, groMaxSize, gsoMaxSize); err != nil {
		log.Warn("Could not change IPv6 gro_max_size and gso_max_size",
			logfields.Device, device.name,
			logfields.Error, err,
		)
	}
}

// disableBIGTCPIPv4 is the IPv4 counterpart of disableBIGTCPIPv6.
func disableBIGTCPIPv4(log *slog.Logger, device netdevParams) {
	groMaxSize := min(device.groMaxSizeIPv4, defaultMaxSize)
	gsoMaxSize := min(device.gsoMaxSizeIPv4, defaultMaxSize)
	if groMaxSize != device.groMaxSizeIPv4 || gsoMaxSize != device.gsoMaxSizeIPv4 {
		log.Info("BIG TCP IPv4 is disabled, but gro_ipv4_max_size or gso_ipv4_max_size is bigger than 65536: lowering",
			logfields.Device, device.name,
			logfields.GroMaxSize, device.groMaxSizeIPv4,
			logfields.GsoMaxSize, device.gsoMaxSizeIPv4,
		)
	}
	if err := SetGROGSOIPv4MaxSize(log, device.name, groMaxSize, gsoMaxSize); err != nil {
		log.Warn("Could not change IPv4 gro_ipv4_max_size or gso_ipv4_max_size",
			logfields.Device, device.name,
			logfields.Error, err,
		)
	}
}

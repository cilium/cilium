// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package eswitch implements the switchdev (eswitch) SR-IOV device manager. It
// puts configured PFs into devlink switchdev mode, creates their VFs, and
// (optionally) builds a VLAN-filtering bridge per PF whose uplink and VF
// representors enforce per-VF VLAN isolation. VFs are published as
// ResourceSlice devices just like the legacy manager (networkdriver/sriov); only VLAN programming
// differs (bridge VLAN on the representor rather than ndo_set_vf_vlan).
package eswitch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/networkdriver/sriov"
	sriovcommon "github.com/cilium/cilium/pkg/networkdriver/sriov/common"
	"github.com/cilium/cilium/pkg/networkdriver/types"
	"github.com/cilium/cilium/pkg/time"
)

const (
	defaultScanInterval = 30 * time.Second
)

type EswitchManager struct {
	logger       *slog.Logger
	sysPath      string
	config       *v2alpha1.EswitchSRIOVDeviceManagerConfig
	nl           netlinkOps
	scanInterval time.Duration
}

// WithNetlink injects a netlink implementation (used by tests).
func WithNetlink(nl netlinkOps) func(*EswitchManager) {
	return func(mgr *EswitchManager) { mgr.nl = nl }
}

// WithScanInterval overrides the rescan interval (used by tests).
func WithScanInterval(d time.Duration) func(*EswitchManager) {
	return func(mgr *EswitchManager) { mgr.scanInterval = d }
}

func NewManager(logger *slog.Logger, cfg *v2alpha1.EswitchSRIOVDeviceManagerConfig, opts ...func(*EswitchManager)) (*EswitchManager, error) {
	mgr := &EswitchManager{
		logger:  logger,
		sysPath: cfg.SysPCIDevicesPath,
		config:  cfg,
		nl:      netlinkImpl{},
	}

	for _, opt := range opts {
		opt(mgr)
	}

	if mgr.sysPath == "" {
		mgr.sysPath = sriovcommon.DefaultSysfsPath
	}

	if mgr.scanInterval == 0 {
		mgr.scanInterval = defaultScanInterval
	}

	mgr.logger.Debug("initializing eswitch sr-iov device manager", logfields.Path, mgr.sysPath)

	// A PF that cannot be put into switchdev mode or bridged must not take the
	// other PFs down with it: setup failures are logged and skipped.
	if err := mgr.setup(); err != nil {
		mgr.logger.Warn(
			"failed to set up some eswitch PFs, skipping them",
			logfields.Error, err,
		)
	}

	return mgr, nil
}

func (mgr *EswitchManager) Type() types.DeviceManagerType {
	return types.DeviceManagerTypeEswitchSRIOV
}

// Run rescans every scanInterval, republishing only when the set of VFs changes
// and invoking reclaim to clean up unallocated devices.
func (mgr *EswitchManager) Run(ctx context.Context, publish func([]types.Device), reclaim func()) error {
	return sriovcommon.RunScan(
		ctx, mgr.scanInterval, mgr.listDevices, publish, reclaim, mgr.logger,
	)
}

func (mgr *EswitchManager) pciDevicesPath() string {
	return filepath.Join(mgr.sysPath, sriovcommon.PCIDevicesPath)
}

// setup puts every configured PF into switchdev mode, creates its VFs, and
// builds its bridge. PFs are independent: one failing does not stop others from
// being configured.
func (mgr *EswitchManager) setup() error {
	var errs error

	for _, iface := range mgr.config.Ifaces {
		if err := mgr.setupIface(iface); err != nil {
			errs = errors.Join(errs, err)
		}
	}

	return errs
}

func (mgr *EswitchManager) setupIface(iface v2alpha1.EswitchSRIOVDeviceConfig) error {
	l := mgr.logger.With(logfields.Interface, iface.IfName)

	byName, err := sriovcommon.LinkAttrsByName(mgr.nl)
	if err != nil {
		return err
	}

	pf, ok := byName[iface.IfName]
	if !ok {
		return fmt.Errorf(
			"%w for %s", sriovcommon.ErrInterfaceNotFound, iface.IfName,
		)
	}

	pfAddr := pf.ParentDev

	if v, err := sriovcommon.HasVF(filepath.Join(mgr.pciDevicesPath(), pfAddr)); err != nil {
		return err
	} else if v {
		mgr.logger.Warn(
			"cannot switch mode when VFs are configured. remove all vfs from the pf to change it",
			logfields.Interface, pfAddr,
		)

		return nil
	}

	if err := mgr.ensureSwitchdev(pfAddr, l); err != nil {
		return err
	}

	// VFs can only be created once the port is in switchdev mode.
	if err := sriovcommon.EnsureVFs(
		mgr.nl, mgr.pciDevicesPath(), iface.IfName, iface.VFCount, l,
	); err != nil {
		return err
	}

	if iface.BridgeName == "" {
		return nil
	}

	bridge, err := ensureBridge(mgr.nl, iface.BridgeName)
	if err != nil {
		return err
	}

	pfLink, err := mgr.nl.LinkByName(iface.IfName)
	if err != nil {
		return err
	}

	if err := trunkUplink(mgr.nl, pfLink, bridge); err != nil {
		return err
	}

	// Representors are permanent bridge ports, attached once here and left
	// isolated; only their per-allocation PVID is programmed at device Setup.
	return attachRepresentors(mgr.nl, bridge, pfAddr, iface.VFCount)
}

// ensureSwitchdev puts the PF into devlink switchdev mode if it is not already.
// Switching modes requires the PF to have no VFs, if VFs are already configured,
// the configuration fails. We do not reset the VF count here as it may
// be disruptive if the VFs are in use.
func (mgr *EswitchManager) ensureSwitchdev(pfAddr string, l *slog.Logger) error {
	dev, err := mgr.nl.DevlinkGetDeviceByName(pciBus, pfAddr)
	if err != nil {
		return err
	}

	if dev.Attrs.Eswitch.Mode == switchdevMode {
		return nil
	}

	l.Info("switching PF to switchdev mode", logfields.Device, pfAddr)

	return mgr.nl.DevlinkSetEswitchMode(dev, switchdevMode)
}

// listDevices returns the VFs of the configured PFs. VFs of other PFs are not
// discovered: the driver only manages devices it was explicitly given.
func (mgr *EswitchManager) listDevices() ([]types.Device, error) {
	byName, err := sriovcommon.LinkAttrsByName(mgr.nl)
	if err != nil {
		return nil, err
	}

	var result []types.Device

	for _, iface := range mgr.config.Ifaces {
		l := mgr.logger.With(logfields.Interface, iface.IfName)

		pf, ok := byName[iface.IfName]
		if !ok {
			l.Warn("configured PF not found, skipping its VFs")
			continue
		}

		pfAddr := pf.ParentDev

		for _, ref := range mustListVFs(l, mgr.pciDevicesPath(), pfAddr) {
			dev, err := mgr.parseDevice(ref, iface, pfAddr)
			if err != nil {
				l.Warn(
					"failed to parse device",
					logfields.Device, ref.Addr,
					logfields.Error, err,
				)

				continue
			}

			result = append(result, dev)
		}
	}

	return result, nil
}

func mustListVFs(l *slog.Logger, pciDevicesPath, pfAddr string) []sriovcommon.VFRef {
	refs, err := sriovcommon.ListVFs(pciDevicesPath, pfAddr)
	if err != nil {
		l.Warn("failed to list VFs", logfields.Error, err)
	}

	return refs
}

func (mgr *EswitchManager) RestoreDevice(data []byte) (types.Device, error) {
	var dev EswitchDevice
	if err := dev.UnmarshalBinary(data); err != nil {
		return nil, err
	}

	dev.nl = mgr.nl
	return &dev, nil
}

// parseDevice constructs an EswitchDevice from a VF's sysfs attributes.
func (mgr *EswitchManager) parseDevice(ref sriovcommon.VFRef, iface v2alpha1.EswitchSRIOVDeviceConfig, pfAddr string) (*EswitchDevice, error) {
	driver, vendor, deviceID, err := sriovcommon.ReadVFAttrs(mgr.pciDevicesPath(), ref.Addr)
	if err != nil {
		return nil, err
	}

	return &EswitchDevice{
		PciDevice: sriov.PciDevice{
			Addr:     ref.Addr,
			PFName:   iface.IfName,
			VFID:     ref.ID,
			Manager:  types.DeviceManagerTypeEswitchSRIOV,
			Driver:   driver,
			Vendor:   vendor,
			DeviceID: deviceID,
		},
		BridgeName: iface.BridgeName,
		PFAddr:     pfAddr,
		nl:         mgr.nl,
	}, nil
}

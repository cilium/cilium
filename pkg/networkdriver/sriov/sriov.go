// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sriov

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	resourceapi "k8s.io/api/resource/v1"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/logging/logfields"
	sriovcommon "github.com/cilium/cilium/pkg/networkdriver/sriov/common"
	"github.com/cilium/cilium/pkg/networkdriver/types"
	"github.com/cilium/cilium/pkg/time"
)

const (
	defaultSysfsPath = "/host/sys"

	defaultScanInterval = 30 * time.Second
)

var errNotAVF = errors.New("device is not a vf")

// netlinkOps is the base link ops plus the legacy VF-VLAN op. Tests inject a fake.
type netlinkOps interface {
	sriovcommon.LinkOps
	// LinkSetVfVlan sets the VLAN for a VF on a PF link.
	LinkSetVfVlan(link netlink.Link, vf, vlan int) error
}

// netlinkImpl delegates to the production netlink stack.
type netlinkImpl struct{ sriovcommon.NetlinkBase }

func (netlinkImpl) LinkSetVfVlan(link netlink.Link, vf, vlan int) error {
	return netlink.LinkSetVfVlan(link, vf, vlan)
}

type PciDevice struct {
	Addr     string
	Driver   string
	Vendor   string
	DeviceID string
	PFName   string
	VFID     int
	// Manager is the device manager this VF belongs to; it is what Match
	// checks against the filter's deviceManagers. Allows embedders
	// to override with their own manager type.
	Manager types.DeviceManagerType

	// nl is re-injected by the manager at listDevices / RestoreDevice time.
	nl netlinkOps
}

func (p PciDevice) GetAttrs() map[resourceapi.QualifiedName]resourceapi.DeviceAttribute {
	result := make(map[resourceapi.QualifiedName]resourceapi.DeviceAttribute)
	result[types.DriverLabel] = resourceapi.DeviceAttribute{StringValue: ptr.To(p.Driver)}
	result[types.DeviceIDLabel] = resourceapi.DeviceAttribute{StringValue: ptr.To(p.DeviceID)}
	result[types.VendorLabel] = resourceapi.DeviceAttribute{StringValue: ptr.To(p.Vendor)}
	result[types.PFNameLabel] = resourceapi.DeviceAttribute{StringValue: ptr.To(p.PFName)}
	result[types.PCIBusIDLabel] = resourceapi.DeviceAttribute{StringValue: ptr.To(p.Addr)}
	result[types.KernelIfNameLabel] = resourceapi.DeviceAttribute{StringValue: ptr.To(p.KernelIfName())}

	return result
}

// IfName returns a name for this sr-iov VF. Does not match kernel interface name since it is not
// guaranteed that we have a kernel interface for this device.
// derived from the PCI address.
func (d PciDevice) IfName() string {
	return strings.ReplaceAll(strings.ReplaceAll(d.Addr, ":", "-"), ".", "-")
}

// KernelIfName returns the VF's canonical host interface name, derived from the
// PCI address.
func (d PciDevice) KernelIfName() string {
	addr := strings.NewReplacer(":", "", ".", "").Replace(d.Addr)
	return "vf" + addr
}

// FindLink returns the VF's netdev in the caller's network namespace, found
// by the VF's PCI address: its name changes once it has been in a pod.
func (d *PciDevice) FindLink() (netlink.Link, error) {
	return sriovcommon.FindLinkByPCIAddr(d.nl, d.Addr)
}

// GetCapacity returns no consumable capacity because an SR-IOV VF is allocated
// as a single, indivisible device.
func (p PciDevice) GetCapacity() map[resourceapi.QualifiedName]resourceapi.DeviceCapacity {
	return nil
}

func (p PciDevice) AllowMultipleAllocations() bool {
	return false
}

// Setup prepares a sr-iov VF device for use.
func (d *PciDevice) Setup(allocation types.DeviceAllocation) (types.Device, error) {
	config := allocation.Config
	if d.PFName == "" {
		return nil, fmt.Errorf(
			"failed to set up VF: PF name is empty, device with name %s (%s) %w",
			d.IfName(), d.KernelIfName(), errNotAVF,
		)
	}

	// make sure device is clean before we proceed
	if err := d.Canonicalize(); err != nil {
		return nil, err
	}

	l, err := d.nl.LinkByName(d.PFName)
	if err != nil {
		return nil, err
	}

	if config.Vlan != 0 {
		if err := d.nl.LinkSetVfVlan(l, d.VFID, int(config.Vlan)); err != nil {
			return nil, fmt.Errorf(
				"failed to set vlan id %d for vf %d on link %s: %w",
				config.Vlan, d.VFID, l.Attrs().Name, err,
			)
		}
	}

	return d, nil
}

// Recover re-applies the configuration to the restored VF.
func (d *PciDevice) Recover(allocation types.DeviceAllocation) (types.Device, error) {
	return d.Setup(allocation)
}

// Free resets a sr-iov VF device.
// Free returns a VF to a clean state: it clears the VF's VLAN and, if the VF is
// in the root netns and its name has drifted, renames it to the canonical name.
// It reads the VF's actual state rather than the allocation, so the driver also
// calls it to reclaim drifted or leftover unallocated VFs. It is idempotent.
func (d *PciDevice) Free(_ types.DeviceAllocation) error {
	if d.PFName == "" {
		return fmt.Errorf("failed to free VF: PF name is empty, device %s %w", d.IfName(), errNotAVF)
	}

	pf, err := d.nl.LinkByName(d.PFName)
	if err != nil {
		return fmt.Errorf("failed to retrieve PF link with name %s: %w", d.PFName, err)
	}

	if vfVlan(pf, d.VFID) != 0 {
		if err := d.nl.LinkSetVfVlan(pf, d.VFID, 0); err != nil {
			return fmt.Errorf("failed to unset vlan for vf %d on %s: %w", d.VFID, d.PFName, err)
		}
	}

	return d.Reclaim()
}

// Reclaim renames a VF back to its canonical kernel name, leaving VLAN
// untouched.
func (d *PciDevice) Reclaim() error {
	return d.Canonicalize()
}

// Canonicalize renames the VF's link back to its canonical kernel name. It is
// VLAN-agnostic, so embedders reuse it regardless of how they handle VLANs.
func (d *PciDevice) Canonicalize() error {
	return sriovcommon.EnsureName(d.nl, d.Addr, d.KernelIfName())
}

// vfVlan returns the VLAN configured for vfID on pf, or 0 if none.
func vfVlan(pf netlink.Link, vfID int) int {
	for _, vf := range pf.Attrs().Vfs {
		if vf.ID == vfID {
			return vf.Vlan
		}
	}
	return 0
}

// Match evaluates a filter to determine if the device matches it.
func (d PciDevice) Match(filter v2alpha1.CiliumNetworkDriverDeviceFilter) bool {
	if len(filter.DeviceManagers) != 0 {
		if !slices.Contains(filter.DeviceManagers, d.Manager.String()) {
			return false
		}
	}

	if len(filter.PCIAddrs) != 0 {
		if !slices.Contains(filter.PCIAddrs, d.Addr) {
			return false
		}
	}

	// ifNames matches against the kernel interface name (e.g. "eth0"), not the
	// synthetic PCI-derived IfName(). KernelIfName may be empty for devices
	// bound to userspace drivers (e.g. vfio-pci); in that case use pciAddrs.
	if len(filter.IfNames) != 0 {
		if !slices.Contains(filter.IfNames, d.KernelIfName()) {
			return false
		}
	}

	if len(filter.VendorIDs) != 0 {
		if !slices.Contains(filter.VendorIDs, d.Vendor) {
			return false
		}
	}

	if len(filter.DeviceIDs) != 0 {
		if !slices.Contains(filter.DeviceIDs, d.DeviceID) {
			return false
		}
	}

	if len(filter.Drivers) != 0 {
		if !slices.Contains(filter.Drivers, d.Driver) {
			return false
		}
	}

	if len(filter.PFNames) != 0 {
		if !slices.Contains(filter.PFNames, d.PFName) {
			return false
		}
	}

	return true
}

func (d PciDevice) MarshalBinary() (data []byte, err error) {
	return json.Marshal(d)
}

func (d *PciDevice) UnmarshalBinary(data []byte) error {
	return json.Unmarshal(data, &d)
}

type SRIOVManager struct {
	logger       *slog.Logger
	sysPath      string
	config       *v2alpha1.SRIOVDeviceManagerConfig
	nl           netlinkOps
	scanInterval time.Duration
}

func NewManager(logger *slog.Logger, cfg *v2alpha1.SRIOVDeviceManagerConfig, opts ...func(*SRIOVManager)) (*SRIOVManager, error) {
	mgr := &SRIOVManager{
		logger:  logger,
		sysPath: cfg.SysPCIDevicesPath,
		config:  cfg,
		nl:      netlinkImpl{},
	}

	for _, opt := range opts {
		opt(mgr)
	}

	if mgr.sysPath == "" {
		mgr.sysPath = defaultSysfsPath
	}

	if mgr.scanInterval == 0 {
		mgr.scanInterval = defaultScanInterval
	}

	mgr.logger.Debug(
		"initializing sr-iov device manager",
		logfields.Path, mgr.sysPath,
	)

	// A PF that is missing or cannot be configured must not take the other
	// PFs down with it: listDevices skips PFs it cannot find.
	if err := mgr.setupVFs(mgr.config.Ifaces); err != nil {
		mgr.logger.Warn("failed to set up VFs on some PFs, skipping them", logfields.Error, err)
	}

	return mgr, nil
}

func (mgr *SRIOVManager) Type() types.DeviceManagerType {
	return types.DeviceManagerTypeSRIOV
}

// Run rescans every scanInterval, republishing only when the set of VFs changes
// and invoking reclaim to handle unallocated devices.
func (mgr *SRIOVManager) Run(ctx context.Context, publish func([]types.Device), reclaim func()) error {
	return sriovcommon.RunScan(ctx, mgr.scanInterval, mgr.listDevices, publish, reclaim, mgr.logger)
}

func (mgr *SRIOVManager) pciDevicesPath() string {
	return filepath.Join(mgr.sysPath, sriovcommon.PCIDevicesPath)
}

// listDevices returns the VFs of the PFs listed in the configuration. VFs of
// other PFs are not discovered: the driver only manages devices it was
// explicitly given.
func (mgr *SRIOVManager) listDevices() ([]types.Device, error) {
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

		for _, ref := range mustListVFs(l, mgr.pciDevicesPath(), pf.ParentDev) {
			dev, err := mgr.parseDevice(ref, iface.IfName)
			if err != nil {
				l.Warn(
					"failed to parse device",
					logfields.Device, ref.Addr,
					logfields.Error, err,
				)

				continue
			}

			dev.nl = mgr.nl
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

func (mgr *SRIOVManager) RestoreDevice(data []byte) (types.Device, error) {
	var dev PciDevice
	if err := dev.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	dev.nl = mgr.nl
	return &dev, nil
}

// parseDevice constructs a PciDevice from a VF's sysfs attributes.
func (mgr *SRIOVManager) parseDevice(ref sriovcommon.VFRef, pfName string) (*PciDevice, error) {
	driver, vendor, deviceID, err := sriovcommon.ReadVFAttrs(mgr.pciDevicesPath(), ref.Addr)
	if err != nil {
		return nil, err
	}
	return &PciDevice{
		Addr:     ref.Addr,
		PFName:   pfName,
		VFID:     ref.ID,
		Manager:  types.DeviceManagerTypeSRIOV,
		Driver:   driver,
		Vendor:   vendor,
		DeviceID: deviceID,
	}, nil
}

// setupVFs ensures every configured PF has its VFs, skipping PFs it cannot find.
func (mgr *SRIOVManager) setupVFs(ifaces []v2alpha1.SRIOVDeviceConfig) error {
	var errs error
	for _, iface := range ifaces {
		if err := sriovcommon.EnsureVFs(mgr.nl, mgr.pciDevicesPath(), iface.IfName, iface.VFCount, mgr.logger); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	return errs
}

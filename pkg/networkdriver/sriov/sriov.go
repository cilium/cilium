// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sriov

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	resourceapi "k8s.io/api/resource/v1"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/networkdriver/types"
	"github.com/cilium/cilium/pkg/time"
)

const (
	defaultSysfsPath = "/host/sys"
	pciDevicesPath   = "bus/pci/devices"

	defaultScanInterval = 30 * time.Second
)

var (
	errNotAVF            = errors.New("device is not a vf")
	errTooManyVFs        = errors.New("too many vfs")
	errInterfaceNotFound = errors.New("interface not found")
)

type KernelIfName string

// netlinkOps abstracts the netlink calls used by SRIOVManager and PciDevice.
// The real implementation delegates to safenetlink/netlink; tests inject a fake.
type netlinkOps interface {
	// LinkList returns all netlink links on the system.
	LinkList() ([]netlink.Link, error)
	// LinkByName returns the link with the given interface name.
	LinkByName(name string) (netlink.Link, error)
	// LinkSetVfVlan sets the VLAN for a VF on a PF link.
	LinkSetVfVlan(link netlink.Link, vf, vlan int) error
	// LinkSetDown administratively downs a link (required before a rename).
	LinkSetDown(link netlink.Link) error
	// LinkSetName renames a link.
	LinkSetName(link netlink.Link, name string) error
}

// netlinkImpl delegates to the production safenetlink/netlink implementations.
type netlinkImpl struct{}

func (netlinkImpl) LinkList() ([]netlink.Link, error) {
	return safenetlink.LinkList()
}

func (netlinkImpl) LinkByName(name string) (netlink.Link, error) {
	return safenetlink.LinkByName(name)
}

func (netlinkImpl) LinkSetVfVlan(link netlink.Link, vf, vlan int) error {
	return netlink.LinkSetVfVlan(link, vf, vlan)
}

func (netlinkImpl) LinkSetDown(link netlink.Link) error {
	return netlink.LinkSetDown(link)
}

func (netlinkImpl) LinkSetName(link netlink.Link, name string) error {
	return netlink.LinkSetName(link, name)
}

type PciDevice struct {
	Addr     string
	Driver   string
	Vendor   string
	DeviceID string
	PFName   string
	VFID     int

	// nl is the netlink ops used by Setup and Free.
	// Populated by SRIOVManager at listDevices / RestoreDevice time.
	// Not serialised — restored devices get the manager's ops re-injected
	// via RestoreDevice.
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
	links, err := d.nl.LinkList()
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		if l.Attrs().ParentDev == d.Addr {
			return l, nil
		}
	}
	// Not netlink.LinkNotFoundError{}: its zero value panics in Error().
	return nil, fmt.Errorf("VF %s: %w", d.Addr, types.ErrLinkNotFound)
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
	if err := d.Reclaim(); err != nil {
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
	link, err := d.FindLink()
	if errors.Is(err, types.ErrLinkNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	canonical := d.KernelIfName()
	if link.Attrs().Name == canonical {
		return nil
	}
	if err := d.nl.LinkSetDown(link); err != nil {
		return fmt.Errorf("failed to set vf %s down: %w", link.Attrs().Name, err)
	}
	if err := d.nl.LinkSetName(link, canonical); err != nil {
		return fmt.Errorf("failed to rename vf %s to %s: %w", link.Attrs().Name, canonical, err)
	}

	return nil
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
		if !slices.Contains(filter.DeviceManagers, types.DeviceManagerTypeSRIOV.String()) {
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
	// reclaim, if set via OnReclaim, runs once per scan tick on the Run
	// goroutine so the driver can reclaim drifted/leftover free VFs.
	reclaim func()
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

// OnReclaim registers a hook that Run invokes once per scan tick (types.Reclaimer),
// so the driver reclaims drifted or leftover unallocated VFs on the scan cadence
func (mgr *SRIOVManager) OnReclaim(fn func()) {
	mgr.reclaim = fn
}

// Run rescans every scanInterval, republishing only when the set of VFs changes
// and invoking reclaim to handle unallocated devices.
func (mgr *SRIOVManager) Run(ctx context.Context, publish func([]types.Device)) error {
	var published []types.Device
	first := true
	tick := func() {
		devices, err := mgr.listDevices()
		if err != nil {
			mgr.logger.Warn("failed to list SR-IOV devices", logfields.Error, err)
		} else if first || deviceSetChanged(published, devices) {
			publish(devices)
			published = devices
			first = false
		}
		if mgr.reclaim != nil {
			mgr.reclaim()
		}
	}

	tick()
	ticker := time.NewTicker(mgr.scanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			tick()
		}
	}
}

func deviceSetChanged(a, b []types.Device) bool {
	if len(a) != len(b) {
		return true
	}
	seen := make(map[string]struct{}, len(a))
	for _, d := range a {
		seen[d.IfName()] = struct{}{}
	}
	for _, d := range b {
		if _, ok := seen[d.IfName()]; !ok {
			return true
		}
	}
	return false
}

func (mgr *SRIOVManager) pciDevicesPath() string {
	return filepath.Join(mgr.sysPath, pciDevicesPath)
}

// listDevices returns the VFs of the PFs listed in the configuration. VFs of
// other PFs are not discovered: the driver only manages devices it was
// explicitly given.
func (mgr *SRIOVManager) listDevices() ([]types.Device, error) {
	byName, err := mgr.linkAttrsByKernelIfname()
	if err != nil {
		return nil, err
	}

	var result []types.Device
	for _, iface := range mgr.config.Ifaces {
		l := mgr.logger.With(logfields.Interface, iface.IfName)

		pf, ok := byName[KernelIfName(iface.IfName)]
		if !ok {
			l.Warn("configured PF not found, skipping its VFs")
			continue
		}

		vfs, err := mgr.listVFs(iface.IfName, pf.ParentDev)
		if err != nil {
			l.Warn("failed to list VFs", logfields.Error, err)
			continue
		}
		result = append(result, vfs...)
	}

	return result, nil
}

// listVFs returns the VFs under the PF at pfAddr, found from its virtfnN
// links. A VF that fails to parse is logged and skipped.
func (mgr *SRIOVManager) listVFs(pfName, pfAddr string) ([]types.Device, error) {
	links, err := filepath.Glob(filepath.Join(mgr.pciDevicesPath(), pfAddr, "virtfn*"))
	if err != nil {
		return nil, err
	}

	var result []types.Device
	for _, link := range links {
		vfID, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(link), "virtfn"))
		if err != nil {
			continue
		}

		target, err := os.Readlink(link)
		if err != nil {
			mgr.logger.Warn("failed to read VF link",
				logfields.Path, link,
				logfields.Error, err,
			)
			continue
		}

		dev, err := mgr.parseDevice(filepath.Base(target), pfName, vfID)
		if err != nil {
			mgr.logger.Warn("failed to parse device",
				logfields.Device, filepath.Base(target),
				logfields.Error, err)
			continue
		}

		dev.nl = mgr.nl
		result = append(result, dev)
	}

	return result, nil
}

func (mgr *SRIOVManager) RestoreDevice(data []byte) (types.Device, error) {
	var dev PciDevice
	if err := dev.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	dev.nl = mgr.nl
	return &dev, nil
}

// linkAttrsByKernelIfname returns the mapping netlink attributes to kernel ifnames.
// indexed by interface name.
func (mgr *SRIOVManager) linkAttrsByKernelIfname() (map[KernelIfName]netlink.LinkAttrs, error) {
	links, err := mgr.nl.LinkList()
	if err != nil {
		return nil, err
	}

	result := make(map[KernelIfName]netlink.LinkAttrs)

	for _, l := range links {
		if l.Attrs().ParentDev == "" {
			continue
		}

		result[KernelIfName(l.Attrs().Name)] = *l.Attrs()
	}

	return result, nil
}

// parseDevice constructs a PciDevice from a VF's sysfs attributes.
func (mgr *SRIOVManager) parseDevice(addr, pfName string, vfID int) (*PciDevice, error) {
	dev := PciDevice{
		Addr:   addr,
		PFName: pfName,
		VFID:   vfID,
	}

	devicePath := filepath.Join(mgr.pciDevicesPath(), addr)
	driver, err := os.Readlink(filepath.Join(devicePath, "driver"))
	if err != nil {
		return nil, err
	}

	// 	/sys/bus/pci/devices/0000:02:00.0# readlink driver
	// ../../../../bus/pci/drivers/mlx5_core
	dev.Driver = filepath.Base(driver)

	vendor, err := os.ReadFile(filepath.Join(devicePath, "vendor"))
	if err != nil {
		return nil, err
	}
	dev.Vendor = strings.TrimSpace(string(vendor))

	device, err := os.ReadFile(filepath.Join(devicePath, "device"))
	if err != nil {
		return nil, err
	}
	dev.DeviceID = strings.TrimSpace(string(device))

	return &dev, nil
}

// setupVFs configures a PF that has an `ifname` with `vfCount` virtual functions by
// writing to  `sriov_totalvfs` device attribute in sysfs.
func (mgr *SRIOVManager) setupVFs(ifaces []v2alpha1.SRIOVDeviceConfig) error {
	if len(ifaces) == 0 {
		// nothing to do. early exit.
		return nil
	}

	pciAddrByIfname, err := mgr.linkAttrsByKernelIfname()
	if err != nil {
		return err
	}

	var errs error

	for _, iface := range ifaces {
		ifaceAddr, ok := pciAddrByIfname[KernelIfName(iface.IfName)]
		if !ok {
			errs = errors.Join(errs, fmt.Errorf("pci address not found for ifname %s: %w", iface.IfName, errInterfaceNotFound))
			continue
		}

		devicePath := filepath.Join(mgr.pciDevicesPath(), ifaceAddr.ParentDev)

		maxVFs, numVFs, err := getVFs(devicePath)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("failed retrieving vfs for interface %s: %w", iface.IfName, err))
			continue
		}

		if iface.VFCount > int(maxVFs) {
			errs = errors.Join(errs, fmt.Errorf(
				"failed to set up sriov vfs on %s. max: %d, want: %d: %w",
				iface.IfName, maxVFs, iface.VFCount, errTooManyVFs,
			))

			continue
		}

		// if there is an existing configuration (that is, there are vfs configured)
		// we don't want to change that as it may disrupt existing VFs
		// print out logging messages so the operator can intervene if the change was intentional.
		if numVFs > 0 {
			mgr.logger.Info(fmt.Sprintf("sriov_numvfs is already set for %s. not changing it", iface.IfName))
			if numVFs != iface.VFCount {
				mgr.logger.Warn(`vf count in configuration for interface is different from current configuration.
						in order to change the vf count, the sriov configuration must be reset on the pf by
						removing all existing VFs. ignoring configuration`,
					logfields.Interface, iface.IfName,
				)
			}

			continue
		}

		// if we get here, then the PF has no VFs configured. let's set it up
		if err := writeVFs(devicePath, iface.VFCount); err != nil {
			errs = errors.Join(errs, fmt.Errorf(
				"failed to set sriov_numvfs for %s: %w",
				iface.IfName, err,
			))

			continue
		}

		mgr.logger.Info(
			"sriov configuration complete",
			logfields.Interface, iface.IfName,
			logfields.VFCount, iface.VFCount,
		)
	}

	return errs
}

// writeVFs writes vfCount to this device's sriov_numvfs file.
func writeVFs(devicePath string, vfCount int) error {
	return os.WriteFile(filepath.Join(devicePath, "sriov_numvfs"),
		[]byte(strconv.Itoa(vfCount)),
		os.ModeAppend)
}

// getVFs returns the values for sriov_totalvfs and sriov_numvfs for a
// device at path `devicePath`
func getVFs(devicePath string) (maxVFsInt, numVFsInt int, err error) {
	maxVFsStr, err := os.ReadFile(filepath.Join(devicePath, "sriov_totalvfs"))
	if err != nil {
		return 0, 0, fmt.Errorf(
			"could not read sriov_totalvfs file %s: %w",
			devicePath, err,
		)
	}

	maxVFs, err := strconv.ParseUint(strings.TrimSpace(string(maxVFsStr)), 0, 32)
	if err != nil {
		return 0, 0, fmt.Errorf(
			"could not parse int for sriov_totalvfs at file %s: %w",
			devicePath, err,
		)
	}

	numVFsStr, err := os.ReadFile(filepath.Join(devicePath, "sriov_numvfs"))
	if err != nil {
		return 0, 0, fmt.Errorf(
			"could not read sriov_numvfs file %s: %w",
			devicePath, err,
		)
	}

	numVFs, err := strconv.ParseUint(strings.TrimSpace(string(numVFsStr)), 0, 32)
	if err != nil {
		return 0, 0, fmt.Errorf(
			"could not parse int for sriov_numvfs for %s: %w",
			devicePath, err,
		)
	}

	return int(maxVFs), int(numVFs), nil
}

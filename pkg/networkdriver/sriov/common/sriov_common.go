// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sriov_common

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/networkdriver/types"
	"github.com/cilium/cilium/pkg/time"
)

const (
	SRIOVModeLegacy = iota
	SRIOVModeSwitchDev
)

const (
	PCIDevicesPath   = "bus/pci/devices"
	DefaultSysfsPath = "/host/sys"
)

var (
	ErrInterfaceNotFound = fmt.Errorf("interface not found")
	ErrTooManyVFs        = fmt.Errorf("too many vfs")
)

// LinkOps are the netlink operations shared by all SR-IOV managers. A manager
// that needs more (VLAN, bridge, devlink) embeds this in its own interface.
type LinkOps interface {
	LinkList() ([]netlink.Link, error)
	LinkByName(name string) (netlink.Link, error)
	LinkSetDown(netlink.Link) error
	LinkSetName(link netlink.Link, name string) error
}

// NetlinkBase implements LinkOps against the production netlink stack.
type NetlinkBase struct{}

func (NetlinkBase) LinkList() ([]netlink.Link, error)          { return safenetlink.LinkList() }
func (NetlinkBase) LinkByName(n string) (netlink.Link, error)  { return safenetlink.LinkByName(n) }
func (NetlinkBase) LinkSetDown(l netlink.Link) error           { return netlink.LinkSetDown(l) }
func (NetlinkBase) LinkSetName(l netlink.Link, n string) error { return netlink.LinkSetName(l, n) }

// VFRef is a VF discovered under a PF: its index and PCI address.
type VFRef struct {
	ID   int
	Addr string
}

// ListVFs returns the VFs under the PF at pfAddr, from its virtfn* links.
func ListVFs(pciDevicesPath, pfAddr string) ([]VFRef, error) {
	links, err := filepath.Glob(filepath.Join(pciDevicesPath, pfAddr, "virtfn*"))
	if err != nil {
		return nil, err
	}
	var refs []VFRef
	for _, link := range links {
		id, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(link), "virtfn"))
		if err != nil {
			continue
		}
		target, err := os.Readlink(link)
		if err != nil {
			continue
		}
		refs = append(refs, VFRef{ID: id, Addr: filepath.Base(target)})
	}
	return refs, nil
}

// ReadVFAttrs reads a VF's driver, vendor and device id from sysfs.
func ReadVFAttrs(pciDevicesPath, addr string) (driver, vendor, deviceID string, err error) {
	p := filepath.Join(pciDevicesPath, addr)

	d, err := os.Readlink(filepath.Join(p, "driver"))
	if err != nil {
		return "", "", "", err
	}
	v, err := os.ReadFile(filepath.Join(p, "vendor"))
	if err != nil {
		return "", "", "", err
	}
	id, err := os.ReadFile(filepath.Join(p, "device"))
	if err != nil {
		return "", "", "", err
	}
	return filepath.Base(d), strings.TrimSpace(string(v)), strings.TrimSpace(string(id)), nil
}

// LinkAttrsByName maps netdev name to attrs for links with a PCI parent.
func LinkAttrsByName(nl LinkOps) (map[string]netlink.LinkAttrs, error) {
	links, err := nl.LinkList()
	if err != nil {
		return nil, err
	}
	result := make(map[string]netlink.LinkAttrs)
	for _, l := range links {
		if l.Attrs().ParentDev == "" {
			continue
		}
		result[l.Attrs().Name] = *l.Attrs()
	}
	return result, nil
}

// FindLinkByPCIAddr returns the netdev whose PCI parent device is addr, in the
// caller's network namespace. A VF or representor netdev is located by its
// stable PCI address rather than by name.
// Returns a wrapped types.ErrLinkNotFound if no link matches.
func FindLinkByPCIAddr(nl LinkOps, addr string) (netlink.Link, error) {
	links, err := nl.LinkList()
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		if l.Attrs().ParentDev == addr {
			return l, nil
		}
	}
	// Not netlink.LinkNotFoundError{}: its zero value panics in Error().
	return nil, fmt.Errorf("device %s: %w", addr, types.ErrLinkNotFound)
}

// EnsureName renames the netdev with PCI addr to newName.
// It is a no-op when the link is absent or already named.
func EnsureName(nl LinkOps, addr, newName string) error {
	link, err := FindLinkByPCIAddr(nl, addr)
	if errors.Is(err, types.ErrLinkNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if link.Attrs().Name == newName {
		return nil
	}
	if err := nl.LinkSetDown(link); err != nil {
		return fmt.Errorf("failed to set %s down: %w", link.Attrs().Name, err)
	}
	if err := nl.LinkSetName(link, newName); err != nil {
		return fmt.Errorf("failed to rename %s to %s: %w", link.Attrs().Name, newName, err)
	}
	return nil
}

// EnsureVFs configures ifName with vfCount VFs if it has none, leaving an
// existing count untouched (changing it would disrupt in-use VFs).
func EnsureVFs(nl LinkOps, pciDevicesPath, ifName string, vfCount int, log *slog.Logger) error {
	byName, err := LinkAttrsByName(nl)
	if err != nil {
		return err
	}
	attrs, ok := byName[ifName]
	if !ok {
		return fmt.Errorf("ifname %s: %w", ifName, ErrInterfaceNotFound)
	}
	devicePath := filepath.Join(pciDevicesPath, attrs.ParentDev)

	maxVFs, numVFs, err := GetVFs(devicePath)
	if err != nil {
		return fmt.Errorf("failed retrieving vfs for interface %s: %w", ifName, err)
	}

	if vfCount > maxVFs {
		return fmt.Errorf("%s: max %d, want %d: %w", ifName, maxVFs, vfCount, ErrTooManyVFs)
	}

	if numVFs > 0 {
		if numVFs != vfCount {
			log.Warn(
				"vf count differs from configuration; remove all vfs from the pf to change it",
				logfields.Interface, ifName,
				logfields.VFCount, numVFs,
			)
		}

		return nil
	}

	if err := WriteVFs(devicePath, vfCount); err != nil {
		return fmt.Errorf("failed to set sriov_numvfs for %s: %w", ifName, err)
	}

	log.Info(
		"sriov configuration complete",
		logfields.Interface, ifName,
		logfields.VFCount, vfCount,
	)

	return nil
}

// RunScan lists devices every interval, publishing only when the set changes
// and invoking reclaim each pass. It publishes once on the first pass.
func RunScan(ctx context.Context, interval time.Duration, list func() ([]types.Device, error), publish func([]types.Device), reclaim func(), log *slog.Logger) error {
	var published []types.Device
	first := true
	for {
		devices, err := list()
		if err != nil {
			log.Warn("failed to list SR-IOV devices", logfields.Error, err)
		} else if first || DeviceSetChanged(published, devices) {
			publish(devices)
			published = devices
			first = false
		}
		if reclaim != nil {
			reclaim()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// DeviceSetChanged reports whether a and b hold a different set of devices,
// keyed by IfName.
func DeviceSetChanged(a, b []types.Device) bool {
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

// WriteVFs writes vfCount to this device's sriov_numvfs file.
func WriteVFs(devicePath string, vfCount int) error {
	return os.WriteFile(filepath.Join(devicePath, "sriov_numvfs"),
		[]byte(strconv.Itoa(vfCount)),
		os.ModeAppend)
}

// GetVFs returns the values for sriov_totalvfs and sriov_numvfs for a
// device at path `devicePath`
func GetVFs(devicePath string) (maxVFsInt, numVFsInt int, err error) {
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

func HasVF(devicePath string) (bool, error) {
	numVFsStr, err := os.ReadFile(filepath.Join(devicePath, "sriov_numvfs"))
	if err != nil {
		return false, fmt.Errorf(
			"could not read sriov_numvfs file %s: %w",
			devicePath, err,
		)
	}

	numVFs, err := strconv.ParseUint(strings.TrimSpace(string(numVFsStr)), 0, 32)
	if err != nil {
		return false, fmt.Errorf(
			"could not parse int for sriov_numvfs for %s: %w",
			devicePath, err,
		)
	}

	return numVFs != 0, nil
}

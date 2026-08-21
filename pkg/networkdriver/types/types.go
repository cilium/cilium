// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package types

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	resourceapi "k8s.io/api/resource/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	kube_types "k8s.io/apimachinery/pkg/types"
	"k8s.io/dynamic-resource-allocation/deviceattribute"

	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

// The labels below are used by the device managers
// to tag their devices for advertising ResourceSlices.
// These attributes may be used to filter and match
// devices on a resource claim.
const (
	// KernelIfNameLabel contains the interface name
	// assigned by the kernel.
	KernelIfNameLabel = "kernelIfName"
	// IfNameLabel contains the name of the device
	// as assigned by the device managers.
	// must be unique across all devices on the node.
	IfNameLabel = "ifName"
	// HWAddrLabel contains the MAC address of the device.
	HWAddrLabel = "macAddress"
	// DeviceManagerLabel identifies which Device Manager
	// published the device.
	DeviceManagerLabel = "deviceManager"
	// PoolNameLabel is the pool name.
	PoolNameLabel = "pool"
	// PCIBusIDLabel contains the PCI bus address for
	// the device. Only applicable to PCI based devices.
	PCIBusIDLabel = deviceattribute.StandardDeviceAttributePrefix + "pciBusID"
	// PFNameLabel contains the kernel ifname for the
	// PF on a VF device. Only applicable to sr-iov
	// VF devices.
	PFNameLabel = "pfName"
	// VendorLabel identifies the vendor of this device
	// same as /sys/bus/pci/devices/<pciAddr>/vendor
	VendorLabel = "vendor"
	// DeviceIDLabel contains a device's device id
	// same as /sys/bus/pci/devices/<pciAddr>/device
	DeviceIDLabel = "deviceID"
	// DriverLabel identifies a device's driver.
	DriverLabel = "driver"
	// RXQueuesCapacity is the number of RX queues available for allocation.
	RXQueuesCapacity = "rxQueues"
	// RXQueueIDLabel is the leased queue ID on the interface given to the pod.
	RXQueueIDLabel = "rxQueueID"
	// DefaultRXQueuePodIfName is the default existing Pod interface to receive a leased queue.
	DefaultRXQueuePodIfName = "eth0"
)

var (
	errUnknownDeviceManagerType = errors.New("unknown device manager type")

	// ErrLinkNotFound is returned when a device's netdev is not in the
	// caller's network namespace.
	ErrLinkNotFound = errors.New("link not found")
)

// Interface name validation constants
const (
	// MaxInterfaceNameLength is the maximum length for a Linux interface name (IFNAMSIZ - 1)
	MaxInterfaceNameLength = 15
)

var (
	// validIfNameRegex matches valid interface name characters (alphanumeric, dot, underscore, dash)
	validIfNameRegex = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

var (
	// matches the format used by the sr-iov device manager for vfs owned by it.
	sriovCanonicalIfNameFormat = regexp.MustCompile(`^vf[0-9a-f]{4}[0-9a-f]{2}[0-1][0-9a-f][0-7]$`)
)

type DeviceManagerType int

const (
	// DeviceManagerTypeMock is a sentinel used by unit tests.
	// It is intentionally kept in the types package so that test files in
	// the networkdriver package can reference it without importing a real
	// device-manager package.
	DeviceManagerTypeMock DeviceManagerType = iota
	DeviceManagerTypeDummy
	DeviceManagerTypeSRIOV
	DeviceManagerTypeRXQueue
	DeviceManagerTypeEswitchSRIOV
	DeviceManagerTypeUnknown
)

const (
	deviceManagerTypeMockStr     = "mock"
	dummyDeviceManagerStr        = "dummy"
	sriovDeviceManagerStr        = "sr-iov"
	rxQueueDeviceManagerStr      = "rxQueue"
	eswitchSriovDeviceManagerStr = "eswitch-sr-iov"
)

func (d DeviceManagerType) String() string {
	switch d {
	case DeviceManagerTypeMock:
		return deviceManagerTypeMockStr

	case DeviceManagerTypeDummy:
		return dummyDeviceManagerStr

	case DeviceManagerTypeSRIOV:
		return sriovDeviceManagerStr

	case DeviceManagerTypeRXQueue:
		return rxQueueDeviceManagerStr

	case DeviceManagerTypeEswitchSRIOV:
		return eswitchSriovDeviceManagerStr
	}

	return ""
}

func (d DeviceManagerType) MarshalText() (text []byte, err error) {
	switch d {
	case DeviceManagerTypeMock:
		return []byte(deviceManagerTypeMockStr), nil

	case DeviceManagerTypeDummy:
		return []byte(dummyDeviceManagerStr), nil

	case DeviceManagerTypeSRIOV:
		return []byte(sriovDeviceManagerStr), nil

	case DeviceManagerTypeRXQueue:
		return []byte(rxQueueDeviceManagerStr), nil

	case DeviceManagerTypeEswitchSRIOV:
		return []byte(eswitchSriovDeviceManagerStr), nil
	}

	return nil, errUnknownDeviceManagerType
}

func (d *DeviceManagerType) UnmarshalText(text []byte) error {
	switch strings.ToLower(string(text)) {
	case deviceManagerTypeMockStr:
		*d = DeviceManagerTypeMock
	case dummyDeviceManagerStr:
		*d = DeviceManagerTypeDummy
	case sriovDeviceManagerStr:
		*d = DeviceManagerTypeSRIOV
	case strings.ToLower(rxQueueDeviceManagerStr):
		*d = DeviceManagerTypeRXQueue
	case strings.ToLower(eswitchSriovDeviceManagerStr):
		*d = DeviceManagerTypeEswitchSRIOV
	default:
		return errUnknownDeviceManagerType
	}

	return nil
}

type Device interface {
	encoding.BinaryMarshaler
	encoding.BinaryUnmarshaler

	GetAttrs() map[resourceapi.QualifiedName]resourceapi.DeviceAttribute
	GetCapacity() map[resourceapi.QualifiedName]resourceapi.DeviceCapacity
	AllowMultipleAllocations() bool
	// Setup prepares one allocation and returns the device representing it.
	// For a shared allocation, this may contain allocation-specific state, such
	// as one reserved queue from a NIC published in the ResourceSlice.
	Setup(allocation DeviceAllocation) (Device, error)
	// Recover re-creates missing kernel state for an allocation restored from
	// ResourceClaim status. The returned device must represent the same logical
	// allocation because recovery does not rewrite that status.
	Recover(allocation DeviceAllocation) (Device, error)
	Free(allocation DeviceAllocation) error
	Match(filter v2alpha1.CiliumNetworkDriverDeviceFilter) bool
	IfName() string
	KernelIfName() string
}

type DeviceManager interface {
	Type() DeviceManagerType
	// Run publishes the current device set by calling publish, then blocks
	// until ctx is cancelled. Implementations must call publish at least once
	// before returning so the driver knows what devices are available.
	// On any change to the device set, Run calls publish again with the full
	// updated set.
	Run(ctx context.Context, publish func([]Device), reclaim func()) error
	RestoreDevice([]byte) (Device, error)
}

type StaticRoute struct {
	Destination netip.Prefix `json:"destination"`
	Gateway     *netip.Addr  `json:"gateway,omitempty"`
}

type DeviceConfig struct {
	PodIfName     string         `json:"podIfName,omitempty"` // Custom interface name for the pod namespace
	Vlan          int32          `json:"vlan,omitempty"`      // VLAN ID to assign to the device (0 = untagged / no change)
	IPv4Addr      netip.Prefix   `json:"ipv4Addr,omitzero"`
	IPv6Addr      netip.Prefix   `json:"ipv6Addr,omitzero"`
	IPPool        string         `json:"ipPool,omitempty"`
	RXQueue       *RXQueueConfig `json:"rxQueue,omitempty"`
	NetworkConfig string         `json:"networkConfig,omitempty"`

	// InterfaceSysctlIPv4/IPv6 hold leaf sysctl parameters (e.g.
	// "arp_filter") applied under net.<family>.conf.<interface>. for the
	// interface this claim allocates. Applied once, inside the pod netns,
	// when the interface is brought up; not reverted on Free (the
	// namespace is destroyed with the pod).
	InterfaceSysctlIPv4 map[string]string `json:"interfaceSysctlIPv4,omitempty"`
	InterfaceSysctlIPv6 map[string]string `json:"interfaceSysctlIPv6,omitempty"`
}

func (d *DeviceConfig) Empty() bool {
	if d == nil {
		return true
	}
	return d.PodIfName == "" &&
		d.Vlan == 0 &&
		!d.IPv4Addr.IsValid() &&
		!d.IPv6Addr.IsValid() &&
		d.IPPool == "" &&
		len(d.InterfaceSysctlIPv4) == 0 &&
		len(d.InterfaceSysctlIPv6) == 0 &&
		d.RXQueue == nil &&
		d.NetworkConfig == ""
}

func (d *DeviceConfig) HasPool() bool {
	return d.IPPool != ""
}

func (d *DeviceConfig) HasNetworkConfig() bool {
	return d.NetworkConfig != ""
}

// RXQueueConfig selects traffic for an allocated RX queue.
type RXQueueConfig struct {
	PodEndpoint *RXQueuePodEndpoint `json:"podEndpoint"`
}

// RXQueuePodEndpoint selects a port on the pod consuming the ResourceClaim.
// Port may be a decimal port number or a named container port.
type RXQueuePodEndpoint struct {
	Port     string          `json:"port"`
	Protocol corev1.Protocol `json:"protocol"`
}

// RXQueueFlow identifies traffic to steer to an allocated RX queue.
type RXQueueFlow struct {
	DestinationIP   netip.Addr      `json:"destinationIP"`
	DestinationPort uint16          `json:"destinationPort"`
	Protocol        corev1.Protocol `json:"protocol"`
}

// DeviceAllocation contains scheduler and driver parameters for one allocation.
type DeviceAllocation struct {
	Config DeviceConfig
	// ShareID identifies a shared allocation and is empty for a dedicated one.
	// It reflects the scheduler's allocation-time decision, which may differ
	// from the device's current sharing mode.
	ShareID kube_types.UID
	// ConsumedCapacity contains the capacity assigned by the scheduler.
	ConsumedCapacity map[resourceapi.QualifiedName]resource.Quantity
}

type SerializedDevice struct {
	Manager DeviceManagerType
	Dev     json.RawMessage
	Config  DeviceConfig
	// LogicalPool is the Cilium pool the device was matched against when
	// this allocation was prepared. Persisted so restore can keep the pool
	// pinned even if pool config changes while the driver is down.
	LogicalPool      string                                          `json:"logicalPool,omitempty"`
	StaticRoutes     []StaticRoute                                   `json:"staticRoutes,omitempty"`
	ConsumedCapacity map[resourceapi.QualifiedName]resource.Quantity `json:",omitempty"`
}

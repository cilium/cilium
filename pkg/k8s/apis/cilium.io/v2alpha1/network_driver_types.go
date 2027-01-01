// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package v2alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
)

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +k8s:openapi-gen=false
// +deepequal-gen=false
type CiliumNetworkDriverClusterConfigList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata"`

	Items []CiliumNetworkDriverClusterConfig `json:"items"`
}

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:resource:categories={cilium},singular="ciliumnetworkdriverclusterconfig",path="ciliumnetworkdriverclusterconfigs",scope="Cluster",shortName={ndcc}
// +kubebuilder:printcolumn:JSONPath=".metadata.creationTimestamp",name="Age",type=date
// +kubebuilder:subresource:status
// +kubebuilder:storageversion

// CiliumNetworkDriverClusterConfig is a Kubernetes third-party resource used to
// configure the Cilium Network Driver feature.
type CiliumNetworkDriverClusterConfig struct {
	// +deepequal-gen=false
	// +kubebuilder:validation:Optional
	metav1.TypeMeta `json:",inline"`
	// +deepequal-gen=false
	// +kubebuilder:validation:Optional
	metav1.ObjectMeta `json:"metadata"`

	// +kubebuilder:validation:Required
	Spec CiliumNetworkDriverClusterConfigSpec `json:"spec"`

	// +kubebuilder:validation:Optional
	Status CiliumNetworkDriverClusterConfigStatus `json:"status,omitempty"`
}

type CiliumNetworkDriverClusterConfigSpec struct {
	// NodeSelector selects a group of nodes where this configuration
	// should be applied
	// If empty / nil this config applies to all nodes.
	//
	// +kubebuilder:validation:Optional
	NodeSelector *slimv1.LabelSelector `json:"nodeSelector,omitempty"`

	// +kubebuilder:validation:Required
	Spec CiliumNetworkDriverNodeConfigSpec `json:"spec"`
}

type CiliumNetworkDriverClusterConfigStatus struct {
	// The current conditions of the CiliumNetworkDriverClusterConfig
	//
	// +kubebuilder:validation:Optional
	// +listType=map
	// +listMapKey=type
	// +deepequal-gen=false
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

const (
	// ClusterConfig with conflicting nodeSelector condition
	NetworkDriverClusterConfigConditionConflict = "cilium.io/ConflictingClusterConfiguration"

	// ClusterConfig with conflicting nodeSelector reason
	NetworkDriverClusterConfigReasonConflict = "configurationConflict"
)

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +k8s:openapi-gen=false
// +deepequal-gen=false
type CiliumNetworkDriverNodeConfigList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata"`

	Items []CiliumNetworkDriverNodeConfig `json:"items"`
}

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:resource:categories={cilium},singular="ciliumnetworkdrivernodeconfig",path="ciliumnetworkdrivernodeconfigs",scope="Cluster",shortName={ndnc}
// +kubebuilder:printcolumn:JSONPath=".metadata.creationTimestamp",name="Age",type=date
// +kubebuilder:storageversion

// CiliumNetworkDriverNodeConfig is a Kubernetes third-party resource used to
// configure the Cilium Network Driver feature.
type CiliumNetworkDriverNodeConfig struct {
	// +deepequal-gen=false
	// +kubebuilder:validation:Optional
	metav1.TypeMeta `json:",inline"`
	// +deepequal-gen=false
	// +kubebuilder:validation:Optional
	metav1.ObjectMeta `json:"metadata"`

	// +kubebuilder:validation:Required
	Spec CiliumNetworkDriverNodeConfigSpec `json:"spec"`
}
type CiliumNetworkDriverNodeConfigSpec struct {
	// Interval between DRA registration retries
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:default=1
	DraRegistrationRetryIntervalSeconds int64 `json:"draRegistrationRetryInterval,omitempty"`
	// Max amount of time waiting for DRA registration to succeed per attempt.
	// If a single attempt times out the plugin sockets are recreated to retrigger
	// kubelet's plugin-watcher inotify, and a new attempt is started.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:default=5
	DraRegistrationTimeoutSeconds int64 `json:"draRegistrationTimeout,omitempty"`
	// Maximum number of DRA registration attempts before giving up.
	// Each failed attempt recreates the plugin sockets so that kubelet's
	// inotify-based plugin watcher is retriggered.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:default=10
	DraRegistrationMaxAttempts int64 `json:"draRegistrationMaxAttempts,omitempty"`

	// Definition of device pools to be advertised by the Network Driver.
	// Pool names must be unique.
	//
	// +kubebuilder:validation:Optional
	Pools []CiliumNetworkDriverDevicePoolConfig `json:"pools,omitempty"`

	// Device manager configurations
	//
	// +kubebuilder:validation:Optional
	DeviceManagerConfigs *CiliumNetworkDriverDeviceManagerConfig `json:"deviceManagerConfigs,omitempty"`
}

// Name for a pool.
type CiliumNetworkDriverPoolName string

// Pool configuration. Devices matched by the filter are tagged with the
// pool name as the "pool" device attribute, used for DeviceClass CEL
// selector matching. This is a logical grouping only: it does not affect
// the ResourceSlice a device is advertised in — that pool is always named
// after the node.
//
// +deepequal-gen=true
type CiliumNetworkDriverDevicePoolConfig struct {
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^[^/]+$`
	PoolName string `json:"name"`

	// +kubebuilder:validation:Optional
	Filter *CiliumNetworkDriverDeviceFilter `json:"filter"`
}

// Criteria to match devices that are to be advertised as part of a pool.
// All conditions must match for a device to be selected by the filter.
//
// +deepequal-gen=true
type CiliumNetworkDriverDeviceFilter struct {
	// +kubebuilder:validation:Optional
	PFNames []string `json:"pfNames,omitempty"`

	// +kubebuilder:validation:Optional
	PCIAddrs []string `json:"pciAddrs,omitempty"`

	// +kubebuilder:validation:Optional
	VendorIDs []string `json:"vendorIDs,omitempty"`

	// +kubebuilder:validation:Optional
	DeviceIDs []string `json:"deviceIDs,omitempty"`

	// +kubebuilder:validation:Optional
	Drivers []string `json:"drivers,omitempty"`

	// +kubebuilder:validation:Optional
	IfNames []string `json:"ifNames,omitempty"`

	// +kubebuilder:validation:Optional
	DeviceManagers []string `json:"deviceManagers,omitempty"`

	// +kubebuilder:validation:Optional
	ParentIfNames []string `json:"parentIfNames,omitempty"`
}

// +deepequal-gen=true
type CiliumNetworkDriverDeviceManagerConfig struct {
	// Configuration for the SR-IOV device manager
	//
	// +kubebuilder:validation:Optional
	SRIOV *SRIOVDeviceManagerConfig `json:"sriov,omitempty"`

	// Configuration for the eswitch SR-IOV device manager
	//
	// +kubebuilder:validation:Optional
	EswitchSRIOV *EswitchSRIOVDeviceManagerConfig `json:"eswitchSriov,omitempty"`

	// Configuration for the dummy device manager
	//
	// +kubebuilder:validation:Optional
	Dummy *DummyDeviceManagerConfig `json:"dummy,omitempty"`

	// Configuration for the macvlan device manager
	//
	// +kubebuilder:validation:Optional
	Macvlan *MacvlanDeviceManagerConfig `json:"macvlan,omitempty"`

	// Configuration for the RX queue device manager
	//
	// +kubebuilder:validation:Optional
	RXQueue *RXQueueDeviceManagerConfig `json:"rxQueue,omitempty"`
}

// Configuration for the RX queue device manager.
//
// +deepequal-gen=true
type RXQueueDeviceManagerConfig struct {
	// +kubebuilder:default=false
	// +kubebuilder:validation:Optional
	Enabled bool `json:"enabled,omitempty"`

	// Physical interfaces whose RX queues may be leased. Each interface must
	// be up and retain at least one active RX queue outside the reserved set.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:MinItems=1
	// +listType=map
	// +listMapKey=ifName
	Ifaces []RXQueueDeviceConfig `json:"ifaces,omitempty"`
}

// Configuration for a physical interface providing RX queues.
type RXQueueDeviceConfig struct {
	// Kernel interface name.
	//
	// +kubebuilder:validation:Required
	IfName string `json:"ifName"`

	// Number of highest-numbered RX queues to reserve for leasing.
	//
	// +kubebuilder:default=1
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Minimum=1
	Count int `json:"count,omitempty"`
}

// Configuration for the SR-IOV device manager.
//
// +deepequal-gen=true
type SRIOVDeviceManagerConfig struct {
	// +kubebuilder:default=false
	// +kubebuilder:validation:Optional
	Enabled bool `json:"enabled,omitempty"`

	// +kubebuilder:validation:Optional
	SysPCIDevicesPath string `json:"sysBusPCIDevPath,omitempty"`

	// +kubebuilder:validation:Optional
	// +listType=map
	// +listMapKey=ifName
	Ifaces []SRIOVDeviceConfig `json:"ifaces,omitempty"`
}

// Configuration for SR-IOV devices
type SRIOVDeviceConfig struct {
	// Number of VF to be spawned for this PF.
	//
	// +kubebuilder:default=0
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="VFCount is immutable"
	VFCount int `json:"vfCount"`

	// Kernel ifname
	//
	// +kubebuilder:validation:Required
	IfName string `json:"ifName"`
}

// Configuration for the eswitch SR-IOV device manager. Manages PFs whose NIC
// supports switchdev mode (e.g. NVIDIA ConnectX). Each VF is represented on
// the host by a representor netdev, and per-VF VLAN isolation is enforced by
// Linux bridge VLAN filtering on that representor instead of
// ndo_set_vf_vlan, which switchdev-mode NICs reject.
//
// +deepequal-gen=true
type EswitchSRIOVDeviceManagerConfig struct {
	// +kubebuilder:default=false
	// +kubebuilder:validation:Optional
	Enabled bool `json:"enabled,omitempty"`

	// +kubebuilder:validation:Optional
	SysPCIDevicesPath string `json:"sysBusPCIDevPath,omitempty"`

	// +kubebuilder:validation:Optional
	// +listType=map
	// +listMapKey=ifName
	Ifaces []EswitchSRIOVDeviceConfig `json:"ifaces,omitempty"`
}

// Configuration for a PF managed by the eswitch SR-IOV device manager.
type EswitchSRIOVDeviceConfig struct {
	// Kernel ifname of the PF.
	//
	// +kubebuilder:validation:Required
	IfName string `json:"ifName"`

	// Number of VFs to be spawned for this PF.
	//
	// +kubebuilder:default=0
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="VFCount is immutable"
	VFCount int `json:"vfCount"`

	// Name of the Linux bridge that this PF's uplink and VF representors are
	// attached to. The bridge is created if missing and is always configured
	// with vlan_filtering=1 and vlan_default_pvid=0; the uplink carries VLANs
	// 1-4094 tagged. Required for claims that request a VLAN, which fail on a
	// PF without a bridge. A VF whose claim requests no VLAN has no
	// connectivity on a bridged PF. Use a different bridge for each PF: two
	// uplinks on one bridge can form a loop through the physical network.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Pattern=`^[a-zA-Z0-9._-]{1,15}$`
	BridgeName string `json:"bridgeName,omitempty"`
}

// Configuration for the dummy device manager.
//
// +deepequal-gen=true
type DummyDeviceManagerConfig struct {
	// +kubebuilder:default=false
	// +kubebuilder:validation:Optional
	Enabled bool `json:"enabled,omitempty"`

	// Number of dummy links to create and advertise. The driver synthesises
	// Count discrete devices named dummy0..dummy<Count-1>; each is created on
	// demand when a claim is prepared and destroyed with the pod netns. The
	// (Count+1)th claim stays Pending.
	//
	// +kubebuilder:default=0
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Minimum=0
	Count int `json:"count,omitempty"`
}

// Configuration for the macvlan device manager.
//
// +deepequal-gen=true
type MacvlanDeviceManagerConfig struct {
	// +kubebuilder:default=false
	// +kubebuilder:validation:Optional
	Enabled bool `json:"enabled,omitempty"`

	// +kubebuilder:validation:Optional
	// +listType=map
	// +listMapKey=parentIfName
	Ifaces []MacvlanDeviceConfig `json:"ifaces,omitempty"`
}

// Configuration for macvlan devices
type MacvlanDeviceConfig struct {
	// Number of macvlan sub-interfaces to create for this parent interface.
	//
	// +kubebuilder:default=0
	// +kubebuilder:validation:Optional
	Count int `json:"count"`

	// Parent interface name (kernel ifname)
	//
	// +kubebuilder:validation:Required
	ParentIfName string `json:"parentIfName"`

	// Macvlan mode (private, vepa, bridge, passthru, source). Defaults to bridge.
	//
	// +kubebuilder:default="bridge"
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Enum=private;vepa;bridge;passthru;source
	Mode string `json:"mode,omitempty"`
}

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:resource:categories={cilium},singular="ciliumresourcenetworkconfig",path="ciliumresourcenetworkconfigs",scope="Cluster",shortName={crnc}
// +kubebuilder:object:root=true
// +kubebuilder:storageversion

// CiliumResourceNetworkConfig defines the network parameters to configure a network resource
// claimed from a workload.
type CiliumResourceNetworkConfig struct {
	// +deepequal-gen=false
	metav1.TypeMeta `json:",inline"`
	// +deepequal-gen=false
	// +kubebuilder:validation:Optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +kubebuilder:validation:Required
	Spec CiliumResourceNetworkConfigSpec `json:"spec"`
}

type CiliumResourceNetworkConfigSpec struct {
	// IPv4 specifies the list of IPv4 network configurations, with at most one entry per CIDR.
	// For an allocated IPv4 address, the entry whose CIDR contains it is selected, using
	// longest-prefix matching if several do. If no entry contains the address, the prefix length of
	// the CiliumResourceIPPool CIDR containing it is applied and no routes are added.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=map
	// +listMapKey=cidr
	IPv4 []IPv4NetworkConfigSpec `json:"ipv4,omitempty"`

	// IPv6 specifies the list of IPv6 network configurations, with at most one entry per CIDR.
	// For an allocated IPv6 address, the entry whose CIDR contains it is selected, using
	// longest-prefix matching if several do. If no entry contains the address, the prefix length of
	// the CiliumResourceIPPool CIDR containing it is applied and no routes are added.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=map
	// +listMapKey=cidr
	IPv6 []IPv6NetworkConfigSpec `json:"ipv6,omitempty"`
}

type IPv4NetworkConfigSpec struct {
	// CIDR is the IPv4 CIDR the network configuration applies to. It must be a network address,
	// with no host bits set (e.g.: 10.0.0.0/16).
	//
	// +kubebuilder:validation:Required
	// MaxLength bounds the string length of the value (not the CIDR prefix length).
	// +kubebuilder:validation:MaxLength=18
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 4 && string(cidr(self).masked()) == self", message="must be an IPv4 network address in CIDR notation with no host bits set (e.g.: 10.0.0.0/16)"
	CIDR string `json:"cidr"`

	// PrefixLength is the prefix length associated to the allocated IPv4 addresses. If it is
	// omitted, the prefix length of the CIDR is applied instead.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=32
	PrefixLength *uint8 `json:"prefixLength,omitempty"`

	// Routes lists the routes that are added when configuring the network resource, with at most
	// one route per destination.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=map
	// +listMapKey=destination
	Routes []IPv4StaticRouteSpec `json:"routes,omitempty"`
}

type IPv6NetworkConfigSpec struct {
	// CIDR is the IPv6 CIDR the network configuration applies to. It must be a network address
	// in canonical form (lowercase, compressed, with no host bits set; e.g.: fd00::/48).
	//
	// +kubebuilder:validation:Required
	// MaxLength bounds the string length of the value (not the CIDR prefix length).
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && string(cidr(self).masked()) == self", message="must be an IPv6 network address in canonical CIDR notation (lowercase, compressed, no host bits set; e.g.: fd00::/48)"
	CIDR string `json:"cidr"`

	// PrefixLength is the prefix length associated to the allocated IPv6 addresses. If it is
	// omitted, the prefix length of the CIDR is applied instead.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=128
	PrefixLength *uint8 `json:"prefixLength,omitempty"`

	// Routes lists the routes that are added when configuring the network resource, with at most
	// one route per destination.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=map
	// +listMapKey=destination
	Routes []IPv6StaticRouteSpec `json:"routes,omitempty"`
}

type IPv4StaticRouteSpec struct {
	// Destination specifies the route destination, as an IPv4 CIDR. It must be a network address,
	// with no host bits set (e.g.: 192.168.1.0/24).
	//
	// +kubebuilder:validation:Required
	// MaxLength bounds the string length of the value (not the CIDR prefix length).
	// +kubebuilder:validation:MaxLength=18
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 4 && string(cidr(self).masked()) == self", message="must be an IPv4 network address in CIDR notation with no host bits set (e.g.: 192.168.1.0/24)"
	Destination string `json:"destination"`

	// Gateway specifies the route gateway address. If it is omitted, the route is a direct route.
	//
	// +kubebuilder:validation:Optional
	// MaxLength bounds the string length of the value.
	// +kubebuilder:validation:MaxLength=15
	// +kubebuilder:validation:XValidation:rule="isIP(self) && ip(self).family() == 4", message="must be a valid IPv4 address in dotted-decimal notation, without leading zeros"
	Gateway *string `json:"gateway,omitempty"`
}

type IPv6StaticRouteSpec struct {
	// Destination specifies the route destination, as an IPv6 CIDR. It must be a network address
	// in canonical form (lowercase, compressed, with no host bits set; e.g.: fd01::/64).
	//
	// +kubebuilder:validation:Required
	// MaxLength bounds the string length of the value (not the CIDR prefix length).
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && string(cidr(self).masked()) == self", message="must be an IPv6 network address in canonical CIDR notation (lowercase, compressed, no host bits set; e.g.: fd01::/64)"
	Destination string `json:"destination"`

	// Gateway specifies the route gateway address. If it is omitted, the route is a direct route.
	//
	// +kubebuilder:validation:Optional
	// MaxLength bounds the string length of the value.
	// +kubebuilder:validation:MaxLength=45
	// +kubebuilder:validation:XValidation:rule="isIP(self) && ip(self).family() == 6", message="must be a valid IPv6 address (IPv4-mapped addresses are not allowed)"
	Gateway *string `json:"gateway,omitempty"`
}

// CiliumResourceNetworkConfigList is a list of CiliumResourceNetworkConfig objects.
//
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +deepequal-gen=false
type CiliumResourceNetworkConfigList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`

	// Items is a list of CiliumResourceNetworkConfig.
	//
	// +kubebuilder:validation:Required
	Items []CiliumResourceNetworkConfig `json:"items"`
}

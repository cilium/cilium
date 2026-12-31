// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package types

import (
	"net/netip"

	"go4.org/netipx"

	iputil "github.com/cilium/cilium/pkg/ip"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	"github.com/cilium/cilium/pkg/mac"
)

// SecurityGroup is the representation of an AWS Security Group
type SecurityGroup struct {
	// ID is the SecurityGroup ID
	ID string

	// VpcID is the VPC ID in which the security group resides
	VpcID string

	// Tags are the tags of the security group
	Tags ipamTypes.Tags
}

// SecurityGroupMap indexes AWS Security Groups by security group ID
type SecurityGroupMap map[string]*SecurityGroup

// ENISpec is the ENI specification of a node. This specification is considered
// by the cilium-operator to act as an IPAM operator and makes ENI IPs available
// via the IPAMSpec section.
//
// The ENI specification can either be provided explicitly by the user or the
// cilium agent running on the node can be instructed to create the CiliumNode
// custom resource along with an ENI specification when the node registers
// itself to the Kubernetes cluster.
type ENISpec struct {
	// InstanceType is the AWS EC2 instance type, e.g. "m5.large"
	//
	// +kubebuilder:validation:Optional
	InstanceType string `json:"instance-type,omitempty"`

	// FirstInterfaceIndex is the index of the first ENI to use for IP
	// allocation, e.g. if the node has eth0, eth1, eth2 and
	// FirstInterfaceIndex is set to 1, then only eth1 and eth2 will be
	// used for IP allocation, eth0 will be ignored for PodIP allocation.
	//
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Optional
	FirstInterfaceIndex *int `json:"first-interface-index,omitempty"`

	// SecurityGroups is the list of security groups to attach to any ENI
	// that is created and attached to the instance.
	//
	// +kubebuilder:validation:Optional
	SecurityGroups []string `json:"security-groups,omitempty"`

	// SecurityGroupTags is the list of tags to use when evaliating what
	// AWS security groups to use for the ENI.
	//
	// +kubebuilder:validation:Optional
	SecurityGroupTags map[string]string `json:"security-group-tags,omitempty"`

	// SubnetIDs is the list of subnet ids to use when evaluating what AWS
	// subnets to use for ENI and IP allocation.
	//
	// +kubebuilder:validation:Optional
	SubnetIDs []string `json:"subnet-ids,omitempty"`

	// SubnetTags is the list of tags to use when evaluating what AWS
	// subnets to use for ENI and IP allocation.
	//
	// +kubebuilder:validation:Optional
	SubnetTags map[string]string `json:"subnet-tags,omitempty"`

	// NodeSubnetID is the subnet of the primary ENI the instance was brought up
	// with. It is used as a sensible default subnet to create ENIs in.
	//
	// +kubebuilder:validation:Optional
	NodeSubnetID string `json:"node-subnet-id,omitempty"`

	// VpcID is the VPC ID to use when allocating ENIs.
	//
	// +kubebuilder:validation:Optional
	VpcID string `json:"vpc-id,omitempty"`

	// AvailabilityZone is the availability zone to use when allocating
	// ENIs.
	//
	// +kubebuilder:validation:Optional
	AvailabilityZone string `json:"availability-zone,omitempty"`

	// ExcludeInterfaceTags is the list of tags to use when excluding ENIs for
	// Cilium IP allocation. Any interface matching this set of tags will not
	// be managed by Cilium.
	//
	// +kubebuilder:validation:Optional
	ExcludeInterfaceTags map[string]string `json:"exclude-interface-tags,omitempty"`

	// DeleteOnTermination defines that the ENI should be deleted when the
	// associated instance is terminated. If the parameter is not set the
	// default behavior is to delete the ENI on instance termination.
	//
	// +kubebuilder:validation:Optional
	DeleteOnTermination *bool `json:"delete-on-termination,omitempty"`

	// UsePrimaryAddress determines whether an ENI's primary address
	// should be available for allocations on the node
	//
	// +kubebuilder:validation:Optional
	UsePrimaryAddress *bool `json:"use-primary-address,omitempty"`

	// DisablePrefixDelegation determines whether ENI prefix delegation should be
	// disabled on this node.
	//
	// +kubebuilder:validation:Optional
	DisablePrefixDelegation *bool `json:"disable-prefix-delegation,omitempty"`

	// ENAExpress determines whether ENIs attached to the instance use ENA
	// Express. "disabled" doesn't configure ENA Express, "enabled" enables it
	// if the instance type supports it, and "inherit" uses the ENA Express
	// configuration of the primary ENI. If the parameter is not set ENA
	// Express is disabled.
	//
	// +kubebuilder:validation:Enum=disabled;enabled;inherit
	// +kubebuilder:validation:Optional
	ENAExpress ENAExpressMode `json:"ena-express,omitempty"`

	// ENAExpressUDP determines whether UDP traffic uses ENA Express on ENIs
	// attached to the instance when ENAExpress is "enabled".
	//
	// +kubebuilder:validation:Optional
	ENAExpressUDP *bool `json:"ena-express-udp,omitempty"`

	// ENAQueueCount is the number of ENA queues to request for each ENI that
	// Cilium attaches to this node. It accepts "default", "auto", or a number
	// of queues, which AWS requires to be a power of two.
	//
	// "default" leaves the number of queues to AWS, and is what the agent
	// writes when nothing is configured. "auto" requests one queue per vCPU,
	// rounded up to a power of two since drivers do not create more queues than
	// there are CPUs. Any count is reduced to what the instance type allows.
	//
	// ENA queues are a budget shared by all interfaces of an instance, so a
	// high count per ENI may reduce the number of ENIs, and therefore the
	// number of pods, that fit on the node. See the ENI documentation for
	// details. The setting only applies to ENIs Cilium attaches, and is ignored
	// on instance types which do not support choosing the number of queues.
	//
	// +kubebuilder:validation:Enum={default,auto,"1","2","4","8","16","32","64","128","256","512","1024"}
	// +kubebuilder:validation:Optional
	ENAQueueCount string `json:"ena-queue-count,omitempty"`
}

// ENAExpressMode determines whether ENIs attached to an instance use ENA
// Express
type ENAExpressMode string

const (
	// ENAExpressModeDisabled doesn't configure ENA Express on attached ENIs
	ENAExpressModeDisabled ENAExpressMode = "disabled"

	// ENAExpressModeEnabled enables ENA Express on attached ENIs if the
	// instance type supports it
	ENAExpressModeEnabled ENAExpressMode = "enabled"

	// ENAExpressModeInherit configures attached ENIs with the ENA Express
	// configuration of the primary ENI
	ENAExpressModeInherit ENAExpressMode = "inherit"
)

// ENI represents an AWS Elastic Network Interface
//
// More details:
// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-eni.html
type ENI struct {
	// ID is the ENI ID
	//
	// +optional
	ID string `json:"id,omitempty"`

	// IP is the primary IP of the ENI
	//
	// +optional
	IP iputil.Addr `json:"ip,omitzero"`

	// MAC is the mac address of the ENI
	//
	// +optional
	MAC mac.MAC `json:"mac,omitzero"`

	// AvailabilityZone is the availability zone of the ENI
	//
	// +optional
	AvailabilityZone string `json:"availability-zone,omitempty"`

	// Description is the description field of the ENI
	//
	// +optional
	Description string `json:"description,omitempty"`

	// Number is the interface index, it used in combination with
	// FirstInterfaceIndex
	//
	// +optional
	Number int `json:"number,omitempty"`

	// Subnet is the subnet the ENI is associated with
	//
	// +optional
	Subnet AwsSubnet `json:"subnet,omitzero"`

	// VPC is the VPC information to which the ENI is attached to
	//
	// +optional
	VPC AwsVPC `json:"vpc,omitzero"`

	// Addresses is the list of all secondary IPs associated with the ENI
	//
	// +optional
	Addresses []iputil.Addr `json:"addresses,omitempty"`

	// Prefixes is the list of all IPv4 /28 delegated prefixes associated with the ENI
	//
	// +optional
	Prefixes []iputil.Prefix `json:"prefixes,omitempty"`

	// IPv6Prefixes is the list of all IPv6 /80 delegated prefixes associated with the ENI
	//
	// +optional
	IPv6Prefixes []iputil.Prefix `json:"ipv6-prefixes,omitempty"`

	// IPv6 is the IPv6 address reserved for use by the ENI device itself
	//
	// +optional
	IPv6 iputil.Addr `json:"ipv6,omitzero"`

	// SecurityGroups are the security groups associated with the ENI
	SecurityGroups []string `json:"security-groups,omitempty"`

	// Tags is the set of tags of the ENI. Used to detect ENIs which should
	// not be managed by Cilium
	//
	// +optional
	Tags map[string]string `json:"tags,omitempty"`

	// PublicIP is the public IP associated with the ENI
	//
	// +optional
	PublicIP iputil.Addr `json:"public-ip,omitzero"`

	// ENAExpress is the ENA Express configuration of the ENI attachment
	//
	// +optional
	ENAExpress ENAExpress `json:"ena-express,omitzero"`

	// ENAQueueCount is the number of ENA queues the ENI runs with.
	//
	// The EC2 API only reports a count for attachments which requested one, so
	// for any other attachment, including the primary interface and interfaces
	// Cilium does not manage, this is the default of the instance type. It is
	// zero only while that default is unknown.
	//
	// +optional
	ENAQueueCount int32 `json:"ena-queue-count,omitempty"`
}

func (e *ENI) DeepCopyInterface() ipamTypes.Interface {
	return e.DeepCopy()
}

// InterfaceID returns the identifier of the interface
func (e *ENI) InterfaceID() string {
	return e.ID
}

// ENIIdentity joins an ENI to a CiliumNode when EC2 omits the attachment's
// instance ID. The CiliumNode does not know the ENI ID before discovery, so
// the first match uses the VPC, subnet, and primary IP. Later resyncs use the
// ENI ID directly.
//
// +k8s:deepcopy-gen=false
// +deepequal-gen=false
type ENIIdentity struct {
	VpcID     string
	SubnetID  string
	PrimaryIP netip.Addr
}

// Identity returns the network identity of the ENI.
func (e *ENI) Identity() ENIIdentity {
	return ENIIdentity{
		VpcID:     e.VPC.ID,
		SubnetID:  e.Subnet.ID,
		PrimaryIP: e.IP.Addr,
	}
}

// IsValid returns whether all fields required to identify an ENI are present.
func (i ENIIdentity) IsValid() bool {
	return i.VpcID != "" && i.SubnetID != "" && i.PrimaryIP.IsValid()
}

// DeriveIPv6FromPrefixes returns an IPv6 address carved out of the ENI's
// delegated prefixes, or the zero Addr if the ENI has none.
func (e *ENI) DeriveIPv6FromPrefixes() netip.Addr {
	var lowest netip.Prefix
	for _, prefix := range e.IPv6Prefixes {
		if !prefix.IsValid() {
			continue
		}
		if !lowest.IsValid() || prefix.Addr().Less(lowest.Addr()) {
			lowest = prefix.Prefix
		}
	}

	if !lowest.IsValid() {
		return netip.Addr{}
	}

	return netipx.PrefixLastIP(lowest)
}

// IsExcludedBySpec returns true if the ENI is excluded by the provided spec and
// therefore should not be managed by Cilium.
func (e *ENI) IsExcludedBySpec(spec ENISpec) bool {
	if spec.FirstInterfaceIndex != nil && e.Number < *spec.FirstInterfaceIndex {
		return true
	}

	if len(spec.ExcludeInterfaceTags) > 0 {
		if ipamTypes.Tags(e.Tags).Match(spec.ExcludeInterfaceTags) {
			return true
		}
	}

	return false
}

// ENIStatus is the status of ENI addressing of the node
type ENIStatus struct {
	// ENIs is the list of ENIs on the node
	//
	// +optional
	ENIs map[string]ENI `json:"enis,omitempty"`
}

// AwsSubnet stores information regarding an AWS subnet
type AwsSubnet struct {
	// ID is the ID of the subnet
	ID string `json:"id,omitempty"`

	// CIDR is the CIDR range associated with the subnet
	//
	// +optional
	CIDR iputil.Prefix `json:"cidr,omitzero"`
}

// AwsVPC stores information regarding an AWS VPC
type AwsVPC struct {
	/// ID is the ID of a VPC
	ID string `json:"id,omitempty"`

	// PrimaryCIDR is the primary CIDR of the VPC
	//
	// +optional
	PrimaryCIDR iputil.Prefix `json:"primary-cidr,omitzero"`

	// CIDRs is the list of CIDR ranges associated with the VPC
	//
	// +optional
	CIDRs []iputil.Prefix `json:"cidrs,omitempty"`
}

// ENAExpress stores the ENA Express configuration of an ENI attachment. ENA
// Express uses the AWS Scalable Reliable Datagram (SRD) protocol, see
// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-express.html
type ENAExpress struct {
	// Enabled is true if ENA Express is enabled on the ENI attachment
	//
	// +optional
	Enabled bool `json:"enabled,omitempty"`

	// UDPEnabled is true if UDP traffic uses ENA Express on the ENI
	// attachment
	//
	// +optional
	UDPEnabled bool `json:"udp-enabled,omitempty"`
}

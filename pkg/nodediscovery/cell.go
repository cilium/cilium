// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package nodediscovery

import (
	"fmt"

	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"

	awsTypes "github.com/cilium/cilium/pkg/aws/types"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
)

// The node discovery cell provides the local node configuration and node discovery
// which communicate changes in local node information to the API server or KVStore.
var Cell = cell.Module(
	"nodediscovery",
	"Communicate changes in local node information to the API server or KVStore",

	// Node discovery communicates changes in local node information to the API server or KVStore
	cell.Provide(newNodeDiscovery),

	// Register node discovery to the fence to ensure that we wait for node
	// synchronization from the kvstore (when enabled) before endpoint regen,
	// as nodes also contribute entries to the ipcache map, most notably about
	// the remote node IPs.
	cell.Invoke(func(nd *NodeDiscovery, fence regeneration.Fence) {
		fence.Add("kvstore-nodes", nd.WaitForKVStoreSync)
	}),
	cell.Config(defaultConfig),
	cell.Invoke(config.Validate),
)

var defaultConfig = config{
	IPAMMinAllocate: 0,
	// default pre-allocate value is 8 and will be set by operator.
	// Using 0 here will not really set the value since kubernetes will
	// treat zero as unset value.
	IPAMPreAllocate:  0,
	IPAMMaxAllocate:  0,
	IPAMStaticIPTags: map[string]string{},

	ENIFirstInterfaceIndex:     defaults.ENIFirstInterfaceIndex,
	ENISubnetIDs:               []string{},
	ENISubnetTags:              map[string]string{},
	ENISecurityGroups:          []string{},
	ENISecurityGroupTags:       map[string]string{},
	ENIExcludeInterfaceTags:    map[string]string{},
	ENIUsePrimaryAddress:       defaults.UseENIPrimaryAddress,
	ENIDisablePrefixDelegation: defaults.ENIDisableNodeLevelPD,
	ENIDeleteOnTermination:     defaults.ENIDeleteOnTermination,
	ENIENAExpress:              defaults.ENIENAExpress,
	ENIENAExpressUDP:           defaults.ENIENAExpressUDP,
	ENIENAQueueCount:           defaults.ENIENAQueueCount,

	AzureInterfaceName:           "",
	AzureDisablePrefixDelegation: false,

	AlibabaCloudVSwitches:         []string{},
	AlibabaCloudVSwitchTags:       map[string]string{},
	AlibabaCloudSecurityGroups:    []string{},
	AlibabaCloudSecurityGroupTags: map[string]string{},
}

type config struct {
	IPAMMinAllocate  int
	IPAMPreAllocate  int
	IPAMMaxAllocate  int
	IPAMStaticIPTags map[string]string

	ENIFirstInterfaceIndex     int
	ENISubnetIDs               []string
	ENISubnetTags              map[string]string
	ENISecurityGroups          []string
	ENISecurityGroupTags       map[string]string
	ENIExcludeInterfaceTags    map[string]string
	ENIUsePrimaryAddress       bool
	ENIDisablePrefixDelegation bool
	ENIDeleteOnTermination     bool
	ENIENAExpress              string
	ENIENAExpressUDP           bool
	ENIENAQueueCount           string

	AzureInterfaceName           string
	AzureDisablePrefixDelegation bool

	AlibabaCloudVSwitches         []string
	AlibabaCloudVSwitchTags       map[string]string
	AlibabaCloudSecurityGroups    []string
	AlibabaCloudSecurityGroupTags map[string]string
}

func (c config) Validate() error {
	switch awsTypes.ENAExpressMode(c.ENIENAExpress) {
	case awsTypes.ENAExpressModeDisabled, awsTypes.ENAExpressModeEnabled, awsTypes.ENAExpressModeInherit:
	default:
		return fmt.Errorf("invalid value %q for eni-ena-express, must be one of %q, %q or %q", c.ENIENAExpress,
			awsTypes.ENAExpressModeDisabled, awsTypes.ENAExpressModeEnabled, awsTypes.ENAExpressModeInherit)
	}

	if c.ENIENAExpressUDP && awsTypes.ENAExpressMode(c.ENIENAExpress) != awsTypes.ENAExpressModeEnabled {
		return fmt.Errorf("eni-ena-express-udp can only be set if eni-ena-express is %q", awsTypes.ENAExpressModeEnabled)
	}

	return nil
}

func (c config) Flags(flags *pflag.FlagSet) {
	flags.Int("ipam-min-allocate", c.IPAMMinAllocate, "Minimum number of IPs that must be allocated when the node is first bootstrapped at the node level")
	flags.Int("ipam-pre-allocate", c.IPAMPreAllocate, "Number of IP addresses that must be available for allocation in the IPAMspec at the node level")
	flags.Int("ipam-max-allocate", c.IPAMMaxAllocate, "Maximum number of IPs that can be allocated at the node level")
	flags.StringToString("ipam-static-ip-tags", c.IPAMStaticIPTags, "List of tags to determine the pool of IPs from which to attribute a static IP to the node at the node level, this currently works with AWS and Azure")

	flags.Int("eni-first-interface-index", c.ENIFirstInterfaceIndex, "Index of the first ENI to use for IP allocation at the node level")
	flags.StringToString("eni-exclude-interface-tags", c.ENIExcludeInterfaceTags, "List of tags to use when excluding ENIs for Cilium IP allocation at the node level")
	flags.StringSlice("eni-subnet-ids", c.ENISubnetIDs, "List of subnet ids to use when evaluating what AWS subnets to use for ENI and IP allocation at the node level")
	flags.StringToString("eni-subnet-tags", c.ENISubnetTags, "List of tags to use when evaluating what AWS subnets to use for ENI and IP allocation at the node level")
	flags.StringSlice("eni-security-groups", c.ENISecurityGroups, "List of security groups to attach to any ENI that is created and attached to the instance at the node level")
	flags.StringToString("eni-security-group-tags", c.ENISecurityGroupTags, "List of tags to use when evaluating what AWS security groups to use for the ENI at the node level")
	flags.Bool("eni-use-primary-address", c.ENIUsePrimaryAddress, "Whether an ENI's primary address should be available for allocations on the node at the node level")
	flags.Bool("eni-disable-prefix-delegation", c.ENIDisablePrefixDelegation, "Whether ENI prefix delegation should be disabled on this node at the node level")
	flags.Bool("eni-delete-on-termination", c.ENIDeleteOnTermination, "Whether the ENI should be deleted when the associated instance is terminated at the node level")
	flags.String("eni-ena-express", c.ENIENAExpress, "Whether ENIs attached to the instance use ENA Express (disabled, enabled if the instance type supports it, or inherit from the primary ENI) at the node level")
	flags.Bool("eni-ena-express-udp", c.ENIENAExpressUDP, "Whether UDP traffic uses ENA Express on ENIs attached to the instance when eni-ena-express is enabled at the node level")
	flags.String("eni-ena-queue-count", c.ENIENAQueueCount, "Number of ENA queues to request for each ENI attached to the node by Cilium: \"default\" to leave the number of queues to AWS, \"auto\" for as many as the interface can use, or a positive number of queues. ENA queues are a budget shared by all interfaces of an instance, so a high number of queues per ENI may reduce the number of ENIs, and therefore the number of pods, that fit on the node")

	flags.String("azure-interface-name", c.AzureInterfaceName, "InterfaceName the cilium-operator will use to allocate all the IPs on at the node level")
	flags.Bool("azure-disable-prefix-delegation", c.AzureDisablePrefixDelegation, "Whether Azure prefix delegation should be disabled on this node at the node level")

	flags.StringSlice("alibabacloud-vswitches", c.AlibabaCloudVSwitches, "List of VSwitches to use for ENI and IP allocation at the node level")
	flags.StringToString("alibabacloud-vswitch-tags", c.AlibabaCloudVSwitchTags, "List of tags to use when evaluating what VSwitches to use for ENI and IP allocation at the node level")
	flags.StringSlice("alibabacloud-security-groups", c.AlibabaCloudSecurityGroups, "List of security groups to attach to any ENI that is created and attached to the instance at the node level")
	flags.StringToString("alibabacloud-security-group-tags", c.AlibabaCloudSecurityGroupTags, "List of tags to use when evaluating what security groups to use for the ENI at the node level")
}

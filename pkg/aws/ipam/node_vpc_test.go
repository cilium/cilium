// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipam

import (
	"net/netip"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/operator/pkg/ipam/nodemanager"
	"github.com/cilium/cilium/pkg/aws/api"
	apiMock "github.com/cilium/cilium/pkg/aws/api/mock"
	"github.com/cilium/cilium/pkg/aws/types"
	iputil "github.com/cilium/cilium/pkg/ip"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
)

// newWiredNodeInVPC is like newWiredNode but backs the EC2 mock API with the
// given VPC instead of the shared testVpc.
func newWiredNodeInVPC(t *testing.T, instanceID string, vpc *ipamTypes.VirtualNetwork) (*Node, *InstancesManager) {
	t.Helper()

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{vpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)

	eniID, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, testSubnet.ID, "primary", []string{"sg-1"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)

	cn := newCiliumNode("node1",
		withTestDefaults(),
		withInstanceID(instanceID),
		withInstanceType("m5.large"),
		withNodeSubnetID(testSubnet.ID),
	)

	n := &Node{
		rootLogger: hivetest.Logger(t),
		manager:    instances,
		k8sObj:     cn,
		instanceID: instanceID,
	}
	n.node = &mockIPAMNode{instanceID: instanceID, ops: n}
	n.logger.Store(n.rootLogger)

	_, _, err = n.ResyncInterfacesAndIPs(t.Context(), hivetest.Logger(t))
	require.NoError(t, err)

	return n, instances
}

// createdENI returns a copy of the only non-primary ENI of the instance as it
// is stored in the instances manager, i.e. as it is published to the
// CiliumNode status, without resyncing from the EC2 API first.
func createdENI(t *testing.T, instances *InstancesManager, instanceID string) types.ENI {
	t.Helper()

	var created []types.ENI
	instances.ForeachInstance(instanceID, func(_, _ string, iface ipamTypes.Interface) error {
		if e, ok := iface.(*types.ENI); ok && e.Number != 0 {
			created = append(created, *e)
		}
		return nil
	})
	require.Len(t, created, 1)
	return created[0]
}

// TestCreateInterface_PublishesVPCCIDRs checks that an ENI created by
// CreateInterface carries the VPC ID and the primary and secondary VPC CIDRs
// right away, rather than only after the next resync with the EC2 API.
func TestCreateInterface_PublishesVPCCIDRs(t *testing.T) {
	const instanceID = "i-create-vpc-cidrs"

	vpc := &ipamTypes.VirtualNetwork{
		ID:          testSubnet.VirtualNetworkID,
		PrimaryCIDR: iputil.PrefixFrom(netip.MustParsePrefix("10.10.0.0/16")),
		CIDRs: []iputil.Prefix{
			iputil.PrefixFrom(netip.MustParsePrefix("100.64.0.0/16")),
			iputil.PrefixFrom(netip.MustParsePrefix("100.65.0.0/16")),
		},
	}
	n, instances := newWiredNodeInVPC(t, instanceID, vpc)

	a := &nodemanager.AllocationAction{}
	a.IPv4.MaxIPsToAllocate = 2

	toAllocate, errStr, err := n.CreateInterface(t.Context(), a, hivetest.Logger(t))
	require.NoError(t, err)
	require.Empty(t, errStr)
	require.Equal(t, 2, toAllocate)

	// No resync here: the ENI must be complete as stored by CreateInterface.
	eni := createdENI(t, instances, instanceID)
	require.Equal(t, vpc.ID, eni.VPC.ID)
	require.Equal(t, vpc.PrimaryCIDR, eni.VPC.PrimaryCIDR)
	require.Equal(t, vpc.CIDRs, eni.VPC.CIDRs)

	// The published CIDRs must not alias the VPC cache.
	eni.VPC.CIDRs[0] = iputil.PrefixFrom(netip.MustParsePrefix("192.168.0.0/16"))
	require.Equal(t,
		iputil.PrefixFrom(netip.MustParsePrefix("100.64.0.0/16")),
		instances.GetVPC(vpc.ID).CIDRs[0],
	)
}

// TestCreateInterface_VPCNotInCache checks that CreateInterface still creates
// and stores the ENI when the VPC of the subnet is missing from the cache. The
// VPC information is then left empty until the next resync.
func TestCreateInterface_VPCNotInCache(t *testing.T) {
	const instanceID = "i-create-vpc-missing"

	n, instances := newWiredNodeInVPC(t, instanceID, testVpc)

	instances.mutex.Lock()
	instances.vpcs = ipamTypes.VirtualNetworkMap{}
	instances.mutex.Unlock()
	require.Nil(t, instances.GetVPC(testSubnet.VirtualNetworkID))

	a := &nodemanager.AllocationAction{}
	a.IPv4.MaxIPsToAllocate = 1

	toAllocate, errStr, err := n.CreateInterface(t.Context(), a, hivetest.Logger(t))
	require.NoError(t, err)
	require.Empty(t, errStr)
	require.Equal(t, 1, toAllocate)

	eni := createdENI(t, instances, instanceID)
	require.Equal(t, types.AwsVPC{}, eni.VPC)
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipam

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	ec2_types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	metricsmock "github.com/cilium/cilium/operator/pkg/ipam/metrics/mock"
	"github.com/cilium/cilium/operator/pkg/ipam/nodemanager"
	"github.com/cilium/cilium/pkg/aws/api"
	apiMock "github.com/cilium/cilium/pkg/aws/api/mock"
	metadataMock "github.com/cilium/cilium/pkg/aws/metadata/mock"
	"github.com/cilium/cilium/pkg/aws/types"
	iputil "github.com/cilium/cilium/pkg/ip"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/testutils"
)

var (
	testSubnet = &ipamTypes.Subnet{
		ID:                 "s-1",
		AvailabilityZone:   "us-west-1",
		VirtualNetworkID:   "vpc-1",
		AvailableAddresses: 200,
		Tags:               ipamTypes.Tags{"k": "v"},
	}
	testVpc = &ipamTypes.VirtualNetwork{
		ID:          "vpc-1",
		PrimaryCIDR: iputil.PrefixFrom(netip.MustParsePrefix("10.10.0.0/16")),
	}
	testSecurityGroups = []*types.SecurityGroup{
		{
			ID:    "sg-1",
			VpcID: "vpc-1",
			Tags:  ipamTypes.Tags{"test-sg-1": "yes"},
		},
		{
			ID:    "sg-2",
			VpcID: "vpc-1",
			Tags:  ipamTypes.Tags{"test-sg-2": "yes"},
		},
	}
	testRouteTables = []*ipamTypes.RouteTable{
		{
			ID:               "rt-1",
			VirtualNetworkID: "vpc-1",
			Subnets: map[string]struct{}{
				"subnet-1": {},
				"subnet-2": {},
			},
		},
		{
			ID:               "rt-2",
			VirtualNetworkID: "vpc-1",
			Subnets: map[string]struct{}{
				"subnet-3": {},
				"subnet-4": {},
			},
		},
	}
	k8sapi             = &k8sMock{}
	metricsapi         = metricsmock.NewMockMetrics()
	metadataMockapi, _ = metadataMock.NewMetadataMock()
)

func setup(tb testing.TB) {
	metricsapi = metricsmock.NewMockMetrics()

	tb.Cleanup(func() {
		metricsapi = nil
	})
}

func TestGetNodeNames(t *testing.T) {
	setup(t)

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	node1 := newCiliumNode("node1")
	mngr.Upsert(node1)

	names := mngr.GetNames()
	require.Len(t, names, 1)
	require.Equal(t, "node1", names[0])

	mngr.Upsert(newCiliumNode("node2"))

	names = mngr.GetNames()
	require.Len(t, names, 2)

	mngr.Delete(node1)

	names = mngr.GetNames()
	require.Len(t, names, 1)
	require.Equal(t, "node2", names[0])
}

func TestNodeManagerGet(t *testing.T) {
	setup(t)

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	node1 := newCiliumNode("node1")
	mngr.Upsert(node1)

	require.NotNil(t, mngr.Get("node1"))
	require.Nil(t, mngr.Get("node2"))

	mngr.Delete(node1)
	require.Nil(t, mngr.Get("node1"))
	require.Nil(t, mngr.Get("node2"))
}

// TestNodeManagerDefaultAllocation tests allocation with default parameters
//
// - m5.large (3x ENIs, 2x10-2 IPs)
// - MinAllocate 0
// - MaxAllocate 0
// - PreAllocate 8
// - FirstInterfaceIndex 0
func TestNodeManagerDefaultAllocation(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerDefaultAllocation-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	// Announce node wait for IPs to become available
	cn := newCiliumNode("node1", withTestDefaults(), withInstanceID(instanceID), withInstanceType("m5.large"), withIPAMPreAllocate(8))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))
	node := mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 8, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	// Use 7 out of 8 IPs
	mngr.Upsert(updateCiliumNode(cn, 7))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node = mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 15, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 7, node.Stats().IPv4.UsedIPs)
}

// TestNodeManagerPrefixDelegation tests allocation with default parameters
//
// - m5.large (3x ENIs, 2x10-2 IPs)
// - MinAllocate 0
// - MaxAllocate 0
// - PreAllocate 8
// - FirstInterfaceIndex 0
func TestNodeManagerPrefixDelegation(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerDefaultAllocation-0"

	pdTestSubnet := *testSubnet
	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{&pdTestSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, true, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, true)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	// Announce node wait for IPs to become available
	cn := newCiliumNode("node1", withInstanceID(instanceID), withInstanceType("m5.large"), withIPAMPreAllocate(8))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 16, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	// Use 12 out of 16 IPs
	mngr.Upsert(updateCiliumNode(cn, 12))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node = mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 32, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 12, node.Stats().IPv4.UsedIPs)

	node.Ops().PopulateStatusFields(cn)

	var totalPrefixes int
	for _, eni := range cn.Status.ENI.ENIs {
		totalPrefixes += len(eni.Prefixes)
	}
	require.Equal(t, 2, totalPrefixes)

	// Test fallback to /32 IPs when /28 blocks aren't available
	//
	// Set available IPs to a value insufficient to allocate a /28 block, but enough for /32 IPs to resolve
	// pre-allocate deficit.
	pdTestSubnet.AvailableAddresses = 15
	ec2api.UpdateSubnets([]*ipamTypes.Subnet{&pdTestSubnet})

	// Use 25 out of 32 IPs
	mngr.Upsert(updateCiliumNode(cn, 25))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node = mngr.Get("node1")
	require.NotNil(t, node)
	// Should allocate only 1 additional IP after fallback, not an entire /28 prefix
	require.Equal(t, 33, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 25, node.Stats().IPv4.UsedIPs)
}

// TestNodeManagerENIWithSGTags tests ENI allocation + association with a SG based on tags
//
// - m5.large (3x ENIs, 2x10-2 IPs)
// - MinAllocate 0
// - MaxAllocate 0
// - PreAllocate 8
// - FirstInterfaceIndex 0
func TestNodeManagerENIWithSGTags(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerDefaultAllocation-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	// Announce node wait for IPs to become available
	sgTags := map[string]string{
		"test-sg-1": "yes",
	}
	cn := newCiliumNode("node1", withTestDefaults(), withInstanceID(instanceID), withInstanceType("m5.large"),
		withSecurityGroupTags(sgTags), withIPAMPreAllocate(8))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 8, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	// Use 7 out of 8 IPs
	mngr.Upsert(updateCiliumNode(cn, 7))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node = mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 15, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 7, node.Stats().IPv4.UsedIPs)

	// At this point we have 2 enis, make a local copy
	// and remove eth0 from the map
	eniNode, castOK := node.Ops().(*Node)
	require.True(t, castOK)
	eniNode.mutex.RLock()
	for id, eni := range eniNode.enis {
		if id != eniID1 {
			require.Equal(t, []string{"sg-1"}, eni.SecurityGroups)
		}
	}
	eniNode.mutex.RUnlock()
}

// TestNodeManagerMinAllocate20 tests MinAllocate without PreAllocate
//
// - m5.4xlarge (8x ENIs, 7x30-7 IPs)
// - MinAllocate 10
// - MaxAllocate 0
// - PreAllocate -1
// - FirstInterfaceIndex 0
func TestNodeManagerMinAllocate20(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerMinAllocate20-1"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	// Announce node wait for IPs to become available
	cn := newCiliumNode("node2", withInstanceID(instanceID), withInstanceType("m5.4xlarge"), withIPAMPreAllocate(-1), withIPAMMinAllocate(10))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node2", 0) }, 5*time.Second))

	node := mngr.Get("node2")
	require.NotNil(t, node)
	require.Equal(t, 10, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	mngr.Upsert(updateCiliumNode(cn, 8))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node2", 0) }, 5*time.Second))

	node = mngr.Get("node2")
	require.NotNil(t, node)
	require.Equal(t, 10, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 8, node.Stats().IPv4.UsedIPs)

	// Change MinAllocate to 20
	withIPAMPreAllocate(0)(cn)
	withIPAMMinAllocate(20)(cn)

	mngr.Upsert(updateCiliumNode(cn, 8))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node2", 0) }, 5*time.Second))

	node = mngr.Get("node2")
	require.NotNil(t, node)
	require.Equal(t, 20, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 8, node.Stats().IPv4.UsedIPs)
}

// TestNodeManagerMinAllocateAndPreallocate tests MinAllocate in combination with PreAllocate
//
// - m3.large (3x ENIs, 2x10-2 IPs)
// - MinAllocate 10
// - MaxAllocate 0
// - PreAllocate 1
// - FirstInterfaceIndex 0
func TestNodeManagerMinAllocateAndPreallocate(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerMinAllocateAndPreallocate-1"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	// Announce node, wait for IPs to become available
	cn := newCiliumNode("node2", withTestDefaults(), withInstanceID(instanceID), withInstanceType("m3.large"),
		withIPAMPreAllocate(1), withIPAMMinAllocate(10))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node2", 0) }, 5*time.Second))

	node := mngr.Get("node2")
	require.NotNil(t, node)
	require.Equal(t, 10, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	// Use 9 out of 10 IPs, no additional IPs should be allocated
	mngr.Upsert(updateCiliumNode(cn, 9))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node2", 0) }, 5*time.Second))
	node = mngr.Get("node2")
	require.NotNil(t, node)
	require.Equal(t, 10, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 9, node.Stats().IPv4.UsedIPs)

	// Use 10 out of 10 IPs, PreAllocate 1 must kick in and allocate an additional IP
	mngr.Upsert(updateCiliumNode(cn, 10))
	syncTime, err := instances.Resync(t.Context())
	require.NoError(t, err)
	mngr.Resync(t.Context(), syncTime)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node2", 0) }, 5*time.Second))
	node = mngr.Get("node2")
	require.NotNil(t, node)
	require.Equal(t, 11, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 10, node.Stats().IPv4.UsedIPs)

	// Release some IPs, no additional IPs should be allocated
	mngr.Upsert(updateCiliumNode(cn, 8))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node2", 0) }, 5*time.Second))
	node = mngr.Get("node2")
	require.NotNil(t, node)
	require.Equal(t, 11, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 8, node.Stats().IPv4.UsedIPs)
}

// TestNodeManagerENIExcludeInterfaceTags tests ENI allocation with interface exclusion
//
// - m5.large (3x ENIs, 2x10-2 IPs)
// - MinAllocate 0
// - MaxAllocate 0
// - PreAllocate 8
// - FirstInterfaceIndex 0
// - ExcludeInterfaceTags {cilium.io/no_manage=true}
func TestNodeManagerENIExcludeInterfaceTags(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerDefaultAllocation-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	err = ec2api.TagENI(t.Context(), eniID1, map[string]string{
		"foo":                 "bar",
		"cilium.io/no_manage": "true",
	})
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	// Announce node wait for IPs to become available
	cn := newCiliumNode("node1", withTestDefaults(), withInstanceID(instanceID), withInstanceType("m5.large"),
		withExcludeInterfaceTags(map[string]string{"cilium.io/no_manage": "true"}), withIPAMPreAllocate(8))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 8, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	// Checks that we have created a new interface, and not allocated any IPs
	// to the existing one
	eniNode, castOK := node.Ops().(*Node)
	require.True(t, castOK)
	eniNode.mutex.RLock()
	require.Len(t, eniNode.enis, 2)
	require.Empty(t, eniNode.enis[eniID1].Addresses)
	require.Equal(t, "true", eniNode.enis[eniID1].Tags["cilium.io/no_manage"])
	eniNode.mutex.RUnlock()

	// Use 7 out of 8 IPs
	mngr.Upsert(updateCiliumNode(cn, 7))
	syncTime, err := instances.Resync(t.Context())
	require.NoError(t, err)
	mngr.Resync(t.Context(), syncTime)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node = mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 15, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 7, node.Stats().IPv4.UsedIPs)

	// Unmanaged ENI remains unmanaged
	eniNode.mutex.RLock()
	require.Len(t, eniNode.enis, 3)
	require.Empty(t, eniNode.enis[eniID1].Addresses)
	require.Equal(t, "true", eniNode.enis[eniID1].Tags["cilium.io/no_manage"])
	eniNode.mutex.RUnlock()
}

// TestNodeManagerExceedENICapacity tests exceeding ENI capacity
//
// - t2.xlarge (3x ENIs, 3x15-3 IPs)
// - MinAllocate 20
// - MaxAllocate 0
// - PreAllocate 8
// - FirstInterfaceIndex 0
func TestNodeManagerExceedENICapacity(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerExceedENICapacity-1"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	// Announce node, wait for IPs to become available
	cn := newCiliumNode("node2", withTestDefaults(), withInstanceID(instanceID), withInstanceType("t2.xlarge"),
		withIPAMPreAllocate(8), withIPAMMinAllocate(20))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node2", 0) }, 5*time.Second))

	node := mngr.Get("node2")
	require.NotNil(t, node)
	require.Equal(t, 20, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	// Use 40 out of 42 available IPs, we should reach 0 address needed once we
	// assigned the remaining 3 that the t2.xlarge instance type supports
	// (3x15 - 3 = 42 max)
	mngr.Upsert(updateCiliumNode(cn, 40))
	syncTime, err := instances.Resync(t.Context())
	require.NoError(t, err)
	mngr.Resync(t.Context(), syncTime)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node2", 0) }, 5*time.Second))

	node = mngr.Get("node2")
	require.NotNil(t, node)
	require.Equal(t, 42, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 40, node.Stats().IPv4.UsedIPs)
}

// TestInterfaceCreatedInInitialSubnet tests that additional ENIs are allocated in the same subnet
// as the first ENI, if possible.
//
// - t2.xlarge (3x ENIs, 3x15-3 IPs)
// - MinAllocate 0
// - MaxAllocate 0
// - PreAllocate 16
// - FirstInterfaceIndex 0
func TestInterfaceCreatedInInitialSubnet(t *testing.T) {
	setup(t)

	const instanceID = "i-testCreateInterfaceInCorrectSubnet-1"

	testSubnet2 := &ipamTypes.Subnet{
		ID:                 "s-2",
		AvailabilityZone:   "us-west-1",
		VirtualNetworkID:   "vpc-1",
		AvailableAddresses: 500, // more than s-1
		Tags:               ipamTypes.Tags{"k": "v"},
	}

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet, testSubnet2}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, testSubnet.ID, "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	// Announce node, wait for IPs to become available
	cn := newCiliumNode("node1", withTestDefaults(), withInstanceID(instanceID), withInstanceType("t2.xlarge"),
		withIPAMPreAllocate(16), withNodeSubnetID(testSubnet.ID))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 16, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	// Checks that we have created a new interface and that we did so in the same subnet.
	eniNode, castOK := node.Ops().(*Node)
	require.True(t, castOK)
	eniNode.mutex.RLock()
	require.Len(t, eniNode.enis, 2)
	for _, eni := range eniNode.enis {
		require.Equal(t, testSubnet.ID, eni.Subnet.ID)
	}
	eniNode.mutex.RUnlock()
}

type nodeState struct {
	cn           *v2.CiliumNode
	name         string
	instanceName string
}

// TestNodeManagerManyNodes tests IP allocation of 100 nodes across 3 subnets
//
// - c3.xlarge (4x ENIs, 4x15-4 IPs)
// - MinAllocate 10
// - MaxAllocate 0
// - PreAllocate 1
// - FirstInterfaceIndex 1
func TestNodeManagerManyNodes(t *testing.T) {
	t.Skip("This test is flaky, see https://github.com/cilium/cilium/issues/11560")

	setup(t)

	const (
		numNodes    = 100
		minAllocate = 10
	)

	subnets := []*ipamTypes.Subnet{
		{ID: "mgmt-1", AvailabilityZone: "us-west-1", VirtualNetworkID: "vpc-1", AvailableAddresses: 100},
		{ID: "s-1", AvailabilityZone: "us-west-1", VirtualNetworkID: "vpc-1", AvailableAddresses: 400},
		{ID: "s-2", AvailabilityZone: "us-west-1", VirtualNetworkID: "vpc-1", AvailableAddresses: 400},
		{ID: "s-3", AvailabilityZone: "us-west-1", VirtualNetworkID: "vpc-1", AvailableAddresses: 400},
	}

	ec2api := apiMock.NewAPI(subnets, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instancesManager, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instancesManager)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instancesManager, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	state := make([]*nodeState, numNodes)

	for i := range state {
		eniID, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "mgmt-1", "desc", []string{"sg1", "sg2"}, false, false)
		require.NoError(t, err)
		_, err = ec2api.AttachNetworkInterface(t.Context(), 0, fmt.Sprintf("i-testNodeManagerManyNodes-%d", i), eniID, api.AttachNetworkInterfaceOptions{})
		require.NoError(t, err)
		_, err = instancesManager.Resync(t.Context())
		require.NoError(t, err)
		s := &nodeState{name: fmt.Sprintf("node%d", i), instanceName: fmt.Sprintf("i-testNodeManagerManyNodes-%d", i)}
		s.cn = newCiliumNode(s.name, withTestDefaults(), withInstanceID(s.instanceName), withInstanceType("c3.xlarge"),
			withFirstInterfaceIndex(1), withIPAMPreAllocate(1), withIPAMMinAllocate(minAllocate))
		state[i] = s
		mngr.Upsert(s.cn)
	}

	for _, s := range state {
		require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, s.name, 0) }, 5*time.Second))

		node := mngr.Get(s.name)
		require.NotNil(t, node)
		if node.Stats().IPv4.AvailableIPs < minAllocate {
			t.Errorf("Node %s allocation shortage. expected at least: %d, allocated: %d", s.name, minAllocate, node.Stats().IPv4.AvailableIPs)
			t.Fail()
		}
		require.Equal(t, 0, node.Stats().IPv4.UsedIPs)
	}

	// The above check returns as soon as the address requirements are met.
	// The metrics may still be oudated, resync all nodes to update
	// metrics.
	mngr.Resync(t.Context(), time.Now())

	require.Equal(t, numNodes, metricsapi.Nodes("total"))
	require.Equal(t, 0, metricsapi.Nodes("in-deficit"))
	require.Equal(t, 0, metricsapi.Nodes("at-capacity"))

	// All subnets must have been used for allocation
	for _, subnet := range subnets {
		require.NotEqual(t, 0, metricsapi.GetAllocationAttempts("createInterfaceAndAllocateIP", "success", subnet.ID))
		require.Equal(t, 0, metricsapi.IPAllocations(subnet.ID))
	}

	require.NotEqual(t, 0, metricsapi.ResyncCount())
}

// TestNodeManagerInstanceNotRunning verifies that allocation correctly detects
// instances which are no longer running
//
// - FirstInterfaceIndex 1
func TestNodeManagerInstanceNotRunning(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerInstanceNotRunning-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	metricsMock := metricsmock.NewMockMetrics()
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	ec2api.SetMockError(apiMock.AttachNetworkInterface, errors.New("foo is not 'running' foo"))
	require.NoError(t, err)
	require.NotNil(t, mngr)

	// Announce node, ENI attachement will fail
	cn := newCiliumNode("node1", withTestDefaults(), withInstanceID(instanceID), withInstanceType("m4.large"),
		withFirstInterfaceIndex(1), withIPAMPreAllocate(8))
	mngr.Upsert(cn)

	// Wait for node to be declared notRunning
	require.NoError(t, testutils.WaitUntil(func() bool {
		if n := mngr.Get("node1"); n != nil {
			return !n.IsRunning()
		}
		return false
	}, 5*time.Second))

	// Metric should not indicate failure
	require.Equal(t, int64(0), metricsMock.GetAllocationAttempts("createInterfaceAndAllocateIP", "unableToAttachENI", testSubnet.ID))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 0, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)
}

// TestInstanceBeenDeleted verifies that instance deletion is correctly detected
// and no further action is taken
//
// - m4.large (2x ENIs, 2x10-2 IPs)
// - FirstInterfaceIndex 0
func TestInstanceBeenDeleted(t *testing.T) {
	setup(t)

	const instanceID = "i-testInstanceBeenDeleted-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	eniID2, _, err := ec2api.CreateNetworkInterface(t.Context(), 8, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 1, instanceID, eniID2, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	cn := newCiliumNode("node1", withInstanceID(instanceID), withInstanceType("m4.large"), withIPAMPreAllocate(8))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 8, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	// Delete all enis attached to instance, this mocks the operation of
	// deleting the instance. The deletion should be detected.
	err = ec2api.DetachNetworkInterface(t.Context(), instanceID, eniID1)
	require.NoError(t, err)
	err = ec2api.DeleteNetworkInterface(t.Context(), eniID1)
	require.NoError(t, err)
	err = ec2api.DetachNetworkInterface(t.Context(), instanceID, eniID2)
	require.NoError(t, err)
	err = ec2api.DeleteNetworkInterface(t.Context(), eniID2)
	require.NoError(t, err)
	// Resync instances from mocked AWS
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	// Use 2 out of 9 IPs
	mngr.Upsert(updateCiliumNode(cn, 2))

	// Instance deletion detected, no allocation happened despite of the IP deficit.
	require.Equal(t, 8, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)
	require.Equal(t, 0, node.Stats().IPv4.NeededIPs)
	require.Equal(t, 0, node.Stats().IPv4.ExcessIPs)
}

// TestNodeManagerStaticIP tests allocation with a static IP
//
// - m5.large (3x ENIs, 2x10-2 IPs)
// - MinAllocate 0
// - MaxAllocate 0
// - PreAllocate 8
// - FirstInterfaceIndex 0
func TestNodeManagerStaticIP(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerStaticIP-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	staticIPTags := map[string]string{"some-eip-tag": "some-value"}
	cn := newCiliumNode("node1", withTestDefaults(), withInstanceID(instanceID), withInstanceType("m5.large"), withIPAMPreAllocate(8), withIPAMStaticIPTags(staticIPTags))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 8, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)

	// Use 1 IP
	mngr.Upsert(updateCiliumNode(cn, 1))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node = mngr.Get("node1")
	require.NotNil(t, node)
	// Verify that the static IP has been successfully assigned
	require.Equal(t, netip.MustParseAddr("192.0.2.254"), node.Stats().IPv4.AssignedStaticIP)
}

// TestNodeManagerStaticIPAlreadyAssociated verifies that when an ENI already has a public IP assigned to it, it is properly detected
//
// - m5.large (3x ENIs, 2x10-2 IPs)
// - MinAllocate 0
// - MaxAllocate 0
// - PreAllocate 8
// - FirstInterfaceIndex 0
func TestNodeManagerStaticIPAlreadyAssociated(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerStaticIPAlreadyAssociated-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	staticIP, err := ec2api.AssociateEIP(t.Context(), eniID1, make(ipamTypes.Tags))
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	cn := newCiliumNode("node1", withTestDefaults(), withInstanceID(instanceID), withInstanceType("m5.large"), withIPAMPreAllocate(8))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	require.Equal(t, 8, node.Stats().IPv4.AvailableIPs)
	require.Equal(t, 0, node.Stats().IPv4.UsedIPs)
	// Verify that the static IP which has already been assigned to the ENI has been successfully detected
	require.Equal(t, staticIP, node.Stats().IPv4.AssignedStaticIP)
}

// TestNodeManagerStaticIPPrimaryENI verifies that the static IP is associated
// with the primary ENI (Number == 0) even when secondary ENIs are present.
//
// - m5.large (3x ENIs, 2x10-2 IPs)
// - MinAllocate 0
// - MaxAllocate 0
// - PreAllocate 8
// - FirstInterfaceIndex 0
func TestNodeManagerStaticIPPrimaryENI(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerStaticIPPrimaryENI-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	require.NotNil(t, instances)

	// Primary ENI (Number == 0).
	primaryENI, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, primaryENI, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)

	// Secondary ENI (Number == 1)
	secondaryENI, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 1, instanceID, secondaryENI, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)

	_, err = instances.Resync(t.Context())
	require.NoError(t, err)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
	require.NoError(t, err)
	require.NotNil(t, mngr)

	staticIPTags := map[string]string{"some-eip-tag": "some-value"}
	cn := newCiliumNode("node1", withTestDefaults(), withInstanceID(instanceID), withInstanceType("m5.large"), withIPAMPreAllocate(8), withIPAMStaticIPTags(staticIPTags))
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	// Verify that the static IP has been successfully assigned.
	require.Equal(t, netip.MustParseAddr("192.0.2.254"), node.Stats().IPv4.AssignedStaticIP)

	// Verify that the EIP was associated with the primary ENI and not with any
	// secondary ENI.
	instance, err := ec2api.GetInstance(t.Context(), nil, nil, instanceID)
	require.NoError(t, err)
	for _, iface := range instance.Interfaces {
		eni, ok := iface.(*types.ENI)
		require.True(t, ok)
		if eni.Number == 0 {
			require.Equal(t, "192.0.2.254", eni.PublicIP.String())
		} else {
			require.False(t, eni.PublicIP.IsValid(), "secondary ENI %s (number %d) should not have a public IP", eni.ID, eni.Number)
		}
	}
}

// TestNodeManagerENAExpress tests that ENIs attached by Cilium are configured
// with ENA Express according to spec.eni.ena-express
//
// - m5.large (3x ENIs, 2x10-2 IPs)
// - PreAllocate 8
// - FirstInterfaceIndex 0
func TestNodeManagerENAExpress(t *testing.T) {
	for i, tt := range []struct {
		name         string
		mode         types.ENAExpressMode
		udp          *bool
		supported    *bool
		primary      types.ENAExpress
		wantAttached types.ENAExpress
	}{
		{
			name:      "unset",
			supported: new(true),
			primary:   types.ENAExpress{Enabled: true, UDPEnabled: true},
		},
		{
			name:      "disabled",
			mode:      types.ENAExpressModeDisabled,
			supported: new(true),
			primary:   types.ENAExpress{Enabled: true, UDPEnabled: true},
		},
		{
			name:         "enabled",
			mode:         types.ENAExpressModeEnabled,
			supported:    new(true),
			wantAttached: types.ENAExpress{Enabled: true},
		},
		{
			name:         "enabled with UDP",
			mode:         types.ENAExpressModeEnabled,
			udp:          new(true),
			supported:    new(true),
			wantAttached: types.ENAExpress{Enabled: true, UDPEnabled: true},
		},
		{
			name:      "enabled on unsupported instance type",
			mode:      types.ENAExpressModeEnabled,
			udp:       new(true),
			supported: new(false),
		},
		{
			name: "enabled on instance type with unknown support",
			mode: types.ENAExpressModeEnabled,
			udp:  new(true),
		},
		{
			name:         "inherit from enabled primary ENI",
			mode:         types.ENAExpressModeInherit,
			supported:    new(true),
			primary:      types.ENAExpress{Enabled: true, UDPEnabled: true},
			wantAttached: types.ENAExpress{Enabled: true, UDPEnabled: true},
		},
		{
			name:         "inherit ignores ena-express-udp",
			mode:         types.ENAExpressModeInherit,
			udp:          new(true),
			supported:    new(true),
			primary:      types.ENAExpress{Enabled: true},
			wantAttached: types.ENAExpress{Enabled: true},
		},
		{
			name:      "inherit from disabled primary ENI",
			mode:      types.ENAExpressModeInherit,
			supported: new(true),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setup(t)

			instanceID := fmt.Sprintf("i-testNodeManagerENAExpress-%d", i)

			ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
			ec2api.UpdateInstanceTypes([]ec2_types.InstanceTypeInfo{{
				InstanceType: "m5.large",
				NetworkInfo: &ec2_types.NetworkInfo{
					MaximumNetworkInterfaces:  new(int32(3)),
					Ipv4AddressesPerInterface: new(int32(10)),
					Ipv6AddressesPerInterface: new(int32(10)),
					EnaSrdSupported:           tt.supported,
				},
				Hypervisor: ec2_types.InstanceTypeHypervisorNitro,
				BareMetal:  new(false),
			}})
			instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
			require.NoError(t, err)
			require.NotNil(t, instances)

			// Primary ENI (Number == 0) with the ENA Express configuration
			// set when the instance was launched.
			primaryENI, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
			require.NoError(t, err)
			_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, primaryENI, api.AttachNetworkInterfaceOptions{ENAExpress: tt.primary})
			require.NoError(t, err)
			_, err = instances.Resync(t.Context())
			require.NoError(t, err)
			mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, false)
			require.NoError(t, err)
			require.NotNil(t, mngr)

			// Use 7 out of 8 IPs, so that a second ENI is created and attached
			cn := newCiliumNode("node1", withTestDefaults(), withInstanceID(instanceID), withInstanceType("m5.large"), withIPAMPreAllocate(8), withENAExpress(tt.mode, tt.udp))
			mngr.Upsert(cn)
			require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))
			mngr.Upsert(updateCiliumNode(cn, 7))
			require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

			instance, err := ec2api.GetInstance(t.Context(), nil, nil, instanceID)
			require.NoError(t, err)
			require.Len(t, instance.Interfaces, 2)
			for _, iface := range instance.Interfaces {
				eni, ok := iface.(*types.ENI)
				require.True(t, ok)
				if eni.Number == 0 {
					require.Equal(t, tt.primary, eni.ENAExpress, "primary ENI %s should keep its ENA Express configuration", eni.ID)
				} else {
					require.Equal(t, tt.wantAttached, eni.ENAExpress, "ENI %s (number %d) has an unexpected ENA Express configuration", eni.ID, eni.Number)
				}
			}
		})
	}
}

func benchmarkAllocWorker(b *testing.B, workers int64, delay time.Duration, rateLimit float64, burst int) {
	testSubnet1 := &ipamTypes.Subnet{ID: "s-1", AvailabilityZone: "us-west-1", VirtualNetworkID: "vpc-1", AvailableAddresses: 1000000}
	testSubnet2 := &ipamTypes.Subnet{ID: "s-2", AvailabilityZone: "us-west-1", VirtualNetworkID: "vpc-1", AvailableAddresses: 1000000}
	testSubnet3 := &ipamTypes.Subnet{ID: "s-3", AvailabilityZone: "us-west-1", VirtualNetworkID: "vpc-1", AvailableAddresses: 1000000}

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet1, testSubnet2, testSubnet3}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, routeTables)
	ec2api.SetDelay(apiMock.AllOperations, delay)
	ec2api.SetLimiter(rateLimit, burst)
	instances, err := NewInstancesManager(b.Context(), hivetest.Logger(b), ec2api, metadataMockapi)
	require.NoError(b, err)
	require.NotNil(b, instances)
	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(b), instances, k8sapi, metricsapi, workers, false, 0, false)
	require.NoError(b, err)
	require.NotNil(b, mngr)

	state := make([]*nodeState, b.N)

	b.ResetTimer()
	for i := range state {
		eniID, _, err := ec2api.CreateNetworkInterface(b.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
		require.NoError(b, err)
		_, err = ec2api.AttachNetworkInterface(b.Context(), 0, fmt.Sprintf("i-benchmarkAllocWorker-%d", i), eniID, api.AttachNetworkInterfaceOptions{})
		require.NoError(b, err)
		_, err = instances.Resync(b.Context())
		require.NoError(b, err)
		s := &nodeState{name: fmt.Sprintf("node%d", i), instanceName: fmt.Sprintf("i-benchmarkAllocWorker-%d", i)}
		s.cn = newCiliumNode(s.name, withTestDefaults(), withInstanceID(s.instanceName), withInstanceType("m4.large"),
			withIPAMPreAllocate(1), withIPAMMinAllocate(10))
		state[i] = s
		mngr.Upsert(s.cn)
	}

restart:
	for _, s := range state {
		if !reachedAddressesNeeded(mngr, s.name, 0) {
			time.Sleep(5 * time.Millisecond)
			goto restart
		}
	}
	b.StopTimer()

}

func BenchmarkAllocDelay20Worker1(b *testing.B) {
	benchmarkAllocWorker(b, 1, 20*time.Millisecond, 100.0, 4)
}
func BenchmarkAllocDelay20Worker10(b *testing.B) {
	benchmarkAllocWorker(b, 10, 20*time.Millisecond, 100.0, 4)
}
func BenchmarkAllocDelay20Worker50(b *testing.B) {
	benchmarkAllocWorker(b, 50, 20*time.Millisecond, 100.0, 4)
}
func BenchmarkAllocDelay50Worker1(b *testing.B) {
	benchmarkAllocWorker(b, 1, 50*time.Millisecond, 100.0, 4)
}
func BenchmarkAllocDelay50Worker10(b *testing.B) {
	benchmarkAllocWorker(b, 10, 50*time.Millisecond, 100.0, 4)
}
func BenchmarkAllocDelay50Worker50(b *testing.B) {
	benchmarkAllocWorker(b, 50, 50*time.Millisecond, 100.0, 4)
}

type k8sMock struct{}

func (k *k8sMock) Create(node *v2.CiliumNode) (*v2.CiliumNode, error) {
	return nil, nil
}

func (k *k8sMock) Update(origNode, node *v2.CiliumNode) (*v2.CiliumNode, error) {
	return nil, nil
}

func (k *k8sMock) UpdateStatus(origNode, node *v2.CiliumNode) (*v2.CiliumNode, error) {
	return nil, nil
}

func (k *k8sMock) Get(node string) (*v2.CiliumNode, error) {
	return &v2.CiliumNode{}, nil
}

func newCiliumNode(name string, opts ...func(*v2.CiliumNode)) *v2.CiliumNode {
	fii := 0
	cn := &v2.CiliumNode{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: v2.NodeSpec{
			ENI: types.ENISpec{
				FirstInterfaceIndex: &fii,
				SecurityGroupTags:   map[string]string{},
			},
			IPAM: ipamTypes.IPAMSpec{
				Pool: ipamTypes.AllocationMap{},
			},
		},
		Status: v2.NodeStatus{
			IPAM: ipamTypes.IPAMStatus{
				Used: ipamTypes.AllocationMap{},
			},
		},
	}

	for _, opt := range opts {
		opt(cn)
	}

	return cn
}

func withTestDefaults() func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.ENI.AvailabilityZone = testSubnet.AvailabilityZone
		cn.Spec.ENI.VpcID = testVpc.ID
	}
}

func withInstanceID(instanceID string) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.InstanceID = instanceID
	}
}

func withInstanceType(instanceType string) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.ENI.InstanceType = instanceType
	}
}

func withENIDisablePrefixDelegation() func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.ENI.DisablePrefixDelegation = new(true)
	}
}

func withENAQueueCount(count string) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.ENI.ENAQueueCount = count
	}
}

func withFirstInterfaceIndex(firstInterface int) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.ENI.FirstInterfaceIndex = &firstInterface
	}
}

func withNodeSubnetID(id string) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.ENI.NodeSubnetID = id
	}
}

func withSecurityGroupTags(tags map[string]string) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.ENI.SecurityGroupTags = tags
	}
}

func withIPAMPreAllocate(preAlloc int) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.IPAM.PreAllocate = preAlloc
	}
}

func withIPAMMinAllocate(minAlloc int) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.IPAM.MinAllocate = minAlloc
	}
}

func withIPAMStaticIPTags(tags map[string]string) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.IPAM.StaticIPTags = tags
	}
}

func withENAExpress(mode types.ENAExpressMode, udp *bool) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.ENI.ENAExpress = mode
		cn.Spec.ENI.ENAExpressUDP = udp
	}
}

func withExcludeInterfaceTags(tags map[string]string) func(*v2.CiliumNode) {
	return func(cn *v2.CiliumNode) {
		cn.Spec.ENI.ExcludeInterfaceTags = tags
	}
}

func updateCiliumNode(cn *v2.CiliumNode, used int) *v2.CiliumNode {
	cn.Spec.IPAM.Pool = ipamTypes.AllocationMap{}
	for i := range used {
		cn.Spec.IPAM.Pool[iputil.AddrFrom(netip.MustParseAddr(fmt.Sprintf("1.1.1.%d", i)))] = ipamTypes.AllocationIP{Resource: "foo"}
	}

	cn.Status.IPAM.Used = ipamTypes.AllocationMap{}
	for ip, ipAllocation := range cn.Spec.IPAM.Pool {
		if used > 0 {
			delete(cn.Spec.IPAM.Pool, ip)
			cn.Status.IPAM.Used[ip] = ipAllocation
			used--
		}
	}

	return cn
}

func reachedAddressesNeeded(mngr *nodemanager.NodeManager, nodeName string, needed int) (success bool) {
	if node := mngr.Get(nodeName); node != nil {
		success = node.GetNeededAddresses() == needed
	}
	return
}

// TestNodeManagerENAQueueCount tests that the ENA queue count of the node
// reaches the ENIs which Cilium attaches, and is reported back in the
// CiliumNode status.
//
// - c8i.8xlarge (10x ENIs, 128 ENA queues, at most 32 per interface)
// - ena-queue-count auto
func TestNodeManagerENAQueueCount(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerENAQueueCount-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)

	// The primary ENI is attached without a requested queue count, as it is not
	// attached by Cilium.
	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)

	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, true)
	require.NoError(t, err)

	// Prefix delegation is disabled so that an ENI holds 49 IPs rather than
	// 784, which keeps the number of IPs needed to force a second ENI within
	// the capacity of the test subnet.
	cn := newCiliumNode("node1",
		withTestDefaults(),
		withInstanceID(instanceID),
		withInstanceType("c8i.8xlarge"),
		withENIDisablePrefixDelegation(),
		withENAQueueCount("auto"),
		withIPAMPreAllocate(8),
	)
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))
	mngr.Upsert(updateCiliumNode(cn, 60))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	node.Ops().PopulateStatusFields(cn)

	// The ENI Cilium attached carries the queue count of the node, capped by
	// the maximum the instance type allows per interface. The interface which
	// was already attached keeps the queues it was attached with, reported as
	// the default of the instance type because the EC2 API does not report a
	// count for attachments which did not request one.
	require.Len(t, cn.Status.ENI.ENIs, 2)
	queueCounts := map[string]int32{}
	for id, eni := range cn.Status.ENI.ENIs {
		queueCounts[id] = eni.ENAQueueCount
	}
	require.Equal(t, int32(8), queueCounts[eniID1])
	delete(queueCounts, eniID1)
	require.Len(t, queueCounts, 1)
	for _, count := range queueCounts {
		require.Equal(t, int32(32), count)
	}
}

// TestNodeManagerENAQueueCountRounded tests that a queue count which AWS would
// reject is rounded to one it accepts before the attachment is made.
//
// - c8i.8xlarge (10x ENIs, 128 ENA queues, at most 32 per interface, 8 by default)
// - ena-queue-count 24, which is not a power of two and becomes 16
func TestNodeManagerENAQueueCountRounded(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerENAQueueCountRounded-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)

	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, true)
	require.NoError(t, err)

	// A count which is not a power of two only reaches the operator through a
	// path the CiliumNode schema does not validate, such as a CiliumNodeConfig.
	cn := newCiliumNode("node1",
		withTestDefaults(),
		withInstanceID(instanceID),
		withInstanceType("c8i.8xlarge"),
		withENIDisablePrefixDelegation(),
		withENAQueueCount("24"),
		withIPAMPreAllocate(8),
	)
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))
	mngr.Upsert(updateCiliumNode(cn, 60))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	node := mngr.Get("node1")
	require.NotNil(t, node)
	node.Ops().PopulateStatusFields(cn)

	// 24 was rounded down to 16, which AWS accepts, rather than being sent as
	// is and rejected. The pre-existing interface keeps its default of 8.
	require.Len(t, cn.Status.ENI.ENIs, 2)
	require.Equal(t, int32(8), cn.Status.ENI.ENIs[eniID1].ENAQueueCount)
	for id, eni := range cn.Status.ENI.ENIs {
		if id != eniID1 {
			require.Equal(t, int32(16), eni.ENAQueueCount)
		}
	}
}

// TestNodeManagerENAQueueCountRejected tests that IP allocation continues when
// AWS rejects the number of ENA queues requested for a new ENI. A queue count
// is a tuning knob, and a node must not run out of IP addresses because of one.
//
// - c8i.8xlarge (10x ENIs, 128 ENA queues, at most 32 per interface, 8 by default)
// - ena-queue-count auto, with an API rejecting any requested count
func TestNodeManagerENAQueueCountRejected(t *testing.T) {
	setup(t)

	const instanceID = "i-testNodeManagerENAQueueCountRejected-0"

	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	instances, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)

	eniID1, _, err := ec2api.CreateNetworkInterface(t.Context(), 0, "s-1", "desc", []string{"sg1", "sg2"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID1, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = instances.Resync(t.Context())
	require.NoError(t, err)

	// Every attachment asking for a specific number of queues is rejected.
	ec2api.RejectENAQueueCount(true)

	mngr, err := nodemanager.NewNodeManager(hivetest.Logger(t), instances, k8sapi, metricsapi, 10, false, 0, true)
	require.NoError(t, err)

	cn := newCiliumNode("node1",
		withTestDefaults(),
		withInstanceID(instanceID),
		withInstanceType("c8i.8xlarge"),
		withENIDisablePrefixDelegation(),
		withENAQueueCount("auto"),
		withIPAMPreAllocate(8),
	)
	mngr.Upsert(cn)
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))
	mngr.Upsert(updateCiliumNode(cn, 60))
	require.NoError(t, testutils.WaitUntil(func() bool { return reachedAddressesNeeded(mngr, "node1", 0) }, 5*time.Second))

	// The ENI was attached despite the rejection, with the number of queues
	// AWS assigns by default, so the node did not run out of IP addresses.
	node := mngr.Get("node1")
	require.NotNil(t, node)
	node.Ops().PopulateStatusFields(cn)
	require.Len(t, cn.Status.ENI.ENIs, 2)
	for _, eni := range cn.Status.ENI.ENIs {
		require.Equal(t, int32(8), eni.ENAQueueCount)
	}
}

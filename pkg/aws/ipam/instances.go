// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Copyright 2017 Lyft, Inc.

package ipam

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"

	ec2_types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/cilium/cilium/operator/pkg/ipam/nodemanager"
	"github.com/cilium/cilium/pkg/aws/api"
	"github.com/cilium/cilium/pkg/aws/ipam/limits"
	"github.com/cilium/cilium/pkg/aws/metadata"
	"github.com/cilium/cilium/pkg/aws/types"
	iputil "github.com/cilium/cilium/pkg/ip"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

const (
	hyperPodNodePrefix       = "hyperpod-"
	hyperPodComputeTypeLabel = "sagemaker.amazonaws.com/compute-type"
	hyperPodComputeType      = "hyperpod"
)

// EC2API is the API surface used of the EC2 API
type EC2API interface {
	GetInstance(ctx context.Context, vpcs ipamTypes.VirtualNetworkMap, subnets ipamTypes.SubnetMap, instanceID string) (*ipamTypes.Instance, error)
	GetInstances(ctx context.Context, vpcs ipamTypes.VirtualNetworkMap, subnets ipamTypes.SubnetMap, discoverHiddenAttachments bool) (api.InstanceInventory, error)
	GetSubnets(ctx context.Context, vpcID string) (ipamTypes.SubnetMap, error)
	GetVpcs(ctx context.Context, vpcID string) (ipamTypes.VirtualNetworkMap, error)
	GetRouteTables(ctx context.Context, vpcID string) (ipamTypes.RouteTableMap, error)
	GetSecurityGroups(ctx context.Context, vpcID string) (types.SecurityGroupMap, error)

	GetDetachedNetworkInterfaces(ctx context.Context, tags ipamTypes.Tags, maxResults int32) ([]string, error)
	CreateNetworkInterface(ctx context.Context, toAllocate int32, subnetID, desc string, groups []string, allocatePrefixes, allocateIPv6 bool) (string, *types.ENI, error)
	AttachNetworkInterface(ctx context.Context, index int32, instanceID, eniID string, opts api.AttachNetworkInterfaceOptions) (string, error)
	DeleteNetworkInterface(ctx context.Context, eniID string) error
	ModifyNetworkInterface(ctx context.Context, eniID, attachmentID string, deleteOnTermination bool) error
	AssignPrivateIpAddresses(ctx context.Context, eniID string, addresses int32) ([]string, error)
	UnassignPrivateIpAddresses(ctx context.Context, eniID string, addresses []string) error
	AssignENIPrefixes(ctx context.Context, eniID string, prefixes int32) error
	AssignENIIPv6Prefix(ctx context.Context, eniID string) error
	UnassignENIPrefixes(ctx context.Context, eniID string, prefixes []string) error
	GetInstanceTypes(context.Context) ([]ec2_types.InstanceTypeInfo, error)
	AssociateEIP(ctx context.Context, eniID string, eipTags ipamTypes.Tags) (netip.Addr, error)
}

type MetadataAPI interface {
	GetInstanceMetadata(ctx context.Context) (metadata.MetaDataInfo, error)
}

// InstancesManager maintains the list of instances. It must be kept up to date
// by calling resync() regularly.
type InstancesManager struct {
	logger *slog.Logger
	// resyncLock keeps incremental resync and cache updates out of a full API resync
	resyncLock    lock.RWMutex
	instanceLocks lock.KeyedMutex[string]
	// vpcID is the VPC ID current operator running on, we will use it to filter other AWS resources only within this VPC
	vpcID string
	// mutex protects the fields below
	mutex     lock.RWMutex
	instances *ipamTypes.InstanceMap
	// instanceIDsByENI preserves a hidden ENI's owner after its first match.
	instanceIDsByENI map[string]string
	// instanceIDsByIdentity associates a hidden ENI on its first inventory scan.
	instanceIDsByIdentity map[types.ENIIdentity]string
	// identityByInstance is the reverse index used by updates, syncs, and deletes.
	identityByInstance map[string]types.ENIIdentity
	subnets            ipamTypes.SubnetMap
	vpcs               ipamTypes.VirtualNetworkMap
	routeTables        ipamTypes.RouteTableMap
	securityGroups     types.SecurityGroupMap
	ec2api             EC2API
	metadataapi        MetadataAPI
	limitsGetter       *limits.LimitsGetter
}

// NewInstancesManager returns a new instances manager
func NewInstancesManager(ctx context.Context, logger *slog.Logger, ec2api EC2API, metadataapi MetadataAPI) (*InstancesManager, error) {

	m := &InstancesManager{
		logger:      logger.With(subsysLogAttr...),
		instances:   ipamTypes.NewInstanceMap(),
		ec2api:      ec2api,
		metadataapi: metadataapi,
	}

	limitsGetter, err := limits.NewLimitsGetter(logger, ec2api, limits.TriggerMinInterval, limits.EC2apiTimeout, limits.EC2apiRetryCount)
	if err != nil {
		return nil, err
	}

	metadataInfo, err := m.metadataapi.GetInstanceMetadata(ctx)
	if err != nil {
		// when we can't retrieve the VPC ID from AWS metadata, we use the empty VPC ID
		// it will still work but just not filter resources based on operator's VPC ID
		m.logger.Info("Unable to retrieve AWS instance metadata and will use empty VPC ID",
			logfields.Error, err)
		m.vpcID = ""
	} else {
		m.vpcID = metadataInfo.VPCID
	}
	m.limitsGetter = limitsGetter
	return m, nil
}

// CreateNode is called on discovery of a new node and returns the ENI node
// allocation implementation for the new node
func (m *InstancesManager) CreateNode(obj *v2.CiliumNode, n *nodemanager.Node) nodemanager.NodeOperations {
	m.registerNodeIdentity(obj)
	return NewNode(n, obj, m)
}

// HyperPod is SageMaker's managed cluster service for ML workloads. Its EKS
// nodes run on SageMaker-managed instances. HyperPod pre-attaches customer-owned
// ENIs to every network card slot to provide maximum network bandwidth, then
// reuses those ENIs and their IP addresses during automatic instance replacement.
// EC2 does not return the attached instance ID across that account boundary, so
// Cilium identifies these nodes from the CiliumNode metadata and associates their
// existing ENIs by network identity.
func isHyperPodNode(obj *v2.CiliumNode) bool {
	return obj != nil &&
		obj.InstanceID() != "" &&
		obj.Name == hyperPodNodePrefix+obj.InstanceID() &&
		obj.Labels[hyperPodComputeTypeLabel] == hyperPodComputeType
}

func (m *InstancesManager) deleteInstanceLocked(instanceID string) {
	m.instances.Delete(instanceID)
	for eniID, mappedInstanceID := range m.instanceIDsByENI {
		if mappedInstanceID == instanceID {
			delete(m.instanceIDsByENI, eniID)
		}
	}
	if identity, ok := m.identityByInstance[instanceID]; ok {
		if m.instanceIDsByIdentity[identity] == instanceID {
			delete(m.instanceIDsByIdentity, identity)
		}
		delete(m.identityByInstance, instanceID)
	}
}

// registerNodeIdentity records the fields shared by a HyperPod CiliumNode and
// its pre-attached ENI. EC2 omits the attachment instance ID for these ENIs.
func (m *InstancesManager) registerNodeIdentity(obj *v2.CiliumNode) {
	if !isHyperPodNode(obj) {
		return
	}
	identity := types.ENIIdentity{
		VpcID:     obj.Spec.ENI.VpcID,
		SubnetID:  obj.Spec.ENI.NodeSubnetID,
		PrimaryIP: obj.GetIP(false).Unmap(),
	}
	if !identity.IsValid() {
		return
	}
	instanceID := obj.InstanceID()

	m.resyncLock.RLock()
	defer m.resyncLock.RUnlock()
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if m.instanceIDsByIdentity == nil {
		m.instanceIDsByIdentity = map[types.ENIIdentity]string{}
		m.identityByInstance = map[string]types.ENIIdentity{}
	}

	if previousIdentity, ok := m.identityByInstance[instanceID]; ok && previousIdentity != identity {
		m.deleteInstanceLocked(instanceID)
	}
	if previousInstanceID := m.instanceIDsByIdentity[identity]; previousInstanceID != "" && previousInstanceID != instanceID {
		m.deleteInstanceLocked(previousInstanceID)
	}

	m.instanceIDsByIdentity[identity] = instanceID
	m.identityByInstance[instanceID] = identity
}

// HasInstance returns whether the instance is in instances
func (m *InstancesManager) HasInstance(instanceID string) bool {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	return m.instances.Exists(instanceID)
}

// GetPoolQuota returns the number of available IPs in all IP pools
func (m *InstancesManager) GetPoolQuota() ipamTypes.PoolQuotaMap {
	pool := ipamTypes.PoolQuotaMap{}
	for subnetID, subnet := range m.GetSubnets(context.TODO()) {
		pool[ipamTypes.PoolID(subnetID)] = ipamTypes.PoolQuota{
			AvailabilityZone: subnet.AvailabilityZone,
			AvailableIPs:     subnet.AvailableAddresses,
		}
	}
	return pool
}

// GetSubnet returns the subnet by subnet ID
//
// The returned subnet is immutable so it can be safely accessed
func (m *InstancesManager) GetSubnet(subnetID string) *ipamTypes.Subnet {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	return m.subnets[subnetID]
}

// GetSubnets returns all the tracked subnets
//
// The returned subnetMap is immutable so it can be safely accessed
func (m *InstancesManager) GetSubnets(ctx context.Context) ipamTypes.SubnetMap {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	subnetsCopy := make(ipamTypes.SubnetMap)
	maps.Copy(subnetsCopy, m.subnets)

	return subnetsCopy
}

// FindSubnetByIDs returns the subnet with the most addresses matching VPC ID,
// availability zone within a provided list of subnet ids
//
// The returned subnet is immutable so it can be safely accessed
func (m *InstancesManager) FindSubnetByIDs(vpcID, availabilityZone string, subnetIDs []string) (bestSubnet *ipamTypes.Subnet) {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	for _, s := range m.subnets {
		if s.VirtualNetworkID == vpcID && s.AvailabilityZone == availabilityZone {
			for _, subnetID := range subnetIDs {
				if s.ID == subnetID {
					if bestSubnet == nil || bestSubnet.AvailableAddresses < s.AvailableAddresses {
						bestSubnet = s
					}
					continue
				}
			}
		}
	}

	return
}

// FindSubnetByTags returns the subnet with the most addresses matching VPC ID,
// availability zone and all required tags
//
// The returned subnet is immutable so it can be safely accessed
func (m *InstancesManager) FindSubnetByTags(vpcID, availabilityZone string, required ipamTypes.Tags) (bestSubnet *ipamTypes.Subnet) {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	for _, s := range m.subnets {
		if s.VirtualNetworkID == vpcID && s.AvailabilityZone == availabilityZone && s.Tags.Match(required) {
			if bestSubnet == nil || bestSubnet.AvailableAddresses < s.AvailableAddresses {
				bestSubnet = s
			}
		}
	}

	return
}

// FindSecurityGroupByTags returns the security groups matching VPC ID and all required tags
//
// The returned security groups slice is immutable so it can be safely accessed
func (m *InstancesManager) FindSecurityGroupByTags(vpcID string, required ipamTypes.Tags) []*types.SecurityGroup {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	securityGroups := []*types.SecurityGroup{}
	for _, securityGroup := range m.securityGroups {
		if securityGroup.VpcID == vpcID && securityGroup.Tags.Match(required) {
			securityGroups = append(securityGroups, securityGroup)
		}
	}

	return securityGroups
}

// Resync fetches the list of EC2 instances and subnets and updates the local
// cache in the instanceManager. It returns the time when the resync has
// started or an error if it did not complete.
func (m *InstancesManager) Resync(ctx context.Context) (time.Time, error) {
	// Full API resync should block the instance incremental resync from all nodes.
	m.resyncLock.Lock()
	defer m.resyncLock.Unlock()
	// An empty instanceID indicates the full resync.
	return m.resync(ctx, "")
}

func (m *InstancesManager) resync(ctx context.Context, instanceID string) (time.Time, error) {
	resyncStart := time.Now()

	// An empty instanceID indicates that this is full resync, ENIs from all instances
	// will be refetched from EC2 API and updated to the local cache. Otherwise only
	// the given instance will be updated.
	if instanceID == "" {
		// Only sync infrastructure in full resync.
		if err := m.syncInfrastructure(ctx); err != nil {
			return time.Time{}, fmt.Errorf("synchronize infrastructure: %w", err)
		}
		m.mutex.RLock()
		vpcs := m.vpcs
		subnets := m.subnets
		routeTables := m.routeTables
		securityGroups := m.securityGroups
		instanceIDsByENI := maps.Clone(m.instanceIDsByENI)
		instanceIDsByIdentity := maps.Clone(m.instanceIDsByIdentity)
		m.mutex.RUnlock()

		// Preserve the filtered inventory path for regular clusters. A full ENI
		// scan is only needed when an active node may have a hidden attachment.
		discoverHiddenAttachments := len(instanceIDsByIdentity) > 0
		inventory, err := m.ec2api.GetInstances(ctx, vpcs, subnets, discoverHiddenAttachments)
		if err != nil {
			return time.Time{}, fmt.Errorf("synchronize EC2 interface list: %w", err)
		}
		instances := inventory.Instances
		var refreshedInstanceIDsByENI map[string]string

		for _, eni := range inventory.HiddenENIs {
			instanceID := instanceIDsByENI[eni.ID]
			if instanceID == "" {
				instanceID = instanceIDsByIdentity[eni.Identity()]
			}
			if instanceID != "" {
				instances.Update(instanceID, eni)
				if refreshedInstanceIDsByENI == nil {
					refreshedInstanceIDsByENI = map[string]string{}
				}
				refreshedInstanceIDsByENI[eni.ID] = instanceID
			}
		}

		m.logger.Info(
			"Synchronized ENI information",
			logfields.NumInstances, instances.NumInstances(),
			logfields.NumVPCs, len(vpcs),
			logfields.NumSubnets, len(subnets),
			logfields.NumRouteTables, len(routeTables),
			logfields.NumSecurityGroups, len(securityGroups),
		)
		m.mutex.Lock()
		defer m.mutex.Unlock()
		m.instances = instances
		m.instanceIDsByENI = refreshedInstanceIDsByENI
	} else {
		m.mutex.RLock()
		vpcs := m.vpcs
		subnets := m.subnets
		m.mutex.RUnlock()
		instance, err := m.ec2api.GetInstance(ctx, vpcs, subnets, instanceID)
		if err != nil {
			return time.Time{}, fmt.Errorf("synchronize EC2 interface list for instance %s: %w", instanceID, err)
		}

		m.logger.Info(
			"Synchronized ENI information for the corresponding instance",
			logfields.InstanceID, instanceID,
		)

		m.mutex.Lock()
		defer m.mutex.Unlock()
		m.instances.UpdateInstance(instanceID, instance)
	}

	return resyncStart, nil
}

func (m *InstancesManager) InstanceSync(ctx context.Context, instanceID string) (time.Time, error) {
	unlock := m.lockInstance(instanceID)
	defer unlock()

	m.mutex.RLock()
	_, isHyperPod := m.identityByInstance[instanceID]
	m.mutex.RUnlock()
	if isHyperPod {
		// EC2 cannot return these ENIs through an instance-ID filter. The full
		// inventory sync resolves them, so keep its result in the cache.
		return time.Now(), nil
	}
	return m.resync(ctx, instanceID)
}

func (m *InstancesManager) lockInstance(instanceID string) lock.UnlockFunc {
	unlockInstance := m.instanceLocks.Lock(instanceID)
	// The read lock allows incremental resyncs and cache updates for different
	// instances to run in parallel, while excluding full API resyncs, which take
	// the write lock.
	m.resyncLock.RLock()

	return func() {
		m.resyncLock.RUnlock()
		unlockInstance()
	}
}

// UpdateENI updates the ENI definition of an ENI for a particular instance. If
// the ENI is already known, the definition is updated, otherwise the ENI is
// added to the instance.
func (m *InstancesManager) UpdateENI(instanceID string, eni *types.ENI) {
	unlock := m.lockInstance(instanceID)
	defer unlock()

	m.mutex.Lock()
	defer m.mutex.Unlock()
	// Don't recreate a partial instance that was deleted while this update waited.
	if !m.instances.Exists(instanceID) {
		return
	}
	m.instances.Update(instanceID, eni)
}

func (m *InstancesManager) AddIPsToENI(instanceID string, eniID string, ips []string) {
	m.modifyIPsToENI(instanceID, eniID, ips, true)
}

func (m *InstancesManager) RemoveIPsFromENI(instanceID string, eniID string, ips []string) {
	m.modifyIPsToENI(instanceID, eniID, ips, false)
}

func (m *InstancesManager) modifyIPsToENI(instanceID string, eniID string, ips []string, isAdd bool) {
	unlock := m.lockInstance(instanceID)
	defer unlock()

	m.mutex.Lock()
	defer m.mutex.Unlock()
	iface, ok := m.instances.GetInterface(instanceID, eniID)
	if !ok {
		m.logger.Warn(
			"ENI not found",
			logfields.InstanceID, instanceID,
			logfields.ENI, eniID,
		)
		return
	}

	eni, ok := iface.DeepCopyInterface().(*types.ENI)
	if !ok {
		m.logger.Warn(
			"Unexpected resource type, expected *types.ENI",
			logfields.InstanceID, instanceID,
			logfields.ENI, eniID,
		)
		return
	}
	if isAdd {
		for _, ipStr := range ips {
			addr, err := netip.ParseAddr(ipStr)
			if err != nil {
				continue
			}
			if !slices.ContainsFunc(eni.Addresses, func(a iputil.Addr) bool { return a.Addr == addr }) {
				eni.Addresses = append(eni.Addresses, iputil.AddrFrom(addr))
			}
		}
	} else {
		for _, ipStr := range ips {
			addr, err := netip.ParseAddr(ipStr)
			if err != nil {
				continue
			}
			eni.Addresses = slices.DeleteFunc(eni.Addresses, func(a iputil.Addr) bool {
				return a.Addr == addr
			})
		}
	}
	m.instances.Update(instanceID, eni)
}

// ForeachInstance will iterate over each interface for a particular instance inside `instances`
// and call `fn`.
// This function is read-locked for the entire execution.
func (m *InstancesManager) ForeachInstance(instanceID string, fn ipamTypes.InterfaceIterator) {
	// This is a safety net in case the InstanceID is not known for some
	// reason. If we don't know the instanceID, we also can't derive the
	// list of ENIs attached to this instance. Without this,
	// ForeachInstance() would return the ENIs of all instances.
	if instanceID == "" {
		m.logger.Error("BUG: Inconsistent CiliumNode state. The InstanceID is not known")
		return
	}

	m.mutex.RLock()
	defer m.mutex.RUnlock()
	m.instances.ForeachInterface(instanceID, fn)
}

// DeleteInstance delete instance from m.instances
func (m *InstancesManager) DeleteInstance(instanceID string) {
	unlock := m.lockInstance(instanceID)
	defer unlock()

	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.deleteInstanceLocked(instanceID)
}

func (m *InstancesManager) syncInfrastructure(ctx context.Context) error {

	m.mutex.RLock()
	currentVpcID := m.vpcID
	m.mutex.RUnlock()

	vpcs, err := m.ec2api.GetVpcs(ctx, currentVpcID)
	if err != nil {
		m.logger.Warn("Unable to synchronize EC2 VPC list", logfields.Error, err)
		return err
	}

	subnets, err := m.ec2api.GetSubnets(ctx, currentVpcID)
	if err != nil {
		m.logger.Warn("Unable to retrieve EC2 subnets list", logfields.Error, err)
		return err
	}

	securityGroups, err := m.ec2api.GetSecurityGroups(ctx, currentVpcID)
	if err != nil {
		m.logger.Warn("Unable to retrieve EC2 security group list", logfields.Error, err)
		return err
	}
	routeTables, err := m.ec2api.GetRouteTables(ctx, currentVpcID)
	if err != nil {
		m.logger.Warn("Unable to retrieve EC2 route table list", logfields.Error, err)
		return err
	}

	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.vpcID = currentVpcID
	m.subnets = subnets
	m.vpcs = vpcs
	m.securityGroups = securityGroups
	m.routeTables = routeTables
	return nil
}

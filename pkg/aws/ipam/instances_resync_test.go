// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipam

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/aws/api"
	apiMock "github.com/cilium/cilium/pkg/aws/api/mock"
	"github.com/cilium/cilium/pkg/aws/types"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipam/resynctest"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/node/addressing"
	"github.com/cilium/cilium/pkg/time"
)

// hookedEC2API calls afterGetInstances while a full resync holds its EC2 snapshot.
type hookedEC2API struct {
	EC2API
	afterGetInstances func()
}

func (h *hookedEC2API) GetInstances(ctx context.Context, vpcs ipamTypes.VirtualNetworkMap, subnets ipamTypes.SubnetMap, discoverHiddenAttachments bool) (api.InstanceInventory, error) {
	inventory, err := h.EC2API.GetInstances(ctx, vpcs, subnets, discoverHiddenAttachments)
	if h.afterGetInstances != nil {
		h.afterGetInstances()
	}
	return inventory, err
}

func (h *hookedEC2API) setHook(hook func()) {
	h.afterGetInstances = hook
}

// crossAccountEC2API adds one in-use ENI whose attachment instance ID is not
// visible to the caller. The active node maps resolve that ENI during a full
// inventory scan.
type crossAccountEC2API struct {
	EC2API
	eni                 *types.ENI
	discoverHiddenCalls []bool
}

func (a *crossAccountEC2API) GetInstances(ctx context.Context, vpcs ipamTypes.VirtualNetworkMap, subnets ipamTypes.SubnetMap, discoverHiddenAttachments bool) (api.InstanceInventory, error) {
	a.discoverHiddenCalls = append(a.discoverHiddenCalls, discoverHiddenAttachments)
	inventory, err := a.EC2API.GetInstances(ctx, vpcs, subnets, discoverHiddenAttachments)
	if err != nil {
		return api.InstanceInventory{}, err
	}
	if discoverHiddenAttachments {
		inventory.HiddenENIs = append(inventory.HiddenENIs, a.eni.DeepCopy())
	}
	return inventory, nil
}

type crossAccountFixture struct {
	identity types.ENIIdentity
	eni      *types.ENI
	ec2api   *crossAccountEC2API
	manager  *InstancesManager
}

func newCrossAccountFixture(t *testing.T) crossAccountFixture {
	identity := types.ENIIdentity{
		VpcID:     testVpc.ID,
		SubnetID:  testSubnet.ID,
		PrimaryIP: netip.MustParseAddr("10.10.0.10"),
	}
	eni := &types.ENI{
		ID:     "eni-cross-account",
		IP:     iputil.AddrFrom(identity.PrimaryIP),
		VPC:    types.AwsVPC{ID: identity.VpcID},
		Subnet: types.AwsSubnet{ID: identity.SubnetID},
	}
	base := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	ec2api := &crossAccountEC2API{EC2API: base, eni: eni}
	manager, err := NewInstancesManager(t.Context(), hivetest.Logger(t), ec2api, metadataMockapi)
	require.NoError(t, err)
	return crossAccountFixture{identity: identity, eni: eni, ec2api: ec2api, manager: manager}
}

func crossAccountNode(name, instanceID string, identity types.ENIIdentity) *v2.CiliumNode {
	node := newCiliumNode(name,
		withInstanceID(instanceID),
		withNodeSubnetID(identity.SubnetID),
	)
	node.Spec.ENI.VpcID = identity.VpcID
	node.Spec.Addresses = []v2.NodeAddress{{
		Type: addressing.NodeInternalIP,
		IP:   identity.PrimaryIP.String(),
	}}
	return node
}

func hyperPodNode(name, instanceID string, identity types.ENIIdentity) *v2.CiliumNode {
	node := crossAccountNode(name, instanceID, identity)
	node.Labels = map[string]string{hyperPodComputeTypeLabel: hyperPodComputeType}
	return node
}

func interfaceIDs(m *InstancesManager, instanceID string) []string {
	var ids []string
	m.ForeachInstance(instanceID, func(_, interfaceID string, _ ipamTypes.Interface) error {
		ids = append(ids, interfaceID)
		return nil
	})
	return ids
}

func TestIsHyperPodNode(t *testing.T) {
	tests := []struct {
		name string
		node *v2.CiliumNode
		want bool
	}{
		{
			name: "matching name and label",
			node: hyperPodNode("hyperpod-i-1", "i-1", types.ENIIdentity{}),
			want: true,
		},
		{name: "name without label", node: crossAccountNode("hyperpod-i-1", "i-1", types.ENIIdentity{})},
		{name: "label with regular name", node: hyperPodNode("ip-10-0-0-1.ec2.internal", "i-1", types.ENIIdentity{})},
		{name: "different instance ID", node: hyperPodNode("hyperpod-i-2", "i-1", types.ENIIdentity{})},
		{name: "missing instance ID", node: hyperPodNode("hyperpod-", "", types.ENIIdentity{})},
		{name: "nil node"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isHyperPodNode(tt.node))
		})
	}
}

func TestCrossAccountENIFullResync(t *testing.T) {
	fixture := newCrossAccountFixture(t)
	manager := fixture.manager

	_, err := manager.Resync(t.Context())
	require.NoError(t, err)
	require.Empty(t, interfaceIDs(manager, "i-hyperpod"))
	require.Equal(t, []bool{false}, fixture.ec2api.discoverHiddenCalls)

	manager.registerNodeIdentity(crossAccountNode("regular-node", "i-regular", fixture.identity))
	require.Empty(t, manager.instanceIDsByIdentity)

	manager.registerNodeIdentity(hyperPodNode("hyperpod-i-hyperpod", "i-hyperpod", fixture.identity))
	_, err = manager.Resync(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{fixture.eni.ID}, interfaceIDs(manager, "i-hyperpod"))
	require.Equal(t, []bool{false, true}, fixture.ec2api.discoverHiddenCalls)
	require.Equal(t, "i-hyperpod", manager.instanceIDsByENI[fixture.eni.ID])

	_, err = manager.InstanceSync(t.Context(), "i-hyperpod")
	require.NoError(t, err)
	require.Equal(t, []string{fixture.eni.ID}, interfaceIDs(manager, "i-hyperpod"))

	manager.mutex.Lock()
	manager.instanceIDsByIdentity[fixture.identity] = "i-other"
	manager.mutex.Unlock()
	_, err = manager.Resync(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{fixture.eni.ID}, interfaceIDs(manager, "i-hyperpod"))
	require.Empty(t, interfaceIDs(manager, "i-other"))
	require.Equal(t, []bool{false, true, true}, fixture.ec2api.discoverHiddenCalls)
	require.Equal(t, "i-hyperpod", manager.instanceIDsByENI[fixture.eni.ID])
}

func TestCrossAccountENIMixedFullResync(t *testing.T) {
	fixture := newCrossAccountFixture(t)
	base := fixture.ec2api.EC2API.(*apiMock.API)
	regularENIID, _, err := base.CreateNetworkInterface(t.Context(), 2, testSubnet.ID, "regular", []string{"sg-1"}, false, false)
	require.NoError(t, err)
	_, err = base.AttachNetworkInterface(t.Context(), 1, "i-regular", regularENIID, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)

	fixture.manager.registerNodeIdentity(hyperPodNode("hyperpod-i-hyperpod", "i-hyperpod", fixture.identity))
	_, err = fixture.manager.Resync(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{fixture.eni.ID}, interfaceIDs(fixture.manager, "i-hyperpod"))
	require.Equal(t, []string{regularENIID}, interfaceIDs(fixture.manager, "i-regular"))
	require.Equal(t, map[string]string{fixture.eni.ID: "i-hyperpod"}, fixture.manager.instanceIDsByENI)
}

func TestCrossAccountENIReplacementAndDelete(t *testing.T) {
	fixture := newCrossAccountFixture(t)
	oldNode := hyperPodNode("hyperpod-i-old", "i-old", fixture.identity)
	fixture.manager.registerNodeIdentity(oldNode)
	_, err := fixture.manager.Resync(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{fixture.eni.ID}, interfaceIDs(fixture.manager, "i-old"))

	newNode := hyperPodNode("hyperpod-i-new", "i-new", fixture.identity)
	fixture.manager.registerNodeIdentity(newNode)
	require.Empty(t, interfaceIDs(fixture.manager, "i-old"))
	require.Empty(t, fixture.manager.instanceIDsByENI)

	_, err = fixture.manager.Resync(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{fixture.eni.ID}, interfaceIDs(fixture.manager, "i-new"))

	fixture.manager.DeleteInstance("i-old")
	_, err = fixture.manager.Resync(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{fixture.eni.ID}, interfaceIDs(fixture.manager, "i-new"))

	fixture.manager.DeleteInstance("i-new")
	require.Empty(t, fixture.manager.instanceIDsByIdentity)
	require.Empty(t, fixture.manager.identityByInstance)
	require.Empty(t, fixture.manager.instanceIDsByENI)
	_, err = fixture.manager.Resync(t.Context())
	require.NoError(t, err)
	require.Empty(t, interfaceIDs(fixture.manager, "i-new"))
}

// newHookedInstancesManager also returns the ID of the ENI it attaches to instanceID.
func newHookedInstancesManager(t *testing.T, instanceID string) (*apiMock.API, *hookedEC2API, *InstancesManager, string) {
	ec2api := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
	hooked := &hookedEC2API{EC2API: ec2api}
	mngr, err := NewInstancesManager(t.Context(), hivetest.Logger(t), hooked, metadataMockapi)
	require.NoError(t, err)

	eniID, _, err := ec2api.CreateNetworkInterface(t.Context(), 4, testSubnet.ID, "desc", []string{"sg-1"}, false, false)
	require.NoError(t, err)
	_, err = ec2api.AttachNetworkInterface(t.Context(), 0, instanceID, eniID, api.AttachNetworkInterfaceOptions{})
	require.NoError(t, err)
	_, err = mngr.Resync(t.Context())
	require.NoError(t, err)
	return ec2api, hooked, mngr, eniID
}

func cachedENIAddresses(m *InstancesManager, instanceID string) (addrs []string) {
	m.ForeachInstance(instanceID, func(_, _ string, iface ipamTypes.Interface) error {
		eni, ok := iface.(*types.ENI)
		if !ok {
			return nil
		}
		for _, addr := range eni.Addresses {
			addrs = append(addrs, addr.String())
		}
		return nil
	})
	return addrs
}

func TestFullResync(t *testing.T) {
	const instanceID = "i-1"

	t.Run("IPRelease", func(t *testing.T) {
		t.Parallel()
		ec2api, hooked, mngr, eniID := newHookedInstancesManager(t, instanceID)
		addrs := cachedENIAddresses(mngr, instanceID)
		require.NotEmpty(t, addrs)
		released := addrs[0]

		resynctest.RunDuringResync(t, mngr, hooked.setHook,
			func() error {
				return ec2api.UnassignPrivateIpAddresses(context.Background(), eniID, []string{released})
			},
			func() {
				mngr.RemoveIPsFromENI(instanceID, eniID, []string{released})
			})

		require.NotContains(t, cachedENIAddresses(mngr, instanceID), released)
		require.Len(t, cachedENIAddresses(mngr, instanceID), len(addrs)-1)
	})

	t.Run("ENIUpdate", func(t *testing.T) {
		t.Parallel()
		ec2api, hooked, mngr, _ := newHookedInstancesManager(t, instanceID)
		resynctest.ENIUpdate(t, mngr, hooked.setHook, instanceID, func() (string, *types.ENI, error) {
			eniID, eni, err := ec2api.CreateNetworkInterface(context.Background(), 4, testSubnet.ID, "desc", []string{"sg-1"}, false, false)
			if err != nil {
				return "", nil, err
			}
			if _, err := ec2api.AttachNetworkInterface(context.Background(), 1, instanceID, eniID, api.AttachNetworkInterfaceOptions{}); err != nil {
				return "", nil, err
			}
			eni.Number = 1
			return eniID, eni, nil
		})
	})

	t.Run("InstanceDelete", func(t *testing.T) {
		t.Parallel()
		_, hooked, mngr, _ := newHookedInstancesManager(t, instanceID)
		resynctest.InstanceDelete(t, mngr, hooked.setHook, instanceID)
	})
}

// instanceSyncResyncer runs the shared fetch-window helper against a partial sync.
type instanceSyncResyncer struct {
	manager    *InstancesManager
	instanceID string
}

func (r instanceSyncResyncer) Resync(ctx context.Context) (time.Time, error) {
	return r.manager.InstanceSync(ctx, r.instanceID)
}

type hookedInstanceEC2API struct {
	EC2API
	afterGetInstance func()
	hookCalled       atomic.Bool
}

func (h *hookedInstanceEC2API) GetInstance(ctx context.Context, vpcs ipamTypes.VirtualNetworkMap, subnets ipamTypes.SubnetMap, instanceID string) (*ipamTypes.Instance, error) {
	instance, err := h.EC2API.GetInstance(ctx, vpcs, subnets, instanceID)
	// Only delay the first snapshot; a concurrent InstanceSync must be able to
	// fetch the newer cloud state without entering the same hook again.
	if h.afterGetInstance != nil && h.hookCalled.CompareAndSwap(false, true) {
		h.afterGetInstance()
	}
	return instance, err
}

func TestInstanceSyncPreservesConcurrentCacheChanges(t *testing.T) {
	const (
		instanceID = "i-partial-sync"
		eniID      = "eni-1"
		retainedIP = "10.0.0.1"
		releasedIP = "10.0.0.2"
		addedIP    = "10.0.0.3"
	)
	initialENI := &types.ENI{
		ID: eniID,
		Addresses: []iputil.Addr{
			iputil.AddrFrom(netip.MustParseAddr(retainedIP)),
			iputil.AddrFrom(netip.MustParseAddr(releasedIP)),
		},
	}
	newENI := &types.ENI{ID: "eni-2", Description: "new ENI"}
	addedENI := initialENI.DeepCopy()
	addedENI.Addresses = append(addedENI.Addresses, iputil.AddrFrom(netip.MustParseAddr(addedIP)))
	releasedENI := initialENI.DeepCopy()
	releasedENI.Addresses = releasedENI.Addresses[:1]

	tests := []struct {
		name   string
		want   apiMock.ENIMap
		update func(context.Context, *InstancesManager) error
	}{
		{
			name: "UpdateENI",
			want: apiMock.ENIMap{eniID: initialENI, newENI.ID: newENI},
			update: func(_ context.Context, m *InstancesManager) error {
				m.UpdateENI(instanceID, newENI)
				return nil
			},
		},
		{
			name: "InstanceSync",
			want: apiMock.ENIMap{eniID: initialENI, newENI.ID: newENI},
			update: func(ctx context.Context, m *InstancesManager) error {
				_, err := m.InstanceSync(ctx, instanceID)
				return err
			},
		},
		{
			name: "AddIPsToENI",
			want: apiMock.ENIMap{eniID: addedENI},
			update: func(_ context.Context, m *InstancesManager) error {
				m.AddIPsToENI(instanceID, eniID, []string{addedIP})
				return nil
			},
		},
		{
			name: "RemoveIPsFromENI",
			want: apiMock.ENIMap{eniID: releasedENI},
			update: func(_ context.Context, m *InstancesManager) error {
				m.RemoveIPsFromENI(instanceID, eniID, []string{releasedIP})
				return nil
			},
		},
		{
			name: "DeleteInstance",
			want: apiMock.ENIMap{},
			update: func(_ context.Context, m *InstancesManager) error {
				m.DeleteInstance(instanceID)
				return nil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cloud := apiMock.NewAPI([]*ipamTypes.Subnet{testSubnet}, []*ipamTypes.VirtualNetwork{testVpc}, testSecurityGroups, testRouteTables)
			cloud.UpdateENIs(map[string]apiMock.ENIMap{instanceID: {eniID: initialENI}})
			hooked := &hookedInstanceEC2API{EC2API: cloud}
			manager, err := NewInstancesManager(t.Context(), hivetest.Logger(t), hooked, metadataMockapi)
			require.NoError(t, err)
			_, err = manager.Resync(t.Context())
			require.NoError(t, err)
			require.True(t, manager.HasInstance(instanceID))

			var updateErr error
			resynctest.RunDuringResync(t,
				instanceSyncResyncer{manager: manager, instanceID: instanceID},
				func(hook func()) { hooked.afterGetInstance = hook },
				func() error {
					// The partial sync has already captured initialENI. Change
					// AWS now so its delayed response contains the older state.
					cloud.UpdateENIs(map[string]apiMock.ENIMap{instanceID: test.want})
					return nil
				},
				func() { updateErr = test.update(t.Context(), manager) },
			)
			require.NoError(t, updateErr)

			// After both operations finish, the old snapshot must not undo
			// the ENI/IP change or resurrect a deleted instance.
			cached := apiMock.ENIMap{}
			manager.ForeachInstance(instanceID, func(_, eniID string, iface ipamTypes.Interface) error {
				cached[eniID] = iface.(*types.ENI)
				return nil
			})
			require.Equal(t, test.want, cached)
			require.Equal(t, len(test.want) > 0, manager.HasInstance(instanceID))
		})
	}
}

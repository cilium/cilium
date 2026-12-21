// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package nodemanager

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/sets"

	metricsmock "github.com/cilium/cilium/operator/pkg/ipam/metrics/mock"
	awsTypes "github.com/cilium/cilium/pkg/aws/types"
	"github.com/cilium/cilium/pkg/defaults"
	iputil "github.com/cilium/cilium/pkg/ip"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/trigger"
)

type testNeededDef struct {
	available   int
	requested   int
	minallocate int
	maxallocate int
	result      int
}

type testExcessDef struct {
	available   int
	requested   int
	minallocate int
	result      int
}

var neededDef = []testNeededDef{
	{0, 0, 16, 0, 16},
	{0, 8, 16, 0, 16},
	{0, 16, 8, 0, 16},
	{0, 16, 0, 0, 16},
	{8, 0, 16, 0, 8},
	{8, 12, 0, 0, 4},
	{8, 12, 8, 0, 4},
	{8, 12, 8, 6, 0},
	{8, 12, 0, 8, 0},
	{4, 12, 0, 8, 4},
}

var excessDef = []testExcessDef{
	{0, 0, 16, 0},
	{17, 8, 16, 1}, // 17 available, 8 requested, 16 min-allocate => 1 excess
	{20, 8, 20, 0},
	{16, 9, 16, 0},
	{20, 12, 17, 3},
	{20, 12, 0, 8},
	{20, 18, 16, 2}, // requested (18) exceeds min-allocate (16) => 2 excess
}

func TestCalculateNeededIPs(t *testing.T) {
	for _, d := range neededDef {
		result := calculateNeededIPs(d.available, d.requested, d.minallocate, d.maxallocate)
		require.Equal(t, d.result, result)
	}
}

func TestCalculateExcessIPs(t *testing.T) {
	for _, d := range excessDef {
		result := calculateExcessIPs(d.available, d.requested, d.minallocate)
		require.Equal(t, d.result, result)
	}
}

type k8sMockNode struct{}

func (k *k8sMockNode) Update(origNode, newNode *v2.CiliumNode) (*v2.CiliumNode, error) {
	return nil, k8sErrors.NewNotFound(v2.Resource("ciliumnodes"), newNode.Name)
}

func (k *k8sMockNode) UpdateStatus(origNode, newNode *v2.CiliumNode) (*v2.CiliumNode, error) {
	return nil, k8sErrors.NewNotFound(v2.Resource("ciliumnodes"), newNode.Name)
}

func (k *k8sMockNode) Get(node string) (*v2.CiliumNode, error) {
	return nil, k8sErrors.NewNotFound(v2.Resource("ciliumnodes"), node)
}

func (k *k8sMockNode) Create(*v2.CiliumNode) (*v2.CiliumNode, error) {
	return &v2.CiliumNode{}, nil
}

func TestSyncToAPIServerForNonExistingNode(t *testing.T) {
	node := &Node{
		rootLogger: hivetest.Logger(t),
		name:       "test-node",
		manager: &NodeManager{
			k8sAPI: &k8sMockNode{},
		},
		logLimiter: logging.NewLimiter(10*time.Second, 3), // 1 log / 10 secs, burst of 3
		ipv4Alloc: ipAllocAttrs{
			ipsMarkedForRelease: make(map[netip.Addr]time.Time),
			ipReleaseStatus:     make(map[netip.Addr]string),
		},
		resource: newCiliumNode("test-node", 0, 0, 0),
		ops:      &nodeOperationsMock{},
	}
	node.updateLogger()

	require.NoError(t, node.syncToAPIServer())
}

func waitingForPoolMaintenance(n *Node) bool {
	n.mutex.RLock()
	defer n.mutex.RUnlock()
	return n.waitingForPoolMaintenance
}

// newMaintenanceTestNode returns a node in deficit, wired with the bare
// minimum for MaintainIPPool's early returns. It deliberately has no triggers
// so that nothing runs pool maintenance concurrently with the test.
func newMaintenanceTestNode(t *testing.T, instancesAPIReady bool) *Node {
	t.Helper()

	manager := &NodeManager{k8sAPI: &k8sMockNode{}}
	manager.stableInstancesAPI.Store(instancesAPIReady)
	node := &Node{
		rootLogger: hivetest.Logger(t),
		name:       "test-node",
		manager:    manager,
		logLimiter: logging.NewLimiter(10*time.Second, 3), // 1 log / 10 secs, burst of 3
		resource:   newCiliumNode("test-node", 0, 0, 0),
		ops:        &nodeOperationsMock{},
	}
	node.updateLogger()
	node.stats.IPv4.NeededIPs = 1

	return node
}

// TestMaintainIPPoolReleasesPoolMaintenance covers the invariant documented on
// MaintainIPPool: it owns waitingForPoolMaintenance and releases it on every
// return path, including the early ones. The flag gates allocationNeeded() and
// releaseNeeded(), which in turn gate the only two places that ever enqueue the
// pool maintainer, so a pass that returns with the flag still set strands the
// node for good.
func TestMaintainIPPoolReleasesPoolMaintenance(t *testing.T) {
	t.Run("instances API is unstable", func(t *testing.T) {
		node := newMaintenanceTestNode(t, false)

		err := node.MaintainIPPool(context.Background())
		require.ErrorIs(t, err, errInstancesAPIUnstable)
		require.False(t, waitingForPoolMaintenance(node), "the pass must release the flag it took")
		require.True(t, node.allocationNeeded(), "node must report its deficit again so the background resync re-drives it")
	})

	t.Run("instance stopped running", func(t *testing.T) {
		node := newMaintenanceTestNode(t, true)
		node.SetRunning(false)

		require.NoError(t, node.MaintainIPPool(context.Background()))
		require.False(t, waitingForPoolMaintenance(node), "the pass must release the flag it took")
		require.True(t, node.allocationNeeded(), "node must report its deficit again so the sign of life can re-drive it")
	})
}

// newFullPassTestNode returns a node wired for a MaintainIPPool pass that runs
// to completion, with an instance sync trigger that does nothing.
func newFullPassTestNode(t *testing.T) *Node {
	t.Helper()

	am := newAllocationImplementationMock()
	node := newMaintenanceTestNode(t, true)
	node.manager.instancesAPI = am
	node.manager.metricsAPI = metricsmock.NewMockMetrics()
	node.ops = &nodeOperationsMock{allocator: am}
	node.ipv4Alloc = ipAllocAttrs{
		ipsMarkedForRelease: make(map[netip.Addr]time.Time),
		ipReleaseStatus:     make(map[netip.Addr]string),
	}

	instanceSync, err := trigger.NewTrigger(trigger.Parameters{
		Name:        "test-instance-sync",
		TriggerFunc: func([]string) {},
	})
	require.NoError(t, err)
	t.Cleanup(instanceSync.Shutdown)
	node.instanceSync = instanceSync

	return node
}

func resyncNeeded(n *Node) time.Time {
	n.mutex.RLock()
	defer n.mutex.RUnlock()
	return n.resyncNeeded
}

// TestMaintainIPPoolRequiresResyncOnlyOnMutation verifies that a pass waits
// for a resync of the instance only when it changed the instance, so that a
// pass that changed nothing does not hold off the node's next allocation.
func TestMaintainIPPoolRequiresResyncOnlyOnMutation(t *testing.T) {
	t.Run("pass that changed nothing", func(t *testing.T) {
		node := newFullPassTestNode(t)
		node.stats.IPv4.NeededIPs = 0

		require.NoError(t, node.MaintainIPPool(t.Context()))
		require.True(t, resyncNeeded(node).IsZero(), "a pass that changed nothing must not wait for a resync")

		node.mutex.Lock()
		node.stats.IPv4.NeededIPs = 1
		node.mutex.Unlock()
		require.True(t, node.allocationNeeded(), "a deficit must be acted upon without waiting for a resync")
	})

	t.Run("pass that allocated", func(t *testing.T) {
		node := newFullPassTestNode(t)
		beforePass := time.Now()

		require.NoError(t, node.MaintainIPPool(t.Context()))
		require.False(t, resyncNeeded(node).IsZero(), "a pass that allocated must wait for a resync")

		node.updateLastResync(beforePass)
		require.False(t, resyncNeeded(node).IsZero(), "a resync started before the allocation must not end the wait")

		node.updateLastResync(time.Now())
		require.True(t, resyncNeeded(node).IsZero(), "a resync started after the allocation must end the wait")
	})
}

// TestUpdatedResourceDoesNotSetPoolMaintenance pins the other half of that
// ownership: enqueue sites only enqueue. If they set the flag themselves, they
// reintroduce the skew where setting and clearing live in different layers and
// a return path can leak it.
func TestUpdatedResourceDoesNotSetPoolMaintenance(t *testing.T) {
	node := newMaintenanceTestNode(t, true)
	maintainer := &countingPoolMaintainer{}
	node.poolMaintainer = maintainer

	require.True(t, node.UpdatedResource(newCiliumNode("test-node", 0, 4, 0)))
	require.Equal(t, 1, maintainer.triggered, "a node in deficit must enqueue a maintenance pass")
	require.False(t, waitingForPoolMaintenance(node), "the flag belongs to the pass, not to the enqueue")
}

// countingPoolMaintainer counts enqueues without running any maintenance, so
// that the flag is only ever touched by the code under test. Unlike
// poolMaintainerMock, which only silences the maintainer, the count is the
// assertion here, so it is used from a single goroutine and left unsynchronized.
type countingPoolMaintainer struct {
	triggered int
}

func (p *countingPoolMaintainer) Trigger()  { p.triggered++ }
func (p *countingPoolMaintainer) Shutdown() {}

func TestPoolRequestedIPv4(t *testing.T) {
	t.Run("returns IPv4 demand from default pool", func(t *testing.T) {
		cn := &v2.CiliumNode{}
		cn.Spec.IPAM.Pools.Requested = []ipamTypes.IPAMPoolRequest{
			{
				Pool:   defaults.IPAMDefaultIPPool,
				Needed: ipamTypes.IPAMPoolDemand{IPv4Addrs: 24},
			},
		}
		requestedIPv4, _, ok := poolRequestedIPs(cn)
		require.True(t, ok)
		require.Equal(t, 24, requestedIPv4)
	})

	t.Run("returns IPv6 demand from default pool", func(t *testing.T) {
		cn := &v2.CiliumNode{}
		cn.Spec.IPAM.Pools.Requested = []ipamTypes.IPAMPoolRequest{
			{
				Pool:   defaults.IPAMDefaultIPPool,
				Needed: ipamTypes.IPAMPoolDemand{IPv6Addrs: 48},
			},
		}
		_, requestedIPv6, ok := poolRequestedIPs(cn)
		require.True(t, ok)
		require.Equal(t, 48, requestedIPv6)
	})

	t.Run("returns IPv4/IPv6 demand from default pool", func(t *testing.T) {
		cn := &v2.CiliumNode{}
		cn.Spec.IPAM.Pools.Requested = []ipamTypes.IPAMPoolRequest{
			{
				Pool: defaults.IPAMDefaultIPPool,
				Needed: ipamTypes.IPAMPoolDemand{
					IPv4Addrs: 24,
					IPv6Addrs: 48,
				},
			},
		}
		requestedIPv4, requestedIPv6, ok := poolRequestedIPs(cn)
		require.True(t, ok)
		require.Equal(t, 24, requestedIPv4)
		require.Equal(t, 48, requestedIPv6)
	})

	t.Run("returns false when no Requested entries", func(t *testing.T) {
		cn := &v2.CiliumNode{}
		_, _, ok := poolRequestedIPs(cn)
		require.False(t, ok)
	})

	t.Run("returns false when default pool not in Requested", func(t *testing.T) {
		cn := &v2.CiliumNode{}
		cn.Spec.IPAM.Pools.Requested = []ipamTypes.IPAMPoolRequest{
			{
				Pool:   "other-pool",
				Needed: ipamTypes.IPAMPoolDemand{IPv4Addrs: 10},
			},
		}
		_, _, ok := poolRequestedIPs(cn)
		require.False(t, ok)
	})

	t.Run("returns zero demand when agent requests zero", func(t *testing.T) {
		cn := &v2.CiliumNode{}
		cn.Spec.IPAM.Pools.Requested = []ipamTypes.IPAMPoolRequest{
			{
				Pool: defaults.IPAMDefaultIPPool,
				Needed: ipamTypes.IPAMPoolDemand{
					IPv4Addrs: 0,
					IPv6Addrs: 0,
				},
			},
		}
		requestedIPv4, requestedIPv6, ok := poolRequestedIPs(cn)
		require.True(t, ok)
		require.Equal(t, 0, requestedIPv4)
		require.Equal(t, 0, requestedIPv6)
	})
}

// newMultiPoolNode creates a Node with a CiliumNode that passes the multi-pool
// heuristic (Pools.Requested present, Status.IPAM.Used empty). The released
// CIDRs are advertised in Pools.Released of the default pool, and the enis map
// is converted to the attached CIDRs returned by ops.GetAttachedCIDRs.
func newMultiPoolNode(t *testing.T, released []ipamTypes.IPAMPoolRelease, enis map[string]awsTypes.ENI) *Node {
	cn := &v2.CiliumNode{}
	cn.Spec.IPAM.Pools.Requested = []ipamTypes.IPAMPoolRequest{
		{Pool: defaults.IPAMDefaultIPPool, Needed: ipamTypes.IPAMPoolDemand{IPv4Addrs: 16}},
	}
	cn.Spec.IPAM.Pools.Released = released
	n := &Node{
		rootLogger:             hivetest.Logger(t),
		resource:               cn,
		ops:                    &nodeOperationsMock{attachedCIDRs: enisToCIDRs(enis)},
		multiPoolReleasedCIDRs: sets.New[netip.Prefix](),
	}
	n.logger.Store(n.rootLogger)
	return n
}

// enisToCIDRs flattens a map of ENIs into the CIDRs (addresses as /32,
// plus prefixes) attached to them.
func enisToCIDRs(enis map[string]awsTypes.ENI) []netip.Prefix {
	if enis == nil {
		return nil
	}
	var out []netip.Prefix
	for _, eni := range enis {
		for _, prefix := range eni.Prefixes {
			if prefix.IsValid() {
				out = append(out, prefix.Prefix)
			}
		}
		for _, addr := range eni.Addresses {
			if addr.IsValid() {
				out = append(out, netip.PrefixFrom(addr.Addr, addr.BitLen()))
			}
		}
	}
	return out
}

// newPoolDemandNode returns a node whose agent uses the multi-pool allocator
// and requests the given number of addresses from the default pool. The node
// has no IPv4 addresses or IPv6 prefixes available yet.
func newPoolDemandNode(t *testing.T, requestedIPv4, requestedIPv6 int) *Node {
	t.Helper()

	cn := newCiliumNode("test-node", 8, 16, 0)
	cn.Spec.IPAM.Pools.Requested = []ipamTypes.IPAMPoolRequest{
		{
			Pool: defaults.IPAMDefaultIPPool,
			Needed: ipamTypes.IPAMPoolDemand{
				IPv4Addrs: requestedIPv4,
				IPv6Addrs: requestedIPv6,
			},
		},
	}
	n := &Node{
		rootLogger: hivetest.Logger(t),
		name:       "test-node",
		manager:    &NodeManager{releaseExcessIPs: true},
		logLimiter: logging.NewLimiter(10*time.Second, 3), // 1 log / 10 secs, burst of 3
		resource:   cn,
		ops:        &nodeOperationsMock{allocator: newAllocationImplementationMock()},
	}
	n.updateLogger()
	return n
}

func TestGetNeededAddressesMultiPool(t *testing.T) {
	t.Run("ranks by CIDRs pending detachment, not excess IPs", func(t *testing.T) {
		n := newMultiPoolNode(t, nil, nil)
		n.manager = &NodeManager{releaseExcessIPs: true}
		// Excess IPs still within the agent's release delay cannot be
		// released yet and must not rank the node for release.
		n.stats.IPv4.ExcessIPs = 32
		require.Equal(t, 0, n.GetNeededAddresses())

		n.multiPoolReleasedCIDRs.Insert(
			netip.MustParsePrefix("10.0.0.16/28"),
			netip.MustParsePrefix("10.0.0.2/32"),
		)
		n.stats.IPv4.ExcessIPs = 0
		require.Equal(t, -2, n.GetNeededAddresses())
	})

	t.Run("needed IPs take precedence", func(t *testing.T) {
		n := newMultiPoolNode(t, nil, nil)
		n.multiPoolReleasedCIDRs.Insert(netip.MustParsePrefix("10.0.0.2/32"))
		n.stats.IPv4.NeededIPs = 4
		require.Equal(t, 4, n.GetNeededAddresses())
	})
}

func TestRecalculateIPv6Only(t *testing.T) {
	t.Run("IPv6-only node needs no IPv4 addresses", func(t *testing.T) {
		n := newPoolDemandNode(t, 0, 8)
		n.recalculate(t.Context())

		stats := n.Stats()
		require.Zero(t, stats.IPv4.NeededIPs, "pre-allocate and min-allocate must not apply to IPv4")
		require.Zero(t, stats.IPv4.ExcessIPs)
		require.Equal(t, 1, stats.IPv6.NeededPrefixes)
		require.True(t, n.allocationNeeded())
	})

	t.Run("dual-stack node still pre-allocates IPv4", func(t *testing.T) {
		n := newPoolDemandNode(t, 8, 8)
		n.recalculate(t.Context())

		stats := n.Stats()
		require.Equal(t, 16, stats.IPv4.NeededIPs, "min-allocate must apply to IPv4")
		require.Equal(t, 1, stats.IPv6.NeededPrefixes)
	})

	t.Run("IPv4-only request is not IPv6-only", func(t *testing.T) {
		n := newPoolDemandNode(t, 8, 0)
		n.recalculate(t.Context())

		stats := n.Stats()
		require.Equal(t, 16, stats.IPv4.NeededIPs)
		require.Zero(t, stats.IPv6.NeededPrefixes)
	})

	t.Run("CRD allocator node is not IPv6-only", func(t *testing.T) {
		// Status.IPAM.Used being populated means the agent still uses
		// the CRD allocator, whatever Pools.Requested contains.
		n := newPoolDemandNode(t, 0, 8)
		n.resource.Status.IPAM.Used[iputil.AddrFrom(netip.MustParseAddr("10.0.0.1"))] = ipamTypes.AllocationIP{Owner: "pod"}
		n.recalculate(t.Context())

		require.Equal(t, 16, n.Stats().IPv4.NeededIPs)
	})
}

func TestRecalculateAvailableIPs(t *testing.T) {
	t.Run("every IPv4 address of attached prefixes is counted", func(t *testing.T) {
		n := newPoolDemandNode(t, 8, 0)
		n.ops.(*nodeOperationsMock).allocatedIPs = []string{"10.0.0.1"}
		n.ops.(*nodeOperationsMock).attachedCIDRs = []netip.Prefix{
			netip.MustParsePrefix("10.0.0.1/32"),
			netip.MustParsePrefix("10.0.0.16/28"),
			netip.MustParsePrefix("2001:db8::/80"),
		}
		n.recalculate(t.Context())

		require.Equal(t, 17, n.Stats().IPv4.AvailableIPs)
	})

	t.Run("attached addresses missing from the allocation map are not counted", func(t *testing.T) {
		n := newPoolDemandNode(t, 8, 0)
		n.ops.(*nodeOperationsMock).allocatedIPs = []string{"10.0.0.1", "10.0.0.2"}
		n.ops.(*nodeOperationsMock).attachedCIDRs = []netip.Prefix{
			netip.MustParsePrefix("10.0.0.2/32"),
			netip.MustParsePrefix("10.0.0.3/32"),
		}
		n.recalculate(t.Context())

		require.Equal(t, 2, n.Stats().IPv4.AvailableIPs)
	})

	t.Run("allocation map is counted when no attached CIDRs are reported", func(t *testing.T) {
		n := newPoolDemandNode(t, 8, 0)
		n.ops.(*nodeOperationsMock).allocatedIPs = []string{"10.0.0.1", "10.0.0.2"}
		n.recalculate(t.Context())

		require.Equal(t, 2, n.Stats().IPv4.AvailableIPs)
	})

	t.Run("CIDRs released by the agent are not counted as available", func(t *testing.T) {
		n := newPoolDemandNode(t, 8, 0)
		n.ops.(*nodeOperationsMock).allocatedIPs = []string{"10.0.0.1", "10.0.0.2"}
		n.ops.(*nodeOperationsMock).attachedCIDRs = []netip.Prefix{
			netip.MustParsePrefix("10.0.0.2/32"),
			netip.MustParsePrefix("10.0.0.16/28"),
		}
		// The agent has released both 10.0.0.2 and the /28 prefix; the
		// operator has not detached them from the node yet.
		n.resource.Spec.IPAM.Pools.Released = []ipamTypes.IPAMPoolRelease{
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.2/32")),
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.16/28")),
			}},
		}
		n.trackMultiPoolReleasedLocked()
		n.recalculate(t.Context())

		// Only 10.0.0.1 remains available: the released address is
		// dropped from the allocation map and the released prefix is
		// skipped when counting attached CIDRs.
		require.Equal(t, 1, n.Stats().IPv4.AvailableIPs)
		require.NotContains(t, n.ipv4Alloc.available, iputil.AddrFrom(netip.MustParseAddr("10.0.0.2")))
	})

	t.Run("released CIDRs drive the needed IP calculation", func(t *testing.T) {
		// 16 available (one /28) of which the agent released the /28:
		// with 8 used and a pre-allocate of 8 the node now has a deficit
		// instead of no excess.
		n := newPoolDemandNode(t, 8, 0)
		n.ops.(*nodeOperationsMock).allocatedIPs = []string{"10.0.0.1"}
		n.ops.(*nodeOperationsMock).attachedCIDRs = []netip.Prefix{
			netip.MustParsePrefix("10.0.0.16/28"),
		}
		n.resource.Spec.IPAM.Pools.Released = []ipamTypes.IPAMPoolRelease{
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.16/28")),
			}},
		}
		n.trackMultiPoolReleasedLocked()
		n.recalculate(t.Context())

		require.Equal(t, 1, n.Stats().IPv4.AvailableIPs)
		// used = requested - preAllocate = 8 - 8 = 0; the min-allocate
		// watermark of 16 now applies to the single remaining address.
		require.Equal(t, 15, n.Stats().IPv4.NeededIPs)
		require.Zero(t, n.Stats().IPv4.ExcessIPs)
	})

	t.Run("released CIDRs not attached on resource update are tracked on recalculate", func(t *testing.T) {
		// Right after an operator restart, the CiliumNode is observed before
		// the instance state is synced: nothing is attached yet, so the
		// released CIDRs cannot be tracked on resource update.
		n := newPoolDemandNode(t, 8, 0)
		n.resource.Spec.IPAM.Pools.Released = []ipamTypes.IPAMPoolRelease{
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.16/28")),
			}},
		}
		n.trackMultiPoolReleasedLocked()
		require.Empty(t, n.multiPoolReleasedCIDRs)

		// Once the instance state is synced, the released CIDR is tracked
		// without waiting for another CiliumNode update.
		n.ops.(*nodeOperationsMock).allocatedIPs = []string{"10.0.0.1"}
		n.ops.(*nodeOperationsMock).attachedCIDRs = []netip.Prefix{
			netip.MustParsePrefix("10.0.0.16/28"),
		}
		n.recalculate(t.Context())

		require.True(t, n.multiPoolReleasedCIDRs.Has(netip.MustParsePrefix("10.0.0.16/28")))
		require.Equal(t, 1, n.Stats().IPv4.AvailableIPs)
		require.True(t, n.releaseNeeded())
	})
}

func TestRecalculateEstimatedUsedIPs(t *testing.T) {
	// newPoolDemandNode uses pre-allocate 8 and min-allocate 16.
	t.Run("multi-pool usage is derived as requested minus pre-allocate", func(t *testing.T) {
		n := newPoolDemandNode(t, 20, 0)
		n.recalculate(t.Context())

		require.Equal(t, 12, n.Stats().IPv4.EstimatedUsedIPs)
	})

	t.Run("multi-pool usage is underestimated below the min-allocate floor", func(t *testing.T) {
		// Any usage below min-allocate - pre-allocate (8) results in a
		// request of 16.
		n := newPoolDemandNode(t, 16, 0)
		n.recalculate(t.Context())

		require.Equal(t, 8, n.Stats().IPv4.EstimatedUsedIPs)
	})

	t.Run("multi-pool usage is never negative", func(t *testing.T) {
		n := newPoolDemandNode(t, 4, 0)
		n.recalculate(t.Context())

		require.Zero(t, n.Stats().IPv4.EstimatedUsedIPs)
	})

	t.Run("CRD allocator usage is exact", func(t *testing.T) {
		n := newPoolDemandNode(t, 0, 0)
		n.resource.Status.IPAM.Used[iputil.AddrFrom(netip.MustParseAddr("10.0.0.1"))] = ipamTypes.AllocationIP{Owner: "pod"}
		n.resource.Status.IPAM.Used[iputil.AddrFrom(netip.MustParseAddr("10.0.0.2"))] = ipamTypes.AllocationIP{Owner: "pod"}
		n.recalculate(t.Context())

		require.Equal(t, 2, n.Stats().IPv4.EstimatedUsedIPs)
	})
}

func TestDetermineMaintenanceActionIPv6Only(t *testing.T) {
	t.Run("IPv6-only node allocates no IPv4 addresses", func(t *testing.T) {
		n := newPoolDemandNode(t, 0, 8)
		n.recalculate(t.Context())

		a, err := n.determineMaintenanceAction()
		require.NoError(t, err)
		require.NotNil(t, a)
		require.NotNil(t, a.allocation)
		require.Zero(t, a.allocation.IPv4.MaxIPsToAllocate, "no IPv4 addresses must be allocated on an IPv6-only node")
		require.Equal(t, 1, a.allocation.IPv6.MaxPrefixesToAllocate)
	})

	t.Run("dual-stack node allocates IPv4 up to the watermark", func(t *testing.T) {
		n := newPoolDemandNode(t, 8, 8)
		n.recalculate(t.Context())

		a, err := n.determineMaintenanceAction()
		require.NoError(t, err)
		require.NotNil(t, a)
		require.NotNil(t, a.allocation)
		require.Equal(t, 16, a.allocation.IPv4.MaxIPsToAllocate)
		require.Equal(t, 1, a.allocation.IPv6.MaxPrefixesToAllocate)
	})
}

func TestTrackMultiPoolReleasedLocked(t *testing.T) {
	t.Run("no-op for non-multi-pool node", func(t *testing.T) {
		n := &Node{
			resource:               &v2.CiliumNode{},
			multiPoolReleasedCIDRs: sets.New(netip.MustParsePrefix("10.0.0.2/32")),
		}
		// No Pools.Requested -> not multi-pool, stale entries are dropped.
		n.trackMultiPoolReleasedLocked()
		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("no released CIDRs does not track anything", func(t *testing.T) {
		n := newMultiPoolNode(t, nil, map[string]awsTypes.ENI{
			"eni-1": {Addresses: []iputil.Addr{
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.2")),
			}},
		})

		n.trackMultiPoolReleasedLocked()

		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("reported released CIDR is tracked", func(t *testing.T) {
		enis := map[string]awsTypes.ENI{
			"eni-1": {Addresses: []iputil.Addr{
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.2")),
			}},
		}
		n := newMultiPoolNode(t, []ipamTypes.IPAMPoolRelease{
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.2/32")),
			}},
		}, enis)

		n.trackMultiPoolReleasedLocked()

		require.Len(t, n.multiPoolReleasedCIDRs, 1)
		require.Contains(t, n.multiPoolReleasedCIDRs, netip.MustParsePrefix("10.0.0.2/32"))
	})

	t.Run("released CIDR no longer attached is not tracked", func(t *testing.T) {
		// The CIDR has already been unassigned from the node, the agent
		// just has not observed it yet.
		n := newMultiPoolNode(t, []ipamTypes.IPAMPoolRelease{
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.2/32")),
			}},
		}, nil)

		n.trackMultiPoolReleasedLocked()

		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("CIDR no longer reported as released is removed from the tracked set", func(t *testing.T) {
		enis := map[string]awsTypes.ENI{
			"eni-1": {Addresses: []iputil.Addr{
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.2")),
			}},
		}
		n := newMultiPoolNode(t, []ipamTypes.IPAMPoolRelease{
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.2/32")),
			}},
		}, enis)

		n.trackMultiPoolReleasedLocked()
		require.Contains(t, n.multiPoolReleasedCIDRs, netip.MustParsePrefix("10.0.0.2/32"))

		// Agent reclaimed the CIDR to serve new allocations: it is no
		// longer reported in Released.
		n.resource.Spec.IPAM.Pools.Released = nil
		n.trackMultiPoolReleasedLocked()
		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("CIDR detached from ENI is cleaned up from the tracked set", func(t *testing.T) {
		enis := map[string]awsTypes.ENI{
			"eni-1": {Addresses: []iputil.Addr{
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.2")),
			}},
		}
		n := newMultiPoolNode(t, []ipamTypes.IPAMPoolRelease{
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.2/32")),
			}},
		}, enis)

		n.trackMultiPoolReleasedLocked()
		require.Contains(t, n.multiPoolReleasedCIDRs, netip.MustParsePrefix("10.0.0.2/32"))

		// ENI status updated: 10.0.0.2 no longer attached (operator
		// detached it), but the agent still reports it as released.
		n.ops.(*nodeOperationsMock).attachedCIDRs = enisToCIDRs(map[string]awsTypes.ENI{
			"eni-1": {Addresses: []iputil.Addr{
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
			}},
		})
		n.trackMultiPoolReleasedLocked()
		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("repeated tracking is stable", func(t *testing.T) {
		enis := map[string]awsTypes.ENI{
			"eni-1": {Addresses: []iputil.Addr{
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.2")),
			}},
		}
		n := newMultiPoolNode(t, []ipamTypes.IPAMPoolRelease{
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.2/32")),
			}},
		}, enis)

		n.trackMultiPoolReleasedLocked()
		require.Contains(t, n.multiPoolReleasedCIDRs, netip.MustParsePrefix("10.0.0.2/32"))

		// Call again, the tracked set stays stable.
		n.trackMultiPoolReleasedLocked()
		require.Len(t, n.multiPoolReleasedCIDRs, 1)
		require.Contains(t, n.multiPoolReleasedCIDRs, netip.MustParsePrefix("10.0.0.2/32"))
	})

	t.Run("released entries of non-default pools and IPv6 are ignored", func(t *testing.T) {
		n := newMultiPoolNode(t, []ipamTypes.IPAMPoolRelease{
			{Pool: "other-pool", CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.2/32")),
			}},
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("2001:db8::/80")),
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.16/28")),
			}},
		}, map[string]awsTypes.ENI{
			"eni-1": {
				Addresses: []iputil.Addr{
					iputil.AddrFrom(netip.MustParseAddr("10.0.0.2")),
				},
				Prefixes: []iputil.Prefix{
					iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.16/28")),
					iputil.PrefixFrom(netip.MustParsePrefix("2001:db8::/80")),
				},
			},
		})

		n.trackMultiPoolReleasedLocked()

		require.Len(t, n.multiPoolReleasedCIDRs, 1)
		require.Contains(t, n.multiPoolReleasedCIDRs, netip.MustParsePrefix("10.0.0.16/28"))
	})

	t.Run("prefix delegation CIDR tracked correctly", func(t *testing.T) {
		enis := map[string]awsTypes.ENI{
			"eni-1": {
				Addresses: []iputil.Addr{
					iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
				},
				Prefixes: []iputil.Prefix{
					iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.16/28")),
				},
			},
		}
		n := newMultiPoolNode(t, []ipamTypes.IPAMPoolRelease{
			{Pool: defaults.IPAMDefaultIPPool, CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.16/28")),
			}},
		}, enis)

		n.trackMultiPoolReleasedLocked()

		require.Len(t, n.multiPoolReleasedCIDRs, 1)
		require.Contains(t, n.multiPoolReleasedCIDRs, netip.MustParsePrefix("10.0.0.16/28"))
	})
}

// multiPoolOpsMock is a focused NodeOperations mock for the
// handleMultiPoolCIDRRelease tests. It records calls and allows error
// injection. Unused methods are inherited from nodeOperationsMock as no-ops.
type multiPoolOpsMock struct {
	nodeOperationsMock

	prepare   func(released []netip.Prefix) []*ReleaseAction
	releaseFn func(*ReleaseAction) ([]netip.Prefix, error)

	prepareCalls [][]netip.Prefix
	releaseCalls []*ReleaseAction
}

func (m *multiPoolOpsMock) PrepareCIDRRelease(released []netip.Prefix) []*ReleaseAction {
	m.prepareCalls = append(m.prepareCalls, append([]netip.Prefix(nil), released...))
	if m.prepare != nil {
		return m.prepare(released)
	}
	return nil
}

func (m *multiPoolOpsMock) ReleaseCIDRs(_ context.Context, action *ReleaseAction) ([]netip.Prefix, error) {
	m.releaseCalls = append(m.releaseCalls, snapshotAction(action))
	if m.releaseFn != nil {
		return m.releaseFn(action)
	}
	return append([]netip.Prefix(nil), action.CIDRsToRelease...), nil
}

func snapshotAction(a *ReleaseAction) *ReleaseAction {
	c := *a
	c.CIDRsToRelease = append([]netip.Prefix(nil), a.CIDRsToRelease...)
	return &c
}

func TestHandleMultiPoolCIDRRelease(t *testing.T) {
	setupNode := func(t *testing.T, mock *multiPoolOpsMock, released sets.Set[netip.Prefix], multiPool bool) *Node {
		n := &Node{
			rootLogger:             hivetest.Logger(t),
			ops:                    mock,
			multiPoolReleasedCIDRs: released,
		}
		n.logger.Store(n.rootLogger)
		cn := &v2.CiliumNode{}
		if multiPool {
			cn.Spec.IPAM.Pools.Requested = []ipamTypes.IPAMPoolRequest{
				{Pool: defaults.IPAMDefaultIPPool, Needed: ipamTypes.IPAMPoolDemand{IPv4Addrs: 16}},
			}
		}
		n.resource = cn
		return n
	}

	t.Run("no-op for non-multi-pool node", func(t *testing.T) {
		mock := &multiPoolOpsMock{}
		n := setupNode(t, mock, sets.New(netip.MustParsePrefix("10.0.0.1/32")), false)

		mutated, err := n.handleMultiPoolCIDRRelease(context.Background())
		require.NoError(t, err)
		require.False(t, mutated)
		require.Empty(t, mock.prepareCalls)
	})

	t.Run("no-op when released set is empty", func(t *testing.T) {
		mock := &multiPoolOpsMock{}
		n := setupNode(t, mock, sets.New[netip.Prefix](), true)

		mutated, err := n.handleMultiPoolCIDRRelease(context.Background())
		require.NoError(t, err)
		require.False(t, mutated)
		require.Empty(t, mock.prepareCalls)
	})

	t.Run("releases reported CIDRs without delay", func(t *testing.T) {
		// The agent applies its own release delay before reporting a
		// CIDR in Spec.IPAM.Pools.Released, so the operator must not wait
		// any further: the CIDR is released on the first pass.
		cidr := netip.MustParsePrefix("10.0.0.5/32")
		mock := &multiPoolOpsMock{
			prepare: func(released []netip.Prefix) []*ReleaseAction {
				require.Equal(t, []netip.Prefix{cidr}, released)
				return []*ReleaseAction{{
					InterfaceID:    "eni-1",
					CIDRsToRelease: []netip.Prefix{cidr},
				}}
			},
		}
		n := setupNode(t, mock, sets.New(cidr), true)

		mutated, err := n.handleMultiPoolCIDRRelease(context.Background())
		require.NoError(t, err)
		require.True(t, mutated)
		require.Len(t, mock.releaseCalls, 1)
		require.Equal(t, []netip.Prefix{cidr}, mock.releaseCalls[0].CIDRsToRelease)
		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("no-op when PrepareCIDRRelease returns no actions", func(t *testing.T) {
		cidr := netip.MustParsePrefix("10.0.0.5/32")
		mock := &multiPoolOpsMock{
			prepare: func([]netip.Prefix) []*ReleaseAction { return nil },
		}
		n := setupNode(t, mock, sets.New(cidr), true)

		mutated, err := n.handleMultiPoolCIDRRelease(context.Background())
		require.NoError(t, err)
		require.False(t, mutated)
		// CIDR still tracked so the operator will retry on the next pass.
		require.Contains(t, n.multiPoolReleasedCIDRs, cidr)
	})

	t.Run("releases single IPs and clears them from the tracked set", func(t *testing.T) {
		cidr := netip.MustParsePrefix("10.0.0.5/32")
		mock := &multiPoolOpsMock{
			prepare: func([]netip.Prefix) []*ReleaseAction {
				return []*ReleaseAction{{
					InterfaceID:    "eni-1",
					CIDRsToRelease: []netip.Prefix{cidr},
				}}
			},
		}
		n := setupNode(t, mock, sets.New(cidr), true)

		mutated, err := n.handleMultiPoolCIDRRelease(context.Background())
		require.NoError(t, err)
		require.True(t, mutated)
		require.Len(t, mock.releaseCalls, 1)
		require.Equal(t, []netip.Prefix{cidr}, mock.releaseCalls[0].CIDRsToRelease)
		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("releases prefixes and clears them from the tracked set", func(t *testing.T) {
		cidr := netip.MustParsePrefix("10.0.0.16/28")
		mock := &multiPoolOpsMock{
			prepare: func([]netip.Prefix) []*ReleaseAction {
				return []*ReleaseAction{{
					InterfaceID:    "eni-1",
					CIDRsToRelease: []netip.Prefix{cidr},
				}}
			},
		}
		n := setupNode(t, mock, sets.New(cidr), true)

		mutated, err := n.handleMultiPoolCIDRRelease(context.Background())
		require.NoError(t, err)
		require.True(t, mutated)
		require.Len(t, mock.releaseCalls, 1)
		require.Equal(t, []netip.Prefix{cidr}, mock.releaseCalls[0].CIDRsToRelease)
		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("ReleaseCIDRs error preserves unreleased CIDRs in tracked set", func(t *testing.T) {
		prefix := netip.MustParsePrefix("10.0.0.16/28")
		ip := netip.MustParsePrefix("10.0.0.5/32")
		mock := &multiPoolOpsMock{
			prepare: func([]netip.Prefix) []*ReleaseAction {
				return []*ReleaseAction{{
					InterfaceID:    "eni-1",
					CIDRsToRelease: []netip.Prefix{prefix, ip},
				}}
			},
			releaseFn: func(*ReleaseAction) ([]netip.Prefix, error) {
				return nil, errors.New("ec2 boom")
			},
		}
		n := setupNode(t, mock, sets.New(prefix, ip), true)

		mutated, err := n.handleMultiPoolCIDRRelease(context.Background())
		require.Error(t, err)
		require.False(t, mutated)
		require.Contains(t, n.multiPoolReleasedCIDRs, prefix)
		require.Contains(t, n.multiPoolReleasedCIDRs, ip)
	})

	t.Run("partial release on error clears only the released subset", func(t *testing.T) {
		prefix := netip.MustParsePrefix("10.0.0.16/28")
		ip := netip.MustParsePrefix("10.0.0.5/32")
		mock := &multiPoolOpsMock{
			prepare: func([]netip.Prefix) []*ReleaseAction {
				return []*ReleaseAction{{
					InterfaceID:    "eni-1",
					CIDRsToRelease: []netip.Prefix{prefix, ip},
				}}
			},
			releaseFn: func(*ReleaseAction) ([]netip.Prefix, error) {
				return []netip.Prefix{prefix}, errors.New("ec2 boom")
			},
		}
		n := setupNode(t, mock, sets.New(prefix, ip), true)

		mutated, err := n.handleMultiPoolCIDRRelease(context.Background())
		require.Error(t, err)
		require.True(t, mutated)
		require.NotContains(t, n.multiPoolReleasedCIDRs, prefix)
		require.Contains(t, n.multiPoolReleasedCIDRs, ip)
	})

	t.Run("multiple actions across ENIs each clear their own entries", func(t *testing.T) {
		cidr1 := netip.MustParsePrefix("10.0.0.5/32")
		cidr2 := netip.MustParsePrefix("10.0.1.5/32")
		mock := &multiPoolOpsMock{
			prepare: func([]netip.Prefix) []*ReleaseAction {
				return []*ReleaseAction{
					{InterfaceID: "eni-1", CIDRsToRelease: []netip.Prefix{cidr1}},
					{InterfaceID: "eni-2", CIDRsToRelease: []netip.Prefix{cidr2}},
				}
			},
		}
		n := setupNode(t, mock, sets.New(cidr1, cidr2), true)

		mutated, err := n.handleMultiPoolCIDRRelease(context.Background())
		require.NoError(t, err)
		require.True(t, mutated)
		require.Len(t, mock.releaseCalls, 2)
		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("releases all reported CIDRs even when they exceed excess", func(t *testing.T) {
		// The agent already applied its release delay before reporting
		// the CIDRs and never reclaims them, so the operator releases all
		// of them regardless of the current excess accounting.
		const (
			available   = 28
			requested   = 5
			minAllocate = 20
		)
		var released []netip.Prefix
		for i := requested; i < available; i++ {
			released = append(released, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(10 + i)}), 32))
		}
		mock := &multiPoolOpsMock{
			prepare: func(released []netip.Prefix) []*ReleaseAction {
				return []*ReleaseAction{{
					InterfaceID:    "eni-1",
					CIDRsToRelease: slices.Clone(released),
				}}
			},
		}
		n := setupNode(t, mock, sets.New(released...), true)
		n.stats.IPv4.ExcessIPs = calculateExcessIPs(available, requested, minAllocate)
		require.Positive(t, len(released)-n.stats.IPv4.ExcessIPs)

		_, err := n.handleMultiPoolCIDRRelease(t.Context())
		require.NoError(t, err)

		releasedCount := 0
		for _, call := range mock.releaseCalls {
			releasedCount += len(call.CIDRsToRelease)
		}
		require.Equal(t, len(released), releasedCount)
		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("waits for resync before releasing", func(t *testing.T) {
		mock := &multiPoolOpsMock{
			prepare: func(released []netip.Prefix) []*ReleaseAction {
				return []*ReleaseAction{{InterfaceID: "eni-1", CIDRsToRelease: slices.Clone(released)}}
			},
		}
		n := setupNode(t, mock, sets.New(netip.MustParsePrefix("10.0.0.1/32")), true)
		n.resyncNeeded = time.Now()

		mutated, err := n.handleMultiPoolCIDRRelease(t.Context())
		require.NoError(t, err)
		require.False(t, mutated)
		require.Empty(t, mock.releaseCalls)
		require.Len(t, n.multiPoolReleasedCIDRs, 1)
	})

	t.Run("failed release requires resync", func(t *testing.T) {
		mock := &multiPoolOpsMock{
			prepare: func(released []netip.Prefix) []*ReleaseAction {
				return []*ReleaseAction{{InterfaceID: "eni-1", CIDRsToRelease: slices.Clone(released)}}
			},
			releaseFn: func(*ReleaseAction) ([]netip.Prefix, error) {
				return nil, errors.New("timeout")
			},
		}
		n := setupNode(t, mock, sets.New(netip.MustParsePrefix("10.0.0.1/32")), true)

		mutated, err := n.handleMultiPoolCIDRRelease(t.Context())
		require.Error(t, err)
		require.False(t, mutated)
		require.False(t, n.resyncNeeded.IsZero())
	})

	t.Run("releaseNeeded waits for pool maintenance and resync", func(t *testing.T) {
		n := setupNode(t, &multiPoolOpsMock{}, sets.New(netip.MustParsePrefix("10.0.0.1/32")), true)
		n.manager = &NodeManager{releaseExcessIPs: true}
		require.True(t, n.releaseNeeded())

		n.waitingForPoolMaintenance = true
		require.False(t, n.releaseNeeded())

		n.waitingForPoolMaintenance = false
		n.resyncNeeded = time.Now()
		require.False(t, n.releaseNeeded())

		n.updateLastResync(time.Now().Add(time.Second))
		require.True(t, n.releaseNeeded())
	})

	t.Run("multi-pool release ignores releaseExcessIPs", func(t *testing.T) {
		// Release is controlled by the agent: CIDRs it reports as released
		// are detached even when the operator's release-excess-ips flag is
		// disabled.
		cidr := netip.MustParsePrefix("10.0.0.5/32")
		mock := &multiPoolOpsMock{
			prepare: func([]netip.Prefix) []*ReleaseAction {
				return []*ReleaseAction{{
					InterfaceID:    "eni-1",
					CIDRsToRelease: []netip.Prefix{cidr},
				}}
			},
		}
		n := setupNode(t, mock, sets.New(cidr), true)
		n.manager = &NodeManager{releaseExcessIPs: false}
		require.True(t, n.releaseNeeded())

		mutated, err := n.maintainIPPool(t.Context())
		require.NoError(t, err)
		require.True(t, mutated)
		require.Len(t, mock.releaseCalls, 1)
		require.Equal(t, []netip.Prefix{cidr}, mock.releaseCalls[0].CIDRsToRelease)
		require.Empty(t, n.multiPoolReleasedCIDRs)
	})

	t.Run("non-multi-pool release still honours releaseExcessIPs", func(t *testing.T) {
		n := setupNode(t, &multiPoolOpsMock{}, nil, false)
		n.manager = &NodeManager{releaseExcessIPs: false}
		n.stats.IPv4.ExcessIPs = 4
		require.False(t, n.releaseNeeded())

		n.manager.releaseExcessIPs = true
		require.True(t, n.releaseNeeded())
	})
}

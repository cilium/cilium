// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipam

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sTypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/watch"
	k8sTesting "k8s.io/client-go/testing"

	"github.com/cilium/cilium/daemon/k8s"
	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/hive"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipam/podippool"
	"github.com/cilium/cilium/pkg/ipam/service/ipallocator"
	"github.com/cilium/cilium/pkg/ipam/types"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/client/clientset/versioned/typed/cilium.io/v2"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/k8s/resource"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/node"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
)

func Test_MultiPoolManager(t *testing.T) {
	var (
		tick    = 10 * time.Millisecond
		timeout = 2 * refreshPoolInterval
	)

	nodeTypes.SetName("test-node")

	defaultIPv4CIDR1 := netip.MustParsePrefix("10.0.22.0/24")
	defaultIPv6CIDR1 := netip.MustParsePrefix("fd00:22::/96")
	marsIPv4CIDR1 := netip.MustParsePrefix("10.0.11.0/27")
	marsIPv6CIDR1 := netip.MustParsePrefix("fd00:11::/123")

	currentNode := &ciliumv2.CiliumNode{
		ObjectMeta: metav1.ObjectMeta{Name: nodeTypes.GetName()},
		Spec: ciliumv2.NodeSpec{
			IPAM: types.IPAMSpec{
				Pools: types.IPAMPoolSpec{
					Allocated: []types.IPAMPoolAllocation{
						{
							Pool: "default",
							CIDRs: []iputil.Prefix{
								iputil.PrefixFrom(defaultIPv4CIDR1),
								iputil.PrefixFrom(defaultIPv6CIDR1),
							},
						},
						{
							Pool:        "mars",
							AllowLastIP: true,
							CIDRs: []iputil.Prefix{
								iputil.PrefixFrom(marsIPv4CIDR1),
								iputil.PrefixFrom(marsIPv6CIDR1),
							},
						},
					},
				},
			},
		},
	}

	synctest.Test(t, func(t *testing.T) {
		var (
			jg        job.Group
			localNode k8s.LocalCiliumNodeResource
			clientset *k8sClient.FakeClientset
		)
		h := hive.New(
			k8s.ResourcesCell,
			k8sClient.FakeClientCell(),
			cell.Provide(func() *node.LocalNodeStore { return node.NewTestLocalNodeStore(node.LocalNode{}) }),
			cell.Invoke(
				func(
					jg_ job.Group,
					localNode_ k8s.LocalCiliumNodeResource,
					localNodeStore_ *node.LocalNodeStore,
					clientset_ *k8sClient.FakeClientset,
				) {
					jg = jg_
					localNode = localNode_
					clientset = clientset_
				},
			),
		)

		tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
		assert.NoError(t, h.Start(tlog, t.Context()))
		t.Cleanup(func() { h.Stop(tlog, context.Background()) })

		// create local node
		_, err := clientset.CiliumV2().CiliumNodes().Create(t.Context(), currentNode, metav1.CreateOptions{})
		assert.NoError(t, err)

		preallocMap, err := ParseMultiPoolPreAllocMap(map[string]string{
			"default": "16",
			"mars":    "8",
		})
		assert.NoError(t, err)

		mgr := NewMultiPoolManager(MultiPoolManagerParams{
			Logger:               hivetest.Logger(t),
			IPv4Enabled:          true,
			IPv6Enabled:          true,
			CiliumNodeUpdateRate: time.Nanosecond,
			PreallocMap:          preallocMap,
			Node:                 localNode,
			CNClient:             clientset.CiliumV2().CiliumNodes(),
			JobGroup:             jg,
			PoolSpecAccessors:    MultiPoolAccessor,
			CIDRRelease:          CIDRReleaseConfig{Enabled: true},
		})

		// Wait for agent pre-allocation request, then validate it
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			currentNode, err := clientset.CiliumV2().CiliumNodes().Get(t.Context(), nodeTypes.GetName(), metav1.GetOptions{})
			assert.NoError(c, err)

			assert.ElementsMatch(c,
				[]types.IPAMPoolRequest{
					{Pool: "default", Needed: types.IPAMPoolDemand{IPv4Addrs: 16, IPv6Addrs: 16}},
					{Pool: "mars", Needed: types.IPAMPoolDemand{IPv4Addrs: 8, IPv6Addrs: 8}},
				},
				currentNode.Spec.IPAM.Pools.Requested,
			)
			assert.ElementsMatch(c,
				[]types.IPAMPoolAllocation{
					{
						Pool: "default",
						CIDRs: []iputil.Prefix{
							iputil.PrefixFrom(defaultIPv4CIDR1),
							iputil.PrefixFrom(defaultIPv6CIDR1),
						},
					},
					{
						Pool:        "mars",
						AllowLastIP: true,
						CIDRs: []iputil.Prefix{
							iputil.PrefixFrom(marsIPv4CIDR1),
							iputil.PrefixFrom(marsIPv6CIDR1),
						},
					},
				},
				currentNode.Spec.IPAM.Pools.Allocated,
			)
		}, timeout, tick)

		unusedIPv4CIDR1 := netip.MustParsePrefix("10.0.33.0/24")
		unusedIPv6CIDR1 := netip.MustParsePrefix("fd00:33::/96")

		// Assign further CIDRs to pools (i.e. this simulates the operator logic)
		currentNode, err = clientset.CiliumV2().CiliumNodes().Get(t.Context(), nodeTypes.GetName(), metav1.GetOptions{})
		assert.NoError(t, err)

		updNode := currentNode.DeepCopy()
		allocatedPools := []types.IPAMPoolAllocation{
			{
				Pool: "default",
				CIDRs: []iputil.Prefix{
					iputil.PrefixFrom(defaultIPv4CIDR1),
					iputil.PrefixFrom(defaultIPv6CIDR1),
				},
			},
			{
				Pool:        "mars",
				AllowLastIP: true,
				CIDRs: []iputil.Prefix{
					iputil.PrefixFrom(marsIPv4CIDR1),
					iputil.PrefixFrom(marsIPv6CIDR1),
				},
			},
			{
				Pool: "unused",
				CIDRs: []iputil.Prefix{
					iputil.PrefixFrom(unusedIPv4CIDR1),
					iputil.PrefixFrom(unusedIPv6CIDR1),
				},
			},
		}
		updNode.Spec.IPAM.Pools.Allocated = allocatedPools

		_, err = clientset.CiliumV2().CiliumNodes().Update(t.Context(), updNode, metav1.UpdateOptions{})
		assert.NoError(t, err)

		mgr.waitForAllPools()

		// test allocation in default pool
		defaultAllocation, err := mgr.AllocateIP(netip.MustParseAddr("10.0.22.1"), "default-pod-1", "default", IPv4, false)
		assert.NoError(t, err)
		assert.Equal(t, netip.MustParseAddr("10.0.22.1"), defaultAllocation.IP)

		// cannot allocate the same IP twice
		faultyAllocation, err := mgr.AllocateIP(netip.MustParseAddr("10.0.22.1"), "default-pod-1", "default", IPv4, false)
		assert.ErrorIs(t, err, ipallocator.ErrAllocated)
		assert.Nil(t, faultyAllocation)

		// Allocation from an unknown pool should create a new pending allocation
		jupiterIPv4CIDR := netip.MustParsePrefix("192.168.1.0/16")
		jupiterIPv6CIDR := netip.MustParsePrefix("fc00:33::/96")

		faultyAllocation, err = mgr.AllocateIP(netip.MustParseAddr("192.168.1.1"), "jupiter-pod-0", "jupiter", IPv4, false)
		assert.ErrorIs(t, err, &ErrPoolNotReadyYet{})
		assert.Nil(t, faultyAllocation)
		faultyAllocation, err = mgr.AllocateNext("jupiter-pod-1", "jupiter", IPv6, false)
		assert.ErrorIs(t, err, &ErrPoolNotReadyYet{})
		assert.Nil(t, faultyAllocation)

		// Try again. This should still fail, but not request an additional third IP
		// (since the owner has already attempted to allocate). This however sets
		// upstreamSync to 'true', which should populate .Spec.IPAM.Pools.Requested
		// with pending requests for the "jupiter" pool
		faultyAllocation, err = mgr.AllocateNext("jupiter-pod-1", "jupiter", IPv6, true)
		assert.ErrorIs(t, err, &ErrPoolNotReadyYet{})
		assert.Nil(t, faultyAllocation)

		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			currentNode, err = clientset.CiliumV2().CiliumNodes().Get(t.Context(), nodeTypes.GetName(), metav1.GetOptions{})
			assert.NoError(c, err)

			// Check that the agent has not (yet) removed the unused pool.
			assert.Equal(c, allocatedPools, currentNode.Spec.IPAM.Pools.Allocated)
			// Check if the agent now requests one IPv4 and one IPv6 IP for the jupiter pool
			assert.Equal(c, []types.IPAMPoolRequest{
				{
					Pool: "default",
					Needed: types.IPAMPoolDemand{
						IPv4Addrs: 32, // 1 allocated + 16 pre-allocate, rounded up to multiple of 16
						IPv6Addrs: 16, // 0 allocated + 16 pre-allocate
					},
				},
				{
					Pool: "jupiter",
					Needed: types.IPAMPoolDemand{
						IPv4Addrs: 1, // 1 pending, no pre-allocate
						IPv6Addrs: 1, // 1 pending, no pre-allocate
					},
				},
				{
					Pool: "mars",
					Needed: types.IPAMPoolDemand{
						IPv4Addrs: 8, // 0 allocated + 8 pre-allocate
						IPv6Addrs: 8, // 0 allocated + 8 pre-allocate
					},
				},
			}, currentNode.Spec.IPAM.Pools.Requested)
		}, timeout, tick)

		mgr.RestoreFinished(IPv4)
		mgr.RestoreFinished(IPv6)

		// Assign the jupiter pool
		currentNode, err = clientset.CiliumV2().CiliumNodes().Get(t.Context(), nodeTypes.GetName(), metav1.GetOptions{})
		assert.NoError(t, err)

		updNode = currentNode.DeepCopy()
		updNode.Spec.IPAM.Pools.Allocated = []types.IPAMPoolAllocation{
			{
				Pool: "default",
				CIDRs: []iputil.Prefix{
					iputil.PrefixFrom(defaultIPv6CIDR1),
					iputil.PrefixFrom(defaultIPv4CIDR1),
				},
			},
			{
				Pool: "jupiter",
				CIDRs: []iputil.Prefix{
					iputil.PrefixFrom(jupiterIPv4CIDR),
					iputil.PrefixFrom(jupiterIPv6CIDR),
				},
			},
			{
				Pool:        "mars",
				AllowLastIP: true,
				CIDRs: []iputil.Prefix{
					iputil.PrefixFrom(marsIPv6CIDR1),
					iputil.PrefixFrom(marsIPv4CIDR1),
				},
			},
			{
				Pool: "unused",
				CIDRs: []iputil.Prefix{
					iputil.PrefixFrom(unusedIPv4CIDR1),
					iputil.PrefixFrom(unusedIPv6CIDR1),
				},
			},
		}
		_, err = clientset.CiliumV2().CiliumNodes().Update(t.Context(), updNode, metav1.UpdateOptions{})
		assert.NoError(t, err)

		assert.True(t, mgr.waitForPool(t.Context(), IPv4, "jupiter"))
		assert.True(t, mgr.waitForPool(t.Context(), IPv6, "jupiter"))

		// Allocations should now succeed
		jupiterIP0 := netip.MustParseAddr("192.168.1.1")
		allocatedJupiterIP0, err := mgr.AllocateIP(jupiterIP0, "jupiter-pod-0", "jupiter", IPv4, false)
		require.NoError(t, err)
		require.NotNil(t, allocatedJupiterIP0)
		assert.Equal(t, jupiterIP0, allocatedJupiterIP0.IP)

		allocatedJupiterIP1, err := mgr.AllocateNext("jupiter-pod-1", "jupiter", IPv6, false)
		require.NoError(t, err)
		require.NotNil(t, allocatedJupiterIP1)
		assert.True(t, jupiterIPv6CIDR.Contains(allocatedJupiterIP1.IP))

		// Release IPs from jupiter pool. This should fully remove it from both
		// "requested" and "allocated"
		err = mgr.ReleaseIP(allocatedJupiterIP0.IP, "jupiter", IPv4, false)
		assert.NoError(t, err)
		err = mgr.ReleaseIP(allocatedJupiterIP1.IP, "jupiter", IPv6, true) // triggers sync
		assert.NoError(t, err)

		// Wait for agent to release jupiter and unused CIDRs
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			currentNode, err = clientset.CiliumV2().CiliumNodes().Get(t.Context(), nodeTypes.GetName(), metav1.GetOptions{})
			assert.NoError(c, err)
			assert.Equal(c, types.IPAMPoolSpec{
				Requested: []types.IPAMPoolRequest{
					{
						Pool: "default",
						Needed: types.IPAMPoolDemand{
							IPv4Addrs: 32, // 1 allocated + 16 pre-allocate, rounded up to multiple of 16
							IPv6Addrs: 16, // 0 allocated + 16 pre-allocate
						},
					},
					{
						Pool: "mars",
						Needed: types.IPAMPoolDemand{
							IPv4Addrs: 8, // 0 allocated + 8 pre-allocate
							IPv6Addrs: 8, // 0 allocated + 8 pre-allocate
						},
					},
				},
				Allocated: []types.IPAMPoolAllocation{
					{
						Pool: "default",
						CIDRs: []iputil.Prefix{
							iputil.PrefixFrom(defaultIPv4CIDR1),
							iputil.PrefixFrom(defaultIPv6CIDR1),
						},
					},
					{
						Pool:        "mars",
						AllowLastIP: true,
						CIDRs: []iputil.Prefix{
							iputil.PrefixFrom(marsIPv4CIDR1),
							iputil.PrefixFrom(marsIPv6CIDR1),
						},
					},
				},
			}, currentNode.Spec.IPAM.Pools)
		}, timeout, tick)

		// exhaust mars ipv4 pool (/27 contains 31 IPs with allowLastIP enabled)
		allocatedMarsIPs := []netip.Addr{}
		numMarsIPs := 31
		for i := range numMarsIPs {
			// set upstreamSync to true for last allocation, to ensure we only get one upsert event
			ar, err := mgr.AllocateNext(fmt.Sprintf("mars-pod-%d", i), "mars", IPv4, i == numMarsIPs-1)
			assert.NoError(t, err)
			require.NotNil(t, ar)
			assert.True(t, marsIPv4CIDR1.Contains(ar.IP))
			allocatedMarsIPs = append(allocatedMarsIPs, ar.IP)
		}
		_, err = mgr.AllocateNext("mars-pod-overflow", "mars", IPv4, false)
		assert.ErrorContains(t, err, "all CIDR ranges are exhausted")

		ipv4Dump, _ := mgr.dump(IPv4)
		assert.Len(t, ipv4Dump, 2) // 2 pools: default + mars
		assert.Len(t, ipv4Dump[PoolDefault()], 1)
		assert.Len(t, ipv4Dump[Pool("mars")], numMarsIPs)

		// Ensure Requested numbers are bumped
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			currentNode, err = clientset.CiliumV2().CiliumNodes().Get(t.Context(), nodeTypes.GetName(), metav1.GetOptions{})
			assert.NoError(c, err)
			assert.Equal(c, []types.IPAMPoolRequest{
				{
					Pool: "default",
					Needed: types.IPAMPoolDemand{
						IPv4Addrs: 32, // 1 allocated + 16 pre-allocate, rounded up to multiple of 16
						IPv6Addrs: 16,
					},
				},
				{
					Pool: "mars",
					Needed: types.IPAMPoolDemand{
						IPv4Addrs: 40, // 31 allocated + 8 pre-allocate, rounded up to multiple of 8
						IPv6Addrs: 8,
					},
				},
			}, currentNode.Spec.IPAM.Pools.Requested)
		}, timeout, tick)

		marsIPv4CIDR2 := netip.MustParsePrefix("10.0.12.0/27")

		// Assign additional mars IPv4 CIDR
		currentNode, err = clientset.CiliumV2().CiliumNodes().Get(t.Context(), nodeTypes.GetName(), metav1.GetOptions{})
		assert.NoError(t, err)

		updNode = currentNode.DeepCopy()
		updNode.Spec.IPAM.Pools.Allocated = []types.IPAMPoolAllocation{
			{
				Pool: "default",
				CIDRs: []iputil.Prefix{
					iputil.PrefixFrom(defaultIPv4CIDR1),
					iputil.PrefixFrom(defaultIPv6CIDR1),
				},
			},
			{
				Pool:        "mars",
				AllowLastIP: true,
				CIDRs: []iputil.Prefix{
					iputil.PrefixFrom(marsIPv4CIDR1),
					iputil.PrefixFrom(marsIPv4CIDR2),
					iputil.PrefixFrom(marsIPv6CIDR1),
				},
			},
		}
		_, err = clientset.CiliumV2().CiliumNodes().Update(t.Context(), updNode, metav1.UpdateOptions{})
		assert.NoError(t, err)

		var marsAllocation *AllocationResult

		// Should eventually be able to allocate from mars pool again
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			marsAllocation, err = mgr.AllocateNext("mars-pod-overflow", "mars", IPv4, false)
			require.NoError(c, err)
			require.NotNil(c, marsAllocation)
			assert.True(c, marsIPv4CIDR2.Contains(marsAllocation.IP))
		}, timeout, tick)

		// Deallocate all other IPs from mars pool. This should release the old CIDR
		for i, addr := range allocatedMarsIPs {
			err = mgr.ReleaseIP(addr, "mars", IPv4, i == numMarsIPs-1)
			assert.NoError(t, err)
		}

		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			currentNode, err = clientset.CiliumV2().CiliumNodes().Get(t.Context(), nodeTypes.GetName(), metav1.GetOptions{})
			assert.NoError(c, err)

			assert.Equal(c, []types.IPAMPoolRequest{
				{
					Pool: "default",
					Needed: types.IPAMPoolDemand{
						IPv4Addrs: 32, // 1 allocated + 16 pre-allocate, rounded up to multiple of 16
						IPv6Addrs: 16,
					},
				},
				{
					Pool: "mars",
					Needed: types.IPAMPoolDemand{
						IPv4Addrs: 16, // 1 allocated + 8 pre-allocate, rounded up to multiple of 8
						IPv6Addrs: 8,
					},
				},
			}, currentNode.Spec.IPAM.Pools.Requested)

			// Initial mars CIDR should have been marked as released now
			assert.Equal(c, []types.IPAMPoolAllocation{
				{
					Pool: "default",
					CIDRs: []iputil.Prefix{
						iputil.PrefixFrom(defaultIPv4CIDR1),
						iputil.PrefixFrom(defaultIPv6CIDR1),
					},
				},
				{
					Pool:        "mars",
					AllowLastIP: true,
					CIDRs: []iputil.Prefix{
						iputil.PrefixFrom(marsIPv4CIDR2),
						iputil.PrefixFrom(marsIPv6CIDR1),
					},
				},
			}, currentNode.Spec.IPAM.Pools.Allocated)
		}, timeout, tick)

		ipv4Dump, ipv4Summary := mgr.dump(IPv4)
		assert.Equal(t, map[Pool]sets.Set[netip.Addr]{
			PoolDefault(): sets.New(defaultAllocation.IP),
			Pool("mars"):  sets.New(marsAllocation.IP),
		}, ipv4Dump)
		assert.Equal(t, "2 IPAM pool(s) available", ipv4Summary)
	})
}

func Test_MultiPoolManager_ReleaseAllCIDRs(t *testing.T) {
	var (
		tick    = 10 * time.Millisecond
		timeout = 2 * refreshPoolInterval
	)

	ipv4CIDR := netip.MustParsePrefix("10.0.50.0/24")
	ipv6CIDR := netip.MustParsePrefix("fd00:50::/96")

	currentNode := &ciliumv2.CiliumNode{
		ObjectMeta: metav1.ObjectMeta{Name: nodeTypes.GetName()},
		Spec: ciliumv2.NodeSpec{
			IPAM: types.IPAMSpec{
				Pools: types.IPAMPoolSpec{
					Allocated: []types.IPAMPoolAllocation{
						{
							Pool: "default",
							CIDRs: []iputil.Prefix{
								iputil.PrefixFrom(ipv4CIDR),
								iputil.PrefixFrom(ipv6CIDR),
							},
						},
					},
				},
			},
		},
	}

	synctest.Test(t, func(t *testing.T) {
		var (
			jg        job.Group
			localNode k8s.LocalCiliumNodeResource
			clientset *k8sClient.FakeClientset
		)
		h := hive.New(
			k8s.ResourcesCell,
			k8sClient.FakeClientCell(),
			cell.Provide(func() *node.LocalNodeStore { return node.NewTestLocalNodeStore(node.LocalNode{}) }),
			cell.Invoke(
				func(
					jg_ job.Group,
					localNode_ k8s.LocalCiliumNodeResource,
					clientset_ *k8sClient.FakeClientset,
				) {
					jg = jg_
					localNode = localNode_
					clientset = clientset_
				},
			),
		)

		tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
		assert.NoError(t, h.Start(tlog, t.Context()))
		t.Cleanup(func() { h.Stop(tlog, context.Background()) })

		// create local node
		_, err := clientset.CiliumV2().CiliumNodes().Create(t.Context(), currentNode, metav1.CreateOptions{})
		assert.NoError(t, err)

		mgr := NewMultiPoolManager(MultiPoolManagerParams{
			Logger:               hivetest.Logger(t),
			IPv4Enabled:          true,
			IPv6Enabled:          true,
			CiliumNodeUpdateRate: time.Nanosecond,
			PreallocMap:          map[Pool]int{},
			Node:                 localNode,
			CNClient:             clientset.CiliumV2().CiliumNodes(),
			JobGroup:             jg,
			PoolSpecAccessors:    MultiPoolAccessor,
			CIDRRelease:          CIDRReleaseConfig{Enabled: true},
		})

		// Wait for manager to initialize and observe the pools
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			assert.Positive(c, mgr.capacity(IPv4))
			assert.Positive(c, mgr.capacity(IPv6))
		}, timeout, tick)

		// Allocate one IPv4 and one IPv6 IP before restore is finished. Once restore
		// is finished, updateLocalNode may release unused CIDRs immediately.
		ipv4Alloc, err := mgr.AllocateNext("test-pod-v4", "default", IPv4, false)
		assert.NoError(t, err)
		require.NotNil(t, ipv4Alloc)

		ipv6Alloc, err := mgr.AllocateNext("test-pod-v6", "default", IPv6, false)
		assert.NoError(t, err)
		require.NotNil(t, ipv6Alloc)

		// Verify both IPs are allocated
		ipv4Dump, _ := mgr.dump(IPv4)
		ipv6Dump, _ := mgr.dump(IPv6)
		assert.Len(t, ipv4Dump[PoolDefault()], 1)
		assert.Len(t, ipv6Dump[PoolDefault()], 1)

		// Mark restore as finished so that releaseExcessCIDRs can actually release CIDRs
		mgr.RestoreFinished(IPv4)
		mgr.RestoreFinished(IPv6)

		// Now release ALL IPs from the default pool (both IPv4 and IPv6)
		err = mgr.ReleaseIP(ipv4Alloc.IP, "default", IPv4, true)
		assert.NoError(t, err)

		err = mgr.ReleaseIP(ipv6Alloc.IP, "default", IPv6, true)
		assert.NoError(t, err)

		// Wait to ensure all IPs are released in internal state
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			ipv4Dump, _ := mgr.dump(IPv4)
			ipv6Dump, _ := mgr.dump(IPv6)
			// All pools should be empty now
			for pool, ips := range ipv4Dump {
				assert.Empty(c, ips, "IPv4 pool %s should be empty", pool)
			}
			for pool, ips := range ipv6Dump {
				assert.Empty(c, ips, "IPv6 pool %s should be empty", pool)
			}
		}, timeout, tick)

		// The Allocated field should be properly synchronized
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			currentNode, err = clientset.CiliumV2().CiliumNodes().Get(t.Context(), nodeTypes.GetName(), metav1.GetOptions{})
			assert.NoError(c, err)
			assert.Empty(c, currentNode.Spec.IPAM.Pools.Allocated)
		}, timeout, tick)
	})
}

// Test_MultiPoolManager_ReleaseUnusedCIDR verifies that we release all unused CIDRs.
// Specifically /32's and /128's
func Test_MultiPoolManager_ReleaseUnusedCIDR(t *testing.T) {
	logger := hivetest.Logger(t)

	fakeConfig := testConfiguration
	// disable debounce interval to trigger CiliumNode update at each test step
	fakeConfig.IPAMCiliumNodeUpdateRate = 1 * time.Nanosecond
	// disable pre-allocation
	fakeConfig.IPAMMultiPoolPreAllocation = map[string]string{}
	events := make(chan string, 2)
	cnEvents := make(chan resource.Event[*ciliumv2.CiliumNode])
	fakeK8sAPI := &fakeK8sCiliumNodeAPIResource{
		c:    cnEvents,
		node: &ciliumv2.CiliumNode{},
		onUpsertEvent: func(err error) {
			events <- "upsert"
		},
		onDeleteEvent: func(err error) {},
	}

	// Initial node owns two /32 IPv4 and two /128 IPv6 CIDRs
	cidr1 := netip.MustParsePrefix("10.0.10.0/32")
	cidr2 := netip.MustParsePrefix("10.0.11.0/32")
	cidrv61 := netip.MustParsePrefix("fd00:10::/128")
	cidrv62 := netip.MustParsePrefix("fd00:11::/128")
	initialNode := &ciliumv2.CiliumNode{
		ObjectMeta: metav1.ObjectMeta{Name: nodeTypes.GetName()},
		Spec: ciliumv2.NodeSpec{
			IPAM: types.IPAMSpec{
				Pools: types.IPAMPoolSpec{
					Allocated: []types.IPAMPoolAllocation{{
						Pool: "default",
						CIDRs: []iputil.Prefix{
							iputil.PrefixFrom(cidr1),
							iputil.PrefixFrom(cidr2),
							iputil.PrefixFrom(cidrv61),
							iputil.PrefixFrom(cidrv62),
						},
					}},
				},
			},
		},
	}

	// Feed initial node to the fake API so that NewMultiPoolManager returns immediately
	go fakeK8sAPI.updateNode(initialNode)

	var jg job.Group
	h := hive.New(
		cell.Invoke(func(jg_ job.Group) { jg = jg_ }),
	)

	tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
	assert.NoError(t, h.Start(tlog, t.Context()))
	t.Cleanup(func() { h.Stop(tlog, context.Background()) })

	preallocMap, err := ParseMultiPoolPreAllocMap(fakeConfig.IPAMMultiPoolPreAllocation)
	assert.NoError(t, err)

	m := NewMultiPoolMetrics()
	mgr := NewMultiPoolManager(MultiPoolManagerParams{
		Logger:               logger,
		IPv4Enabled:          fakeConfig.EnableIPv4,
		IPv6Enabled:          fakeConfig.EnableIPv6,
		CiliumNodeUpdateRate: fakeConfig.IPAMCiliumNodeUpdateRate,
		PreallocMap:          preallocMap,
		Node:                 fakeK8sAPI,
		CNClient:             fakeK8sAPI,
		JobGroup:             jg,
		PoolSpecAccessors:    MultiPoolAccessor,
		Metrics:              m,
		CIDRRelease:          CIDRReleaseConfig{Enabled: true},
	})

	<-events // first upsert (initial node)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.True(c, mgr.isNodeSynced())
	}, time.Second, time.Millisecond)

	// Allocate one IPv4 and one IPv6 IP
	ipInCIDR1 := netip.MustParseAddr("10.0.10.0")
	_, err = mgr.AllocateIP(ipInCIDR1, "pod-a", "default", IPv4, false)
	assert.NoError(t, err)

	ipInCIDRv61 := netip.MustParseAddr("fd00:10::")
	_, err = mgr.AllocateIP(ipInCIDRv61, "pod-a", "default", IPv6, false)
	assert.NoError(t, err)

	// Mark restore finished so that releaseExcessCIDRsMultiPool() can run
	mgr.RestoreFinished(IPv4)
	mgr.RestoreFinished(IPv6)

	// Manually invoke updateLocalNode
	assert.NoError(t, mgr.updateLocalNode(context.TODO()))

	<-events // upsert generated by the update

	updated := fakeK8sAPI.currentNode()
	alloc := updated.Spec.IPAM.Pools.Allocated
	assert.Len(t, alloc, 1, "expected only one pool allocation entry")
	assert.Equal(t, "default", alloc[0].Pool)
	assert.ElementsMatch(t,

		[]iputil.Prefix{
			iputil.PrefixFrom(cidr1),
			iputil.PrefixFrom(cidrv61),
		},
		alloc[0].CIDRs,
		"unused CIDRs should have been released",
	)

	// Releasing the last IPs drops the pool and its metrics.
	assert.NoError(t, mgr.ReleaseIP(ipInCIDR1, "default", IPv4, false))
	assert.NoError(t, mgr.ReleaseIP(ipInCIDRv61, "default", IPv6, false))
	assert.NoError(t, mgr.updateLocalNode(context.TODO()))
	<-events
	assert.Equal(t, 0, testutil.CollectAndCount(m.NeededIPs))
}

// fakeCiliumNodeClient stores the CiliumNode last written by the manager,
// unless err is set.
type fakeCiliumNodeClient struct {
	cilium_v2.CiliumNodeInterface
	node *ciliumv2.CiliumNode
	err  error
}

// Test_MultiPoolManager_CIDRReleaseConfig verifies that unused CIDRs are kept
// when release is disabled, and only released after the delay otherwise.
// Subtests run in a synctest bubble so that time only advances when the test
// sleeps, which makes the release delay boundaries deterministic.
func Test_MultiPoolManager_CIDRReleaseConfig(t *testing.T) {
	cidr1 := netip.MustParsePrefix("10.0.10.0/32")
	cidr2 := netip.MustParsePrefix("10.0.11.0/32")
	bothCIDRs := []iputil.Prefix{iputil.PrefixFrom(cidr1), iputil.PrefixFrom(cidr2)}

	setup := func(t *testing.T, release CIDRReleaseConfig) (*MultiPoolManager, *fakeK8sCiliumNodeAPIResource) {
		events := make(chan string, 1)
		fakeK8sAPI := &fakeK8sCiliumNodeAPIResource{
			c:    make(chan resource.Event[*ciliumv2.CiliumNode]),
			node: &ciliumv2.CiliumNode{},
			onUpsertEvent: func(err error) {
				// Only the first upsert is waited on. Don't block on later
				// ones, triggered by the periodic refresh as time advances.
				select {
				case events <- "upsert":
				default:
				}
			},
			onDeleteEvent: func(err error) {},
		}

		go fakeK8sAPI.updateNode(&ciliumv2.CiliumNode{
			ObjectMeta: metav1.ObjectMeta{Name: nodeTypes.GetName()},
			Spec: ciliumv2.NodeSpec{
				IPAM: types.IPAMSpec{
					Pools: types.IPAMPoolSpec{
						Allocated: []types.IPAMPoolAllocation{{
							Pool:  "default",
							CIDRs: bothCIDRs,
						}},
					},
				},
			},
		})

		var jg job.Group
		h := hive.New(
			cell.Invoke(func(jg_ job.Group) { jg = jg_ }),
		)
		tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
		require.NoError(t, h.Start(tlog, t.Context()))
		t.Cleanup(func() { h.Stop(tlog, context.Background()) })

		mgr := NewMultiPoolManager(MultiPoolManagerParams{
			Logger:               hivetest.Logger(t),
			IPv4Enabled:          true,
			CiliumNodeUpdateRate: time.Nanosecond,
			PreallocMap:          watermarkPerPool{},
			Node:                 fakeK8sAPI,
			CNClient:             fakeK8sAPI,
			JobGroup:             jg,
			PoolSpecAccessors:    MultiPoolAccessor,
			CIDRRelease:          release,
		})

		<-events // first upsert (initial node)
		synctest.Wait()
		require.True(t, mgr.isNodeSynced())

		_, err := mgr.AllocateIP(netip.MustParseAddr("10.0.10.0"), "pod-a", "default", IPv4, false)
		require.NoError(t, err)
		mgr.RestoreFinished(IPv4)
		mgr.RestoreFinished(IPv6)

		return mgr, fakeK8sAPI
	}

	// allocatedCIDRsAfterUpdate settles the background jobs, runs an update at
	// the current (fake) time and returns the CIDRs written to the CiliumNode.
	allocatedCIDRsAfterUpdate := func(t *testing.T, mgr *MultiPoolManager, fakeK8sAPI *fakeK8sCiliumNodeAPIResource) []iputil.Prefix {
		synctest.Wait()
		require.NoError(t, mgr.updateLocalNode(t.Context()))
		alloc := fakeK8sAPI.currentNode().Spec.IPAM.Pools.Allocated
		require.Len(t, alloc, 1)
		return alloc[0].CIDRs
	}

	t.Run("disabled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			mgr, fakeK8sAPI := setup(t, CIDRReleaseConfig{Enabled: false})

			require.ElementsMatch(t, bothCIDRs, allocatedCIDRsAfterUpdate(t, mgr, fakeK8sAPI),
				"unused CIDRs must be kept when release is disabled")

			// Run through several refresh intervals: still nothing released.
			time.Sleep(10 * refreshPoolInterval)
			require.ElementsMatch(t, bothCIDRs, allocatedCIDRsAfterUpdate(t, mgr, fakeK8sAPI),
				"unused CIDRs must never be released when release is disabled")
		})
	})

	t.Run("delayed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			delay := 3 * time.Minute
			mgr, fakeK8sAPI := setup(t, CIDRReleaseConfig{Enabled: true, Delay: delay})

			// Restore has just finished and time has not moved since, so
			// cidr2 becomes a release candidate now.
			require.ElementsMatch(t, bothCIDRs, allocatedCIDRsAfterUpdate(t, mgr, fakeK8sAPI),
				"unused CIDR must be kept until the delay has elapsed")

			// Periodic refreshes during the delay must not release it either.
			time.Sleep(delay - time.Nanosecond)
			require.ElementsMatch(t, bothCIDRs, allocatedCIDRsAfterUpdate(t, mgr, fakeK8sAPI),
				"unused CIDR must be kept until the delay has elapsed")

			time.Sleep(time.Nanosecond)
			require.ElementsMatch(t, []iputil.Prefix{iputil.PrefixFrom(cidr1)}, allocatedCIDRsAfterUpdate(t, mgr, fakeK8sAPI),
				"unused CIDR should be released once the delay has elapsed")
		})
	})
}

func (f *fakeCiliumNodeClient) Update(_ context.Context, node *ciliumv2.CiliumNode, _ metav1.UpdateOptions) (*ciliumv2.CiliumNode, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.node = node.DeepCopy()
	return node, nil
}

// podCIDRsAccessor mimics cloud IPAM modes, where the CIDRs assigned to the
// node are not read from the Allocated field written by the agent.
var podCIDRsAccessor = PoolSpecAccessors{
	FromResource: func(cn *ciliumv2.CiliumNode) types.IPAMPoolSpec {
		spec := cn.Spec.IPAM.Pools
		spec.Allocated = nil
		if len(cn.Spec.IPAM.PodCIDRs) > 0 {
			spec.Allocated = []types.IPAMPoolAllocation{{Pool: "default", CIDRs: cn.Spec.IPAM.PodCIDRs}}
		}
		return spec
	},
	ToResource: MultiPoolAccessor.ToResource,
}

func newReleasedCIDRsTestManager(t *testing.T) (*MultiPoolManager, *fakeCiliumNodeClient) {
	cnClient := &fakeCiliumNodeClient{}
	return &MultiPoolManager{
		logger:                 hivetest.Logger(t),
		ipv4Enabled:            true,
		preallocatedIPsPerPool: watermarkPerPool{},
		minAllocatePerPool:     watermarkPerPool{},
		pendingIPsPerPool:      newPendingAllocationsPerPool(hivetest.Logger(t)),
		pools:                  map[Pool]*poolPair{},
		poolsUpdated:           make(chan struct{}, 1),
		staticIPUpdated:        make(chan struct{}, 1),
		finishedRestore:        map[Family]bool{IPv4: true},
		nodeSynced:             true,
		k8sUpdater:             job.NewTrigger(),
		cnClient:               cnClient,
		localNodeUpdateFn:      func() {},
		poolsAccessor:          podCIDRsAccessor,
		skipMasqueradeForPool:  func(Pool) (bool, error) { return false, nil },
		metrics:                NewMultiPoolMetrics(),
		cidrRelease:            CIDRReleaseConfig{Enabled: true},
	}, cnClient
}

func TestMultiPoolManagerAdvertisesReleasedCIDRs(t *testing.T) {
	cidr1 := iputil.PrefixFrom(netip.MustParsePrefix("10.0.10.0/32"))
	cidr2 := iputil.PrefixFrom(netip.MustParsePrefix("10.0.11.0/32"))
	mgr, cnClient := newReleasedCIDRsTestManager(t)

	mgr.ciliumNodeUpdated(&ciliumv2.CiliumNode{
		Spec: ciliumv2.NodeSpec{IPAM: types.IPAMSpec{PodCIDRs: []iputil.Prefix{cidr1, cidr2}}},
	})
	_, err := mgr.AllocateIP(cidr1.Addr(), "pod-a", "default", IPv4, false)
	require.NoError(t, err)

	require.NoError(t, mgr.updateLocalNode(t.Context()))
	require.Equal(t, types.IPAMPoolSpec{
		Requested: []types.IPAMPoolRequest{{Pool: "default", Needed: types.IPAMPoolDemand{IPv4Addrs: 1}}},
		Allocated: []types.IPAMPoolAllocation{{Pool: "default", CIDRs: []iputil.Prefix{cidr1}}},
		Released:  []types.IPAMPoolRelease{{Pool: "default", CIDRs: []iputil.Prefix{cidr2}}},
	}, cnClient.node.Spec.IPAM.Pools)

	// The echo of our own update still assigns cidr2, so it stays released.
	mgr.ciliumNodeUpdated(cnClient.node)
	require.Zero(t, mgr.capacity(IPv4))
	require.NoError(t, mgr.updateLocalNode(t.Context()))
	require.Equal(t, []types.IPAMPoolRelease{{Pool: "default", CIDRs: []iputil.Prefix{cidr2}}}, cnClient.node.Spec.IPAM.Pools.Released)

	// cidr2 is no longer advertised once it is unassigned from the node.
	detached := cnClient.node.DeepCopy()
	detached.Spec.IPAM.PodCIDRs = []iputil.Prefix{cidr1}
	mgr.ciliumNodeUpdated(detached)
	require.NoError(t, mgr.updateLocalNode(t.Context()))
	require.Empty(t, cnClient.node.Spec.IPAM.Pools.Released)
	require.Equal(t, []types.IPAMPoolAllocation{{Pool: "default", CIDRs: []iputil.Prefix{cidr1}}}, cnClient.node.Spec.IPAM.Pools.Allocated)
}

func TestMultiPoolManagerAdvertisesReleasedCIDRsInMultiPoolMode(t *testing.T) {
	cidr1 := iputil.PrefixFrom(netip.MustParsePrefix("10.0.10.0/32"))
	cidr2 := iputil.PrefixFrom(netip.MustParsePrefix("10.0.11.0/32"))
	mgr, cnClient := newReleasedCIDRsTestManager(t)
	mgr.poolsAccessor = MultiPoolAccessor

	mgr.ciliumNodeUpdated(&ciliumv2.CiliumNode{
		Spec: ciliumv2.NodeSpec{IPAM: types.IPAMSpec{Pools: types.IPAMPoolSpec{
			Allocated: []types.IPAMPoolAllocation{{Pool: "default", CIDRs: []iputil.Prefix{cidr1, cidr2}}},
		}}},
	})
	_, err := mgr.AllocateIP(cidr1.Addr(), "pod-a", "default", IPv4, false)
	require.NoError(t, err)

	// cidr2 stays released if the update releasing it fails.
	cnClient.err = k8sErrors.NewConflict(ciliumv2.Resource("ciliumnodes"), "node", errors.New("conflict"))
	require.NoError(t, mgr.updateLocalNode(t.Context()))
	cnClient.err = nil
	require.NoError(t, mgr.updateLocalNode(t.Context()))
	require.Equal(t, types.IPAMPoolSpec{
		Requested: []types.IPAMPoolRequest{{Pool: "default", Needed: types.IPAMPoolDemand{IPv4Addrs: 1}}},
		Allocated: []types.IPAMPoolAllocation{{Pool: "default", CIDRs: []iputil.Prefix{cidr1}}},
		Released:  []types.IPAMPoolRelease{{Pool: "default", CIDRs: []iputil.Prefix{cidr2}}},
	}, cnClient.node.Spec.IPAM.Pools)
	released := cnClient.node.DeepCopy()

	// The echo of the update unassigns cidr2, so it is no longer reported.
	mgr.ciliumNodeUpdated(released)
	require.NoError(t, mgr.updateLocalNode(t.Context()))
	require.Equal(t, []types.IPAMPoolAllocation{{Pool: "default", CIDRs: []iputil.Prefix{cidr1}}}, cnClient.node.Spec.IPAM.Pools.Allocated)
	require.Empty(t, cnClient.node.Spec.IPAM.Pools.Released)

	// After a restart, the reported cidr2 is not restored as it is no
	// longer assigned to the node.
	mgr, cnClient = newReleasedCIDRsTestManager(t)
	mgr.poolsAccessor = MultiPoolAccessor
	mgr.finishedRestore[IPv4] = false
	mgr.ciliumNodeUpdated(released)
	_, err = mgr.AllocateIP(cidr2.Addr(), "pod-b", "default", IPv4, false)
	require.Error(t, err)
	require.NoError(t, mgr.updateLocalNode(t.Context()))
	require.Empty(t, cnClient.node.Spec.IPAM.Pools.Released)
}

func TestMultiPoolManagerRestoresReleasedCIDRs(t *testing.T) {
	cidr1 := iputil.PrefixFrom(netip.MustParsePrefix("10.0.10.0/32"))
	cidr2 := iputil.PrefixFrom(netip.MustParsePrefix("10.0.11.0/32"))
	cidr3 := iputil.PrefixFrom(netip.MustParsePrefix("10.0.12.0/32"))
	mgr, cnClient := newReleasedCIDRsTestManager(t)
	mgr.finishedRestore[IPv4] = false

	// cidr3 was unassigned while the agent was down.
	mgr.ciliumNodeUpdated(&ciliumv2.CiliumNode{
		Spec: ciliumv2.NodeSpec{IPAM: types.IPAMSpec{
			PodCIDRs: []iputil.Prefix{cidr1, cidr2},
			Pools: types.IPAMPoolSpec{
				Allocated: []types.IPAMPoolAllocation{{Pool: "default", CIDRs: []iputil.Prefix{cidr1}}},
				Released:  []types.IPAMPoolRelease{{Pool: "default", CIDRs: []iputil.Prefix{cidr2, cidr3}}},
			},
		}},
	})
	_, err := mgr.AllocateIP(cidr1.Addr(), "pod-a", "default", IPv4, false)
	require.NoError(t, err)
	_, err = mgr.AllocateIP(cidr2.Addr(), "pod-b", "default", IPv4, false)
	require.Error(t, err, "restored released CIDR must not be reused")
	require.Zero(t, mgr.capacity(IPv4), "restored released CIDR must not be reused")

	require.NoError(t, mgr.updateLocalNode(t.Context()))
	require.Equal(t, []types.IPAMPoolAllocation{{Pool: "default", CIDRs: []iputil.Prefix{cidr1}}}, cnClient.node.Spec.IPAM.Pools.Allocated)
	require.Equal(t, []types.IPAMPoolRelease{{Pool: "default", CIDRs: []iputil.Prefix{cidr2}}}, cnClient.node.Spec.IPAM.Pools.Released)
}

func TestMultiPoolManagerRestoresReleasedCIDRsOnlyOnce(t *testing.T) {
	cidr1 := iputil.PrefixFrom(netip.MustParsePrefix("10.0.10.0/32"))
	mgr, _ := newReleasedCIDRsTestManager(t)

	node := &ciliumv2.CiliumNode{
		Spec: ciliumv2.NodeSpec{IPAM: types.IPAMSpec{PodCIDRs: []iputil.Prefix{cidr1}}},
	}
	mgr.ciliumNodeUpdated(node)

	// Later updates do not restore released CIDRs: the in-memory state is
	// authoritative.
	stale := node.DeepCopy()
	stale.Spec.IPAM.Pools.Released = []types.IPAMPoolRelease{{Pool: "default", CIDRs: []iputil.Prefix{cidr1}}}
	mgr.ciliumNodeUpdated(stale)
	result, err := mgr.AllocateNext("pod-a", "default", IPv4, false)
	require.NoError(t, err)
	require.Equal(t, cidr1.Addr(), result.IP)
}

// Test_MultiPoolManager_ReleaseUnusedCIDR_PreAllocBuffer verifies that when preAlloc > 0
// we keep enough /32 CIDRs to satisfy in-use IPs plus the buffer, and release the rest.
// Scenario:
//   - 10 /32 CIDRs allocated in pool "default"
//   - 5 of them are in use
//   - preAlloc = 1  => neededIPs = 5 (in-use) + 1 (buffer) = 6
func Test_MultiPoolManager_ReleaseUnusedCIDR_PreAlloc(t *testing.T) {
	logger := hivetest.Logger(t)

	// preAlloc buffer of 1 for pool "default"
	fakeConfig := testConfiguration
	// disable debounce interval to trigger CiliumNode update at each test step
	fakeConfig.IPAMMultiPoolPreAllocation = map[string]string{
		"default": "1",
	}
	// disable debounce interval to trigger CiliumNode update at each test step
	fakeConfig.IPAMCiliumNodeUpdateRate = 1 * time.Nanosecond

	events := make(chan string, 2)
	cnEvents := make(chan resource.Event[*ciliumv2.CiliumNode])
	fakeK8sAPI := &fakeK8sCiliumNodeAPIResource{
		c:    cnEvents,
		node: &ciliumv2.CiliumNode{},
		onUpsertEvent: func(err error) {
			events <- "upsert"
		},
		onDeleteEvent: func(err error) {},
	}

	// Create 10 distinct IPv4 /32 and IPv6 /128 CIDRs
	v4Cidrs := make([]netip.Prefix, 10)
	v6Cidrs := make([]netip.Prefix, 10)
	cidrPodCIDRs := make([]iputil.Prefix, 0, 20)
	for i := range 10 {
		c4 := netip.MustParsePrefix(fmt.Sprintf("10.0.100.%d/32", i))
		v4Cidrs[i] = c4
		cidrPodCIDRs = append(cidrPodCIDRs, iputil.PrefixFrom(c4))

		c6 := netip.MustParsePrefix(fmt.Sprintf("fd00:100::%d/128", i))
		v6Cidrs[i] = c6
		cidrPodCIDRs = append(cidrPodCIDRs, iputil.PrefixFrom(c6))
	}

	initialNode := &ciliumv2.CiliumNode{
		ObjectMeta: metav1.ObjectMeta{Name: nodeTypes.GetName()},
		Spec: ciliumv2.NodeSpec{
			IPAM: types.IPAMSpec{
				Pools: types.IPAMPoolSpec{
					Allocated: []types.IPAMPoolAllocation{{
						Pool:  "default",
						CIDRs: cidrPodCIDRs,
					}},
				},
			},
		},
	}

	// Feed initial node so that NewMultiPoolManager returns immediately
	go fakeK8sAPI.updateNode(initialNode)

	var jg job.Group
	h := hive.New(
		cell.Invoke(func(jg_ job.Group) { jg = jg_ }),
	)

	tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
	assert.NoError(t, h.Start(tlog, t.Context()))
	t.Cleanup(func() { h.Stop(tlog, context.Background()) })

	preallocMap, err := ParseMultiPoolPreAllocMap(fakeConfig.IPAMMultiPoolPreAllocation)
	assert.NoError(t, err)

	mgr := NewMultiPoolManager(MultiPoolManagerParams{
		Logger:               logger,
		IPv4Enabled:          fakeConfig.EnableIPv4,
		IPv6Enabled:          fakeConfig.EnableIPv6,
		CiliumNodeUpdateRate: fakeConfig.IPAMCiliumNodeUpdateRate,
		PreallocMap:          preallocMap,
		Node:                 fakeK8sAPI,
		CNClient:             fakeK8sAPI,
		JobGroup:             jg,
		PoolSpecAccessors:    MultiPoolAccessor,
		CIDRRelease:          CIDRReleaseConfig{Enabled: true},
	})

	<-events // first upsert (initial node)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.True(c, mgr.isNodeSynced())
	}, time.Second, time.Millisecond)

	// Allocate 5 IPv4 and 5 IPv6 IPs
	for i := range 5 {
		ip4 := netip.MustParseAddr(fmt.Sprintf("10.0.100.%d", i))
		_, err := mgr.AllocateIP(ip4, fmt.Sprintf("pod4-%d", i), "default", IPv4, false)
		assert.NoError(t, err)

		ip6 := netip.MustParseAddr(fmt.Sprintf("fd00:100::%d", i))
		_, err = mgr.AllocateIP(ip6, fmt.Sprintf("pod6-%d", i), "default", IPv6, false)
		assert.NoError(t, err)
	}

	// Mark restore finished so release code can run
	mgr.RestoreFinished(IPv4)
	mgr.RestoreFinished(IPv6)
	assert.NoError(t, mgr.updateLocalNode(context.TODO()))

	<-events // upsert generated by the update

	updated := fakeK8sAPI.currentNode()
	alloc := updated.Spec.IPAM.Pools.Allocated
	assert.Len(t, alloc, 1, "expected only one pool allocation entry")
	assert.Equal(t, "default", alloc[0].Pool)
	assert.Len(t, alloc[0].CIDRs, 12, "should retain 12 CIDRs (6 per family)")

	// Verify that all in-use CIDRs are still present
	remaining := map[string]struct{}{}
	for _, c := range alloc[0].CIDRs {
		remaining[c.String()] = struct{}{}
	}
	for i := range 5 {
		assert.Contains(t, remaining, v4Cidrs[i].String(), "in-use CIDR %s should not be released", v4Cidrs[i].String())
		assert.Contains(t, remaining, v6Cidrs[i].String(), "in-use CIDR %s should not be released", v6Cidrs[i].String())
	}
}

func Test_LocalNodeCIDRsSyncer(t *testing.T) {
	var (
		tick    = 10 * time.Millisecond
		timeout = 5 * time.Second
	)

	defaultIPv4CIDR1 := netip.MustParsePrefix("10.0.22.0/24")
	defaultIPv6CIDR1 := netip.MustParsePrefix("fd00:22::/96")
	marsIPv4CIDR1 := netip.MustParsePrefix("10.0.11.0/27")
	marsIPv6CIDR1 := netip.MustParsePrefix("fd00:11::/123")
	jupiterIPv4CIDR := netip.MustParsePrefix("192.168.1.0/16")
	jupiterIPv6CIDR := netip.MustParsePrefix("fc00:33::/96")

	currentNode := &ciliumv2.CiliumNode{
		ObjectMeta: metav1.ObjectMeta{Name: nodeTypes.GetName()},
		Spec: ciliumv2.NodeSpec{
			IPAM: types.IPAMSpec{
				Pools: types.IPAMPoolSpec{
					Allocated: []types.IPAMPoolAllocation{
						{
							Pool: "default",
							CIDRs: []iputil.Prefix{
								iputil.PrefixFrom(defaultIPv4CIDR1),
								iputil.PrefixFrom(defaultIPv6CIDR1),
							},
						},
						{
							Pool: "mars",
							CIDRs: []iputil.Prefix{
								iputil.PrefixFrom(marsIPv4CIDR1),
								iputil.PrefixFrom(marsIPv6CIDR1),
							},
						},
					},
				},
			},
		},
	}

	var (
		jg             job.Group
		localNode      k8s.LocalCiliumNodeResource
		localNodeStore *node.LocalNodeStore
		clientset      *k8sClient.FakeClientset
	)
	h := hive.New(
		k8s.ResourcesCell,
		k8sClient.FakeClientCell(),
		cell.Provide(func() *node.LocalNodeStore { return node.NewTestLocalNodeStore(node.LocalNode{}) }),
		cell.Invoke(
			func(
				jg_ job.Group,
				localNode_ k8s.LocalCiliumNodeResource,
				localNodeStore_ *node.LocalNodeStore,
				clientset_ *k8sClient.FakeClientset,
			) {
				jg = jg_
				localNode = localNode_
				localNodeStore = localNodeStore_
				clientset = clientset_
			},
		),
	)

	tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
	assert.NoError(t, h.Start(tlog, t.Context()))
	t.Cleanup(func() { h.Stop(tlog, context.Background()) })

	// start syncing local node allocation CIDRs
	startLocalNodeAllocCIDRsSync(true, true, jg, localNode, localNodeStore)

	// create local node
	currentNode, err := clientset.CiliumV2().CiliumNodes().Create(t.Context(), currentNode, metav1.CreateOptions{})
	assert.NoError(t, err)

	// Check that the local node store has been updated
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		localNode, err := localNodeStore.Get(t.Context())
		assert.NoError(c, err)
		assert.Equalf(c,
			nodeTypes.PrefixFrom(defaultIPv4CIDR1), localNode.IPv4AllocCIDR,
			"IPv4 primary allocation CIDR do not match",
		)
		assert.ElementsMatch(c,
			localNode.IPv4SecondaryAllocCIDRs, []nodeTypes.Prefix{nodeTypes.PrefixFrom(marsIPv4CIDR1)},
			"IPv4 secondary allocation CIDRs do not match",
		)
		assert.Equalf(c,
			nodeTypes.PrefixFrom(defaultIPv6CIDR1), localNode.IPv6AllocCIDR,
			"IPv6 primary allocation CIDR do not match",
		)
		assert.ElementsMatch(c,
			localNode.IPv6SecondaryAllocCIDRs, []nodeTypes.Prefix{nodeTypes.PrefixFrom(marsIPv6CIDR1)},
			"IPv6 secondary allocation CIDRs do not match",
		)
	}, timeout, tick)

	// assign additional CIDRs from another pool
	currentNode.Spec.IPAM.Pools.Allocated = append(currentNode.Spec.IPAM.Pools.Allocated,
		types.IPAMPoolAllocation{
			Pool: "jupiter",
			CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(jupiterIPv4CIDR),
				iputil.PrefixFrom(jupiterIPv6CIDR),
			},
		},
	)

	// update local node
	currentNode, err = clientset.CiliumV2().CiliumNodes().Update(t.Context(), currentNode, metav1.UpdateOptions{})
	assert.NoError(t, err)

	// Check that the local node store has been updated
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		localNode, err := localNodeStore.Get(t.Context())
		assert.NoError(c, err)
		assert.Equalf(c,
			nodeTypes.PrefixFrom(defaultIPv4CIDR1), localNode.IPv4AllocCIDR,
			"IPv4 primary allocation CIDR do not match",
		)
		assert.ElementsMatch(c,
			localNode.IPv4SecondaryAllocCIDRs, []nodeTypes.Prefix{nodeTypes.PrefixFrom(marsIPv4CIDR1), nodeTypes.PrefixFrom(jupiterIPv4CIDR)},
			"IPv4 secondary allocation CIDRs do not match",
		)
		assert.Equalf(c,
			nodeTypes.PrefixFrom(defaultIPv6CIDR1), localNode.IPv6AllocCIDR,
			"IPv6 primary allocation CIDR do not match",
		)
		assert.ElementsMatch(c,
			localNode.IPv6SecondaryAllocCIDRs, []nodeTypes.Prefix{nodeTypes.PrefixFrom(marsIPv6CIDR1), nodeTypes.PrefixFrom(jupiterIPv6CIDR)},
			"IPv6 secondary allocation CIDRs do not match",
		)
	}, timeout, tick)

	// remove all additional CIDRs from mars and jupiter pool
	currentNode.Spec.IPAM.Pools.Allocated = []types.IPAMPoolAllocation{
		{
			Pool: "default",
			CIDRs: []iputil.Prefix{
				iputil.PrefixFrom(defaultIPv4CIDR1),
				iputil.PrefixFrom(defaultIPv6CIDR1),
			},
		},
	}

	// update local node
	_, err = clientset.CiliumV2().CiliumNodes().Update(t.Context(), currentNode, metav1.UpdateOptions{})
	assert.NoError(t, err)

	// Check that the local node store has been updated
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		localNode, err := localNodeStore.Get(t.Context())
		assert.NoError(c, err)
		assert.Equalf(c,
			nodeTypes.PrefixFrom(defaultIPv4CIDR1), localNode.IPv4AllocCIDR,
			"IPv4 primary allocation CIDR do not match",
		)
		assert.Empty(c,
			localNode.IPv4SecondaryAllocCIDRs,
			"IPv4 secondary allocation CIDRs do not match",
		)
		assert.Equalf(c,
			nodeTypes.PrefixFrom(defaultIPv6CIDR1), localNode.IPv6AllocCIDR,
			"IPv6 primary allocation CIDR do not match",
		)
		assert.Empty(c,
			localNode.IPv6SecondaryAllocCIDRs,
			"IPv6 secondary allocation CIDRs do not match",
		)
	}, timeout, tick)

	assert.NoError(t, h.Stop(tlog, t.Context()))
}

func Test_MultiPoolManager_UpdateNodeRetries(t *testing.T) {
	fixture := func(t *testing.T, node *ciliumv2.CiliumNode, setReactor func(cs *k8sClient.FakeClientset)) *k8sClient.FakeClientset {
		nodeTypes.SetName(node.Name)

		var (
			jg        job.Group
			localNode k8s.LocalCiliumNodeResource
			clientset *k8sClient.FakeClientset
		)
		h := hive.New(
			k8sClient.FakeClientCell(),
			k8s.ResourcesCell,
			cell.Invoke(
				func(cs *k8sClient.FakeClientset) {
					setReactor(cs)
				},
				func(
					jg_ job.Group,
					localNode_ k8s.LocalCiliumNodeResource,
					clientset_ *k8sClient.FakeClientset,
				) {
					jg = jg_
					localNode = localNode_
					clientset = clientset_
				},
			),
		)

		tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
		require.NoError(t, h.Start(tlog, t.Context()))
		t.Cleanup(func() { h.Stop(tlog, context.Background()) })

		_, err := clientset.CiliumV2().CiliumNodes().Create(t.Context(), node.DeepCopy(), metav1.CreateOptions{})
		assert.NoError(t, err)

		mgr := NewMultiPoolManager(MultiPoolManagerParams{
			Logger:               hivetest.Logger(t),
			IPv4Enabled:          true,
			CiliumNodeUpdateRate: time.Millisecond,
			PreallocMap:          watermarkPerPool{},
			Node:                 localNode,
			CNClient:             clientset.CiliumV2().CiliumNodes(),
			JobGroup:             jg,
			PoolSpecAccessors:    MultiPoolAccessor,
			CIDRRelease:          CIDRReleaseConfig{Enabled: true},
		})
		require.NotNil(t, mgr)

		return clientset
	}

	t.Run("update", func(t *testing.T) {
		node := &ciliumv2.CiliumNode{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-node",
			},
			Spec: ciliumv2.NodeSpec{
				IPAM: types.IPAMSpec{
					Pools: types.IPAMPoolSpec{
						Requested: []types.IPAMPoolRequest{
							{
								Pool:   "default",
								Needed: types.IPAMPoolDemand{IPv4Addrs: 99},
							},
						},
					},
				},
			},
		}

		var updates atomic.Int32
		updateReactor := func(cs *k8sClient.FakeClientset) {
			cs.CiliumFakeClientset.PrependReactor("update", "ciliumnodes", func(action k8sTesting.Action) (bool, runtime.Object, error) {
				if action.GetSubresource() != "" {
					return false, nil, nil
				}

				if updates.Add(1) == 1 {
					return true, nil, k8sErrors.NewConflict(
						schema.GroupResource{
							Group:    ciliumv2.CustomResourceDefinitionGroup,
							Resource: ciliumv2.CNPluralName,
						},
						node.Name,
						errors.New("update refused by unit test"),
					)
				}
				return false, nil, nil
			})
		}

		synctest.Test(t, func(t *testing.T) {
			clientset := fixture(t, node, updateReactor)

			// wait for the manager to retry the update after the conflict error
			//
			// the timeout is set to 2xrefreshPoolInterval so that updateLocalNode
			// has a chance to be run again from the job.Timer.
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.GreaterOrEqual(c, updates.Load(), int32(2))
			}, 2*time.Minute, 10*time.Millisecond)

			updatedNode, err := clientset.CiliumV2().CiliumNodes().Get(t.Context(), node.Name, metav1.GetOptions{})
			assert.NoError(t, err)
			assert.Empty(t, updatedNode.Spec.IPAM.Pools.Requested)
		})
	})

	t.Run("updateStatus", func(t *testing.T) {
		node := &ciliumv2.CiliumNode{
			ObjectMeta: metav1.ObjectMeta{
				Name: "node-status",
			},
			Status: ciliumv2.NodeStatus{
				IPAM: types.IPAMStatus{
					Used: types.AllocationMap{
						iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")): types.AllocationIP{Resource: "pod-a"},
					},
				},
			},
		}

		var updateStatuses atomic.Int32
		updateStatusReactor := func(cs *k8sClient.FakeClientset) {
			cs.CiliumFakeClientset.PrependReactor("update", "ciliumnodes", func(action k8sTesting.Action) (bool, runtime.Object, error) {
				if action.GetSubresource() != "status" {
					return false, nil, nil
				}

				if updateStatuses.Add(1) == 1 {
					return true, nil, k8sErrors.NewConflict(
						schema.GroupResource{
							Group:    ciliumv2.CustomResourceDefinitionGroup,
							Resource: ciliumv2.CNPluralName,
						},
						node.Name,
						errors.New("update refused by unit test"),
					)
				}
				return false, nil, nil
			})
		}

		synctest.Test(t, func(t *testing.T) {
			clientset := fixture(t, node, updateStatusReactor)

			// wait for the manager to retry the update after the conflict error
			//
			// the timeout is set to 2xrefreshPoolInterval so that updateLocalNode
			// has a chance to be run again from the job.Timer.
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.GreaterOrEqual(c, updateStatuses.Load(), int32(2))
			}, 2*time.Minute, 10*time.Millisecond)

			updatedNode, err := clientset.CiliumV2().CiliumNodes().Get(t.Context(), node.Name, metav1.GetOptions{})
			assert.NoError(t, err)
			assert.Empty(t, updatedNode.Status.IPAM.Used)
		})
	})
}

func Test_neededIPCeil(t *testing.T) {
	tests := []struct {
		numIP    int
		preAlloc int
		want     int
	}{
		{0, 0, 0},
		{1, 0, 1},
		{3, 0, 3},
		{0, 1, 1},
		{1, 1, 2},
		{3, 1, 4},
		{0, 16, 16},
		{1, 16, 32},
		{15, 16, 32},
		{16, 16, 32},
		{17, 16, 48},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("numIP=%d_preAlloc=%d", tt.numIP, tt.preAlloc), func(t *testing.T) {
			assert.Equalf(t, tt.want, neededIPCeil(tt.numIP, tt.preAlloc), "neededIPCeil(%v, %v)", tt.numIP, tt.preAlloc)
		})
	}
}

func Test_computeNeededIPsPerPool_LinearMinAllocate(t *testing.T) {
	tests := []struct {
		name        string
		ipv4Enabled bool
		ipv6Enabled bool
		preAlloc    int
		minAlloc    int
		inUse       int
		want        types.IPAMPoolDemand
	}{
		{
			name:        "min-allocate floors demand",
			ipv4Enabled: true,
			preAlloc:    8,
			minAlloc:    20,
			inUse:       1,
			want:        types.IPAMPoolDemand{IPv4Addrs: 20},
		},
		{
			name:        "demand above min-allocate is unaffected",
			ipv4Enabled: true,
			preAlloc:    8,
			minAlloc:    20,
			inUse:       15,
			want:        types.IPAMPoolDemand{IPv4Addrs: 23},
		},
		{
			name:        "no min-allocate",
			ipv4Enabled: true,
			preAlloc:    8,
			inUse:       1,
			want:        types.IPAMPoolDemand{IPv4Addrs: 9},
		},
		{
			name:        "dual-stack floors only IPv4",
			ipv4Enabled: true,
			ipv6Enabled: true,
			preAlloc:    8,
			minAlloc:    20,
			inUse:       1,
			want:        types.IPAMPoolDemand{IPv4Addrs: 20, IPv6Addrs: 9},
		},
		{
			name:        "IPv6-only does not request IPv4",
			ipv6Enabled: true,
			preAlloc:    8,
			minAlloc:    20,
			inUse:       1,
			want:        types.IPAMPoolDemand{IPv6Addrs: 9},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := hivetest.Logger(t)
			mgr := &MultiPoolManager{
				logger:                 logger,
				ipv4Enabled:            tt.ipv4Enabled,
				ipv6Enabled:            tt.ipv6Enabled,
				linearPreAlloc:         true,
				preallocatedIPsPerPool: watermarkPerPool{"default": tt.preAlloc},
				minAllocatePerPool:     watermarkPerPool{"default": tt.minAlloc},
				pendingIPsPerPool:      newPendingAllocationsPerPool(logger),
				pools:                  map[Pool]*poolPair{},
				poolsUpdated:           make(chan struct{}, 1),
				skipMasqueradeForPool:  func(Pool) (bool, error) { return false, nil },
			}

			var cidrs []iputil.Prefix
			if tt.ipv4Enabled {
				cidrs = append(cidrs, iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.0/24")))
			}
			if tt.ipv6Enabled {
				cidrs = append(cidrs, iputil.PrefixFrom(netip.MustParsePrefix("fd00::/120")))
			}
			mgr.upsertPoolLocked("default", cidrs, true, true)

			for i := range tt.inUse {
				owner := fmt.Sprintf("pod-%d", i)
				if tt.ipv4Enabled {
					_, err := mgr.AllocateNext(owner, "default", IPv4, false)
					require.NoError(t, err)
				}
				if tt.ipv6Enabled {
					_, err := mgr.AllocateNext(owner, "default", IPv6, false)
					require.NoError(t, err)
				}
			}

			demand := mgr.computeNeededIPsPerPoolLocked()
			require.Equal(t, tt.want, demand["default"])
		})
	}
}

func Test_pendingAllocationsPerPool(t *testing.T) {
	var now time.Time
	elapseTime := func(duration time.Duration) {
		now = now.Add(duration)
	}

	pending := pendingAllocationsPerPool{
		logger: hivetest.Logger(t),
		pools:  map[Pool]pendingAllocationsPerOwner{},
		clock: func() time.Time {
			return now
		},
	}

	pending.upsertPendingAllocation("test", "default/xwing", IPv4)
	pending.upsertPendingAllocation("other", "foo", IPv4)
	pending.upsertPendingAllocation("other", "foo", IPv6)
	pending.upsertPendingAllocation("other", "bar", IPv4)
	pending.upsertPendingAllocation("other", "bar", IPv6)
	pending.upsertPendingAllocation("other", "baz-ipv6-only", IPv6)

	elapseTime(30 * time.Second) // first time jump

	pending.upsertPendingAllocation("test", "default/tiefighter", IPv4) // new
	pending.upsertPendingAllocation("other", "foo", IPv4)               // renewal
	pending.upsertPendingAllocation("other", "foo", IPv6)               // renewal

	// Nothing should expire
	assert.Empty(t, pending.removeExpiredEntries())
	assert.Equal(t, 2, pending.pendingForPool("test", IPv4))
	assert.Equal(t, 0, pending.pendingForPool("test", IPv6))
	assert.Equal(t, 2, pending.pendingForPool("other", IPv4))
	assert.Equal(t, 3, pending.pendingForPool("other", IPv6))

	elapseTime(pendingAllocationTTL) // second time jump

	// This should clean up everything before the first time jump
	assert.Empty(t, pending.removeExpiredEntries())
	assert.Equal(t, 1, pending.pendingForPool("test", IPv4))
	assert.Equal(t, 0, pending.pendingForPool("test", IPv6))
	assert.Equal(t, 1, pending.pendingForPool("other", IPv4))
	assert.Equal(t, 1, pending.pendingForPool("other", IPv6))

	// Mark entries on "other" pool as allocated
	pending.markAsAllocated("other", "foo", IPv4)
	assert.Equal(t, 0, pending.pendingForPool("other", IPv4))
	assert.Equal(t, 1, pending.pendingForPool("other", IPv6))
	pending.markAsAllocated("other", "foo", IPv6)
	assert.Equal(t, 0, pending.pendingForPool("other", IPv4))
	assert.Equal(t, 0, pending.pendingForPool("other", IPv6))

	elapseTime(pendingAllocationTTL)
	assert.Equal(t, []Pool{"test"}, pending.removeExpiredEntries())
	assert.Equal(t, 0, pending.pendingForPool("test", IPv4))
}

type fakeK8sCiliumNodeAPIResource struct {
	mutex  lock.Mutex
	node   *ciliumv2.CiliumNode
	c      chan resource.Event[*ciliumv2.CiliumNode]
	synced bool

	onUpsertEvent func(err error)
	onDeleteEvent func(err error)
}

func (k *fakeK8sCiliumNodeAPIResource) Create(ctx context.Context, ciliumNode *ciliumv2.CiliumNode, opts v1.CreateOptions) (*ciliumv2.CiliumNode, error) {
	panic("unimplemented")
}

func (f *fakeK8sCiliumNodeAPIResource) Update(ctx context.Context, ciliumNode *ciliumv2.CiliumNode, _ metav1.UpdateOptions) (*ciliumv2.CiliumNode, error) {
	err := f.updateNode(ciliumNode)
	return ciliumNode, err
}

func (k *fakeK8sCiliumNodeAPIResource) Delete(ctx context.Context, name string, opts v1.DeleteOptions) error {
	panic("unimplemented")
}

func (k *fakeK8sCiliumNodeAPIResource) DeleteCollection(ctx context.Context, opts v1.DeleteOptions, listOpts v1.ListOptions) error {
	panic("unimplemented")
}

func (k *fakeK8sCiliumNodeAPIResource) Get(ctx context.Context, name string, opts v1.GetOptions) (*ciliumv2.CiliumNode, error) {
	panic("unimplemented")
}

func (k *fakeK8sCiliumNodeAPIResource) List(ctx context.Context, opts v1.ListOptions) (*ciliumv2.CiliumNodeList, error) {
	panic("unimplemented")
}

func (k *fakeK8sCiliumNodeAPIResource) Watch(ctx context.Context, opts v1.ListOptions) (watch.Interface, error) {
	panic("unimplemented")
}

func (k *fakeK8sCiliumNodeAPIResource) Patch(ctx context.Context, name string, pt k8sTypes.PatchType, data []byte, opts v1.PatchOptions, subresources ...string) (result *ciliumv2.CiliumNode, err error) {
	panic("unimplemented")
}

func (f *fakeK8sCiliumNodeAPIResource) UpdateStatus(ctx context.Context, ciliumNode *ciliumv2.CiliumNode, _ metav1.UpdateOptions) (*ciliumv2.CiliumNode, error) {
	err := f.updateNode(ciliumNode)
	return ciliumNode, err
}

func (f *fakeK8sCiliumNodeAPIResource) Observe(ctx context.Context, next func(resource.Event[*ciliumv2.CiliumNode]), complete func(error)) {
	panic("unimplemented")
}

func (f *fakeK8sCiliumNodeAPIResource) Events(ctx context.Context, _ ...resource.EventsOpt) <-chan resource.Event[*ciliumv2.CiliumNode] {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	// close events channel when the context is done
	go func() {
		<-ctx.Done()
		close(f.c)
	}()

	return f.c
}

func (f *fakeK8sCiliumNodeAPIResource) Store(context.Context) (resource.Store[*ciliumv2.CiliumNode], error) {
	return nil, errors.New("unimplemented")
}

// currentNode returns a the current snapshot of the node
func (f *fakeK8sCiliumNodeAPIResource) currentNode() *ciliumv2.CiliumNode {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	return f.node.DeepCopy()
}

// updateNode is to be invoked by the test code to simulate updates by the operator
func (f *fakeK8sCiliumNodeAPIResource) updateNode(newNode *ciliumv2.CiliumNode) error {
	f.mutex.Lock()
	oldNode := f.node
	if oldNode == nil {
		f.mutex.Unlock()
		return fmt.Errorf("failed to update CiliumNode %q: node not found", newNode.Name)
	}
	f.node = newNode.DeepCopy()

	sendSync := !f.synced
	if sendSync {
		f.synced = true
	}
	c := f.c
	onUpsertEvent := f.onUpsertEvent
	f.mutex.Unlock()

	c <- resource.Event[*ciliumv2.CiliumNode]{
		Kind:   resource.Upsert,
		Object: newNode,
		Key:    resource.NewKey(newNode),
		Done: func(err error) {
			if onUpsertEvent != nil {
				onUpsertEvent(err)
			}
		}}

	if sendSync {
		c <- resource.Event[*ciliumv2.CiliumNode]{
			Kind: resource.Sync,
			Done: func(error) {},
		}
	}

	return nil
}

func TestAllocateNext_SkipMasquerade(t *testing.T) {
	for _, family := range []Family{IPv4, IPv6} {
		t.Run(string(family), func(t *testing.T) {
			testAllocateNextSkipMasquerade(t, family)
		})
	}
}

func testAllocateNextSkipMasquerade(t *testing.T, family Family) {
	db := statedb.New()
	poolsTbl, err := podippool.NewTable(db)
	require.NoError(t, err)

	insertPool(t, db, poolsTbl, "default", false)
	insertPool(t, db, poolsTbl, "blue", false)
	insertPool(t, db, poolsTbl, "red", true) // skip-masquerade annotation
	insertPool(t, db, poolsTbl, "green", false)

	// onlyMasqueradeDefaultPool = true, non-default pool
	mgr := createSkipMasqTestManager(t, db, poolsTbl, true, family)
	res, err := mgr.AllocateNextWithoutSyncUpstream("ns/pod", "blue")
	require.NoError(t, err)
	require.True(t, res.SkipMasquerade, "SkipMasquerade should be true for non-default pools when onlyMasqueradeDefaultPool is set")

	// onlyMasqueradeDefaultPool = true, default pool
	res, err = mgr.AllocateNextWithoutSyncUpstream("ns/pod", "default")
	require.NoError(t, err)
	require.False(t, res.SkipMasquerade, "default pool should always be masqueraded even if global flag set")

	// onlyMasqueradeDefaultPool = false but pool annotated with skip-masquerade
	mgr = createSkipMasqTestManager(t, db, poolsTbl, false, family)
	res, err = mgr.AllocateNextWithoutSyncUpstream("ns/pod", "red")
	require.NoError(t, err)
	require.True(t, res.SkipMasquerade, "SkipMasquerade should be true based on pool annotation")

	// honour annotation on default pool also
	insertPool(t, db, poolsTbl, "default", true)
	mgr = createSkipMasqTestManager(t, db, poolsTbl, false, family)
	res, err = mgr.AllocateNextWithoutSyncUpstream("ns/pod", "default")
	require.NoError(t, err)
	require.True(t, res.SkipMasquerade, "default pool should not be masqueraded if annotation set")

	// neither flag nor annotation set
	mgr = createSkipMasqTestManager(t, db, poolsTbl, false, family)
	res, err = mgr.AllocateNextWithoutSyncUpstream("ns/pod", "green")
	require.NoError(t, err)
	require.False(t, res.SkipMasquerade, "SkipMasquerade should default to false")
}

func TestMultiPoolManagerReleasesAddrOnPrefixLengthLookupFailure(t *testing.T) {
	logger := hivetest.Logger(t)
	lookupErr := errors.New("no pool CIDR contains the address")
	mgr := &MultiPoolManager{
		logger:                logger,
		ipv4Enabled:           true,
		pools:                 map[Pool]*poolPair{},
		poolsUpdated:          make(chan struct{}, 1),
		pendingIPsPerPool:     newPendingAllocationsPerPool(logger),
		skipMasqueradeForPool: func(Pool) (bool, error) { return false, nil },
		prefixLengthForAddr:   func(Pool, netip.Addr) (int, error) { return 0, lookupErr },
	}

	prefix := iputil.PrefixFrom(netip.MustParsePrefix("10.20.0.0/24"))
	mgr.upsertPoolLocked("default", []iputil.Prefix{prefix}, false, false)

	_, err := mgr.AllocateNext("pod-a", "default", IPv4, false)
	require.ErrorIs(t, err, lookupErr)
	require.Zero(t, mgr.pools["default"].v4.inUseIPCount())
}

func TestMultiPoolManagerUpdatesFirstLastIPSettingsBeforeAllocation(t *testing.T) {
	logger := hivetest.Logger(t)
	mgr := &MultiPoolManager{
		logger:       logger,
		ipv4Enabled:  true,
		pools:        map[Pool]*poolPair{},
		poolsUpdated: make(chan struct{}, 1),
		pendingIPsPerPool: newPendingAllocationsPerPool(
			logger,
		),
		skipMasqueradeForPool: func(Pool) (bool, error) {
			return false, nil
		},
	}

	prefix := iputil.PrefixFrom(netip.MustParsePrefix("10.20.0.0/30"))
	lastIP := netip.MustParseAddr("10.20.0.3")

	mgr.upsertPoolLocked("default", []iputil.Prefix{prefix}, false, false)
	_, err := mgr.AllocateIP(lastIP, "pod-a", "default", IPv4, false)
	require.Error(t, err)

	mgr.upsertPoolLocked("default", []iputil.Prefix{prefix}, false, true)
	result, err := mgr.AllocateIP(lastIP, "pod-a", "default", IPv4, false)
	require.NoError(t, err)
	require.Equal(t, lastIP, result.IP)
}

func TestAllocateNext_SkipMasqueradePoolNotInStateDB(t *testing.T) {
	for _, family := range []Family{IPv4, IPv6} {
		t.Run(string(family), func(t *testing.T) {
			db := statedb.New()
			poolsTbl, err := podippool.NewTable(db)
			require.NoError(t, err)
			insertPool(t, db, poolsTbl, "default", false)

			alloc := createSkipMasqTestManager(t, db, poolsTbl, false, family)

			_, err = alloc.AllocateNextWithoutSyncUpstream("ns/pod", "blue")
			require.Error(t, err)

			allocated, _ := alloc.Dump()
			require.Empty(t, allocated["blue"], "no IP should be allocated when the pool lookup fails")

			insertPool(t, db, poolsTbl, "blue", false)
			res, err := alloc.AllocateNextWithoutSyncUpstream("ns/pod", "blue")
			require.NoError(t, err)
			require.False(t, res.SkipMasquerade)
		})
	}
}

func TestShouldSkipMasqForPool(t *testing.T) {
	tests := []struct {
		name            string
		onlyMasqDefault bool
		pool            Pool
		poolAnnotations map[string]map[string]string
		want            bool
		wantErr         bool
	}{
		{
			name:            "annotation true",
			pool:            "red",
			poolAnnotations: map[string]map[string]string{"red": {annotation.IPAMSkipMasquerade: "true"}},
			want:            true,
			wantErr:         false,
		},
		{
			name:            "annotation false",
			pool:            "red",
			poolAnnotations: map[string]map[string]string{"red": {annotation.IPAMSkipMasquerade: "false"}},
			want:            false,
			wantErr:         false,
		},
		{
			name:            "annotation value is case sensitive",
			pool:            "red",
			poolAnnotations: map[string]map[string]string{"red": {annotation.IPAMSkipMasquerade: "True"}},
			want:            false,
			wantErr:         false,
		},
		{
			name:            "no annotation",
			pool:            "red",
			poolAnnotations: map[string]map[string]string{"red": nil},
			want:            false,
			wantErr:         false,
		},
		{
			name:    "pool not in stateDB",
			pool:    "red",
			want:    false,
			wantErr: true,
		},
		{
			name:            "only default pool, non-default pool not in stateDB",
			onlyMasqDefault: true,
			pool:            "red",
			want:            true,
			wantErr:         false,
		},
		{
			name:            "only default pool, default pool",
			onlyMasqDefault: true,
			pool:            PoolDefault(),
			poolAnnotations: map[string]map[string]string{string(PoolDefault()): nil},
			want:            false,
			wantErr:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := statedb.New()
			poolsTbl, err := podippool.NewTable(db)
			require.NoError(t, err)

			w := db.WriteTxn(poolsTbl)
			for name, annotations := range tt.poolAnnotations {
				poolsTbl.Insert(w, podippool.LocalPodIPPool{
					CiliumPodIPPool: &ciliumv2.CiliumPodIPPool{
						ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: annotations},
					},
					UpdatedAt: time.Now(),
				})
			}
			w.Commit()

			got, err := shouldSkipMasqForPool(db, poolsTbl, tt.onlyMasqDefault)(tt.pool)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestWaitForPool(t *testing.T) {
	newTable := func(t *testing.T) (*statedb.DB, statedb.RWTable[podippool.LocalPodIPPool]) {
		t.Helper()
		db := statedb.New()
		tbl, err := podippool.NewTable(db)
		require.NoError(t, err)
		return db, tbl
	}

	t.Run("pool already present", func(t *testing.T) {
		db, tbl := newTable(t)
		insertPool(t, db, tbl, "red", false)
		require.True(t, waitForPool(hivetest.Logger(t), db, tbl, "red"))
	})

	t.Run("pool added while waiting", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db, tbl := newTable(t)
			logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))

			start := time.Now()
			found := make(chan bool, 1)
			go func() { found <- waitForPool(logger, db, tbl, "red") }()
			synctest.Wait()

			select {
			case <-found:
				t.Fatal("waitForPool returned before the pool was added")
			default:
			}

			insertPool(t, db, tbl, "red", false)
			require.True(t, <-found)
			require.Zero(t, time.Since(start))
		})
	})

	t.Run("timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db, tbl := newTable(t)
			logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
			start := time.Now()
			require.False(t, waitForPool(logger, db, tbl, "red"))
			require.Equal(t, waitForPoolInStateDBTimeout, time.Since(start))
		})
	})
}

func TestWaitForAllPoolsInStateDB(t *testing.T) {
	preAlloc := watermarkPerPool{"red": 1, "blue": 1}

	t.Run("all pools present", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db := statedb.New()
			tbl, err := podippool.NewTable(db)
			require.NoError(t, err)
			insertPool(t, db, tbl, "red", false)
			insertPool(t, db, tbl, "blue", false)
			start := time.Now()
			waitForAllPools(hivetest.Logger(t), db, tbl, preAlloc)
			require.Zero(t, time.Since(start))
		})
	})

	t.Run("gives up after the first pool that times out", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db := statedb.New()
			tbl, err := podippool.NewTable(db)
			require.NoError(t, err)
			logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
			start := time.Now()
			waitForAllPools(logger, db, tbl, preAlloc)
			require.Equal(t, waitForPoolInStateDBTimeout, time.Since(start))
		})
	})
}

func TestMultiPoolManagerWaitForAllPools(t *testing.T) {
	poolA, poolB := Pool("pool-a"), Pool("pool-b")

	synctest.Test(t, func(t *testing.T) {
		mgr := &MultiPoolManager{
			logger:                 hivetest.Logger(t),
			ipv4Enabled:            true,
			preallocatedIPsPerPool: watermarkPerPool{poolA: 8, poolB: 0},
			pools:                  map[Pool]*poolPair{},
			poolsUpdated:           make(chan struct{}, 1),
		}

		var wg sync.WaitGroup
		wg.Go(func() {
			mgr.waitForAllPools()
		})

		// wait until waitForAllPools is blocked on poolA
		synctest.Wait()

		// unblock waitForAllPools by adding poolA, but not poolB (which has zero preallocation)
		mgr.poolsMutex.Lock()
		mgr.upsertPoolLocked(poolA, []iputil.Prefix{
			iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.0/30")),
		}, false, false)
		mgr.poolsMutex.Unlock()

		// wait for waitForAllPools to unblock
		wg.Wait()

		mgr.poolsMutex.Lock()
		require.Contains(t, mgr.pools, poolA)
		require.NotContains(t, mgr.pools, poolB)
		mgr.poolsMutex.Unlock()
	})
}

func Test_multiPoolManager_staticIPStatus(t *testing.T) {
	newNode := func(tags map[string]string, assigned netip.Addr) *ciliumv2.CiliumNode {
		return &ciliumv2.CiliumNode{
			Spec: ciliumv2.NodeSpec{
				IPAM: types.IPAMSpec{StaticIPTags: tags},
			},
			Status: ciliumv2.NodeStatus{
				IPAM: types.IPAMStatus{AssignedStaticIP: iputil.AddrFrom(assigned)},
			},
		}
	}

	tests := []struct {
		name                  string
		node                  *ciliumv2.CiliumNode
		wantRequestedStaticIP bool
		wantAssignedStaticIP  netip.Addr
	}{
		{
			name:                  "nil node",
			node:                  nil,
			wantRequestedStaticIP: false,
			wantAssignedStaticIP:  netip.Addr{},
		},
		{
			name:                  "no static IP requested",
			node:                  newNode(nil, netip.Addr{}),
			wantRequestedStaticIP: false,
			wantAssignedStaticIP:  netip.Addr{},
		},
		{
			name:                  "static IP requested but not yet assigned",
			node:                  newNode(map[string]string{"env": "prod"}, netip.Addr{}),
			wantRequestedStaticIP: true,
			wantAssignedStaticIP:  netip.Addr{},
		},
		{
			name:                  "static IP requested and assigned",
			node:                  newNode(map[string]string{"env": "prod"}, netip.MustParseAddr("1.2.3.4")),
			wantRequestedStaticIP: true,
			wantAssignedStaticIP:  netip.MustParseAddr("1.2.3.4"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := &MultiPoolManager{node: tt.node}
			requested, assigned := mgr.staticIPStatus()
			assert.Equal(t, tt.wantRequestedStaticIP, requested)
			assert.Equal(t, tt.wantAssignedStaticIP, assigned)
		})
	}
}

func insertPool(t *testing.T, db *statedb.DB, tbl statedb.RWTable[podippool.LocalPodIPPool], name string, skipMasq bool, allowFirstAndLastIPs ...bool) {
	t.Helper()
	ann := map[string]string{}
	if skipMasq {
		ann[annotation.IPAMSkipMasquerade] = "true"
	}
	var allowFirstIP, allowLastIP bool
	if len(allowFirstAndLastIPs) > 0 {
		allowFirstIP = allowFirstAndLastIPs[0]
	}
	if len(allowFirstAndLastIPs) > 1 {
		allowLastIP = allowFirstAndLastIPs[1]
	}

	poolObj := podippool.LocalPodIPPool{
		CiliumPodIPPool: &ciliumv2.CiliumPodIPPool{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Annotations: ann,
			},
			Spec: ciliumv2.IPPoolSpec{
				AllowFirstIP: allowFirstIP,
				AllowLastIP:  allowLastIP,
			},
		},
		UpdatedAt: time.Now(),
	}

	w := db.WriteTxn(tbl)
	tbl.Insert(w, poolObj)
	w.Commit()
}

func skipMasqPoolCIDRs(v4, v6 string) []iputil.Prefix {
	return []iputil.Prefix{
		iputil.PrefixFrom(netip.MustParsePrefix(v4)),
		iputil.PrefixFrom(netip.MustParsePrefix(v6)),
	}
}

func createSkipMasqTestManager(t *testing.T, db *statedb.DB, pools statedb.Table[podippool.LocalPodIPPool], onlyMasqDefault bool, family Family) Allocator {
	t.Helper()

	fakeConfig := testConfiguration
	fakeConfig.IPAMMultiPoolPreAllocation = map[string]string{}

	initialNode := &ciliumv2.CiliumNode{
		ObjectMeta: metav1.ObjectMeta{Name: nodeTypes.GetName()},
		Spec: ciliumv2.NodeSpec{
			IPAM: types.IPAMSpec{
				Pools: types.IPAMPoolSpec{
					Allocated: []types.IPAMPoolAllocation{
						{Pool: "default", CIDRs: skipMasqPoolCIDRs("10.0.0.0/24", "fd00:10::/120")},
						{Pool: "blue", CIDRs: skipMasqPoolCIDRs("10.0.1.0/24", "fd00:11::/120")},
						{Pool: "red", CIDRs: skipMasqPoolCIDRs("10.0.2.0/24", "fd00:12::/120")},
						{Pool: "green", CIDRs: skipMasqPoolCIDRs("10.0.3.0/24", "fd00:13::/120")},
					},
				},
			},
		},
	}

	var (
		jg             job.Group
		localNode      k8s.LocalCiliumNodeResource
		localNodeStore *node.LocalNodeStore
		clientset      *k8sClient.FakeClientset
	)
	h := hive.New(
		k8s.ResourcesCell,
		k8sClient.FakeClientCell(),
		cell.Provide(func() *node.LocalNodeStore { return node.NewTestLocalNodeStore(node.LocalNode{}) }),
		cell.Invoke(
			func(
				jg_ job.Group,
				localNode_ k8s.LocalCiliumNodeResource,
				localNodeStore_ *node.LocalNodeStore,
				clientset_ *k8sClient.FakeClientset,
			) {
				jg = jg_
				localNode = localNode_
				localNodeStore = localNodeStore_
				clientset = clientset_
			},
		),
	)

	tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
	assert.NoError(t, h.Start(tlog, t.Context()))
	t.Cleanup(func() { h.Stop(tlog, t.Context()) })

	// create local node
	_, err := clientset.CiliumV2().CiliumNodes().Create(t.Context(), initialNode, metav1.CreateOptions{})
	assert.NoError(t, err)

	v4Alloc, v6Alloc, err := newMultiPoolAllocators(t.Context(), MultiPoolAllocatorParams{
		Logger:                    hivetest.Logger(t),
		IPv4Enabled:               fakeConfig.EnableIPv4,
		IPv6Enabled:               fakeConfig.EnableIPv6,
		CiliumNodeUpdateRate:      fakeConfig.IPAMCiliumNodeUpdateRate,
		PreAllocPools:             fakeConfig.IPAMMultiPoolPreAllocation,
		Node:                      localNode,
		LocalNodeStore:            localNodeStore,
		CNClient:                  clientset.CiliumV2().CiliumNodes(),
		JobGroup:                  jg,
		DB:                        db,
		PodIPPools:                pools,
		OnlyMasqueradeDefaultPool: onlyMasqDefault,
	})
	require.NoError(t, err)

	if family == IPv6 {
		return v6Alloc
	}
	return v4Alloc
}

// Test_MultiPoolManager_Metrics checks updateLocalNode emits the per-pool,
// per-family gauges. The harness and scenario are copied from
// Test_MultiPoolManager_ReleaseUnusedCIDR_PreAlloc: with 5 IPs used per family out
// of 10 /32 (and /128) CIDRs and preAlloc=1, excess CIDRs are released down to 6,
// so used=5, available=6, needed=6.
func Test_MultiPoolManager_Metrics(t *testing.T) {
	logger := hivetest.Logger(t)

	fakeConfig := testConfiguration
	// disable debounce interval to trigger CiliumNode update at each test step
	fakeConfig.IPAMCiliumNodeUpdateRate = 1 * time.Nanosecond
	// preAlloc buffer of 1 for pool "default"
	fakeConfig.IPAMMultiPoolPreAllocation = map[string]string{"default": "1"}

	events := make(chan string, 2)
	cnEvents := make(chan resource.Event[*ciliumv2.CiliumNode])
	fakeK8sAPI := &fakeK8sCiliumNodeAPIResource{
		c:    cnEvents,
		node: &ciliumv2.CiliumNode{},
		onUpsertEvent: func(err error) {
			events <- "upsert"
		},
		onDeleteEvent: func(err error) {},
	}

	// Pool "default" owns 10 /32 IPv4 and 10 /128 IPv6 CIDRs.
	cidrPodCIDRs := make([]iputil.Prefix, 0, 20)
	for i := range 10 {
		cidrPodCIDRs = append(cidrPodCIDRs,
			iputil.PrefixFrom(netip.MustParsePrefix(fmt.Sprintf("10.0.100.%d/32", i))),
			iputil.PrefixFrom(netip.MustParsePrefix(fmt.Sprintf("fd00:100::%d/128", i))),
		)
	}
	initialNode := &ciliumv2.CiliumNode{
		ObjectMeta: metav1.ObjectMeta{Name: nodeTypes.GetName()},
		Spec: ciliumv2.NodeSpec{
			IPAM: types.IPAMSpec{
				Pools: types.IPAMPoolSpec{
					Allocated: []types.IPAMPoolAllocation{{
						Pool:  "default",
						CIDRs: cidrPodCIDRs,
					}},
				},
			},
		},
	}

	// Feed initial node so that NewMultiPoolManager returns immediately
	go fakeK8sAPI.updateNode(initialNode)

	var jg job.Group
	h := hive.New(
		cell.Invoke(func(jg_ job.Group) { jg = jg_ }),
	)

	tlog := hivetest.Logger(t, hivetest.LogLevel(slog.LevelError))
	require.NoError(t, h.Start(tlog, t.Context()))
	t.Cleanup(func() { h.Stop(tlog, context.Background()) })

	preallocMap, err := ParseMultiPoolPreAllocMap(fakeConfig.IPAMMultiPoolPreAllocation)
	require.NoError(t, err)

	m := NewMultiPoolMetrics()
	mgr := NewMultiPoolManager(MultiPoolManagerParams{
		Logger:               logger,
		IPv4Enabled:          fakeConfig.EnableIPv4,
		IPv6Enabled:          fakeConfig.EnableIPv6,
		CiliumNodeUpdateRate: fakeConfig.IPAMCiliumNodeUpdateRate,
		PreallocMap:          preallocMap,
		Node:                 fakeK8sAPI,
		CNClient:             fakeK8sAPI,
		JobGroup:             jg,
		PoolSpecAccessors:    MultiPoolAccessor,
		Metrics:              m,
		CIDRRelease:          CIDRReleaseConfig{Enabled: true},
	})

	<-events // first upsert (initial node)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.True(c, mgr.isNodeSynced())
	}, time.Second, time.Millisecond)

	// Allocate 5 IPv4 and 5 IPv6 IPs from pool "default".
	for i := range 5 {
		_, err := mgr.AllocateIP(netip.MustParseAddr(fmt.Sprintf("10.0.100.%d", i)), fmt.Sprintf("pod4-%d", i), "default", IPv4, false)
		require.NoError(t, err)
		_, err = mgr.AllocateIP(netip.MustParseAddr(fmt.Sprintf("fd00:100::%d", i)), fmt.Sprintf("pod6-%d", i), "default", IPv6, false)
		require.NoError(t, err)
	}

	// Mark restore finished so release code can run
	mgr.RestoreFinished(IPv4)
	mgr.RestoreFinished(IPv6)

	// Manually invoke updateLocalNode
	assert.NoError(t, mgr.updateLocalNode(context.TODO()))

	<-events // upsert generated by the update

	for _, fam := range []string{"ipv4", "ipv6"} {
		assert.Equal(t, float64(5), m.UsedIPs.WithLabelValues("default", fam).Get(), "used_ips family=%s", fam)
		assert.Equal(t, float64(6), m.AvailableIPs.WithLabelValues("default", fam).Get(), "available_ips family=%s", fam)
		assert.Equal(t, float64(6), m.NeededIPs.WithLabelValues("default", fam).Get(), "needed_ips family=%s", fam)
		assert.Equal(t, float64(6), m.AllocatedBlocks.WithLabelValues("default", fam).Get(), "allocated_blocks family=%s", fam)
	}

	var now time.Time
	elapseTime := func(duration time.Duration) {
		mgr.poolsMutex.Lock()
		defer mgr.poolsMutex.Unlock()
		now = now.Add(duration)
	}
	mgr.poolsMutex.Lock()
	mgr.pendingIPsPerPool.clock = func() time.Time { return now }
	mgr.poolsMutex.Unlock()

	// "other" has no CIDRs, so this stays pending.
	_, err = mgr.AllocateNext("pod-other", "other", IPv4, false)
	require.Error(t, err)
	assert.NoError(t, mgr.updateLocalNode(context.TODO()))
	<-events
	assert.Equal(t, float64(1), m.NeededIPs.WithLabelValues("other", "ipv4").Get())
	assert.Equal(t, float64(0), m.AvailableIPs.WithLabelValues("other", "ipv4").Get())

	// Simulate expiry.
	elapseTime(pendingAllocationTTL + time.Second)
	assert.NoError(t, mgr.updateLocalNode(context.TODO()))
	<-events

	assert.Equal(t, 2, testutil.CollectAndCount(m.AvailableIPs))
	assert.Equal(t, 2, testutil.CollectAndCount(m.UsedIPs))
	assert.Equal(t, 2, testutil.CollectAndCount(m.NeededIPs))
	assert.Equal(t, 2, testutil.CollectAndCount(m.AllocatedBlocks))
}

func Test_MultiPoolMetrics_deletePool(t *testing.T) {
	m := NewMultiPoolMetrics()

	m.setPoolFamily("default", IPv4, 10, 3, 4, 2)
	m.setPoolFamily("default", IPv6, 20, 2, 4, 2)
	m.setPoolFamily("other", IPv4, 5, 1, 1, 1)

	// 3 series per gauge (default/ipv4, default/ipv6, other/ipv4).
	require.Equal(t, 3, testutil.CollectAndCount(m.UsedIPs))
	require.Equal(t, 3, testutil.CollectAndCount(m.AvailableIPs))
	require.Equal(t, 3, testutil.CollectAndCount(m.NeededIPs))
	require.Equal(t, 3, testutil.CollectAndCount(m.AllocatedBlocks))

	m.deletePool("default")

	// Only the "other" pool's ipv4 series remains for each gauge.
	require.Equal(t, 1, testutil.CollectAndCount(m.UsedIPs))
	require.Equal(t, 1, testutil.CollectAndCount(m.AvailableIPs))
	require.Equal(t, 1, testutil.CollectAndCount(m.NeededIPs))
	require.Equal(t, 1, testutil.CollectAndCount(m.AllocatedBlocks))
	assert.Equal(t, float64(5), m.AvailableIPs.WithLabelValues("other", "ipv4").Get())
}

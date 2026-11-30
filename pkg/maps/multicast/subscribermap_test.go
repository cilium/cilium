// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicast

import (
	"context"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/hive"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/bpf"
	ciliumhive "github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/testutils"
)

func TestPrivilegedSubscriberMap(t *testing.T) {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	bpf.CheckOrMountFS(logger, "")
	assert.NoError(t, rlimit.RemoveMemlock())

	var groupMap GroupV4Map
	h := ciliumhive.New(
		registry.Cell,
		Cell,
		cell.Invoke(func(m GroupV4Map) {
			groupMap = m
		}),
	)
	hive.AddConfigOverride(h, func(cfg *Config) {
		cfg.MulticastEnabled = true
	})

	ctx := context.Background()
	require.NoError(t, h.Start(logger, ctx))
	t.Cleanup(func() {
		require.NoError(t, h.Stop(logger, ctx))
		require.NoError(t, groupMap.(*GroupV4OuterMap).Unpin())
	})

	// Multicast group1 to insert
	group1 := netip.MustParseAddr("229.0.0.1")

	group2 := netip.MustParseAddr("229.0.0.2")

	// Insert group, no error expected
	assert.NoError(t, groupMap.Insert(group1))

	// Insert group2, no error expected
	assert.NoError(t, groupMap.Insert(group2))

	// Insert duplicate group, should detect error
	assert.Error(t, groupMap.Insert(group1))

	// Check we can list created multicast groups
	groups, err := groupMap.List()
	assert.NoError(t, err)
	assert.Len(t, groups, 2)
	// eBPF map iteration is non-deterministic, so check in a loop
	for _, group := range groups {
		if (group1.Compare(group) != 0) && (group2.Compare(group) != 0) {
			t.Fatalf("group %v did not match either of our created multicast groups", group)
		}
	}

	// Lookup first subscriber
	subMap, err := groupMap.Lookup(group1)
	assert.NoError(t, err)

	// Lookup second subscriber
	_, err = groupMap.Lookup(group1)
	assert.NoError(t, err)

	// Insert a subscriber into subscriber inner map
	src := netip.MustParseAddr("192.168.0.1")
	subscriber := SubscriberV4{
		SAddr:    src,
		Ifindex:  1,
		IsRemote: true,
	}

	assert.NoError(t, subMap.Insert(&subscriber))

	// Lookup subscriber
	var subFound *SubscriberV4
	subFound, err = subMap.Lookup(src)
	assert.NoError(t, err)

	// Subscriber should be equal
	assert.Equal(t, subscriber, *subFound)

	// Check we can list created subscriber
	subs, err := subMap.List()
	assert.NoError(t, err)
	assert.Len(t, subs, 1)
	assert.Equal(t, subscriber, *subs[0])

	// Delete the subscriber
	assert.NoError(t, subMap.Delete(src))

	// Ensure deletion
	_, err = subMap.Lookup(src)
	assert.Error(t, err)

	// Delete multicast group
	groupMap.Delete(group1)
	groupMap.Delete(group2)

	// ensure multicast group deletion
	_, err = groupMap.Lookup(group1)
	assert.Error(t, err)
	_, err = groupMap.Lookup(group2)
	assert.Error(t, err)
}

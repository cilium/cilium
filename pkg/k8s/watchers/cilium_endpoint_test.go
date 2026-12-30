// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package watchers

import (
	"sync/atomic"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	fakeipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/fake"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/ipcache"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/node"
	fakewireguard "github.com/cilium/cilium/pkg/wireguard/fake"
)

func newCEPWatcherTest(t *testing.T) (*K8sCiliumEndpointsWatcher, *ipcache.IPCache) {
	t.Helper()

	ipc := ipcache.NewIPCache(&ipcache.Configuration{
		Context: t.Context(),
		Logger:  hivetest.Logger(t),
	})
	t.Cleanup(func() {
		require.NoError(t, ipc.Shutdown())
	})

	return &K8sCiliumEndpointsWatcher{
		logger:         hivetest.Logger(t),
		policyManager:  &fakePolicyManager{},
		ipcache:        ipc,
		localNodeStore: node.NewTestLocalNodeStore(node.LocalNode{}),
		wgConfig:       fakewireguard.Config{},
		ipsecConfig:    fakeipsec.Config{},
	}, ipc
}

func newTestCEP(nodeIP string, ips ...string) *types.CiliumEndpoint {
	cep := &types.CiliumEndpoint{
		ObjectMeta: slim_metav1.ObjectMeta{
			Namespace: "default",
			Name:      "echo",
		},
		Identity: &v2.EndpointIdentity{ID: 12345},
		Networking: &v2.EndpointNetworking{
			NodeIP: nodeIP,
		},
	}
	for _, ip := range ips {
		cep.Networking.Addressing = append(cep.Networking.Addressing, &v2.AddressPair{IPV4: ip})
	}
	return cep
}

// TestEndpointUpdatedInvalidNodeIPKeepsIPCache verifies that a CiliumEndpoint
// update that is rejected due to missing or invalid networking information
// does not remove the previously known IPs of the endpoint from the ipcache.
func TestEndpointUpdatedInvalidNodeIPKeepsIPCache(t *testing.T) {
	const podIP = "10.0.0.1"

	tests := []struct {
		name    string
		updated func() *types.CiliumEndpoint
	}{
		{
			name: "nil networking",
			updated: func() *types.CiliumEndpoint {
				cep := newTestCEP("", podIP)
				cep.Networking = nil
				return cep
			},
		},
		{
			name:    "empty node IP",
			updated: func() *types.CiliumEndpoint { return newTestCEP("", podIP) },
		},
		{
			name:    "unparseable node IP",
			updated: func() *types.CiliumEndpoint { return newTestCEP("not-an-ip", podIP) },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			watcher, ipc := newCEPWatcherTest(t)

			initial := newTestCEP("192.0.2.10", podIP)
			require.True(t, watcher.endpointUpdated(nil, initial))

			id, exists := ipc.LookupByIP(podIP)
			require.True(t, exists)
			require.Equal(t, identity.NumericIdentity(12345), id.ID)

			require.False(t, watcher.endpointUpdated(initial, tt.updated()))

			id, exists = ipc.LookupByIP(podIP)
			require.True(t, exists, "ipcache entry must be preserved when the update is rejected")
			require.Equal(t, identity.NumericIdentity(12345), id.ID)
		})
	}
}

// TestEndpointUpdatedIPChangeRemovesStaleIP verifies that a valid update
// replacing the endpoint IP upserts the new IP and removes the stale one.
func TestEndpointUpdatedIPChangeRemovesStaleIP(t *testing.T) {
	const (
		oldIP = "10.0.0.1"
		newIP = "10.0.0.2"
	)

	watcher, ipc := newCEPWatcherTest(t)

	initial := newTestCEP("192.0.2.10", oldIP)
	require.True(t, watcher.endpointUpdated(nil, initial))
	_, exists := ipc.LookupByIP(oldIP)
	require.True(t, exists)

	require.True(t, watcher.endpointUpdated(initial, newTestCEP("192.0.2.10", newIP)))

	_, exists = ipc.LookupByIP(oldIP)
	require.False(t, exists, "stale IP must be removed from ipcache")
	id, exists := ipc.LookupByIP(newIP)
	require.True(t, exists)
	require.Equal(t, identity.NumericIdentity(12345), id.ID)
}

func TestHandleCiliumEndpointEventRejectedUpdate(t *testing.T) {
	const (
		oldIP = "10.0.0.1"
		newIP = "10.0.0.2"
	)
	key := resource.Key{Namespace: "default", Name: "echo"}

	newNilNetworkingCEP := func() *types.CiliumEndpoint {
		cep := newTestCEP("")
		cep.Networking = nil
		return cep
	}

	send := func(w *K8sCiliumEndpointsWatcher, cache map[resource.Key]*types.CiliumEndpoint, synced *atomic.Bool, kind resource.EventKind, obj *types.CiliumEndpoint) {
		w.handleCiliumEndpointEvent(cache, resource.Event[*types.CiliumEndpoint]{
			Kind:   kind,
			Key:    key,
			Object: obj,
			Done:   func(error) {},
		}, synced)
	}

	t.Run("rejected update followed by delete removes old IP", func(t *testing.T) {
		watcher, ipc := newCEPWatcherTest(t)
		cache := make(map[resource.Key]*types.CiliumEndpoint)
		var synced atomic.Bool

		initial := newTestCEP("192.0.2.10", oldIP)
		send(watcher, cache, &synced, resource.Upsert, initial)
		_, exists := ipc.LookupByIP(oldIP)
		require.True(t, exists)

		rejected := newNilNetworkingCEP()
		send(watcher, cache, &synced, resource.Upsert, rejected)
		_, exists = ipc.LookupByIP(oldIP)
		require.True(t, exists, "ipcache entry must be preserved when the update is rejected")
		require.Same(t, initial, cache[key], "cache must retain last applied CEP")

		send(watcher, cache, &synced, resource.Delete, rejected)
		_, exists = ipc.LookupByIP(oldIP)
		require.False(t, exists, "ipcache entry from last applied CEP must be removed on delete")
		_, inCache := cache[key]
		require.False(t, inCache)
	})

	t.Run("rejected update followed by valid IP change removes old IP", func(t *testing.T) {
		watcher, ipc := newCEPWatcherTest(t)
		cache := make(map[resource.Key]*types.CiliumEndpoint)
		var synced atomic.Bool

		initial := newTestCEP("192.0.2.10", oldIP)
		send(watcher, cache, &synced, resource.Upsert, initial)

		rejected := newNilNetworkingCEP()
		send(watcher, cache, &synced, resource.Upsert, rejected)
		require.Same(t, initial, cache[key])

		updated := newTestCEP("192.0.2.10", newIP)
		send(watcher, cache, &synced, resource.Upsert, updated)
		_, exists := ipc.LookupByIP(oldIP)
		require.False(t, exists, "stale IP from last applied CEP must be removed")
		id, exists := ipc.LookupByIP(newIP)
		require.True(t, exists)
		require.Equal(t, identity.NumericIdentity(12345), id.ID)
		require.Same(t, updated, cache[key])
	})

	t.Run("rejected initial upsert followed by delete is a no-op", func(t *testing.T) {
		watcher, _ := newCEPWatcherTest(t)
		cache := make(map[resource.Key]*types.CiliumEndpoint)
		var synced atomic.Bool

		rejected := newNilNetworkingCEP()
		send(watcher, cache, &synced, resource.Upsert, rejected)
		require.Empty(t, cache)

		send(watcher, cache, &synced, resource.Delete, rejected)
		require.Empty(t, cache)
	})
}

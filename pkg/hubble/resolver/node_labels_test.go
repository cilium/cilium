// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package resolver

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/node/addressing"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/source"
	"github.com/cilium/cilium/pkg/time"
)

type testNodeOpts struct {
	name      string
	cluster   string
	clusterID uint32
	isLocal   bool
	ips       []string
	labels    map[string]string
}

func makeTestNode(opts testNodeOpts) *node.Node {
	addrs := make([]nodeTypes.Address, 0, len(opts.ips))
	for _, raw := range opts.ips {
		addrs = append(addrs, nodeTypes.Address{
			Type: addressing.NodeInternalIP,
			IP:   iputil.Addr{Addr: netip.MustParseAddr(raw)},
		})
	}
	n := &node.Node{
		Node: nodeTypes.Node{
			Name:        opts.name,
			Cluster:     opts.cluster,
			ClusterID:   opts.clusterID,
			IPAddresses: addrs,
			Labels:      opts.labels,
		},
	}
	if opts.isLocal {
		n.Local = &node.LocalNodeInfo{}
	}
	return n
}

func Test_NodeLabelsWatcher(t *testing.T) {
	db := statedb.New()
	nodes, err := node.NewNodeTable(db)
	require.NoError(t, err)

	ipc := ipcache.NewIPCache(&ipcache.Configuration{
		Context: t.Context(),
		Logger:  hivetest.Logger(t),
	})
	defer ipc.Shutdown()

	// Seed IPCache with remote pods (bare IP, /32 prefix, and ClusterMesh @id).
	_, err = ipc.Upsert("10.0.1.10", net.ParseIP("192.168.1.11"), 0, nil, ipcache.Identity{ID: 1001, Source: source.Kubernetes})
	require.NoError(t, err)
	_, err = ipc.Upsert("10.0.2.20/32", net.ParseIP("192.168.1.12"), 0, nil, ipcache.Identity{ID: 1002, Source: source.Kubernetes})
	require.NoError(t, err)
	// ClusterMesh overlapping pod IP in cluster-b (clusterID=2) and cluster-a (clusterID=1).
	_, err = ipc.Upsert("10.99.0.5@2", net.ParseIP("172.16.2.10"), 0, nil, ipcache.Identity{ID: 2001, Source: source.KVStore})
	require.NoError(t, err)
	_, err = ipc.Upsert("10.99.0.5", net.ParseIP("192.168.1.11"), 0, nil, ipcache.Identity{ID: 1003, Source: source.Kubernetes})
	require.NoError(t, err)
	// Standard ClusterMesh (no @clusterID suffix) remote pod on cluster-b.
	_, err = ipc.Upsert("10.88.0.5", net.ParseIP("172.16.2.10"), 0, nil, ipcache.Identity{ID: 2002, Source: source.KVStore})
	require.NoError(t, err)

	wtxn := db.WriteTxn(nodes)
	_, _, err = nodes.Insert(wtxn, makeTestNode(testNodeOpts{
		name:      "worker-a",
		cluster:   "default",
		clusterID: 1,
		isLocal:   true,
		ips:       []string{"192.168.1.11"},
		labels: map[string]string{
			"topology.kubernetes.io/zone": "zone-a",
			"kubernetes.io/hostname":      "worker-a",
		},
	}))
	require.NoError(t, err)
	_, _, err = nodes.Insert(wtxn, makeTestNode(testNodeOpts{
		name:      "worker-b",
		cluster:   "default",
		clusterID: 1,
		ips:       []string{"192.168.1.12", "fd00::12"},
		labels: map[string]string{
			"topology.kubernetes.io/zone": "zone-b",
			"kubernetes.io/hostname":      "worker-b",
		},
	}))
	require.NoError(t, err)
	_, _, err = nodes.Insert(wtxn, makeTestNode(testNodeOpts{
		name:      "remote-b1",
		cluster:   "cluster-b",
		clusterID: 2,
		ips:       []string{"172.16.2.10"},
		labels: map[string]string{
			"topology.kubernetes.io/zone": "eu-west-1a",
		},
	}))
	require.NoError(t, err)
	wtxn.Commit()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	watcher := NewNodeLabelsWatcher(NewIPGetter(ipc))
	runDone := make(chan error, 1)
	go func() {
		runDone <- watcher.Run(ctx, db, nodes)
	}()

	zoneALabels := []string{
		"kubernetes.io/hostname=worker-a",
		"topology.kubernetes.io/zone=zone-a",
	}
	zoneBLabels := []string{
		"kubernetes.io/hostname=worker-b",
		"topology.kubernetes.io/zone=zone-b",
	}
	clusterBLabels := []string{
		"topology.kubernetes.io/zone=eu-west-1a",
	}

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, zoneALabels, watcher.GetNodeLabels(netip.MustParseAddr("192.168.1.11"), ""))
	}, 5*time.Second, 10*time.Millisecond)

	t.Run("direct node IPs v4 and v6", func(t *testing.T) {
		assert.Equal(t, zoneBLabels, watcher.GetNodeLabels(netip.MustParseAddr("192.168.1.12"), ""))
		assert.Equal(t, zoneBLabels, watcher.GetNodeLabels(netip.MustParseAddr("fd00::12"), "default"))
	})

	t.Run("pod IP via ipcache bare and /32 prefix", func(t *testing.T) {
		assert.Equal(t, zoneALabels, watcher.GetNodeLabels(netip.MustParseAddr("10.0.1.10"), "default"))
		assert.Equal(t, zoneBLabels, watcher.GetNodeLabels(netip.MustParseAddr("10.0.2.20"), "default"))
		assert.Equal(t, zoneBLabels, watcher.GetNodeLabels(netip.MustParseAddr("10.0.2.20"), ""))
	})

	t.Run("clustermesh overlapping and standard remote pods", func(t *testing.T) {
		assert.Equal(t, zoneALabels, watcher.GetNodeLabels(netip.MustParseAddr("10.99.0.5"), "default"))
		assert.Equal(t, clusterBLabels, watcher.GetNodeLabels(netip.MustParseAddr("10.99.0.5"), "cluster-b"))
		assert.Equal(t, clusterBLabels, watcher.GetNodeLabels(netip.MustParseAddr("10.88.0.5"), "cluster-b"))
		assert.Nil(t, watcher.GetNodeLabels(netip.MustParseAddr("10.99.0.5"), "unknown-cluster"))
	})

	t.Run("external world and invalid IP return nil", func(t *testing.T) {
		assert.Nil(t, watcher.GetNodeLabels(netip.MustParseAddr("8.8.8.8"), ""))
		assert.Nil(t, watcher.GetNodeLabels(netip.Addr{}, ""))
	})

	t.Run("ambiguous shared IP across distinct nodes returns nil", func(t *testing.T) {
		wtxn := db.WriteTxn(nodes)
		_, _, err := nodes.Insert(wtxn, makeTestNode(testNodeOpts{
			name:      "worker-c",
			cluster:   "default",
			clusterID: 1,
			ips:       []string{"192.168.1.12"},
			labels: map[string]string{
				"topology.kubernetes.io/zone": "zone-c",
			},
		}))
		require.NoError(t, err)
		wtxn.Commit()

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			assert.Nil(c, watcher.GetNodeLabels(netip.MustParseAddr("192.168.1.12"), ""))
			assert.Nil(c, watcher.GetNodeLabels(netip.MustParseAddr("192.168.1.12"), "default"))
		}, 5*time.Second, 10*time.Millisecond)

		// Delete conflicting node and verify worker-b resolves again.
		wtxn = db.WriteTxn(nodes)
		_, _, err = nodes.Delete(wtxn, makeTestNode(testNodeOpts{
			name:      "worker-c",
			cluster:   "default",
			clusterID: 1,
		}))
		require.NoError(t, err)
		wtxn.Commit()

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			assert.Equal(c, zoneBLabels, watcher.GetNodeLabels(netip.MustParseAddr("192.168.1.12"), "default"))
		}, 5*time.Second, 10*time.Millisecond)
	})

	t.Run("dynamic label update", func(t *testing.T) {
		wtxn := db.WriteTxn(nodes)
		_, _, err := nodes.Insert(wtxn, makeTestNode(testNodeOpts{
			name:      "worker-b",
			cluster:   "default",
			clusterID: 1,
			ips:       []string{"192.168.1.12"},
			labels: map[string]string{
				"topology.kubernetes.io/zone": "zone-b-updated",
			},
		}))
		require.NoError(t, err)
		wtxn.Commit()

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			assert.Equal(c, []string{"topology.kubernetes.io/zone=zone-b-updated"}, watcher.GetNodeLabels(netip.MustParseAddr("10.0.2.20"), "default"))
		}, 5*time.Second, 10*time.Millisecond)
	})

	t.Run("context cancellation clears snapshot", func(t *testing.T) {
		cancel()
		require.NoError(t, <-runDone)
		assert.Nil(t, watcher.GetNodeLabels(netip.MustParseAddr("192.168.1.11"), ""))
	})
}

func BenchmarkNodeLabelsWatcher_DirectNodeIP(b *testing.B) {
	w := NewNodeLabelsWatcher(nil)
	w.snapshot.Store(buildNodeLabelsSnapshot(map[string]cachedNodeLabels{
		"worker-a": buildCachedNodeLabels(makeTestNode(testNodeOpts{
			name:    "worker-a",
			cluster: "default",
			ips:     []string{"192.168.1.11"},
			labels: map[string]string{
				"topology.kubernetes.io/zone": "zone-a",
				"kubernetes.io/hostname":      "worker-a",
			},
		})),
	}))
	addr := netip.MustParseAddr("192.168.1.11")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if lbls := w.GetNodeLabels(addr, "default"); len(lbls) != 2 {
			b.Fatalf("unexpected labels: %v", lbls)
		}
	}
}

func BenchmarkNodeLabelsWatcher_RemotePodViaIPCache(b *testing.B) {
	ipc := ipcache.NewIPCache(&ipcache.Configuration{
		Context: b.Context(),
		Logger:  hivetest.Logger(b),
	})
	defer ipc.Shutdown()
	_, err := ipc.Upsert("10.0.2.20", net.ParseIP("192.168.1.12"), 0, nil, ipcache.Identity{ID: 1002, Source: source.Kubernetes})
	require.NoError(b, err)

	w := NewNodeLabelsWatcher(NewIPGetter(ipc))
	w.snapshot.Store(buildNodeLabelsSnapshot(map[string]cachedNodeLabels{
		"worker-b": buildCachedNodeLabels(makeTestNode(testNodeOpts{
			name:    "worker-b",
			cluster: "default",
			ips:     []string{"192.168.1.12"},
			labels: map[string]string{
				"topology.kubernetes.io/zone": "zone-b",
				"kubernetes.io/hostname":      "worker-b",
			},
		})),
	}))
	podAddr := netip.MustParseAddr("10.0.2.20")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if lbls := w.GetNodeLabels(podAddr, "default"); len(lbls) != 2 {
			b.Fatalf("unexpected labels: %v", lbls)
		}
	}
}

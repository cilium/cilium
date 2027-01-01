// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package zds

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/endpoint"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/ztunnel/pb"
)

func TestZDSDisenrollWithoutConnection(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	ep := &endpoint.Endpoint{ID: 1, K8sNamespace: "default", K8sPodName: "gone"}
	ep.SetPod(&slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
		Namespace: ep.K8sNamespace, Name: ep.K8sPodName, UID: "gone-uid",
	}})
	// CNI DEL has already removed the namespace. No setns or iptables needed.
	ep.SetContainerNetnsPath(filepath.Join(t.TempDir(), "missing-netns"))
	s.SeedInitialSnapshot(ep)
	require.Contains(t, s.endpointCache, ep.ID)

	done := make(chan error, 1)
	go func() { done <- s.DisenrollEndpoint(ep) }()
	var blocked bool
	select {
	case err := <-done:
		require.ErrorContains(t, err, "disconnected")
		// Check before reconnecting, since the snapshot can itself prune
		// endpoints with a missing netns and hide a stale cache entry.
		require.NotContains(t, s.endpointCache, ep.ID)
	case <-time.After(2 * time.Second):
		blocked = true
		t.Error("DisenrollEndpoint waited for a ztunnel connection")
	}

	c, _ := startTestConn(t, s)
	sendHello(t, c.conn)
	expectSnapshotAndAck(t, c, c.conn, "")
	if blocked {
		// Release a regressed caller waiting on the queued delete. Closing
		// after reading it guarantees the handler has consumed the request.
		require.NoError(t, c.readMsg(&pb.WorkloadRequest{}))
		require.NoError(t, c.Close())
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("DisenrollEndpoint did not exit after disconnect")
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package zds

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	apimachineryTypes "k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/pkg/endpoint"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/netns"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/ztunnel/config"
	"github.com/cilium/cilium/pkg/ztunnel/pb"
)

var (
	zdsTestUnixAddress = "@zds-test-socket"

	testUID = "test-uid"
)

func setupZDSTestSuite(t *testing.T) *Server {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	server := newZDSServer(serverParams{
		Config:      config.Config{EnableZTunnel: true},
		ZDSUnixAddr: zdsTestUnixAddress,
		Lifecycle:   hivetest.Lifecycle(t),
		Logger:      logger,
	})
	require.NotNil(t, server.Server)
	require.NotNil(t, server.Server.l, "server listener should be initialized")

	return server.Server
}

func dialZDSClient(t *testing.T) (net.Conn, *ztunnelConn) {
	t.Helper()

	conn, err := net.Dial("unixpacket", zdsTestUnixAddress)
	require.NoError(t, err)

	uc, ok := conn.(*net.UnixConn)
	require.True(t, ok)

	return conn, &ztunnelConn{conn: uc}
}

func sendHello(t *testing.T, conn net.Conn) {
	t.Helper()

	helloMsg := &pb.ZdsHello{Version: pb.Version_V1}
	data, err := proto.Marshal(helloMsg)
	require.NoError(t, err)
	_, err = conn.Write(data)
	require.NoError(t, err)
}

func expectSnapshotAndAck(t *testing.T, clientZC *ztunnelConn, conn net.Conn, ackErr string) {
	t.Helper()

	req := &pb.WorkloadRequest{}
	err := clientZC.readMsg(req)
	require.NoError(t, err)
	require.NotNil(t, req.GetSnapshotSent(), "Expected SnapshotSent, got %T", req.Payload)

	ack := &pb.WorkloadResponse{
		Payload: &pb.WorkloadResponse_Ack{
			Ack: &pb.Ack{Error: ackErr},
		},
	}
	ackData, err := proto.Marshal(ack)
	require.NoError(t, err)
	_, err = conn.Write(ackData)
	require.NoError(t, err)
}

func TestPrivilegedZDSConnHandler(t *testing.T) {
	server := setupZDSTestSuite(t)

	server.SeedInitialSnapshot()

	conn, clientZC := dialZDSClient(t)
	defer conn.Close()

	sendHello(t, conn)

	expectSnapshotAndAck(t, clientZC, conn, "")
}

func TestPrivilegedZDSConnHandlerAckError(t *testing.T) {
	server := setupZDSTestSuite(t)

	server.SeedInitialSnapshot()

	conn, clientZC := dialZDSClient(t)
	defer conn.Close()

	sendHello(t, conn)

	// Expect an error in the snapshot ack
	expectSnapshotAndAck(t, clientZC, conn, "client-side error")
}

// createTestEndpoint creates a test endpoint with a real network namespace.
// The namespace will be pinned to a temporary path so it can be used by EnrollEndpoint.
// The caller is responsible for cleaning up the namespace and unpinning it.
func createTestEndpoint(t *testing.T, uid string, id uint16) (*endpoint.Endpoint, func()) {
	t.Helper()

	ns, err := netns.New()
	require.NoError(t, err)

	// Pin the namespace to a temporary path so EnrollEndpoint can open it
	tmpDir := t.TempDir()
	netnsPath := filepath.Join(tmpDir, uid)
	f, err := os.Create(netnsPath)
	require.NoError(t, err)
	f.Close()

	// Bind mount the namespace to pin it
	// This keeps the namespace alive even after ns.Close() is called
	nsFdPath := fmt.Sprintf("/proc/self/fd/%d", ns.FD())
	err = unix.Mount(nsFdPath, netnsPath, "none", unix.MS_BIND, "")
	require.NoError(t, err)

	ns.Close()

	// Create a mock endpoint with Pod information
	ep := &endpoint.Endpoint{
		ID:           id,
		K8sUID:       uid,
		K8sPodName:   "test-pod-" + uid,
		K8sNamespace: "test-namespace",
	}
	pod := &slim_corev1.Pod{
		ObjectMeta: slim_metav1.ObjectMeta{
			Name:      ep.K8sPodName,
			Namespace: ep.K8sNamespace,
			UID:       apimachineryTypes.UID(uid),
		},
		Spec: slim_corev1.PodSpec{
			NodeName:           "test-node",
			ServiceAccountName: "test-service-account",
		},
	}
	ep.SetPod(pod)
	ep.SetContainerNetnsPath(netnsPath)

	cleanup := func() {
		unix.Unmount(netnsPath, unix.MNT_DETACH)
		os.Remove(netnsPath)
	}

	return ep, cleanup
}

func TestPrivilegedZDSConnHandlerEndpointUpdate(t *testing.T) {
	server := setupZDSTestSuite(t)

	// Seed the initial snapshot
	server.SeedInitialSnapshot()

	conn, clientZC := dialZDSClient(t)
	defer conn.Close()

	sendHello(t, conn)

	expectSnapshotAndAck(t, clientZC, conn, "")

	ep, cleanup := createTestEndpoint(t, testUID, 1)
	defer cleanup()

	// Enroll the endpoint in a goroutine to avoid deadlock
	enrollDone := make(chan error, 1)
	go func() {
		enrollDone <- server.EnrollEndpoint(ep)
	}()

	// Read and ACK the enrollment message
	req := &pb.WorkloadRequest{}
	err := clientZC.readMsg(req)
	require.NoError(t, err)
	require.NotNil(t, req.GetAdd(), "Expected Add, got %T", req.Payload)
	require.Equal(t, testUID, req.GetAdd().GetUid(), "Expected Add UID %s, got %s", testUID, req.GetAdd().GetUid())

	ack := &pb.WorkloadResponse{
		Payload: &pb.WorkloadResponse_Ack{
			Ack: &pb.Ack{},
		},
	}
	ackData, err := proto.Marshal(ack)
	require.NoError(t, err)
	_, err = conn.Write(ackData)
	require.NoError(t, err)

	// Wait for enrollment to complete
	err = <-enrollDone
	require.NoError(t, err)

	// Disenroll the endpoint in a goroutine
	go func() {
		enrollDone <- server.DisenrollEndpoint(ep)
	}()

	// Read and ACK the disenrollment message
	req = &pb.WorkloadRequest{}
	err = clientZC.readMsg(req)
	require.NoError(t, err)
	require.NotNil(t, req.GetDel(), "Expected Del, got %T", req.Payload)
	require.Equal(t, testUID, req.GetDel().GetUid(), "Expected Del UID %s, got %s", testUID, req.GetDel().GetUid())

	ackData, err = proto.Marshal(ack)
	require.NoError(t, err)
	_, err = conn.Write(ackData)
	require.NoError(t, err)

	// Wait for disenrollment to complete
	err = <-enrollDone
	require.NoError(t, err)
}

// TestPrivilegedZDSRollingUpdate tests the scenario where a ztunnel pod is rolling updated.
// This simulates graceful same-node overlap:
// 1. Old ztunnel connects and receives the current state
// 2. Workload updates are sent to old ztunnel via EnrollEndpoint, and cached
// 3. New ztunnel connects while old ztunnel is still serving
// 4. Both connections stay active concurrently and new ztunnel receives the full snapshot
// 5. Subsequent enrollments and disenrollments are delivered to both connections during overlap
// 6. Old ztunnel closes cleanly after draining; server cleans it up while new ztunnel keeps serving
func TestPrivilegedZDSRollingUpdate(t *testing.T) {
	server := setupZDSTestSuite(t)

	server.SeedInitialSnapshot()

	// First ztunnel connects (old version)
	oldConn, oldClientZC := dialZDSClient(t)
	defer oldConn.Close()

	sendHello(t, oldConn)
	expectSnapshotAndAck(t, oldClientZC, oldConn, "")

	ep1, cleanup1 := createTestEndpoint(t, "workload-1", 1)
	defer cleanup1()

	enrollDone := make(chan error, 1)
	go func() {
		enrollDone <- server.EnrollEndpoint(ep1)
	}()

	req := &pb.WorkloadRequest{}
	err := oldClientZC.readMsg(req)
	require.NoError(t, err)
	require.NotNil(t, req.GetAdd(), "Expected Add, got %T", req.Payload)
	require.Equal(t, "workload-1", req.GetAdd().GetUid())

	ack := &pb.WorkloadResponse{
		Payload: &pb.WorkloadResponse_Ack{
			Ack: &pb.Ack{},
		},
	}
	ackData, err := proto.Marshal(ack)
	require.NoError(t, err)
	_, err = oldConn.Write(ackData)
	require.NoError(t, err)

	err = <-enrollDone
	require.NoError(t, err)

	ep2, cleanup2 := createTestEndpoint(t, "workload-2", 2)
	defer cleanup2()

	go func() {
		enrollDone <- server.EnrollEndpoint(ep2)
	}()

	err = oldClientZC.readMsg(req)
	require.NoError(t, err)
	require.NotNil(t, req.GetAdd(), "Expected Add, got %T", req.Payload)
	require.Equal(t, "workload-2", req.GetAdd().GetUid())

	_, err = oldConn.Write(ackData)
	require.NoError(t, err)

	err = <-enrollDone
	require.NoError(t, err)

	// Now simulate a rolling update: new ztunnel connects while old ztunnel stays active
	newConn, newClientZC := dialZDSClient(t)
	defer newConn.Close()

	sendHello(t, newConn)

	// New ztunnel should receive the snapshot which includes BOTH workloads
	receivedUIDs := make(map[string]bool)

	err = newClientZC.readMsg(req)
	require.NoError(t, err)
	require.NotNil(t, req.GetAdd(), "Expected Add in snapshot, got %T", req.Payload)
	receivedUIDs[req.GetAdd().GetUid()] = true
	_, err = newConn.Write(ackData)
	require.NoError(t, err)

	err = newClientZC.readMsg(req)
	require.NoError(t, err)
	require.NotNil(t, req.GetAdd(), "Expected Add in snapshot, got %T", req.Payload)
	receivedUIDs[req.GetAdd().GetUid()] = true
	_, err = newConn.Write(ackData)
	require.NoError(t, err)

	require.True(t, receivedUIDs["workload-1"], "Expected to receive workload-1 in snapshot")
	require.True(t, receivedUIDs["workload-2"], "Expected to receive workload-2 in snapshot")

	// Snapshot sent marker
	err = newClientZC.readMsg(req)
	require.NoError(t, err)
	require.NotNil(t, req.GetSnapshotSent(), "Expected SnapshotSent, got %T", req.Payload)
	_, err = newConn.Write(ackData)
	require.NoError(t, err)

	require.Equal(t, 2, server.activeConnCount(), "Both old and new ztunnel should coexist during overlap")

	// Enrolling a new workload during overlap must notify BOTH connections.
	ep3, cleanup3 := createTestEndpoint(t, "workload-3", 3)
	defer cleanup3()

	go func() {
		enrollDone <- server.EnrollEndpoint(ep3)
	}()

	reqOld := &pb.WorkloadRequest{}
	err = oldClientZC.readMsg(reqOld)
	require.NoError(t, err)
	require.NotNil(t, reqOld.GetAdd(), "Expected Add on old ztunnel, got %T", reqOld.Payload)
	require.Equal(t, "workload-3", reqOld.GetAdd().GetUid())
	_, err = oldConn.Write(ackData)
	require.NoError(t, err)

	reqNew := &pb.WorkloadRequest{}
	err = newClientZC.readMsg(reqNew)
	require.NoError(t, err)
	require.NotNil(t, reqNew.GetAdd(), "Expected Add on new ztunnel, got %T", reqNew.Payload)
	require.Equal(t, "workload-3", reqNew.GetAdd().GetUid())
	_, err = newConn.Write(ackData)
	require.NoError(t, err)

	err = <-enrollDone
	require.NoError(t, err)

	// Disenrolling during overlap must notify BOTH connections.
	go func() {
		enrollDone <- server.DisenrollEndpoint(ep1)
	}()

	err = oldClientZC.readMsg(reqOld)
	require.NoError(t, err)
	require.Equal(t, "workload-1", reqOld.GetDel().GetUid())
	_, err = oldConn.Write(ackData)
	require.NoError(t, err)

	err = newClientZC.readMsg(reqNew)
	require.NoError(t, err)
	require.Equal(t, "workload-1", reqNew.GetDel().GetUid())
	_, err = newConn.Write(ackData)
	require.NoError(t, err)

	err = <-enrollDone
	require.NoError(t, err)

	// Old ztunnel finishes draining and closes its connection cleanly.
	require.NoError(t, oldConn.Close())
	require.Eventually(t, func() bool {
		return server.activeConnCount() == 1
	}, 3*time.Second, 25*time.Millisecond)

	// Subsequent enrollment continues to succeed on the replacement connection.
	ep4, cleanup4 := createTestEndpoint(t, "workload-4", 4)
	defer cleanup4()

	go func() {
		enrollDone <- server.EnrollEndpoint(ep4)
	}()

	err = newClientZC.readMsg(reqNew)
	require.NoError(t, err)
	require.Equal(t, "workload-4", reqNew.GetAdd().GetUid())
	_, err = newConn.Write(ackData)
	require.NoError(t, err)

	err = <-enrollDone
	require.NoError(t, err)
}

func setupUnprivilegedZDSTestServer(t *testing.T, keepaliveInterval time.Duration) (*Server, string) {
	t.Helper()

	sockPath := filepath.Join(t.TempDir(), "ztunnel.sock")
	resolvedAddr, err := net.ResolveUnixAddr("unixpacket", sockPath)
	require.NoError(t, err)
	l, err := net.ListenUnix("unixpacket", resolvedAddr)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(sockPath, 0o600))

	metrics := NewMetrics()
	metrics.Enable()
	srv := &Server{
		l:                     l,
		logger:                hivetest.Logger(t),
		endpointCache:         make(map[uint16]*endpoint.Endpoint),
		conns:                 make(map[uint64]*ztunnelConn),
		initialSnapshotSeeded: make(chan struct{}),
		metrics:               metrics,
		readWriteDeadline:     2 * time.Second,
		keepaliveInterval:     keepaliveInterval,
		checkAliveTimeout:     5 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	return srv, sockPath
}

func dialZDSAt(t *testing.T, addr string) (net.Conn, *ztunnelConn) {
	t.Helper()

	conn, err := net.Dial("unixpacket", addr)
	require.NoError(t, err)
	uc, ok := conn.(*net.UnixConn)
	require.True(t, ok)
	return conn, &ztunnelConn{conn: uc}
}

func newMockPodEndpoint(id uint16, uid, netnsPath string) *endpoint.Endpoint {
	ep := &endpoint.Endpoint{
		ID:           id,
		K8sUID:       uid,
		K8sPodName:   "pod-" + uid,
		K8sNamespace: "default",
	}
	ep.SetPod(&slim_corev1.Pod{
		ObjectMeta: slim_metav1.ObjectMeta{
			Name:      ep.K8sPodName,
			Namespace: ep.K8sNamespace,
			UID:       apimachineryTypes.UID(uid),
		},
		Spec: slim_corev1.PodSpec{
			NodeName:           "node-1",
			ServiceAccountName: "default",
		},
	})
	ep.SetContainerNetnsPath(netnsPath)
	return ep
}

func TestZDSOverlappingConnections(t *testing.T) {
	server, sockPath := setupUnprivilegedZDSTestServer(t, 30*time.Millisecond)

	// Verify socket permissions are restricted to owner.
	fi, err := os.Stat(sockPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	server.SeedInitialSnapshot()

	oldConn, oldZC := dialZDSAt(t, sockPath)
	defer oldConn.Close()
	sendHello(t, oldConn)
	expectSnapshotAndAck(t, oldZC, oldConn, "")

	newConn, newZC := dialZDSAt(t, sockPath)
	defer newConn.Close()
	sendHello(t, newConn)
	expectSnapshotAndAck(t, newZC, newConn, "")

	require.Equal(t, 2, server.activeConnCount())

	// Disenrolling an endpoint whose netns already vanished skips iptables
	// and fans out DelWorkload to both overlapping connections.
	vanished := newMockPodEndpoint(42, "uid-vanished", filepath.Join(t.TempDir(), "missing-netns"))
	server.endpointCacheMutex.Lock()
	server.endpointCache[vanished.GetID16()] = vanished
	server.endpointCacheMutex.Unlock()

	done := make(chan error, 1)
	go func() {
		done <- server.DisenrollEndpoint(vanished)
	}()

	ackData, err := proto.Marshal(&pb.WorkloadResponse{
		Payload: &pb.WorkloadResponse_Ack{Ack: &pb.Ack{}},
	})
	require.NoError(t, err)

	reqOld := &pb.WorkloadRequest{}
	require.NoError(t, oldZC.readMsg(reqOld))
	require.Equal(t, "uid-vanished", reqOld.GetDel().GetUid())
	_, err = oldConn.Write(ackData)
	require.NoError(t, err)

	reqNew := &pb.WorkloadRequest{}
	require.NoError(t, newZC.readMsg(reqNew))
	require.Equal(t, "uid-vanished", reqNew.GetDel().GetUid())
	_, err = newConn.Write(ackData)
	require.NoError(t, err)

	require.NoError(t, <-done)

	// Closing the old connection is detected via keepalive without needing another event.
	require.NoError(t, oldConn.Close())
	require.Eventually(t, func() bool {
		return server.activeConnCount() == 1
	}, 2*time.Second, 15*time.Millisecond)
}

func TestZDSOverlapSurvivesOutgoingDisconnect(t *testing.T) {
	server, sockPath := setupUnprivilegedZDSTestServer(t, 5*time.Second) // keep oldConn registered until broadcast hits it

	server.SeedInitialSnapshot()

	oldConn, oldZC := dialZDSAt(t, sockPath)
	sendHello(t, oldConn)
	expectSnapshotAndAck(t, oldZC, oldConn, "")

	newConn, newZC := dialZDSAt(t, sockPath)
	defer newConn.Close()
	sendHello(t, newConn)
	expectSnapshotAndAck(t, newZC, newConn, "")

	// Close the outgoing peer immediately before broadcasting a disenrollment.
	require.NoError(t, oldConn.Close())

	ep := newMockPodEndpoint(99, "uid-closing", filepath.Join(t.TempDir(), "missing-netns"))
	done := make(chan error, 1)
	go func() {
		done <- server.DisenrollEndpoint(ep)
	}()

	ackData, err := proto.Marshal(&pb.WorkloadResponse{
		Payload: &pb.WorkloadResponse_Ack{Ack: &pb.Ack{}},
	})
	require.NoError(t, err)

	reqNew := &pb.WorkloadRequest{}
	require.NoError(t, newZC.readMsg(reqNew))
	require.Equal(t, "uid-closing", reqNew.GetDel().GetUid())
	_, err = newConn.Write(ackData)
	require.NoError(t, err)

	// Must succeed because the replacement connection ACKed cleanly.
	require.NoError(t, <-done)

	require.Eventually(t, func() bool {
		return server.activeConnCount() == 1
	}, 2*time.Second, 15*time.Millisecond)
}

func TestZDSInitialSnapshotSkipsVanishedNetns(t *testing.T) {
	server, sockPath := setupUnprivilegedZDSTestServer(t, 30*time.Millisecond)

	vanished := newMockPodEndpoint(7, "uid-stale", filepath.Join(t.TempDir(), "gone-netns"))
	server.SeedInitialSnapshot(vanished)

	conn, clientZC := dialZDSAt(t, sockPath)
	defer conn.Close()
	sendHello(t, conn)

	// Replacement ztunnel still receives SnapshotSent instead of failing readiness.
	expectSnapshotAndAck(t, clientZC, conn, "")
}

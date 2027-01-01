// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package zds

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/pkg/endpoint"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/ztunnel/pb"
)

// Enter at the queue boundary after local setup. The real descriptor is
// passed to the peer, without changing the test process's namespace.
func updateEndpoint(id uint16, uid string) *endpoint.Endpoint {
	ep := &endpoint.Endpoint{ID: id, K8sUID: uid, K8sNamespace: "default", K8sPodName: "pod"}
	ep.SetPod(&slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{UID: types.UID(uid)}})
	ep.SetContainerNetnsPath("/proc/self/ns/net")
	return ep
}

func updateClient(t *testing.T, s *Server) *ztunnelConn {
	t.Helper()
	c, _ := startTestConn(t, s)
	sendHello(t, c.conn)
	expectSnapshotAndAck(t, c, c.conn, "")
	return c
}

func readAdd(t *testing.T, c *ztunnelConn, uid string) {
	t.Helper()
	var data [1024]byte
	rights := make([]byte, unix.CmsgSpace(4))
	n, m, _, _, err := c.conn.ReadMsgUnix(data[:], rights)
	require.NoError(t, err)
	msgs, err := unix.ParseSocketControlMessage(rights[:m])
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	fds, err := unix.ParseUnixRights(&msgs[0])
	require.NoError(t, err)
	for _, fd := range fds {
		defer unix.Close(fd)
	}
	require.Len(t, fds, 1)
	req := &pb.WorkloadRequest{}
	require.NoError(t, proto.Unmarshal(data[:n], req))
	require.Equal(t, uid, req.GetAdd().GetUid())
}

func reply(t *testing.T, c *ztunnelConn, message string) {
	t.Helper()
	data, err := proto.Marshal(&pb.WorkloadResponse{Payload: &pb.WorkloadResponse_Ack{Ack: &pb.Ack{Error: message}}})
	require.NoError(t, err)
	_, err = c.conn.Write(data)
	require.NoError(t, err)
}

func readDelete(t *testing.T, c *ztunnelConn, uid string) {
	t.Helper()
	req := &pb.WorkloadRequest{}
	require.NoError(t, c.readMsg(req))
	require.Equal(t, uid, req.GetDel().GetUid())
}

func TestZDSUnsentTimeoutAndCoalescing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestServer(t, hivetest.Logger(t))
		s.SeedInitialSnapshot()
		s.connected = true // the peer is still acknowledging the snapshot
		ep := updateEndpoint(1, "first")
		first := s.queueUpdate("first", ep, true)
		require.Same(t, first, s.queueUpdate("first", ep, true))
		second := s.queueUpdate("second", updateEndpoint(2, "second"), true)
		require.Len(t, s.updates, 1)
		require.Len(t, s.pending, 2)
		start := time.Now()
		require.ErrorIs(t, s.waitForUpdate(first), context.DeadlineExceeded)
		require.Equal(t, updateTimeout, time.Since(start))
		require.NotSame(t, first, s.pending["first"])
		require.Same(t, second, s.pending["second"])
		require.Empty(t, s.endpointCache)
		s.disconnect(nil)
		require.ErrorIs(t, s.waitForUpdate(second), errDisconnected)
		s.queueUpdate("first", ep, false)
		require.NotContains(t, s.pending, "first")
	})
}

func TestZDSOfflineRetryAfterSnapshot(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	ep := updateEndpoint(1, "live")
	offline := s.queueUpdate("live", ep, true)
	require.ErrorIs(t, s.waitForUpdate(offline), errDisconnected)
	// A retry must not report success simply because local setup finished.
	require.ErrorIs(t, s.EnrollEndpoint(ep), errDisconnected)
	gone := updateEndpoint(2, "gone")
	s.queueUpdate("gone", gone, true)
	s.queueUpdate("gone", gone, false)
	// Simulate a stale list collected between Subscribe and SeedInitialSnapshot.
	s.SeedInitialSnapshot(ep, gone)
	require.Empty(t, s.endpointCache)
	c := updateClient(t, s) // first frame must be the marker, never the old Add
	readAdd(t, c, "live")
	reply(t, c, "")
	require.NoError(t, s.waitForUpdate(offline))
	require.Same(t, ep, s.endpointCache[ep.ID])
	require.Empty(t, s.pending)
}

func TestZDSRejectedAddIsNotEnrolled(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	s.SeedInitialSnapshot()
	c := updateClient(t, s)
	ep := updateEndpoint(1, "bad")
	u := s.queueUpdate("bad", ep, true)
	readAdd(t, c, "bad")
	reply(t, c, "denied")
	require.ErrorIs(t, s.waitForUpdate(u), errRejected)
	s.endpointCacheMutex.Lock()
	cached, indexed, retry := s.endpointCache[ep.ID], s.byUID["bad"], s.pending["bad"]
	s.endpointCacheMutex.Unlock()
	require.Nil(t, cached)
	require.Nil(t, indexed)
	require.NotNil(t, retry)
	require.NotSame(t, u, retry)
	// Drive a complete drain, regardless of the order of the pending map.
	// The unrelated Add and Delete must be consecutive on the wire.
	other := updateEndpoint(2, "ok")
	next := s.queueUpdate("ok", other, true)
	readAdd(t, c, "ok")
	reply(t, c, "")
	require.NoError(t, s.waitForUpdate(next))
	del := s.queueUpdate("ok", other, false)
	readDelete(t, c, "ok")
	reply(t, c, "")
	require.NoError(t, s.waitForUpdate(del))
	require.NotContains(t, s.endpointCache, ep.ID)
	require.NotContains(t, s.byUID, "bad")
	require.Same(t, retry, s.pending["bad"])
}

func TestZDSResyncRejectedAdd(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	h := &zdsTestHealth{reports: make(chan error, 8)}
	s.health = h
	s.SeedInitialSnapshot()
	c, stop := startTestConn(t, s)
	sendHello(t, c.conn)
	expectSnapshotAndAck(t, c, c.conn, "")
	require.NoError(t, h.next(t))
	ep := updateEndpoint(1, "retry")
	u := s.queueUpdate("retry", ep, true)
	readAdd(t, c, "retry")
	reply(t, c, "denied")
	require.ErrorIs(t, s.waitForUpdate(u), errRejected)
	require.ErrorIs(t, h.next(t), errRejected)
	stop()

	// A second rejection during resync must survive SnapshotSent. An
	// unrelated Delete makes the post-snapshot drain observable.
	c, stop = startTestConn(t, s)
	sendHello(t, c.conn)
	readAdd(t, c, "retry")
	reply(t, c, "still denied")
	expectSnapshotAndAck(t, c, c.conn, "")
	del := s.queueUpdate("other", updateEndpoint(2, "other"), false)
	readDelete(t, c, "other")
	reply(t, c, "")
	require.NoError(t, s.waitForUpdate(del))
	stop()
	h.requireStillRejected(t)

	retry := s.pending["retry"]
	require.NotNil(t, retry)
	c, _ = startTestConn(t, s)
	sendHello(t, c.conn)
	readAdd(t, c, "retry") // must precede SnapshotSent
	s.endpointCacheMutex.Lock()
	cached, indexed := s.endpointCache[ep.ID], s.byUID["retry"]
	s.endpointCacheMutex.Unlock()
	require.Nil(t, cached)
	require.Nil(t, indexed)
	reply(t, c, "")
	readSnapshotMarker(t, c)
	require.NoError(t, s.waitForUpdate(retry))
	require.Same(t, ep, s.endpointCache[ep.ID])
	require.Same(t, ep, s.byUID["retry"])
	h.requireStillRejected(t)
	reply(t, c, "")
	require.NoError(t, h.next(t))
}

func TestZDSRejectedDeleteResync(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	h := &zdsTestHealth{reports: make(chan error, 8)}
	s.health = h
	s.SeedInitialSnapshot()
	c, stop := startTestConn(t, s)
	sendHello(t, c.conn)
	expectSnapshotAndAck(t, c, c.conn, "")
	require.NoError(t, h.next(t))
	ep := updateEndpoint(1, "gone")
	u := s.queueUpdate("gone", ep, true)
	readAdd(t, c, "gone")
	reply(t, c, "")
	require.NoError(t, s.waitForUpdate(u))
	del := s.queueUpdate("gone", ep, false)
	readDelete(t, c, "gone")
	waiting := s.queueUpdate("waiting", updateEndpoint(2, "waiting"), true)
	reply(t, c, "denied")
	require.ErrorIs(t, s.waitForUpdate(del), errRejected)
	require.ErrorIs(t, s.waitForUpdate(waiting), errDisconnected)
	require.ErrorIs(t, c.readMsg(&pb.WorkloadRequest{}), io.EOF)
	require.ErrorIs(t, h.next(t), errRejected)
	stop()
	require.Empty(t, s.endpointCache)
	require.Empty(t, s.byUID)
	require.Len(t, s.pending, 1)
	retry := s.pending["waiting"]
	require.NotNil(t, retry)
	// Omission from the next snapshot reconciles the failed deletion.
	next, _ := startTestConn(t, s)
	sendHello(t, next.conn)
	readSnapshotMarker(t, next)
	h.requireStillRejected(t)
	reply(t, next, "")
	require.NoError(t, h.next(t))
	readAdd(t, next, "waiting")
	reply(t, next, "")
	require.NoError(t, s.waitForUpdate(retry))
}

func TestZDSRejectedSnapshotMarker(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	s.SeedInitialSnapshot()
	c, stop := startTestConn(t, s)
	sendHello(t, c.conn)
	readSnapshotMarker(t, c)
	add := s.queueUpdate("waiting", updateEndpoint(1, "waiting"), true)
	reply(t, c, "marker failed")
	err := s.waitForUpdate(add)
	stop()
	require.ErrorIs(t, err, errDisconnected)
	require.NotErrorIs(t, err, errRejected)
	retry := s.pending["waiting"]
	require.NotNil(t, retry)
	next := updateClient(t, s)
	readAdd(t, next, "waiting")
	reply(t, next, "")
	require.NoError(t, s.waitForUpdate(retry))
}

func TestZDSResyncUnconfirmedAdd(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	s.SeedInitialSnapshot()
	c, stop := startTestConn(t, s)
	sendHello(t, c.conn)
	expectSnapshotAndAck(t, c, c.conn, "")
	ep := updateEndpoint(1, "lost")
	u := s.queueUpdate("lost", ep, true)
	readAdd(t, c, "lost")
	require.NoError(t, c.Close())
	require.ErrorIs(t, s.waitForUpdate(u), errUnconfirmed)
	stop()
	require.Empty(t, s.endpointCache)
	retry := s.pending["lost"]
	require.NotSame(t, u, retry)
	next, _ := startTestConn(t, s)
	sendHello(t, next.conn)
	// The peer may have applied the first Add. Confirm it before the marker.
	readAdd(t, next, "lost")
	reply(t, next, "")
	expectSnapshotAndAck(t, next, next.conn, "")
	require.NoError(t, s.waitForUpdate(retry))
	require.Same(t, ep, s.endpointCache[ep.ID])
}

func TestZDSDeleteSupersedesInFlightAdd(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	s.SeedInitialSnapshot()
	c := updateClient(t, s)
	ep := updateEndpoint(1, "deleted")
	u := s.queueUpdate("deleted", ep, true)
	readAdd(t, c, "deleted")
	del := s.queueUpdate("deleted", ep, false)
	require.ErrorIs(t, s.waitForUpdate(u), errSuperseded)
	reply(t, c, "") // late successful Add ACK
	readDelete(t, c, "deleted")
	reply(t, c, "")
	require.NoError(t, s.waitForUpdate(del))
	require.Empty(t, s.endpointCache)
	require.Empty(t, s.pending)
}

func TestZDSDeleteDoesNotEvictReplacement(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	old := updateEndpoint(1, "old")
	replacement := updateEndpoint(1, "new")
	s.SeedInitialSnapshot(replacement)
	s.queueUpdate("old", old, false)
	require.Same(t, replacement, s.endpointCache[1])
	stale := updateEndpoint(2, "new")
	require.NoError(t, s.DisenrollEndpoint(stale))
	require.Same(t, replacement, s.endpointCache[1])
}

// Exercise a real socket read deadline. Neither a client-side close nor
// cancellation should be required to unblock a stalled exchange.
func TestZDSSilentPeerDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a real socket deadline")
	}
	s := newTestServer(t, hivetest.Logger(t))
	s.SeedInitialSnapshot()
	c, stop := startTestConn(t, s)
	sendHello(t, c.conn)
	expectSnapshotAndAck(t, c, c.conn, "")
	ep := updateEndpoint(1, "silent")
	u := s.queueUpdate("silent", ep, true)
	readAdd(t, c, "silent")
	require.NoError(t, c.conn.SetDeadline(time.Now().Add(ackTimeout+5*time.Second)))
	// The caller's deadline expires first. An in-flight write is neither
	// confirmed nor eligible for a second attempt on this connection.
	require.ErrorIs(t, s.waitForUpdate(u), context.DeadlineExceeded)
	s.endpointCacheMutex.Lock()
	pending, cached := s.pending["silent"], s.endpointCache[ep.ID]
	s.endpointCacheMutex.Unlock()
	require.Same(t, u, pending)
	require.Nil(t, cached)
	require.ErrorIs(t, c.readMsg(&pb.WorkloadRequest{}), io.EOF)
	stop()
	require.ErrorIs(t, s.waitForUpdate(u), errUnconfirmed)
	require.Empty(t, s.endpointCache)
	require.True(t, s.pending["silent"].resync)
}

func TestZDSStaleRetrySkipped(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	s.SeedInitialSnapshot()
	ep := updateEndpoint(1, "stale")
	u := s.queueUpdate("stale", ep, true)
	ep.SetContainerNetnsPath("/different/netns")
	c := updateClient(t, s)
	require.ErrorIs(t, s.waitForUpdate(u), errSuperseded)
	next := s.queueUpdate("live", updateEndpoint(2, "live"), true)
	readAdd(t, c, "live")
	reply(t, c, "")
	require.NoError(t, s.waitForUpdate(next))
	require.NotContains(t, s.endpointCache, ep.ID)
}

type zdsTestHealth struct {
	cell.Health
	reports chan error
}

func (h *zdsTestHealth) OK(string)                    { h.reports <- nil }
func (h *zdsTestHealth) Degraded(_ string, err error) { h.reports <- err }
func (h *zdsTestHealth) next(t *testing.T) error {
	t.Helper()
	select {
	case err := <-h.reports:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("no ZDS health report")
		return nil
	}
}

func TestZDSHealthAndMissingACK(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	h := &zdsTestHealth{reports: make(chan error, 8)}
	s.health = h
	s.SeedInitialSnapshot()
	u := s.queueUpdate("pending", updateEndpoint(1, "pending"), true)
	require.ErrorIs(t, s.waitForUpdate(u), errDisconnected)
	require.ErrorIs(t, h.next(t), errDisconnected)
	c, stop := startTestConn(t, s)
	sendHello(t, c.conn)
	expectSnapshotAndAck(t, c, c.conn, "")
	require.NoError(t, h.next(t))
	readAdd(t, c, "pending")
	// A valid protobuf with an unknown field and no Ack oneof.
	_, err := c.conn.Write([]byte{0x12, 0})
	require.NoError(t, err)
	require.ErrorIs(t, h.next(t), errUnconfirmed)
	stop()
	require.ErrorIs(t, s.waitForUpdate(u), errUnconfirmed)
	require.Empty(t, s.endpointCache)
}

// The proxy can acknowledge an update after its caller gave up, while the
// connection remains healthy. No reconnect is needed to clear the timeout.
func TestZDSHealthAfterLateAck(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the caller timeout")
	}
	s := newTestServer(t, hivetest.Logger(t))
	h := &zdsTestHealth{reports: make(chan error, 8)}
	s.health = h
	s.SeedInitialSnapshot()
	c := updateClient(t, s)
	require.NoError(t, c.conn.SetDeadline(time.Now().Add(ackTimeout+5*time.Second)))
	require.NoError(t, h.next(t))
	ep := updateEndpoint(42, "slow")
	u := s.queueUpdate("slow", ep, true)
	readAdd(t, c, "slow")
	require.ErrorIs(t, s.waitForUpdate(u), context.DeadlineExceeded)
	require.ErrorIs(t, h.next(t), context.DeadlineExceeded)
	reply(t, c, "")
	require.NoError(t, s.waitForUpdate(u))
	require.NoError(t, h.next(t))
	s.endpointCacheMutex.Lock()
	cached := s.endpointCache[ep.ID]
	s.endpointCacheMutex.Unlock()
	require.Same(t, ep, cached)
}

func TestZDSHealthDoesNotHidePendingTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestServer(t, hivetest.Logger(t))
		h := &zdsTestHealth{reports: make(chan error, 8)}
		s.health = h
		s.connected = true
		u := s.queueUpdate("slow", updateEndpoint(1, "slow"), true)
		require.ErrorIs(t, s.waitForUpdate(u), context.DeadlineExceeded)
		require.ErrorIs(t, h.next(t), context.DeadlineExceeded)
		s.reportSnapshot()
		require.Empty(t, h.reports)
	})
}

// Check after a wire message or handler exit has synchronized with the
// previous exchange. Reporting a rejection again is harmless, an OK isn't.
func (h *zdsTestHealth) requireStillRejected(t *testing.T) {
	t.Helper()
	for len(h.reports) > 0 {
		require.ErrorIs(t, <-h.reports, errRejected)
	}
}

func TestZDSRejectedAddHealthRecovery(t *testing.T) {
	for _, action := range []string{"reenroll", "delete"} {
		t.Run(action, func(t *testing.T) {
			s := newTestServer(t, hivetest.Logger(t))
			h := &zdsTestHealth{reports: make(chan error, 8)}
			s.health = h
			s.SeedInitialSnapshot()
			c := updateClient(t, s)
			require.NoError(t, h.next(t))
			first, last := updateEndpoint(1, "first"), updateEndpoint(2, "last")
			for _, ep := range []*endpoint.Endpoint{first, last} {
				u := s.queueUpdate(ep.K8sUID, ep, true)
				readAdd(t, c, ep.K8sUID)
				reply(t, c, "denied")
				require.ErrorIs(t, s.waitForUpdate(u), errRejected)
			}
			require.ErrorIs(t, h.next(t), errRejected)

			// Resolving one UID must not mask the other rejection.
			retry, err := s.prepareUpdate(first, true)
			require.NoError(t, err)
			readAdd(t, c, "first")
			reply(t, c, "")
			require.NoError(t, s.waitForUpdate(retry))
			var final *zdsUpdate
			if action == "reenroll" {
				final, err = s.prepareUpdate(last, true)
				require.NoError(t, err)
				readAdd(t, c, "last")
			} else {
				final = s.queueUpdate("last", last, false)
				readDelete(t, c, "last")
			}
			h.requireStillRejected(t)
			reply(t, c, "")
			require.NoError(t, s.waitForUpdate(final))
			require.NoError(t, h.next(t))
			require.Empty(t, s.pending)
			require.Same(t, first, s.byUID["first"])
			if action == "reenroll" {
				require.Same(t, last, s.byUID["last"])
			} else {
				require.NotContains(t, s.byUID, "last")
			}
		})
	}
}

// A rejection during the initial snapshot must not put an already-known
// endpoint in a reconnect loop or remove it from the next snapshot.
func TestPrivilegedZDSRejectedSnapshotAdd(t *testing.T) {
	s := setupZDSTestSuite(t)
	ep, cleanup := createTestEndpoint(t, "cached", 1)
	defer cleanup()
	s.SeedInitialSnapshot(ep)

	conn, c := dialZDSClient(t)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	sendHello(t, conn)
	readAdd(t, c, "cached")
	reply(t, c, "proxy start failed")
	readSnapshotMarker(t, c)
	s.endpointCacheMutex.Lock()
	cached, indexed, pending := s.endpointCache[ep.ID], s.byUID["cached"], s.pending["cached"]
	s.endpointCacheMutex.Unlock()
	require.Nil(t, cached)
	require.Nil(t, indexed)
	require.NotNil(t, pending)
	reply(t, c, "")

	// Keep the first connection open until its replacement takes over.
	conn2, c2 := dialZDSClient(t)
	defer conn2.Close()
	require.NoError(t, conn2.SetDeadline(time.Now().Add(5*time.Second)))
	sendHello(t, conn2)
	readAdd(t, c2, "cached")
	reply(t, c2, "")
	readSnapshotMarker(t, c2)
	s.endpointCacheMutex.Lock()
	cached, indexed, pending = s.endpointCache[ep.ID], s.byUID["cached"], s.pending["cached"]
	s.endpointCacheMutex.Unlock()
	require.Same(t, ep, cached)
	require.Same(t, ep, indexed)
	require.Nil(t, pending)
	reply(t, c2, "")
}

func TestZDSLateRejectionCannotResurrectDeletedEndpoint(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	s.SeedInitialSnapshot()
	c := updateClient(t, s)
	ep := updateEndpoint(1, "gone")
	add := s.queueUpdate("gone", ep, true)
	readAdd(t, c, "gone")
	del := s.queueUpdate("gone", ep, false)
	require.ErrorIs(t, s.waitForUpdate(add), errSuperseded)
	reply(t, c, "late rejection")
	readDelete(t, c, "gone")
	reply(t, c, "")
	require.NoError(t, s.waitForUpdate(del))
	require.Empty(t, s.endpointCache)
	require.Empty(t, s.byUID)
	require.Empty(t, s.pending)
}

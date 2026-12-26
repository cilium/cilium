// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package zds

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/ztunnel/config"
	"github.com/cilium/cilium/pkg/ztunnel/pb"
)

func newTestServer(t *testing.T, logger *slog.Logger) *Server {
	t.Helper()
	return newZDSServer(serverParams{
		Config:    config.Config{EnableZTunnel: true},
		Lifecycle: &cell.DefaultLifecycle{},
		Logger:    logger,
	}).Server
}

func startTestConn(t *testing.T, s *Server) (*ztunnelConn, func()) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	require.NoError(t, err)
	clientFile := os.NewFile(uintptr(fds[0]), "ztunnel")
	serverFile := os.NewFile(uintptr(fds[1]), "zds")
	defer clientFile.Close()
	defer serverFile.Close()
	wrap := func(f *os.File) *ztunnelConn {
		t.Helper()
		c, err := net.FileConn(f)
		require.NoError(t, err)
		t.Cleanup(func() { c.Close() })
		return &ztunnelConn{conn: c.(*net.UnixConn)}
	}
	client, server := wrap(clientFile), wrap(serverFile)
	require.NoError(t, client.conn.SetDeadline(time.Now().Add(5*time.Second)))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.handleConn(ctx, server)
	}()
	stop := func() {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("ZDS handler did not exit after cancellation")
		}
	}
	t.Cleanup(func() {
		// Release blocked I/O even if cancellation regresses.
		server.Close()
		stop()
	})
	return client, stop
}

// Only the snapshot marker is observable on the wire. Use existing log
// events to synchronize with the other stages without sleeping.
type phaseHandler struct {
	slog.Handler
	message string
	reached chan struct{}
}

func (h *phaseHandler) Handle(ctx context.Context, record slog.Record) error {
	if record.Message == h.message {
		close(h.reached)
	}
	return h.Handler.Handle(ctx, record)
}

func TestZDSShutdown(t *testing.T) {
	for stage, message := range map[string]string{
		"hello": "new ztunnel connection",
		"seed":  "waiting for initial snapshot to be seeded",
		"ack":   "",
		"idle":  "initial snapshot sent, processing updates",
	} {
		t.Run(stage, func(t *testing.T) {
			h := &phaseHandler{hivetest.Logger(t).Handler(), message, make(chan struct{})}
			s := newTestServer(t, slog.New(h))
			c, stop := startTestConn(t, s)
			if stage == "seed" {
				// Unblock even a regressed server during cleanup.
				t.Cleanup(func() { s.SeedInitialSnapshot() })
			} else {
				s.SeedInitialSnapshot()
			}
			if stage != "hello" {
				sendHello(t, c.conn)
			}
			if stage == "idle" {
				expectSnapshotAndAck(t, c, c.conn, "")
			}
			if stage == "ack" {
				readSnapshotMarker(t, c)
				require.True(t, s.endpointCacheMutex.TryLock(), "snapshot ACK holds endpoint cache lock")
				s.endpointCacheMutex.Unlock()
			} else {
				select {
				case <-h.reached:
				case <-time.After(5 * time.Second):
					t.Fatalf("did not reach %s", stage)
				}
			}
			stop()
			require.ErrorIs(t, c.readMsg(&pb.WorkloadRequest{}), io.EOF)
		})
	}
}

func readSnapshotMarker(t *testing.T, c *ztunnelConn) {
	t.Helper()
	req := &pb.WorkloadRequest{}
	require.NoError(t, c.readMsg(req))
	require.NotNil(t, req.GetSnapshotSent())
}

func TestZDSReplaceUnackedSnapshot(t *testing.T) {
	s := newTestServer(t, hivetest.Logger(t))
	s.SeedInitialSnapshot()
	old, stop := startTestConn(t, s)
	sendHello(t, old.conn)
	readSnapshotMarker(t, old)

	stop()
	require.ErrorIs(t, old.readMsg(&pb.WorkloadRequest{}), io.EOF)
	next, _ := startTestConn(t, s)
	sendHello(t, next.conn)
	expectSnapshotAndAck(t, next, next.conn, "")
}

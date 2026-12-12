// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package zds

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path"
	"strings"
	"sync"

	"github.com/cilium/hive/cell"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/netns"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/ztunnel/config"
	"github.com/cilium/cilium/pkg/ztunnel/iptables"
	"github.com/cilium/cilium/pkg/ztunnel/pb"
)

const (
	// defaultZDSUnixAddress is the default Unix socket address for the ZDS server.
	defaultZDSUnixAddress = "/var/run/cilium/ztunnel.sock"

	defaultReadWriteDeadline = 5 * time.Second
	defaultKeepaliveInterval = 1 * time.Second
	defaultCheckAliveTimeout = 10 * time.Millisecond
	defaultUpdateBufferSize  = 100
)

type ztunnelConn struct {
	id                uint64
	conn              *net.UnixConn
	updates           chan zdsUpdate
	done              chan struct{}
	readWriteDeadline time.Duration
}

func (zc *ztunnelConn) Close() error {
	return zc.conn.Close()
}

func (zc *ztunnelConn) readHello() (*pb.ZdsHello, error) {
	if zc.readWriteDeadline > 0 {
		_ = zc.conn.SetReadDeadline(time.Now().Add(zc.readWriteDeadline))
		defer zc.conn.SetReadDeadline(time.Time{})
	}
	hello := &pb.ZdsHello{}
	if err := zc.readMsg(hello); err != nil {
		return nil, err
	}
	return hello, nil
}

func (zc *ztunnelConn) readResponse() (*pb.WorkloadResponse, error) {
	resp := &pb.WorkloadResponse{}
	if err := zc.readMsg(resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (zc *ztunnelConn) readMsg(msg proto.Message) error {
	var buf [1024]byte
	// Use ReadMsgUnix to detect message truncation
	n, _, flags, _, err := zc.conn.ReadMsgUnix(buf[:], nil)
	if err != nil {
		return err
	}

	// Check if message was truncated (MSG_TRUNC flag)
	if flags&unix.MSG_TRUNC != 0 {
		return fmt.Errorf("message truncated: received %d bytes but message was larger than 1024 byte buffer", n)
	}

	return proto.Unmarshal(buf[:n], msg)
}

func (zc *ztunnelConn) sendMsg(req *pb.WorkloadRequest, ns *netns.NetNS) error {
	var rights []byte
	if ns != nil {
		rights = unix.UnixRights(ns.FD())
	}
	data, err := proto.Marshal(req)
	if err != nil {
		return err
	}

	_, _, err = zc.conn.WriteMsgUnix(data, rights, nil)
	return err
}

func (zc *ztunnelConn) sendAndWaitForAck(req *pb.WorkloadRequest, netnsPath string) error {
	var ns *netns.NetNS
	if netnsPath != "" {
		var err error
		ns, err = netns.OpenPinned(netnsPath)
		if err != nil {
			return fmt.Errorf("failed to open netns: %w", err)
		}
		defer ns.Close()
	}

	if zc.readWriteDeadline > 0 {
		_ = zc.conn.SetDeadline(time.Now().Add(zc.readWriteDeadline))
		defer zc.conn.SetDeadline(time.Time{})
	}

	if err := zc.sendMsg(req, ns); err != nil {
		return err
	}

	resp, err := zc.readResponse()
	if err != nil {
		return err
	}

	if resp.GetAck() != nil && resp.GetAck().GetError() != "" {
		return fmt.Errorf("ztunnel responded with an ack error: %s", resp.GetAck().GetError())
	}

	return nil
}

// checkAlive detects peer closure on an otherwise idle ZDS socket without
// waiting for the next workload update. Because ztunnel never sends
// unsolicited messages, a read timeout confirms the peer is still connected.
func (zc *ztunnelConn) checkAlive(timeout time.Duration) error {
	if err := zc.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	defer zc.conn.SetReadDeadline(time.Time{})

	var buf [1]byte
	n, err := zc.conn.Read(buf[:])
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		return err
	}
	if n == 0 {
		return io.EOF
	}
	return fmt.Errorf("unexpected unsolicited data (%d bytes) from ztunnel", n)
}

func endpointToWorkload(ep *endpoint.Endpoint) (*pb.AddWorkload, error) {
	pod := ep.GetPod()
	if pod == nil {
		return nil, fmt.Errorf("endpoint %d has no pod metadata", ep.GetID16())
	}

	namespace := ep.GetK8sNamespace()
	name := ep.GetK8sPodName()
	svcAccount := pod.Spec.ServiceAccountName

	return &pb.AddWorkload{
		WorkloadInfo: &pb.WorkloadInfo{
			Namespace:      namespace,
			Name:           name,
			ServiceAccount: svcAccount,
		},
		Uid: string(pod.GetUID()),
	}, nil
}

type serverParams struct {
	cell.In

	Lifecycle cell.Lifecycle
	Logger    *slog.Logger
	Config    config.Config
	Metrics   *Metrics

	EndpointManager endpointmanager.EndpointManager

	// ZDSUnixAddr overrides the default ZDS unix socket address.
	// If empty, config.DefaultZtunnelUnixAddress is used.
	// This field is intended for testing purposes only.
	ZDSUnixAddr string `optional:"true"`
}

type serverOut struct {
	cell.Out
	*Server
	EndpointEnroller
}

// EndpointEnroller allows enrolling and disenrolling endpoints to/from the ztunnel.
type EndpointEnroller interface {
	SeedInitialSnapshot(ep ...*endpoint.Endpoint)
	EnrollEndpoint(ep *endpoint.Endpoint) error
	DisenrollEndpoint(ep *endpoint.Endpoint) error
}

var _ EndpointEnroller = &Server{}

type Server struct {
	l      *net.UnixListener
	logger *slog.Logger

	// Lock ordering: always acquire endpointCacheMutex before connsMutex.
	endpointCache      map[uint16]*endpoint.Endpoint
	endpointCacheMutex lock.Mutex

	conns      map[uint64]*ztunnelConn
	connsMutex lock.Mutex
	nextConnID uint64

	initialSnapshotSeeded chan struct{}
	metrics               *Metrics

	readWriteDeadline time.Duration
	keepaliveInterval time.Duration
	checkAliveTimeout time.Duration
}

type zdsUpdate struct {
	request   *pb.WorkloadRequest
	netnsPath string     // Path to network namespace; empty string if no netns needed
	errCh     chan error // Channel to signal if the update was sent successfully
}

// newZDSServer creates a new ZDS (Ztunnel Discovery Service) server that communicates
// with ztunnel over a Unix domain socket. For details on the ZDS protocol, see
// pkg/ztunnel/pb/zds_ztunnel.proto.
func newZDSServer(p serverParams) serverOut {
	if !p.Config.EnableZTunnel {
		return serverOut{}
	}
	if p.Metrics == nil {
		p.Metrics = NewMetrics()
	}
	p.Metrics.Enable()
	server := &Server{
		logger:                p.Logger,
		endpointCache:         make(map[uint16]*endpoint.Endpoint),
		conns:                 make(map[uint64]*ztunnelConn),
		initialSnapshotSeeded: make(chan struct{}),
		metrics:               p.Metrics,
		readWriteDeadline:     defaultReadWriteDeadline,
		keepaliveInterval:     defaultKeepaliveInterval,
		checkAliveTimeout:     defaultCheckAliveTimeout,
	}

	zdsUnixAddr := defaultZDSUnixAddress
	if p.ZDSUnixAddr != "" {
		zdsUnixAddr = p.ZDSUnixAddr
	}

	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	p.Lifecycle.Append(cell.Hook{
		OnStart: func(hc cell.HookContext) error {
			if !strings.HasPrefix(zdsUnixAddr, "@") {
				if err := os.RemoveAll(zdsUnixAddr); err != nil {
					return err
				}
				if err := os.MkdirAll(path.Dir(zdsUnixAddr), 0755); err != nil {
					return fmt.Errorf("failed to create ztunnel unix addr directory: %w", err)
				}
			}

			resolvedAddr, err := net.ResolveUnixAddr("unixpacket", zdsUnixAddr)
			if err != nil {
				return fmt.Errorf("failed to resolve ztunnel unix addr: %w", err)
			}

			server.l, err = net.ListenUnix("unixpacket", resolvedAddr)
			if err != nil {
				return fmt.Errorf("failed to listen on ztunnel unix addr: %w", err)
			}

			if !strings.HasPrefix(zdsUnixAddr, "@") {
				if err := os.Chmod(zdsUnixAddr, 0o600); err != nil {
					server.l.Close()
					return fmt.Errorf("failed to chmod ztunnel unix socket: %w", err)
				}
			}

			wg.Go(func() {
				server.Serve(ctx)
			})

			return nil
		},
		OnStop: func(hc cell.HookContext) error {
			cancel()
			wg.Wait()
			return nil
		},
	})

	out := serverOut{
		Server:           server,
		EndpointEnroller: server,
	}

	return out
}

func (s *Server) addConn(zc *ztunnelConn) {
	s.connsMutex.Lock()
	s.nextConnID++
	zc.id = s.nextConnID
	s.conns[zc.id] = zc
	s.connsMutex.Unlock()
}

func (s *Server) removeConn(zc *ztunnelConn) {
	s.connsMutex.Lock()
	delete(s.conns, zc.id)
	s.connsMutex.Unlock()
}

func (s *Server) snapshotConns() []*ztunnelConn {
	s.connsMutex.Lock()
	defer s.connsMutex.Unlock()

	conns := make([]*ztunnelConn, 0, len(s.conns))
	for _, zc := range s.conns {
		conns = append(conns, zc)
	}
	return conns
}

func (s *Server) activeConnCount() int {
	s.connsMutex.Lock()
	defer s.connsMutex.Unlock()
	return len(s.conns)
}

func (s *Server) Serve(ctx context.Context) {
	// Start a goroutine to close the listener when the context is canceled.
	// This will cause Accept() to return an error, unblocking the main loop.
	go func() {
		<-ctx.Done()
		s.l.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := s.l.AcceptUnix()
		if err != nil {
			// If the context is done, this is an expected error on shutdown.
			if ctx.Err() != nil {
				return
			}
			s.logger.Error("failed to accept connection", logfields.Error, err)
			return
		}

		// Allow overlapping ZDS connections during rolling replacement so the
		// replacement ztunnel can receive the full snapshot and become ready
		// while the outgoing ztunnel keeps serving and drains on SIGTERM.
		zc := &ztunnelConn{
			conn:              conn,
			updates:           make(chan zdsUpdate, defaultUpdateBufferSize),
			done:              make(chan struct{}),
			readWriteDeadline: s.readWriteDeadline,
		}

		wg.Go(func() {
			if err := s.handleConn(ctx, zc); err != nil {
				s.logger.Error("failed to handle connection", logfields.Error, err)
			}
		})
	}
}

func (s *Server) handleConn(ctx context.Context, zc *ztunnelConn) error {
	defer zc.Close()
	s.metrics.ConnectionActive.Inc()
	defer s.metrics.ConnectionActive.Dec()

	s.logger.Info("new ztunnel connection")

	hello, err := zc.readHello()
	if err != nil {
		return fmt.Errorf("failed to read hello from ztunnel: %w", err)
	}
	s.logger.Info("received hello from ztunnel", logfields.Version, hello.GetVersion())

	// Wait for initial snapshot to be seeded
	s.logger.Info("waiting for initial snapshot to be seeded")
	select {
	case <-s.initialSnapshotSeeded:
	case <-ctx.Done():
		s.logger.Info("context cancelled while waiting for initial snapshot")
		return nil
	}
	s.logger.Info("initial snapshot seeded, sending to ztunnel")

	// Atomically snapshot enrolled endpoints and register this connection so no
	// concurrent enrollment or disenrollment is missed between the snapshot and
	// live update delivery.
	s.endpointCacheMutex.Lock()
	snapshot := make([]*endpoint.Endpoint, 0, len(s.endpointCache))
	for _, ep := range s.endpointCache {
		snapshot = append(snapshot, ep)
	}
	s.addConn(zc)
	s.endpointCacheMutex.Unlock()

	defer func() {
		s.removeConn(zc)
		close(zc.done)
	}()

	// Send the initial snapshot to this connection without holding endpointCacheMutex.
	if err := s.sendInitialSnapshot(zc, snapshot); err != nil {
		return fmt.Errorf("failed to send initial snapshot: %w", err)
	}
	s.logger.Info("initial snapshot sent, processing updates")

	ticker := time.NewTicker(s.keepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case update := <-zc.updates:
			err := zc.sendAndWaitForAck(update.request, update.netnsPath)
			if update.errCh != nil {
				update.errCh <- err
				close(update.errCh)
			}
			if err != nil {
				return fmt.Errorf("failed to send update: %w", err)
			}

		case <-ticker.C:
			if err := zc.checkAlive(s.checkAliveTimeout); err != nil {
				if errors.Is(err, io.EOF) {
					s.logger.Info("ztunnel connection closed by peer")
					return nil
				}
				return fmt.Errorf("ztunnel connection keepalive failed: %w", err)
			}

		case <-ctx.Done():
			s.logger.Info("context cancelled, closing ztunnel connection")
			return nil
		}
	}
}

// broadcastUpdate fans out a workload update to every active ztunnel connection.
// During rolling replacement, an outgoing ztunnel may close while the replacement
// succeeds; callers succeed as long as at least one active connection ACKs.
func (s *Server) broadcastUpdate(conns []*ztunnelConn, req *pb.WorkloadRequest, netnsPath string) error {
	if len(conns) == 0 {
		return nil
	}

	type pendingResult struct {
		zc    *ztunnelConn
		errCh chan error
	}

	results := make([]pendingResult, 0, len(conns))
	var firstErr error
	succeeded := 0

	for _, zc := range conns {
		errCh := make(chan error, 1)
		update := zdsUpdate{
			request:   req,
			netnsPath: netnsPath,
			errCh:     errCh,
		}

		var enqueueTimer *time.Timer
		var timeoutCh <-chan time.Time
		if s.readWriteDeadline > 0 {
			enqueueTimer = time.NewTimer(s.readWriteDeadline)
			timeoutCh = enqueueTimer.C
		}

		select {
		case zc.updates <- update:
			results = append(results, pendingResult{zc: zc, errCh: errCh})
		case <-zc.done:
			if firstErr == nil {
				firstErr = fmt.Errorf("ztunnel connection %d closed before receiving update", zc.id)
			}
		case <-timeoutCh:
			if firstErr == nil {
				firstErr = fmt.Errorf("timed out enqueueing update to ztunnel connection %d", zc.id)
			}
		}

		if enqueueTimer != nil {
			enqueueTimer.Stop()
		}
	}

	for _, res := range results {
		select {
		case err := <-res.errCh:
			if err == nil {
				succeeded++
			} else {
				s.logger.Debug("failed to send ZDS update to connection",
					logfields.Error, err,
				)
				if firstErr == nil {
					firstErr = err
				}
			}
		case <-res.zc.done:
			// Check if an error was already delivered right before done closed.
			select {
			case err := <-res.errCh:
				if err == nil {
					succeeded++
				} else if firstErr == nil {
					firstErr = err
				}
			default:
				if firstErr == nil {
					firstErr = fmt.Errorf("ztunnel connection %d closed while awaiting ack", res.zc.id)
				}
			}
		}
	}

	if succeeded > 0 {
		return nil
	}
	return firstErr
}

func (s *Server) EnrollEndpoint(ep *endpoint.Endpoint) error {
	s.logger.Info("enrolling endpoint to ztunnel", logfields.EndpointID, ep.GetID16())
	s.metrics.EnrollmentTotal.Inc()

	// Check if endpoint is already enrolled
	s.endpointCacheMutex.Lock()
	if _, ok := s.endpointCache[ep.GetID16()]; ok {
		s.endpointCacheMutex.Unlock()
		s.logger.Info("endpoint already in ztunnel", logfields.EndpointID, ep.GetID16())
		return nil
	}
	s.endpointCacheMutex.Unlock()

	ns, err := netns.OpenPinned(ep.GetContainerNetnsPath())
	if err != nil {
		s.metrics.EnrollmentFailures.WithLabelValues("netns_failed").Inc()
		s.logger.Error("failed to open netns file",
			logfields.EndpointID, ep.GetID16(),
			logfields.Error, err,
		)
		return err
	}
	defer ns.Close()

	if err = ns.Do(func() error {
		return iptables.CreateInPodRules(s.logger, option.Config.EnableIPv4, option.Config.EnableIPv6)
	}); err != nil {
		s.metrics.EnrollmentFailures.WithLabelValues("iptables_failed").Inc()
		return fmt.Errorf("unable to setup iptable rules for ztunnel inpod mode: %w", err)
	}

	workload, err := endpointToWorkload(ep)
	if err != nil {
		s.metrics.EnrollmentFailures.WithLabelValues("conversion_failed").Inc()
		s.logger.Error("failed to convert endpoint to workload",
			logfields.EndpointID, ep.GetID16(),
			logfields.Error, err,
		)
		return err
	}

	req := &pb.WorkloadRequest{
		Payload: &pb.WorkloadRequest_Add{
			Add: workload,
		},
	}

	// Record in cache and capture active connections atomically so a connection
	// registering concurrently sees the endpoint either in its snapshot or via broadcast.
	s.endpointCacheMutex.Lock()
	if _, ok := s.endpointCache[ep.GetID16()]; ok {
		s.endpointCacheMutex.Unlock()
		s.logger.Info("endpoint already in ztunnel", logfields.EndpointID, ep.GetID16())
		return nil
	}
	s.endpointCache[ep.GetID16()] = ep
	conns := s.snapshotConns()
	s.endpointCacheMutex.Unlock()

	if err := s.broadcastUpdate(conns, req, ep.GetContainerNetnsPath()); err != nil {
		s.endpointCacheMutex.Lock()
		if cur, ok := s.endpointCache[ep.GetID16()]; ok && cur == ep {
			delete(s.endpointCache, ep.GetID16())
		}
		s.endpointCacheMutex.Unlock()
		s.metrics.EnrollmentFailures.WithLabelValues("send_failed").Inc()
		return fmt.Errorf("sending update failed: %w", err)
	}

	return nil
}

func (s *Server) DisenrollEndpoint(ep *endpoint.Endpoint) error {
	s.logger.Info("disenrolling endpoint from ztunnel", logfields.EndpointID, ep.GetID16())

	ns, err := netns.OpenPinned(ep.GetContainerNetnsPath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.logger.Error("failed to open netns file",
				logfields.EndpointID, ep.GetID16(),
				logfields.Error, err,
			)
			return err
		}
		s.logger.Debug("netns already removed before disenrollment, skipping iptables cleanup",
			logfields.EndpointID, ep.GetID16(),
		)
	} else {
		defer ns.Close()
		if err = ns.Do(func() error {
			return iptables.DeleteInPodRules(s.logger, option.Config.EnableIPv4, option.Config.EnableIPv6)
		}); err != nil {
			return fmt.Errorf("unable to remove iptable rules for ztunnel inpod mode: %w", err)
		}
	}

	pod := ep.GetPod()
	if pod == nil {
		s.logger.Error("endpoint has no pod metadata, cannot disenroll",
			logfields.EndpointID, ep.GetID16(),
		)
		return fmt.Errorf("endpoint %d has no pod metadata", ep.GetID16())
	}

	req := &pb.WorkloadRequest{
		Payload: &pb.WorkloadRequest_Del{
			Del: &pb.DelWorkload{
				Uid: string(pod.GetUID()),
			},
		},
	}

	s.endpointCacheMutex.Lock()
	delete(s.endpointCache, ep.GetID16())
	conns := s.snapshotConns()
	s.endpointCacheMutex.Unlock()

	if err := s.broadcastUpdate(conns, req, ""); err != nil {
		return fmt.Errorf("sending update failed: %w", err)
	}

	return nil
}

// SeedInitialSnapshot seeds the initial snapshot that will be sent to each new ztunnel connection.
// This should be called once to provide the initial state. Each new connection will automatically
// receive this snapshot, solving the reconnection problem.
func (s *Server) SeedInitialSnapshot(eps ...*endpoint.Endpoint) {
	s.logger.Info("seeding initial snapshot")
	s.endpointCacheMutex.Lock()
	defer s.endpointCacheMutex.Unlock()

	// Add all endpoints to the cache
	for _, ep := range eps {
		s.endpointCache[ep.GetID16()] = ep
	}

	close(s.initialSnapshotSeeded)
	s.logger.Info("initial snapshot seeded")
}

// sendInitialSnapshot sends the snapshot of enrolled endpoints to the given connection.
// This is called by handleConn for each new connection without holding endpointCacheMutex.
func (s *Server) sendInitialSnapshot(zc *ztunnelConn, snapshot []*endpoint.Endpoint) error {
	for _, ep := range snapshot {
		ns, err := netns.OpenPinned(ep.GetContainerNetnsPath())
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				s.logger.Warn("skipping vanished endpoint netns during initial snapshot",
					logfields.EndpointID, ep.GetID16(),
					logfields.Error, err,
				)
				continue
			}
			s.logger.Error("failed to open netns file",
				logfields.EndpointID, ep.GetID16(),
				logfields.Error, err,
			)
			return err
		}

		if err = ns.Do(func() error {
			return iptables.CreateInPodRules(s.logger, option.Config.EnableIPv4, option.Config.EnableIPv6)
		}); err != nil {
			ns.Close()
			return fmt.Errorf("unable to setup iptable rules for ztunnel inpod mode: %w", err)
		}
		ns.Close()

		workload, err := endpointToWorkload(ep)
		if err != nil {
			s.logger.Error("failed to convert endpoint to workload",
				logfields.EndpointID, ep.GetID16(),
				logfields.Error, err,
			)
			return err
		}

		req := &pb.WorkloadRequest{
			Payload: &pb.WorkloadRequest_Add{
				Add: workload,
			},
		}

		if err := zc.sendAndWaitForAck(req, ep.GetContainerNetnsPath()); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				s.logger.Warn("skipping endpoint whose netns vanished before send",
					logfields.EndpointID, ep.GetID16(),
					logfields.Error, err,
				)
				continue
			}
			return fmt.Errorf("failed to send endpoint message: %w", err)
		}
	}

	req := &pb.WorkloadRequest{
		Payload: &pb.WorkloadRequest_SnapshotSent{
			SnapshotSent: &pb.SnapshotSent{},
		},
	}

	if err := zc.sendAndWaitForAck(req, ""); err != nil {
		return fmt.Errorf("failed to send snapshot message: %w", err)
	}

	return nil
}

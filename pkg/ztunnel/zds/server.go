// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package zds

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"path"
	"sync"

	"github.com/cilium/hive/cell"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/pkg/datapath/iptables"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/netns"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/ztunnel/config"
	ztunnelIptables "github.com/cilium/cilium/pkg/ztunnel/iptables"
	"github.com/cilium/cilium/pkg/ztunnel/pb"
)

const (
	// defaultZDSUnixAddress is the default Unix socket address for the ZDS server.
	defaultZDSUnixAddress = "/var/run/cilium/ztunnel.sock"

	// A caller can stop waiting before the transport finishes an ACK.
	updateTimeout = 5 * time.Second
	ackTimeout    = 10 * time.Second
)

type ztunnelConn struct {
	conn *net.UnixConn
}

func (zc *ztunnelConn) Close() error {
	return zc.conn.Close()
}

func (zc *ztunnelConn) readHello() (*pb.ZdsHello, error) {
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

	if err := zc.conn.SetDeadline(time.Now().Add(ackTimeout)); err != nil {
		return err
	}
	if err := zc.sendMsg(req, ns); err != nil {
		return err
	}

	resp, err := zc.readResponse()
	if err != nil {
		return fmt.Errorf("%w: %w", errUnconfirmed, err)
	}

	if resp.GetAck() == nil {
		return errUnconfirmed
	}
	if resp.GetAck().GetError() != "" {
		return fmt.Errorf("%w: %s", errRejected, resp.GetAck().GetError())
	}

	return nil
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
	Health    cell.Health
	Logger    *slog.Logger
	Config    config.Config
	Metrics   *Metrics

	EndpointManager endpointmanager.EndpointManager
	IPTables        iptables.Runner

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

	// The cache contains only seeded or acknowledged endpoints. Pending
	// changes and the active connection flag share the same mutex.
	endpointCache      map[uint16]*endpoint.Endpoint
	byUID              map[string]*endpoint.Endpoint // secondary index of endpointCache
	pending            map[string]*zdsUpdate
	connected          bool
	snapshotAcked      bool
	endpointCacheMutex lock.Mutex

	// Serialize local rule changes for one endpoint, never socket I/O.
	rules lock.KeyedMutex[string]
	// Serialize the caller's timeout report with the connection handler's
	// recovery report. Never call the health reporter under endpointCacheMutex.
	healthMutex           lock.Mutex
	health                cell.Health
	updateProblem         error
	updates               chan struct{} // coalesced wakeup, never a queue of wire messages
	initialSnapshotSeeded chan struct{}
	metrics               *Metrics
	iptables              iptables.Runner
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
		updates:               make(chan struct{}, 1),
		pending:               make(map[string]*zdsUpdate),
		byUID:                 make(map[string]*endpoint.Endpoint),
		health:                p.Health,
		endpointCache:         make(map[uint16]*endpoint.Endpoint),
		initialSnapshotSeeded: make(chan struct{}),
		metrics:               p.Metrics,
		iptables:              p.IPTables,
	}

	zdsUnixAddr := defaultZDSUnixAddress
	if p.ZDSUnixAddr != "" {
		zdsUnixAddr = p.ZDSUnixAddr
	}

	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	p.Lifecycle.Append(cell.Hook{
		OnStart: func(hc cell.HookContext) error {
			err := os.RemoveAll(zdsUnixAddr)
			if err != nil {
				return err
			}

			// if we need to create the basedir for the zdsUnixAddr, do it
			if err := os.MkdirAll(path.Dir(zdsUnixAddr), 0755); err != nil {
				return fmt.Errorf("failed to create ztunnel unix addr directory: %w", err)
			}

			resolvedAddr, err := net.ResolveUnixAddr("unixpacket", zdsUnixAddr)
			if err != nil {
				return fmt.Errorf("failed to resolve ztunnel unix addr: %w", err)
			}

			server.l, err = net.ListenUnix("unixpacket", resolvedAddr)
			if err != nil {
				return fmt.Errorf("failed to listen on ztunnel unix addr: %w", err)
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

func (s *Server) Serve(ctx context.Context) {
	// Start a goroutine to close the listener when the context is canceled.
	// This will cause Accept() to return an error, unblocking the main loop.
	go func() {
		<-ctx.Done()
		s.l.Close()
	}()

	var cancelPrevConn context.CancelFunc
	var wg sync.WaitGroup

	for {
		conn, err := s.l.AcceptUnix()
		if err != nil {
			// If the context is done, this is an expected error on shutdown.
			if ctx.Err() != nil {
				wg.Wait() // Wait for active connection to finish
				return
			}
			s.logger.Error("failed to accept connection", logfields.Error, err)
			return
		}

		// Cancel the previous connection if it exists.
		// This causes the old handleConn to exit immediately via context.Done()
		// Only one connection will be actively reading from s.updates at a time.
		if cancelPrevConn != nil {
			s.logger.Info("canceling previous ztunnel connection for new connection")
			cancelPrevConn()
			wg.Wait() // Finish the previous session before taking a new snapshot.
		}

		zc := &ztunnelConn{conn: conn}
		connCtx, cancel := context.WithCancel(ctx)
		cancelPrevConn = cancel

		wg.Go(func() {
			defer cancel()
			if err := s.handleConn(connCtx, zc); err != nil && connCtx.Err() == nil {
				s.logger.Error("failed to handle connection", logfields.Error, err)
			}
		})
	}
}

func (s *Server) handleConn(ctx context.Context, zc *ztunnelConn) (result error) {
	defer func() {
		if result != nil && ctx.Err() == nil && s.health != nil {
			s.healthMutex.Lock()
			s.updateProblem = errDisconnected
			s.health.Degraded("ztunnel connection failed", result)
			s.healthMutex.Unlock()
		}
	}()
	defer zc.Close()
	stop := context.AfterFunc(ctx, func() { zc.Close() })
	defer stop()
	s.metrics.ConnectionActive.Inc()
	defer s.metrics.ConnectionActive.Dec()

	s.logger.Info("new ztunnel connection")

	if err := zc.conn.SetReadDeadline(time.Now().Add(ackTimeout)); err != nil {
		return err
	}
	hello, err := zc.readHello()
	if err != nil {
		return fmt.Errorf("failed to read hello from ztunnel: %w", err)
	}
	s.logger.Info("received hello from ztunnel", logfields.Version, hello.GetVersion())

	// Wait for initial snapshot to be seeded
	s.logger.Info("waiting for initial snapshot to be seeded")
	select {
	case <-ctx.Done():
		return nil
	case <-s.initialSnapshotSeeded:
	}
	s.logger.Info("initial snapshot seeded, sending to ztunnel")

	// Send the initial snapshot to this connection
	defer func() { s.disconnect(result) }()
	if err := s.sendInitialSnapshot(ctx, zc); err != nil {
		return fmt.Errorf("failed to send initial snapshot: %w", err)
	}
	s.logger.Info("initial snapshot sent, processing updates")

	for {
		if err := s.flushUpdates(ctx, zc, false); err != nil {
			return fmt.Errorf("failed to send update: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-s.updates:
		}
	}
}

func (s *Server) EnrollEndpoint(ep *endpoint.Endpoint) error {
	s.logger.Info("enrolling endpoint to ztunnel", logfields.EndpointID, ep.GetID16())
	s.metrics.EnrollmentTotal.Inc()

	update, err := s.prepareUpdate(ep, true)
	if err != nil {
		return err
	}
	if err := s.waitForUpdate(update); err != nil {
		s.metrics.EnrollmentFailures.WithLabelValues("send_failed").Inc()
		return fmt.Errorf("sending update failed: %w", err)
	}
	return nil
}

// installInPodRules runs under the per-endpoint rules lock.
func (s *Server) installInPodRules(ep *endpoint.Endpoint) error {
	ns, err := netns.OpenPinned(ep.GetContainerNetnsPath())
	if err != nil {
		s.metrics.EnrollmentFailures.WithLabelValues("netns_failed").Inc()
		return fmt.Errorf("failed to open netns: %w", err)
	}
	defer ns.Close()
	if err := ns.Do(func() error {
		return ztunnelIptables.CreateInPodRules(s.logger, s.iptables, option.Config.EnableIPv4, option.Config.EnableIPv6)
	}); err != nil {
		s.metrics.EnrollmentFailures.WithLabelValues("iptables_failed").Inc()
		return fmt.Errorf("unable to setup iptable rules for ztunnel inpod mode: %w", err)
	}
	return nil
}

// removeInPodRules skips cleanup when the runtime has already removed the netns.
func (s *Server) removeInPodRules(ep *endpoint.Endpoint) error {
	ns, err := netns.OpenPinned(ep.GetContainerNetnsPath())
	if errors.Is(err, os.ErrNotExist) {
		s.logger.Info("netns already gone, skipping in-pod cleanup during disenroll",
			logfields.EndpointID, ep.GetID16(),
		)
		return nil
	}
	if err != nil {
		s.logger.Error("failed to open netns file",
			logfields.EndpointID, ep.GetID16(),
			logfields.Error, err,
		)
		return err
	}
	defer ns.Close()

	if err := ns.Do(func() error {
		return ztunnelIptables.DeleteInPodRules(s.iptables, option.Config.EnableIPv4, option.Config.EnableIPv6)
	}); err != nil {
		return fmt.Errorf("unable to remove iptable rules for ztunnel inpod mode: %w", err)
	}
	return nil
}

func (s *Server) DisenrollEndpoint(ep *endpoint.Endpoint) error {
	s.logger.Info("disenrolling endpoint from ztunnel", logfields.EndpointID, ep.GetID16())

	update, err := s.prepareUpdate(ep, false)
	if err != nil {
		return err
	}
	return s.waitForUpdate(update)
}

// SeedInitialSnapshot seeds the initial snapshot that will be sent to each new ztunnel connection.
// This should be called once to provide the initial state. Each new connection will automatically
// receive this snapshot, solving the reconnection problem.
func (s *Server) SeedInitialSnapshot(eps ...*endpoint.Endpoint) {
	s.logger.Info("seeding initial snapshot")
	s.endpointCacheMutex.Lock()
	defer s.endpointCacheMutex.Unlock()

	// A change after Subscribe takes precedence over the startup enumeration.
	for _, ep := range eps {
		pod := ep.GetPod()
		if pod == nil || pod.GetUID() == "" || s.pending[string(pod.GetUID())] != nil {
			continue
		}
		s.rememberLocked(string(pod.GetUID()), ep)
	}
	for uid, update := range s.pending {
		if !update.add {
			update.finish(errDisconnected)
			delete(s.pending, uid)
		}
	}

	close(s.initialSnapshotSeeded)
	s.logger.Info("initial snapshot seeded")
}

// sendInitialSnapshot sends the seeded initial snapshot to the given connection.
// This is called by handleConn for each new connection.
func (s *Server) sendInitialSnapshot(ctx context.Context, zc *ztunnelConn) error {
	s.endpointCacheMutex.Lock()
	s.connected = true
	snapshot := maps.Clone(s.endpointCache)
	s.endpointCacheMutex.Unlock()

	for id, ep := range snapshot {
		if err := ctx.Err(); err != nil {
			return err
		}
		send, err := s.prepareSnapshotEndpoint(id, ep)
		if err != nil {
			return err
		}
		if !send {
			continue
		}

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

		path := ep.GetContainerNetnsPath()
		if err := zc.sendAndWaitForAck(req, path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				s.forgetEndpoint(ep)
				continue
			}
			if errors.Is(err, errRejected) {
				// Do not revive an endpoint deleted or replaced during the ACK.
				uid := workload.GetUid()
				s.endpointCacheMutex.Lock()
				current := s.endpointCache[id] == ep && s.pending[uid] == nil
				if current {
					s.forgetLocked(ep)
					s.pending[uid] = rejectedAdd(ep, uid, path)
				}
				s.endpointCacheMutex.Unlock()
				if current {
					s.logger.Error("ztunnel rejected snapshot enrollment",
						logfields.EndpointID, id,
						logfields.Error, err,
					)
					s.reportUpdates(false)
				}
				continue
			}
			return fmt.Errorf("failed to send endpoint message: %w", err)
		}
	}

	// An Add with a lost ACK or a local retry by the peer may already
	// be active. Resynchronize it before SnapshotSent can remove it.
	if err := s.flushUpdates(ctx, zc, true); err != nil {
		return err
	}
	req := &pb.WorkloadRequest{
		Payload: &pb.WorkloadRequest_SnapshotSent{
			SnapshotSent: &pb.SnapshotSent{},
		},
	}

	if err := zc.sendAndWaitForAck(req, ""); err != nil {
		return fmt.Errorf("failed to send snapshot message: %w", err)
	}
	s.reportSnapshot()

	return nil
}

// Recheck the snapshot under the same rules lock as DisenrollEndpoint.
// A concurrent delete must not be followed by reinstalling in-pod rules.
func (s *Server) prepareSnapshotEndpoint(id uint16, ep *endpoint.Endpoint) (bool, error) {
	pod := ep.GetPod()
	if pod == nil {
		return false, fmt.Errorf("endpoint %d has no pod metadata", id)
	}
	unlock := s.rules.Lock(string(pod.GetUID()))
	defer unlock()
	s.endpointCacheMutex.Lock()
	current := s.endpointCache[id] == ep
	s.endpointCacheMutex.Unlock()
	if !current {
		return false, nil
	}
	if ep.IsAlive() {
		err := s.installInPodRules(ep)
		if !errors.Is(err, os.ErrNotExist) {
			return err == nil, err
		}
	}
	s.forgetEndpoint(ep)
	return false, nil
}

func (s *Server) forgetEndpoint(ep *endpoint.Endpoint) {
	s.endpointCacheMutex.Lock()
	s.forgetLocked(ep)
	s.endpointCacheMutex.Unlock()
}

// Keep both indexes consistent when a pod is recreated or an ID is reused.
// The caller holds endpointCacheMutex.
func (s *Server) rememberLocked(uid string, ep *endpoint.Endpoint) {
	if old := s.endpointCache[ep.GetID16()]; old != nil {
		s.forgetLocked(old)
	}
	if old := s.byUID[uid]; old != nil {
		s.forgetLocked(old)
	}
	s.endpointCache[ep.GetID16()] = ep
	s.byUID[uid] = ep
}

func (s *Server) forgetLocked(ep *endpoint.Endpoint) {
	if s.endpointCache[ep.GetID16()] == ep {
		delete(s.endpointCache, ep.GetID16())
	}
	if pod := ep.GetPod(); pod != nil && s.byUID[string(pod.GetUID())] == ep {
		delete(s.byUID, string(pod.GetUID()))
	}
}

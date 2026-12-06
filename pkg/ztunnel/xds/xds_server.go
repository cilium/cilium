// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xds

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/node/addressing"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/ztunnel/ca"
	"github.com/cilium/cilium/pkg/ztunnel/pb"
	"github.com/cilium/cilium/pkg/ztunnel/table"

	v3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
)

const (
	// xdsTypeURLAddress is the Aggregated Discovery Service (ADS) type URL
	// signaling a subscription to workload and services.
	xdsTypeURLAddress = "type.googleapis.com/istio.workload.Address"
	// xdsTypeURLAuthorization is the type URL signaling a subscription to
	// authorization policies.
	xdsTypeURLAuthorization = "type.googleapis.com/istio.security.Authorization"

	// defaultXDSUnixAddress is the Unix domain socket used by non-hostNetwork
	// ztunnel pods for local xDS discovery.
	defaultXDSUnixAddress = "/var/run/cilium/ztunnel-xds.sock"

	// defaultCATokenPath is the node-local root-only bearer token file used to
	// authenticate non-hostNetwork ztunnel pods to the node-IP CA service.
	defaultCATokenPath = "/var/run/cilium/ztunnel-ca.token"

	// defaultTCPPort is the TCP port used for TLS-secured CA and legacy
	// loopback xDS requests.
	defaultTCPPort = "15012"

	caTokenNumBytes = 32

	minStreamEndpointEventBufferSize = 64
	defaultStreamSendTimeout         = 5 * time.Second
)

var _ v3.AggregatedDiscoveryServiceServer = (*Server)(nil)

type streamSubscriber struct {
	id     uint64
	ch     chan *EndpointEvent
	done   <-chan struct{}
	cancel context.CancelFunc
}

// Server is the xDS control plane for the stand-alone ztunnel proxy.
//
// It serves xDS discovery over a root-only node-local Unix domain socket,
// preserves a loopback-only TLS gRPC listener (xDS + CA) for legacy
// host-networked proxies during rolling upgrades, and serves a separate
// CA-only TLS gRPC listener on node-local internal IP addresses authenticated
// with a per-node root-only bearer token.
type Server struct {
	udsL           net.Listener
	udsServer      *grpc.Server
	loopbackLs     []net.Listener
	loopbackServer *grpc.Server
	nodeCALs       []net.Listener
	nodeCAServer   *grpc.Server

	log                       *slog.Logger
	epManager                 endpointmanager.EndpointManager
	localNodeStore            *node.LocalNodeStore
	k8sCiliumEndpointsWatcher CiliumEndpointsWatcher
	db                        *statedb.DB
	enrolledNamespaceTable    statedb.RWTable[*table.EnrolledNamespace]

	// endpointEventChan receives namespace enrollment/removal events from
	// EnrollmentReconciler and fans them out to every active xDS stream.
	endpointEventChan chan *EndpointEvent
	streamBufSize     int
	streamSendTimeout time.Duration

	streamsMu    lock.Mutex
	streams      map[uint64]streamSubscriber
	nextStreamID uint64
	stopped      bool

	dispatchOnce sync.Once
	stopOnce     sync.Once
	stopCh       chan struct{}
	wg           sync.WaitGroup

	// Per-node bearer token required by nodeCAServer. Written once in Serve
	// before nodeCAServer goroutines start.
	caToken string

	// Overridable fields for unit tests.
	udsAddr             string
	caTokenPath         string
	loopbackListenAddrs []string
	nodeCAListenAddrs   []string
	caServer            pb.IstioCertificateServiceServer
	tlsCreds            credentials.TransportCredentials

	metrics *Metrics
	v3.UnimplementedAggregatedDiscoveryServiceServer
}

func newServer(
	log *slog.Logger,
	db *statedb.DB,
	EPManager endpointmanager.EndpointManager,
	localNodeStore *node.LocalNodeStore,
	k8sCiliumEndpointsWatcher CiliumEndpointsWatcher,
	enrolledNamespaceTable statedb.RWTable[*table.EnrolledNamespace],
	endpointEventChanBufferSize int,
	metrics *Metrics,
) *Server {
	streamBufSize := max(endpointEventChanBufferSize, minStreamEndpointEventBufferSize)
	return &Server{
		log:                       log,
		k8sCiliumEndpointsWatcher: k8sCiliumEndpointsWatcher,
		epManager:                 EPManager,
		localNodeStore:            localNodeStore,
		db:                        db,
		enrolledNamespaceTable:    enrolledNamespaceTable,
		endpointEventChan:         make(chan *EndpointEvent, endpointEventChanBufferSize),
		streamBufSize:             streamBufSize,
		streamSendTimeout:         defaultStreamSendTimeout,
		streams:                   make(map[uint64]streamSubscriber),
		stopCh:                    make(chan struct{}),
		udsAddr:                   defaultXDSUnixAddress,
		caTokenPath:               defaultCATokenPath,
		metrics:                   metrics,
	}
}

func (x *Server) ensureDispatcherStarted() {
	x.dispatchOnce.Do(func() {
		x.wg.Go(func() {
			x.dispatchEndpointEvents()
		})
	})
}

func (x *Server) dispatchEndpointEvents() {
	for {
		select {
		case <-x.stopCh:
			return
		case ev, ok := <-x.endpointEventChan:
			if !ok {
				return
			}
			subs := x.snapshotStreams()
			var slow []streamSubscriber
			// Deliver immediately to all ready streams so a slow or draining
			// stream never blocks a healthy overlapping replacement stream.
			for _, sub := range subs {
				select {
				case sub.ch <- ev:
				case <-sub.done:
				default:
					slow = append(slow, sub)
				}
			}
			for _, sub := range slow {
				timeout := x.streamSendTimeout
				if timeout <= 0 {
					timeout = defaultStreamSendTimeout
				}
				timer := time.NewTimer(timeout)
				select {
				case sub.ch <- ev:
					timer.Stop()
				case <-sub.done:
					timer.Stop()
				case <-x.stopCh:
					timer.Stop()
					return
				case <-timer.C:
					x.log.Warn("cancelling stalled ztunnel xDS stream after event buffer remained full",
						logfields.ID, sub.id,
					)
					x.removeStream(sub.id)
					if sub.cancel != nil {
						sub.cancel()
					}
				}
			}
		}
	}
}

func (x *Server) addStream(done <-chan struct{}, cancel context.CancelFunc, ch chan *EndpointEvent) (uint64, bool) {
	x.streamsMu.Lock()
	defer x.streamsMu.Unlock()

	if x.stopped {
		return 0, false
	}

	x.nextStreamID++
	id := x.nextStreamID
	x.streams[id] = streamSubscriber{id: id, ch: ch, done: done, cancel: cancel}
	return id, true
}

func (x *Server) stopStreams() {
	x.streamsMu.Lock()
	x.stopped = true
	subs := make([]streamSubscriber, 0, len(x.streams))
	for _, sub := range x.streams {
		subs = append(subs, sub)
	}
	clear(x.streams)
	x.streamsMu.Unlock()

	for _, sub := range subs {
		if sub.cancel != nil {
			sub.cancel()
		}
	}
}

func (x *Server) removeStream(id uint64) {
	x.streamsMu.Lock()
	delete(x.streams, id)
	x.streamsMu.Unlock()
}

func (x *Server) snapshotStreams() []streamSubscriber {
	x.streamsMu.Lock()
	defer x.streamsMu.Unlock()

	subs := make([]streamSubscriber, 0, len(x.streams))
	for _, sub := range x.streams {
		subs = append(subs, sub)
	}
	return subs
}

func keepaliveServerOptions() []grpc.ServerOption {
	// keepalive options match config values from:
	// https://github.com/istio/istio/blob/b68cd04f9f132c1361d62eb14125e915e8011428/pkg/keepalive/options.go#L45
	// Without these, our grpc server will eventually send a Go Away message to ztunnel, killing the connection.
	return []grpc.ServerOption{
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime: 15 * time.Second,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:                  30 * time.Second,
			Timeout:               10 * time.Second,
			MaxConnectionAge:      time.Duration(math.MaxInt64), // INFINITY
			MaxConnectionAgeGrace: 10 * time.Second,
		}),
	}
}

func nodeInternalIPs(localNode node.LocalNode, enableIPv4, enableIPv6 bool) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	var ips []netip.Addr

	addIP := func(raw net.IP) {
		if len(raw) == 0 {
			return
		}
		addr, ok := netip.AddrFromSlice(raw)
		if !ok {
			return
		}
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() {
			return
		}
		if addr.Is4() && !enableIPv4 {
			return
		}
		if addr.Is6() && !enableIPv6 {
			return
		}
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		ips = append(ips, addr)
	}

	for _, addr := range localNode.IPAddresses {
		if addr.Type == addressing.NodeInternalIP {
			addIP(addr.IP)
		}
	}

	if len(ips) == 0 {
		if enableIPv4 {
			addIP(localNode.GetNodeIP(false))
		}
		if enableIPv6 {
			addIP(localNode.GetNodeIP(true))
		}
	}

	return ips
}

func collectLoopbackListenAddrs(port string, enableIPv4, enableIPv6 bool) []string {
	var addrs []string
	// Preserve loopback listeners for legacy host-networked ztunnel pods during rolling upgrades.
	if enableIPv4 || !enableIPv6 {
		addrs = append(addrs, net.JoinHostPort("127.0.0.1", port))
	}
	if enableIPv6 {
		addrs = append(addrs, net.JoinHostPort("::1", port))
	}
	return addrs
}

func collectNodeCAListenAddrs(localNode *node.LocalNode, port string, enableIPv4, enableIPv6 bool) []string {
	if localNode == nil {
		return nil
	}
	ips := nodeInternalIPs(*localNode, enableIPv4, enableIPv6)
	addrs := make([]string, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, net.JoinHostPort(ip.String(), port))
	}
	return addrs
}

func ipFamiliesFromConfig() (enableIPv4, enableIPv6 bool) {
	enableIPv4 = true
	enableIPv6 = false
	if option.Config != nil {
		enableIPv4 = option.Config.EnableIPv4
		enableIPv6 = option.Config.EnableIPv6
	}
	return enableIPv4, enableIPv6
}

func (x *Server) resolveLoopbackListenAddrs() []string {
	if x.loopbackListenAddrs != nil {
		return x.loopbackListenAddrs
	}
	enableIPv4, enableIPv6 := ipFamiliesFromConfig()
	return collectLoopbackListenAddrs(defaultTCPPort, enableIPv4, enableIPv6)
}

func (x *Server) resolveNodeCAListenAddrs(ctx context.Context) []string {
	if x.nodeCAListenAddrs != nil {
		return x.nodeCAListenAddrs
	}
	enableIPv4, enableIPv6 := ipFamiliesFromConfig()

	var localNode *node.LocalNode
	if x.localNodeStore != nil {
		ln, err := x.localNodeStore.Get(ctx)
		if err != nil {
			x.log.Warn("failed to get local node addresses for ztunnel CA listener", logfields.Error, err)
		} else {
			localNode = &ln
		}
	}

	return collectNodeCAListenAddrs(localNode, defaultTCPPort, enableIPv4, enableIPv6)
}

func generateCAToken() (string, error) {
	raw := make([]byte, caTokenNumBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("failed to generate ztunnel CA token: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

func writeCATokenFile(path, token string) error {
	if path == "" {
		return fmt.Errorf("ztunnel CA token path must not be empty")
	}
	if token == "" {
		return fmt.Errorf("ztunnel CA token must not be empty")
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create ztunnel CA token directory %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".ztunnel-ca.token.*")
	if err != nil {
		return fmt.Errorf("failed to create temporary ztunnel CA token file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to set permissions on ztunnel CA token file: %w", err)
	}
	if _, err := tmp.WriteString(token); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write ztunnel CA token file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to sync ztunnel CA token file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close ztunnel CA token file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("failed to replace ztunnel CA token file %s: %w", path, err)
	}

	cleanup = false
	return nil
}

func isTLSPeer(p *peer.Peer) bool {
	if p == nil || p.AuthInfo == nil {
		return false
	}
	switch p.AuthInfo.(type) {
	case credentials.TLSInfo, *credentials.TLSInfo:
		return true
	default:
		return false
	}
}

func authorizeLoopbackPeer(ctx context.Context) error {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.Addr == nil {
		return status.Error(codes.PermissionDenied, "missing peer address")
	}
	if !isTLSPeer(p) {
		return status.Error(codes.Unauthenticated, "TLS transport required")
	}

	addrPort, err := netip.ParseAddrPort(p.Addr.String())
	if err != nil {
		return status.Error(codes.PermissionDenied, "invalid peer address")
	}

	if !addrPort.Addr().Unmap().IsLoopback() {
		return status.Error(codes.PermissionDenied, "loopback peer required")
	}
	return nil
}

func (x *Server) unaryLoopbackPeerInterceptor(
	ctx context.Context,
	req any,
	_ *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	if err := authorizeLoopbackPeer(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (x *Server) streamLoopbackPeerInterceptor(
	srv any,
	ss grpc.ServerStream,
	_ *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	if err := authorizeLoopbackPeer(ss.Context()); err != nil {
		return err
	}
	return handler(srv, ss)
}

func (x *Server) authorizeNodeCAPeer(ctx context.Context) error {
	p, ok := peer.FromContext(ctx)
	if !ok || !isTLSPeer(p) {
		return status.Error(codes.Unauthenticated, "TLS transport required")
	}

	expected := x.caToken
	if expected == "" {
		return status.Error(codes.Unauthenticated, "CA authentication token unavailable")
	}

	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing authentication metadata")
	}

	authHeaders := md.Get("authorization")
	if len(authHeaders) != 1 {
		return status.Error(codes.Unauthenticated, "missing or ambiguous authorization header")
	}

	token, ok := strings.CutPrefix(authHeaders[0], "Bearer ")
	if !ok || token == "" {
		return status.Error(codes.Unauthenticated, "invalid authorization scheme")
	}

	if subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
		return status.Error(codes.Unauthenticated, "invalid authentication credentials")
	}

	return nil
}

func (x *Server) unaryNodeCAAuthInterceptor(
	ctx context.Context,
	req any,
	_ *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	if err := x.authorizeNodeCAPeer(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (x *Server) streamNodeCAAuthInterceptor(
	srv any,
	ss grpc.ServerStream,
	_ *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	if err := x.authorizeNodeCAPeer(ss.Context()); err != nil {
		return err
	}
	return handler(srv, ss)
}

// Serve creates the listening gRPC services (UDS for node-local xDS, loopback
// TLS for legacy host-networked compatibility, and bearer-authenticated CA-only
// TLS on node-local internal IPs) and launches them in background goroutines.
//
// Server.GracefulStop() stops all running gRPC servers and closes listeners.
func (x *Server) Serve(ctx context.Context) error {
	x.ensureDispatcherStarted()

	caSrv := x.caServer
	if caSrv == nil {
		var err error
		// Note: this initialization could technically be done during
		// construction, but due to hive/cell needing construction to happen
		// without side effects, do it right before serving.
		caSrv, err = ca.NewServer(x.log, x.epManager)
		if err != nil {
			return fmt.Errorf("failed to initialize CA: %w", err)
		}
	}

	creds := x.tlsCreds
	if creds == nil {
		var err error
		creds, err = ca.LoadServerTLSCredentials()
		if err != nil {
			return fmt.Errorf("failed to create gRPC TLS credentials: %w", err)
		}
	}

	var (
		udsL       net.Listener
		udsSrv     *grpc.Server
		loopbackLs []net.Listener
		loopSrv    *grpc.Server
		nodeCALs   []net.Listener
		nodeCASrv  *grpc.Server
	)

	cleanupOnErr := func() {
		for _, l := range nodeCALs {
			_ = l.Close()
		}
		for _, l := range loopbackLs {
			_ = l.Close()
		}
		if udsL != nil {
			_ = udsL.Close()
			if x.udsAddr != "" && !strings.HasPrefix(x.udsAddr, "@") {
				_ = os.Remove(x.udsAddr)
			}
		}
		x.caToken = ""
	}

	// Start the UDS plaintext gRPC server for node-local xDS (and forward-compatible CA).
	if x.udsAddr != "" {
		if !strings.HasPrefix(x.udsAddr, "@") {
			if err := os.RemoveAll(x.udsAddr); err != nil {
				return fmt.Errorf("failed to clean stale ztunnel xDS unix socket %s: %w", x.udsAddr, err)
			}
			if err := os.MkdirAll(filepath.Dir(x.udsAddr), 0o755); err != nil {
				return fmt.Errorf("failed to create ztunnel xDS unix socket directory: %w", err)
			}
		}

		var err error
		udsL, err = net.Listen("unix", x.udsAddr)
		if err != nil {
			return fmt.Errorf("failed to listen on ztunnel xDS unix socket %s: %w", x.udsAddr, err)
		}
		if !strings.HasPrefix(x.udsAddr, "@") {
			if err := os.Chmod(x.udsAddr, 0o600); err != nil {
				cleanupOnErr()
				return fmt.Errorf("failed to chmod ztunnel xDS unix socket %s: %w", x.udsAddr, err)
			}
		}

		udsSrv = grpc.NewServer(keepaliveServerOptions()...)
		pb.RegisterIstioCertificateServiceServer(udsSrv, caSrv)
		v3.RegisterAggregatedDiscoveryServiceServer(udsSrv, x)
	}

	// Bind loopback-only TLS gRPC listeners serving CA + xDS for legacy
	// host-networked ztunnel compatibility during rolling upgrades.
	loopbackAddrs := x.resolveLoopbackListenAddrs()
	if len(loopbackAddrs) > 0 {
		loopOpts := append([]grpc.ServerOption{
			grpc.Creds(creds),
			grpc.UnaryInterceptor(x.unaryLoopbackPeerInterceptor),
			grpc.StreamInterceptor(x.streamLoopbackPeerInterceptor),
		}, keepaliveServerOptions()...)
		loopSrv = grpc.NewServer(loopOpts...)
		pb.RegisterIstioCertificateServiceServer(loopSrv, caSrv)
		v3.RegisterAggregatedDiscoveryServiceServer(loopSrv, x)

		for _, addr := range loopbackAddrs {
			l, err := net.Listen("tcp", addr)
			if err != nil {
				cleanupOnErr()
				return fmt.Errorf("failed to listen on ztunnel loopback gRPC address %s: %w", addr, err)
			}
			loopbackLs = append(loopbackLs, l)
		}
	}

	// Bind node-IP CA-only TLS listeners. Never expose xDS on node internal IPs;
	// every RPC requires TLS plus a per-node root-only bearer token.
	nodeCAAddrs := x.resolveNodeCAListenAddrs(ctx)
	if len(nodeCAAddrs) > 0 {
		nodeCAOpts := append([]grpc.ServerOption{
			grpc.Creds(creds),
			grpc.UnaryInterceptor(x.unaryNodeCAAuthInterceptor),
			grpc.StreamInterceptor(x.streamNodeCAAuthInterceptor),
		}, keepaliveServerOptions()...)
		nodeCASrv = grpc.NewServer(nodeCAOpts...)
		pb.RegisterIstioCertificateServiceServer(nodeCASrv, caSrv)

		for _, addr := range nodeCAAddrs {
			l, err := net.Listen("tcp", addr)
			if err != nil {
				cleanupOnErr()
				return fmt.Errorf("failed to listen on ztunnel node-IP CA address %s: %w", addr, err)
			}
			nodeCALs = append(nodeCALs, l)
		}

		token, err := generateCAToken()
		if err != nil {
			cleanupOnErr()
			return err
		}
		if err := writeCATokenFile(x.caTokenPath, token); err != nil {
			cleanupOnErr()
			return err
		}
		x.caToken = token
	}

	x.udsL = udsL
	x.udsServer = udsSrv
	x.loopbackLs = loopbackLs
	x.loopbackServer = loopSrv
	x.nodeCALs = nodeCALs
	x.nodeCAServer = nodeCASrv

	if x.udsServer != nil && x.udsL != nil {
		srv := x.udsServer
		listener := x.udsL
		x.wg.Go(func() {
			if err := srv.Serve(listener); err != nil {
				x.log.Error("UDS gRPC server error", logfields.Error, err)
			}
		})
	}

	for _, l := range x.loopbackLs {
		listener := l
		srv := x.loopbackServer
		x.wg.Go(func() {
			if err := srv.Serve(listener); err != nil {
				x.log.Error("loopback gRPC server error", logfields.Address, listener.Addr().String(), logfields.Error, err)
			}
		})
	}

	for _, l := range x.nodeCALs {
		listener := l
		srv := x.nodeCAServer
		x.wg.Go(func() {
			if err := srv.Serve(listener); err != nil {
				x.log.Error("node-IP CA gRPC server error", logfields.Address, listener.Addr().String(), logfields.Error, err)
			}
		})
	}

	x.log.Info("zTunnel xDS server started",
		logfields.Path, x.udsAddr,
		logfields.Address, loopbackAddrs,
	)
	if len(nodeCAAddrs) > 0 {
		x.log.Info("zTunnel node-IP CA server started",
			logfields.Address, nodeCAAddrs,
			logfields.Path, x.caTokenPath,
		)
	}
	return nil
}

// GracefulStop halts the gRPC servers and event broadcaster cleanly.
//
// The node-local CA token file is intentionally left on disk to be atomically
// replaced on the next agent startup so a restarting ztunnel container does not
// see a missing AUTH_TOKEN file and fall back to StaticToken mode.
func (x *Server) GracefulStop() {
	x.stopOnce.Do(func() {
		close(x.stopCh)
	})
	x.stopStreams()
	if x.nodeCAServer != nil {
		x.nodeCAServer.GracefulStop()
	}
	if x.loopbackServer != nil {
		x.loopbackServer.GracefulStop()
	}
	if x.udsServer != nil {
		x.udsServer.GracefulStop()
	}
	x.wg.Wait()
	if x.udsAddr != "" && !strings.HasPrefix(x.udsAddr, "@") && x.udsL != nil {
		_ = os.Remove(x.udsAddr)
	}
}

func (x *Server) StreamAggregatedResources(stream v3.AggregatedDiscoveryService_StreamAggregatedResourcesServer) error {
	x.log.Debug("received StreamAggregatedResources request")
	return fmt.Errorf("unimplemented")
}

// DeltaAggregatedResources is a bidi stream initialization method. zTunnel
// receives Workload, Service, and Authorization policy events via this stream.
//
// Each connected ztunnel stream receives its own dedicated endpoint event
// channel so overlapping streams during rolling replacement never compete for
// or drop events meant for one another.
func (x *Server) DeltaAggregatedResources(stream v3.AggregatedDiscoveryService_DeltaAggregatedResourcesServer) error {
	x.log.Debug("received DeltaAggregatedResources request")

	// check out stream context, just incase the client immediately closed it,
	// we won't do any work in that case.
	if stream.Context().Err() != nil {
		x.log.Info("stream context immediately canceld, aborting stream initialization")
		return stream.Context().Err()
	}

	x.ensureDispatcherStarted()

	streamCtx, cancelStream := context.WithCancel(stream.Context())
	defer cancelStream()

	endpointRecv := make(chan *EndpointEvent, x.streamBufSize)
	streamID, ok := x.addStream(streamCtx.Done(), cancelStream, endpointRecv)
	if !ok {
		return status.Error(codes.Unavailable, "ztunnel xDS server shutting down")
	}
	defer x.removeStream(streamID)

	params := StreamProcessorParams{
		Stream:                    stream,
		StreamCtx:                 streamCtx,
		StreamRecv:                make(chan *v3.DeltaDiscoveryRequest, 1),
		EndpointEventRecv:         endpointRecv,
		K8sCiliumEndpointsWatcher: x.k8sCiliumEndpointsWatcher,
		Log:                       x.log,
		DB:                        x.db,
		EnrolledNamespaceTable:    x.enrolledNamespaceTable,
		Metrics:                   x.metrics,
	}

	x.log.Debug("begin processing DeltaAggregatedResources stream")
	sp := NewStreamProcessor(&params)
	// blocks until stream's context is killed or the client closes the stream.
	sp.Start()

	return streamCtx.Err()
}

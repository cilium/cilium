// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xds

import (
	"context"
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
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/labels"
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

	// defaultTCPPort is the TCP port used for TLS-secured CA and legacy
	// loopback xDS requests.
	defaultTCPPort = "15012"

	minStreamEndpointEventBufferSize = 64
	defaultStreamSendTimeout         = 5 * time.Second

	ztunnelPodAppLabel    = "ztunnel-cilium"
	ztunnelPodPartOfLabel = "cilium"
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
// It sends workload and service discovery events to ztunnel over a node-local
// Unix domain socket and also exposes the TLS-secured gRPC service on loopback
// and node-local internal IP addresses for certificate signing and backward
// compatibility during rolling upgrades.
type Server struct {
	listeners []net.Listener
	udsL      net.Listener
	g         *grpc.Server
	udsServer *grpc.Server

	log                       *slog.Logger
	epManager                 endpointmanager.EndpointManager
	localNodeStore            *node.LocalNodeStore
	k8sCiliumEndpointsWatcher CiliumEndpointsWatcher
	db                        *statedb.DB
	enrolledNamespaceTable    statedb.RWTable[*table.EnrolledNamespace]
	ciliumNamespace           string

	// endpointEventChan receives namespace enrollment/disenrollment events from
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

	// Overridable fields for unit tests.
	udsAddr        string
	tcpListenAddrs []string
	caServer       pb.IstioCertificateServiceServer
	tlsCreds       credentials.TransportCredentials

	metrics *Metrics
	v3.UnimplementedAggregatedDiscoveryServiceServer
}

func resolveCiliumNamespace() string {
	if option.Config != nil && option.Config.K8sNamespace != "" {
		return option.Config.K8sNamespace
	}
	return os.Getenv("CILIUM_K8S_NAMESPACE")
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
		ciliumNamespace:           resolveCiliumNamespace(),
		endpointEventChan:         make(chan *EndpointEvent, endpointEventChanBufferSize),
		streamBufSize:             streamBufSize,
		streamSendTimeout:         defaultStreamSendTimeout,
		streams:                   make(map[uint64]streamSubscriber),
		stopCh:                    make(chan struct{}),
		udsAddr:                   defaultXDSUnixAddress,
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

func collectTCPListenAddrs(localNode *node.LocalNode, port string, enableIPv4, enableIPv6 bool) []string {
	seen := make(map[string]struct{})
	var addrs []string

	add := func(addr string) {
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		addrs = append(addrs, addr)
	}

	// Preserve loopback listeners for host-networked compatibility during rolling upgrades.
	if enableIPv4 || !enableIPv6 {
		add(net.JoinHostPort("127.0.0.1", port))
	}
	if enableIPv6 {
		add(net.JoinHostPort("::1", port))
	}

	if localNode != nil {
		for _, ip := range nodeInternalIPs(*localNode, enableIPv4, enableIPv6) {
			add(net.JoinHostPort(ip.String(), port))
		}
	}

	return addrs
}

func (x *Server) resolveTCPListenAddrs(ctx context.Context) []string {
	if len(x.tcpListenAddrs) > 0 {
		return x.tcpListenAddrs
	}

	enableIPv4 := true
	enableIPv6 := false
	if option.Config != nil {
		enableIPv4 = option.Config.EnableIPv4
		enableIPv6 = option.Config.EnableIPv6
	}

	var localNode *node.LocalNode
	if x.localNodeStore != nil {
		ln, err := x.localNodeStore.Get(ctx)
		if err != nil {
			x.log.Warn("failed to get local node addresses for ztunnel CA listener", logfields.Error, err)
		} else {
			localNode = &ln
		}
	}

	return collectTCPListenAddrs(localNode, defaultTCPPort, enableIPv4, enableIPv6)
}

func hasK8sLabel(lbls labels.Labels, key, want string) bool {
	if _, ok := lbls.LookupLabel(&labels.Label{Key: key, Value: want, Source: labels.LabelSourceK8s}); ok {
		return true
	}
	if lbl, ok := lbls[labels.LabelSourceK8s+":"+key]; ok {
		return lbl.Value == want
	}
	return false
}

func isAuthorizedZtunnelEndpoint(ep *endpoint.Endpoint, expectedNamespace string) bool {
	if ep == nil {
		return false
	}
	if expectedNamespace != "" && ep.GetK8sNamespace() != expectedNamespace {
		return false
	}

	if pod := ep.GetPod(); pod != nil {
		if expectedNamespace != "" && pod.Namespace != "" && pod.Namespace != expectedNamespace {
			return false
		}
		return pod.Labels["app"] == ztunnelPodAppLabel &&
			pod.Labels["app.kubernetes.io/name"] == ztunnelPodAppLabel &&
			pod.Labels["app.kubernetes.io/part-of"] == ztunnelPodPartOfLabel
	}

	lbls := ep.GetLabels()
	return hasK8sLabel(lbls, "app", ztunnelPodAppLabel) &&
		hasK8sLabel(lbls, "app.kubernetes.io/name", ztunnelPodAppLabel) &&
		hasK8sLabel(lbls, "app.kubernetes.io/part-of", ztunnelPodPartOfLabel)
}

func (x *Server) authorizeTCPPeer(ctx context.Context) error {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.Addr == nil {
		return status.Error(codes.PermissionDenied, "missing peer address")
	}

	addrPort, err := netip.ParseAddrPort(p.Addr.String())
	if err != nil {
		return status.Error(codes.PermissionDenied, "invalid peer address")
	}

	ip := addrPort.Addr().Unmap()
	if ip.IsLoopback() {
		return nil
	}

	if x.epManager == nil {
		return status.Error(codes.PermissionDenied, "endpoint manager unavailable")
	}

	ep := x.epManager.LookupIP(ip)
	if ep == nil {
		return status.Error(codes.PermissionDenied, "peer is not a local Cilium endpoint")
	}

	if !isAuthorizedZtunnelEndpoint(ep, x.ciliumNamespace) {
		return status.Error(codes.PermissionDenied, "peer endpoint is not an authorized ztunnel pod")
	}

	return nil
}

func (x *Server) unaryPeerAuthInterceptor(
	ctx context.Context,
	req any,
	_ *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	if err := x.authorizeTCPPeer(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (x *Server) streamPeerAuthInterceptor(
	srv any,
	ss grpc.ServerStream,
	_ *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	if err := x.authorizeTCPPeer(ss.Context()); err != nil {
		return err
	}
	return handler(srv, ss)
}

// Serve creates the listening gRPC services (UDS for node-local xDS and TLS
// TCP on loopback and node-local internal IPs for CA and legacy compatibility)
// and launches them in background goroutines.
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

		udsL, err := net.Listen("unix", x.udsAddr)
		if err != nil {
			return fmt.Errorf("failed to listen on ztunnel xDS unix socket %s: %w", x.udsAddr, err)
		}
		if !strings.HasPrefix(x.udsAddr, "@") {
			if err := os.Chmod(x.udsAddr, 0o600); err != nil {
				udsL.Close()
				return fmt.Errorf("failed to chmod ztunnel xDS unix socket %s: %w", x.udsAddr, err)
			}
		}

		x.udsL = udsL
		x.udsServer = grpc.NewServer(keepaliveServerOptions()...)
		pb.RegisterIstioCertificateServiceServer(x.udsServer, caSrv)
		v3.RegisterAggregatedDiscoveryServiceServer(x.udsServer, x)
	}

	grpcOptions := append([]grpc.ServerOption{
		grpc.Creds(creds),
		grpc.UnaryInterceptor(x.unaryPeerAuthInterceptor),
		grpc.StreamInterceptor(x.streamPeerAuthInterceptor),
	}, keepaliveServerOptions()...)

	x.g = grpc.NewServer(grpcOptions...)
	pb.RegisterIstioCertificateServiceServer(x.g, caSrv)
	v3.RegisterAggregatedDiscoveryServiceServer(x.g, x)

	listenAddrs := x.resolveTCPListenAddrs(ctx)
	listeners := make([]net.Listener, 0, len(listenAddrs))
	for _, addr := range listenAddrs {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			for _, opened := range listeners {
				opened.Close()
			}
			if x.udsL != nil {
				x.udsL.Close()
				x.udsL = nil
			}
			x.udsServer = nil
			x.g = nil
			return fmt.Errorf("failed to listen on ztunnel gRPC address %s: %w", addr, err)
		}
		listeners = append(listeners, l)
	}
	x.listeners = listeners

	if x.udsServer != nil && x.udsL != nil {
		udsSrv := x.udsServer
		udsL := x.udsL
		x.wg.Go(func() {
			if err := udsSrv.Serve(udsL); err != nil {
				x.log.Error("UDS gRPC server error", logfields.Error, err)
			}
		})
	}

	for _, l := range x.listeners {
		listener := l
		srv := x.g
		x.wg.Go(func() {
			if err := srv.Serve(listener); err != nil {
				x.log.Error("gRPC server error", logfields.Address, listener.Addr().String(), logfields.Error, err)
			}
		})
	}

	x.log.Info("zTunnel xDS server started",
		logfields.Path, x.udsAddr,
		logfields.Address, listenAddrs,
	)
	return nil
}

// GracefulStop halts the gRPC servers and event broadcaster cleanly.
func (x *Server) GracefulStop() {
	x.stopOnce.Do(func() {
		close(x.stopCh)
	})
	x.stopStreams()
	if x.g != nil {
		x.g.GracefulStop()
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

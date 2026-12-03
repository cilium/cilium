// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xds

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/statedb"
	v3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/identity"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/node/addressing"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	testendpointmanager "github.com/cilium/cilium/pkg/testutils/endpointmanager"
	"github.com/cilium/cilium/pkg/ztunnel/pb"
	"github.com/cilium/cilium/pkg/ztunnel/table"
)

type stubCAServer struct {
	pb.UnimplementedIstioCertificateServiceServer
}

func (s *stubCAServer) CreateCertificate(_ context.Context, _ *pb.IstioCertificateRequest) (*pb.IstioCertificateResponse, error) {
	return &pb.IstioCertificateResponse{CertChain: []string{"test-cert"}}, nil
}

func makeSelfSignedTLSCreds(t *testing.T) (credentials.TransportCredentials, credentials.TransportCredentials) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	serverCreds := credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
			Leaf:        cert,
		}},
	})
	clientCreds := credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: "localhost",
	})
	return serverCreds, clientCreds
}

func TestCollectTCPListenAddrs(t *testing.T) {
	dualStackNode := &node.LocalNode{
		Node: nodeTypes.Node{
			IPAddresses: []nodeTypes.Address{
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("10.0.0.5")},
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("fd00::5")},
				{Type: addressing.NodeExternalIP, IP: net.ParseIP("203.0.113.5")},
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("127.0.0.1")},
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("10.0.0.5")}, // duplicate
			},
		},
	}

	assert.Equal(t,
		[]string{"127.0.0.1:15012", "[::1]:15012", "10.0.0.5:15012", "[fd00::5]:15012"},
		collectTCPListenAddrs(dualStackNode, "15012", true, true),
	)

	assert.Equal(t,
		[]string{"127.0.0.1:15012", "10.0.0.5:15012"},
		collectTCPListenAddrs(dualStackNode, "15012", true, false),
	)

	ipv6OnlyNode := &node.LocalNode{
		Node: nodeTypes.Node{
			IPAddresses: []nodeTypes.Address{
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("fd00::5")},
			},
		},
	}
	assert.Equal(t,
		[]string{"[::1]:15012", "[fd00::5]:15012"},
		collectTCPListenAddrs(ipv6OnlyNode, "15012", false, true),
	)

	assert.Equal(t,
		[]string{"127.0.0.1:15012"},
		collectTCPListenAddrs(nil, "15012", true, false),
	)
}

type ipLookupEndpointManager struct {
	*testendpointmanager.MockEndpointManager
	byIP map[netip.Addr]*endpoint.Endpoint
}

func newIPLookupEndpointManager() *ipLookupEndpointManager {
	return &ipLookupEndpointManager{
		MockEndpointManager: testendpointmanager.NewMockEndpointManager(),
		byIP:                make(map[netip.Addr]*endpoint.Endpoint),
	}
}

func (m *ipLookupEndpointManager) add(ep *endpoint.Endpoint) {
	if ep.IPv4.IsValid() {
		m.byIP[ep.IPv4] = ep
	}
	if ep.IPv6.IsValid() {
		m.byIP[ep.IPv6] = ep
	}
}

func (m *ipLookupEndpointManager) LookupIP(ip netip.Addr) *endpoint.Endpoint {
	return m.byIP[ip]
}

func TestAuthorizeTCPPeer(t *testing.T) {
	epMgr := newIPLookupEndpointManager()

	// Authorized ztunnel pod in kube-system (identified via Pod metadata labels).
	ztunnelPodIP := netip.MustParseAddr("10.244.0.10")
	ztunnelEp := &endpoint.Endpoint{
		ID:           101,
		K8sNamespace: "kube-system",
		K8sPodName:   "ztunnel-cilium-aaa",
		IPv4:         ztunnelPodIP,
	}
	ztunnelEp.SetPod(&slim_corev1.Pod{
		ObjectMeta: slim_metav1.ObjectMeta{
			Namespace: "kube-system",
			Labels: map[string]string{
				"app":                       "ztunnel-cilium",
				"app.kubernetes.io/name":    "ztunnel-cilium",
				"app.kubernetes.io/part-of": "cilium",
			},
		},
	})
	epMgr.add(ztunnelEp)

	// Authorized ztunnel pod identified only via SecurityIdentity labels produced by labels.Map2Labels.
	ztunnelIdentityIP := netip.MustParseAddr("10.244.0.11")
	ztunnelIdentityEp := &endpoint.Endpoint{
		ID:           102,
		K8sNamespace: "kube-system",
		K8sPodName:   "ztunnel-cilium-bbb",
		IPv4:         ztunnelIdentityIP,
		SecurityIdentity: identity.NewIdentity(102, labels.Map2Labels(map[string]string{
			"app":                       "ztunnel-cilium",
			"app.kubernetes.io/name":    "ztunnel-cilium",
			"app.kubernetes.io/part-of": "cilium",
		}, labels.LabelSourceK8s)),
	}
	epMgr.add(ztunnelIdentityEp)

	// Non-ztunnel pod in kube-system.
	otherSysIP := netip.MustParseAddr("10.244.0.20")
	otherSysEp := &endpoint.Endpoint{
		ID:           103,
		K8sNamespace: "kube-system",
		K8sPodName:   "coredns-xyz",
		IPv4:         otherSysIP,
	}
	otherSysEp.SetPod(&slim_corev1.Pod{
		ObjectMeta: slim_metav1.ObjectMeta{
			Namespace: "kube-system",
			Labels:    map[string]string{"app": "coredns"},
		},
	})
	epMgr.add(otherSysEp)

	// Spoofed labels in a non-Cilium namespace.
	spoofedIP := netip.MustParseAddr("10.244.0.30")
	spoofedEp := &endpoint.Endpoint{
		ID:           104,
		K8sNamespace: "untrusted",
		K8sPodName:   "fake-ztunnel",
		IPv4:         spoofedIP,
	}
	spoofedEp.SetPod(&slim_corev1.Pod{
		ObjectMeta: slim_metav1.ObjectMeta{
			Namespace: "untrusted",
			Labels: map[string]string{
				"app":                       "ztunnel-cilium",
				"app.kubernetes.io/name":    "ztunnel-cilium",
				"app.kubernetes.io/part-of": "cilium",
			},
		},
	})
	epMgr.add(spoofedEp)

	srv := &Server{
		log:             slog.New(slog.DiscardHandler),
		epManager:       epMgr,
		ciliumNamespace: "kube-system",
	}

	ctxWithTCPPeer := func(ip string) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{
			Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 54321},
		})
	}

	assert.NoError(t, srv.authorizeTCPPeer(ctxWithTCPPeer("127.0.0.1")), "IPv4 loopback must be allowed for upgrade compat")
	assert.NoError(t, srv.authorizeTCPPeer(ctxWithTCPPeer("::1")), "IPv6 loopback must be allowed for upgrade compat")
	assert.NoError(t, srv.authorizeTCPPeer(ctxWithTCPPeer("10.244.0.10")), "local ztunnel pod via Pod.Labels must be allowed")
	assert.NoError(t, srv.authorizeTCPPeer(ctxWithTCPPeer("::ffff:10.244.0.10")), "IPv4-mapped IPv6 local ztunnel pod must be allowed")
	assert.NoError(t, srv.authorizeTCPPeer(ctxWithTCPPeer("10.244.0.11")), "local ztunnel pod via Map2Labels must be allowed")

	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{name: "non-ztunnel pod in cilium namespace", ctx: ctxWithTCPPeer("10.244.0.20")},
		{name: "ztunnel labels in wrong namespace", ctx: ctxWithTCPPeer("10.244.0.30")},
		{name: "unknown remote IP", ctx: ctxWithTCPPeer("10.99.99.99")},
		{name: "missing peer metadata", ctx: context.Background()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := srv.authorizeTCPPeer(tc.ctx)
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}

func TestServerOverlappingStreamsAndUDS(t *testing.T) {
	db := statedb.New()
	tbl, err := table.NewEnrolledNamespacesTable(db)
	require.NoError(t, err)
	enrollNamespace(t, db, tbl, "default")

	udsPath := filepath.Join(t.TempDir(), "ztunnel-xds.sock")
	serverCreds, clientCreds := makeSelfSignedTLSCreds(t)

	srv := newServer(
		slog.New(slog.DiscardHandler),
		db,
		testendpointmanager.NewMockEndpointManager(),
		nil,
		nil,
		tbl,
		16,
		NewMetrics(),
	)
	srv.udsAddr = udsPath
	srv.tcpListenAddrs = []string{"127.0.0.1:0"}
	srv.caServer = &stubCAServer{}
	srv.tlsCreds = serverCreds

	require.NoError(t, srv.Serve(context.Background()))
	t.Cleanup(srv.GracefulStop)

	// Verify socket permissions are owner-only (0600).
	fi, err := os.Stat(udsPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	// Connect two overlapping xDS streams over UDS.
	dialUDS := func() (*grpc.ClientConn, v3.AggregatedDiscoveryService_DeltaAggregatedResourcesClient) {
		conn, err := grpc.NewClient(
			"unix://"+udsPath,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		)
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })

		client := v3.NewAggregatedDiscoveryServiceClient(conn)
		stream, err := client.DeltaAggregatedResources(context.Background())
		require.NoError(t, err)
		return conn, stream
	}

	_, s1 := dialUDS()
	_, s2 := dialUDS()

	// Wait until both streams are registered on the server.
	require.Eventually(t, func() bool {
		return len(srv.snapshotStreams()) == 2
	}, 3*time.Second, 10*time.Millisecond)

	// Send an endpoint event via endpointEventChan and verify BOTH overlapping streams receive it.
	ep1 := &endpoint.Endpoint{
		ID:           3001,
		K8sUID:       "uid-overlap-1",
		K8sPodName:   "pod-overlap-1",
		K8sNamespace: "default",
		IPv4:         netip.MustParseAddr("10.1.0.10"),
	}
	ep1.SetPod(&slim_corev1.Pod{
		Spec: slim_corev1.PodSpec{NodeName: "node-a", ServiceAccountName: "sa-a"},
	})
	srv.endpointEventChan <- &EndpointEvent{
		Type:           CREATE,
		CiliumEndpoint: endpointToCiliumEndpoint(ep1),
	}

	recvWithTimeout := func(stream v3.AggregatedDiscoveryService_DeltaAggregatedResourcesClient) *v3.DeltaDiscoveryResponse {
		ch := make(chan *v3.DeltaDiscoveryResponse, 1)
		errCh := make(chan error, 1)
		go func() {
			resp, err := stream.Recv()
			if err != nil {
				errCh <- err
				return
			}
			ch <- resp
		}()
		select {
		case resp := <-ch:
			return resp
		case err := <-errCh:
			t.Fatalf("stream Recv failed: %v", err)
			return nil
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for DeltaDiscoveryResponse")
			return nil
		}
	}

	r1 := recvWithTimeout(s1)
	r2 := recvWithTimeout(s2)
	require.Len(t, r1.Resources, 1)
	require.Len(t, r2.Resources, 1)
	assert.Equal(t, "uid-overlap-1", r1.Resources[0].Name)
	assert.Equal(t, "uid-overlap-1", r2.Resources[0].Name)

	// Close the first stream cleanly (simulating outgoing ztunnel shutdown) and verify
	// the server deregisters it promptly while the replacement stream continues receiving events.
	require.NoError(t, s1.CloseSend())
	require.Eventually(t, func() bool {
		return len(srv.snapshotStreams()) == 1
	}, 3*time.Second, 10*time.Millisecond)

	ep2 := &endpoint.Endpoint{
		ID:           3002,
		K8sUID:       "uid-overlap-2",
		K8sPodName:   "pod-overlap-2",
		K8sNamespace: "default",
		IPv4:         netip.MustParseAddr("10.1.0.11"),
	}
	ep2.SetPod(&slim_corev1.Pod{
		Spec: slim_corev1.PodSpec{NodeName: "node-a", ServiceAccountName: "sa-a"},
	})
	srv.endpointEventChan <- &EndpointEvent{
		Type:           CREATE,
		CiliumEndpoint: endpointToCiliumEndpoint(ep2),
	}

	r2Next := recvWithTimeout(s2)
	require.Len(t, r2Next.Resources, 1)
	assert.Equal(t, "uid-overlap-2", r2Next.Resources[0].Name)

	// Verify TLS TCP listener serves CA requests from loopback.
	require.Len(t, srv.listeners, 1)
	tcpConn, err := grpc.NewClient(
		srv.listeners[0].Addr().String(),
		grpc.WithTransportCredentials(clientCreds),
	)
	require.NoError(t, err)
	defer tcpConn.Close()

	caClient := pb.NewIstioCertificateServiceClient(tcpConn)
	caResp, err := caClient.CreateCertificate(context.Background(), &pb.IstioCertificateRequest{Csr: "dummy"})
	require.NoError(t, err)
	assert.Equal(t, []string{"test-cert"}, caResp.CertChain)

	// Verify GracefulStop cancels active streams and returns promptly without waiting
	// for clients to close their bidi xDS stream first.
	stopDone := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("GracefulStop blocked with an active xDS stream open")
	}
}

func TestDispatchEvictsStalledStreamWithoutBlockingHealthyStream(t *testing.T) {
	db := statedb.New()
	tbl, err := table.NewEnrolledNamespacesTable(db)
	require.NoError(t, err)

	srv := newServer(
		slog.New(slog.DiscardHandler),
		db,
		testendpointmanager.NewMockEndpointManager(),
		nil,
		nil,
		tbl,
		4,
		NewMetrics(),
	)
	srv.streamSendTimeout = 50 * time.Millisecond
	srv.ensureDispatcherStarted()
	t.Cleanup(srv.GracefulStop)

	stalledCtx, stalledCancel := context.WithCancel(context.Background())
	defer stalledCancel()
	stalledCh := make(chan *EndpointEvent, 1)
	// Pre-fill the stalled stream's buffer so the next event cannot be enqueued.
	stalledCh <- &EndpointEvent{Type: CREATE}
	_, ok := srv.addStream(stalledCtx.Done(), stalledCancel, stalledCh)
	require.True(t, ok)

	healthyCtx, healthyCancel := context.WithCancel(context.Background())
	defer healthyCancel()
	healthyCh := make(chan *EndpointEvent, 4)
	_, ok = srv.addStream(healthyCtx.Done(), healthyCancel, healthyCh)
	require.True(t, ok)

	ev := &EndpointEvent{Type: CREATE}
	srv.endpointEventChan <- ev

	// Healthy stream must receive the event immediately without waiting on the stalled stream.
	select {
	case got := <-healthyCh:
		assert.Equal(t, ev, got)
	case <-time.After(time.Second):
		t.Fatal("healthy stream did not receive event promptly")
	}

	// Stalled stream must be evicted and cancelled after streamSendTimeout.
	select {
	case <-stalledCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("stalled stream was not cancelled after timeout")
	}
	assert.Len(t, srv.snapshotStreams(), 1)
}

func TestServerGracefulStopWithoutServe(t *testing.T) {
	db := statedb.New()
	tbl, err := table.NewEnrolledNamespacesTable(db)
	require.NoError(t, err)

	srv := newServer(
		slog.New(slog.DiscardHandler),
		db,
		testendpointmanager.NewMockEndpointManager(),
		nil,
		nil,
		tbl,
		8,
		NewMetrics(),
	)
	assert.NotPanics(t, func() {
		srv.GracefulStop()
	})
}

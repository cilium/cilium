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
	"encoding/hex"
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
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/cilium/cilium/pkg/endpoint"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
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

func TestCollectListenAddrs(t *testing.T) {
	dualStackNode := &node.LocalNode{
		Node: nodeTypes.Node{
			IPAddresses: []nodeTypes.Address{
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("10.0.0.5")},
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("fd00::5")},
				{Type: addressing.NodeExternalIP, IP: net.ParseIP("203.0.113.5")},
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("127.0.0.1")},
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("::1")},
				{Type: addressing.NodeInternalIP, IP: net.ParseIP("10.0.0.5")}, // duplicate
			},
		},
	}

	assert.Equal(t,
		[]string{"127.0.0.1:15012", "[::1]:15012"},
		collectLoopbackListenAddrs("15012", true, true),
	)
	assert.Equal(t,
		[]string{"127.0.0.1:15012"},
		collectLoopbackListenAddrs("15012", true, false),
	)
	assert.Equal(t,
		[]string{"[::1]:15012"},
		collectLoopbackListenAddrs("15012", false, true),
	)

	assert.Equal(t,
		[]string{"10.0.0.5:15012", "[fd00::5]:15012"},
		collectNodeCAListenAddrs(dualStackNode, "15012", true, true),
	)
	assert.Equal(t,
		[]string{"10.0.0.5:15012"},
		collectNodeCAListenAddrs(dualStackNode, "15012", true, false),
	)
	assert.Equal(t,
		[]string{"[fd00::5]:15012"},
		collectNodeCAListenAddrs(dualStackNode, "15012", false, true),
	)
	assert.Nil(t, collectNodeCAListenAddrs(nil, "15012", true, true))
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

func newLabeledZtunnelEndpoint(ip netip.Addr) *endpoint.Endpoint {
	ep := &endpoint.Endpoint{
		ID:           101,
		K8sNamespace: "kube-system",
		K8sPodName:   "ztunnel-cilium-aaa",
		IPv4:         ip,
	}
	ep.SetPod(&slim_corev1.Pod{
		ObjectMeta: slim_metav1.ObjectMeta{
			Namespace: "kube-system",
			Labels: map[string]string{
				"app":                       "ztunnel-cilium",
				"app.kubernetes.io/name":    "ztunnel-cilium",
				"app.kubernetes.io/part-of": "cilium",
			},
		},
	})
	return ep
}

func TestAuthorizeLoopbackPeer(t *testing.T) {
	ctxWithPeer := func(ip string, authInfo credentials.AuthInfo) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{
			Addr:     &net.TCPAddr{IP: net.ParseIP(ip), Port: 54321},
			AuthInfo: authInfo,
		})
	}
	tlsInfo := credentials.TLSInfo{}

	assert.NoError(t, authorizeLoopbackPeer(ctxWithPeer("127.0.0.1", tlsInfo)), "IPv4 loopback over TLS must be allowed for legacy host-networked compatibility")
	assert.NoError(t, authorizeLoopbackPeer(ctxWithPeer("::1", tlsInfo)), "IPv6 loopback over TLS must be allowed for legacy host-networked compatibility")
	assert.NoError(t, authorizeLoopbackPeer(ctxWithPeer("::ffff:127.0.0.1", &tlsInfo)), "IPv4-mapped IPv6 loopback over TLS must be allowed")

	for _, tc := range []struct {
		name     string
		ctx      context.Context
		wantCode codes.Code
	}{
		{
			name:     "non-TLS loopback",
			ctx:      ctxWithPeer("127.0.0.1", nil),
			wantCode: codes.Unauthenticated,
		},
		{
			name:     "non-loopback pod IP over TLS",
			ctx:      ctxWithPeer("10.244.0.10", tlsInfo),
			wantCode: codes.PermissionDenied,
		},
		{
			name:     "remote IP over TLS",
			ctx:      ctxWithPeer("10.99.99.99", tlsInfo),
			wantCode: codes.PermissionDenied,
		},
		{
			name:     "missing peer metadata",
			ctx:      context.Background(),
			wantCode: codes.PermissionDenied,
		},
		{
			name: "non-TCP peer address",
			ctx: peer.NewContext(context.Background(), &peer.Peer{
				Addr:     &net.UnixAddr{Name: "/tmp/unused", Net: "unix"},
				AuthInfo: tlsInfo,
			}),
			wantCode: codes.PermissionDenied,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := authorizeLoopbackPeer(tc.ctx)
			require.Error(t, err)
			assert.Equal(t, tc.wantCode, status.Code(err))
		})
	}
}

func TestAuthorizeNodeCAPeer(t *testing.T) {
	epMgr := newIPLookupEndpointManager()
	epMgr.add(newLabeledZtunnelEndpoint(netip.MustParseAddr("10.244.0.10")))

	token, err := generateCAToken()
	require.NoError(t, err)

	srv := &Server{
		log:       slog.New(slog.DiscardHandler),
		epManager: epMgr,
		caToken:   token,
	}

	makeCtx := func(ip string, withTLS bool, authHeaders ...string) context.Context {
		var authInfo credentials.AuthInfo
		if withTLS {
			authInfo = credentials.TLSInfo{}
		}
		ctx := peer.NewContext(context.Background(), &peer.Peer{
			Addr:     &net.TCPAddr{IP: net.ParseIP(ip), Port: 54321},
			AuthInfo: authInfo,
		})
		if len(authHeaders) > 0 {
			md := metadata.MD{"authorization": authHeaders}
			ctx = metadata.NewIncomingContext(ctx, md)
		}
		return ctx
	}

	assert.NoError(t, srv.authorizeNodeCAPeer(makeCtx("10.244.0.10", true, "Bearer "+token)))

	for _, tc := range []struct {
		name string
		srv  *Server
		ctx  context.Context
	}{
		{
			name: "local kube-system ztunnel-labeled pod without token",
			srv:  srv,
			ctx:  makeCtx("10.244.0.10", true),
		},
		{
			name: "loopback peer without token",
			srv:  srv,
			ctx:  makeCtx("127.0.0.1", true),
		},
		{
			name: "valid token without TLS",
			srv:  srv,
			ctx:  makeCtx("10.244.0.10", false, "Bearer "+token),
		},
		{
			name: "wrong token",
			srv:  srv,
			ctx:  makeCtx("10.244.0.10", true, "Bearer 0000000000000000000000000000000000000000000000000000000000000000"),
		},
		{
			name: "literal token path string (StaticToken fallback)",
			srv:  srv,
			ctx:  makeCtx("10.244.0.10", true, "Bearer "+defaultCATokenPath),
		},
		{
			name: "lowercase bearer prefix",
			srv:  srv,
			ctx:  makeCtx("10.244.0.10", true, "bearer "+token),
		},
		{
			name: "basic auth scheme",
			srv:  srv,
			ctx:  makeCtx("10.244.0.10", true, "Basic "+token),
		},
		{
			name: "empty bearer value",
			srv:  srv,
			ctx:  makeCtx("10.244.0.10", true, "Bearer "),
		},
		{
			name: "trailing newline on token",
			srv:  srv,
			ctx:  makeCtx("10.244.0.10", true, "Bearer "+token+"\n"),
		},
		{
			name: "duplicate authorization headers",
			srv:  srv,
			ctx:  makeCtx("10.244.0.10", true, "Bearer wrong", "Bearer "+token),
		},
		{
			name: "missing authorization header in non-empty metadata",
			srv:  srv,
			ctx: metadata.NewIncomingContext(
				peer.NewContext(context.Background(), &peer.Peer{
					Addr:     &net.TCPAddr{IP: net.ParseIP("10.244.0.10"), Port: 54321},
					AuthInfo: credentials.TLSInfo{},
				}),
				metadata.Pairs("clusterid", "Kubernetes"),
			),
		},
		{
			name: "empty server token fails closed",
			srv:  &Server{log: slog.New(slog.DiscardHandler), epManager: epMgr, caToken: ""},
			ctx:  makeCtx("10.244.0.10", true, "Bearer "+token),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.srv.authorizeNodeCAPeer(tc.ctx)
			require.Error(t, err)
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
		})
	}
}

func TestWriteCATokenFile(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "ztunnel-ca.token")

	t1, err := generateCAToken()
	require.NoError(t, err)
	assert.Len(t, t1, caTokenNumBytes*2)
	_, err = hex.DecodeString(t1)
	require.NoError(t, err)

	require.NoError(t, writeCATokenFile(tokenPath, t1))

	fi1, err := os.Stat(tokenPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi1.Mode().Perm())

	raw1, err := os.ReadFile(tokenPath)
	require.NoError(t, err)
	assert.Equal(t, t1, string(raw1))

	t2, err := generateCAToken()
	require.NoError(t, err)
	require.NotEqual(t, t1, t2)

	require.NoError(t, writeCATokenFile(tokenPath, t2))

	fi2, err := os.Stat(tokenPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi2.Mode().Perm())
	assert.False(t, os.SameFile(fi1, fi2), "token update must atomically replace file via rename")

	raw2, err := os.ReadFile(tokenPath)
	require.NoError(t, err)
	assert.Equal(t, t2, string(raw2))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "no temporary token files should remain after atomic rename")
	assert.Equal(t, "ztunnel-ca.token", entries[0].Name())

	assert.Error(t, writeCATokenFile("", t1))
	assert.Error(t, writeCATokenFile(tokenPath, ""))
}

func TestServerTrustBoundariesAndRotation(t *testing.T) {
	db := statedb.New()
	tbl, err := table.NewEnrolledNamespacesTable(db)
	require.NoError(t, err)
	enrollNamespace(t, db, tbl, "default")

	tmpDir := t.TempDir()
	udsPath := filepath.Join(tmpDir, "ztunnel-xds.sock")
	tokenPath := filepath.Join(tmpDir, "ztunnel-ca.token")
	serverCreds, clientCreds := makeSelfSignedTLSCreds(t)

	// Populate epManager with a local kube-system ztunnel-labeled endpoint (and
	// loopback IP) to confirm the node-IP CA listener never authorizes by IP,
	// namespace, or pod labels.
	epMgr := newIPLookupEndpointManager()
	epMgr.add(newLabeledZtunnelEndpoint(netip.MustParseAddr("127.0.0.1")))

	newTestServer := func() *Server {
		srv := newServer(
			slog.New(slog.DiscardHandler),
			db,
			epMgr,
			nil,
			nil,
			tbl,
			16,
			NewMetrics(),
		)
		srv.udsAddr = udsPath
		srv.caTokenPath = tokenPath
		srv.loopbackListenAddrs = []string{"127.0.0.1:0"}
		srv.nodeCAListenAddrs = []string{"127.0.0.1:0"}
		srv.caServer = &stubCAServer{}
		srv.tlsCreds = serverCreds
		return srv
	}

	srv := newTestServer()
	require.NoError(t, srv.Serve(context.Background()))
	t.Cleanup(srv.GracefulStop)

	// Verify UDS socket and CA token file permissions are owner-only (0600).
	udsInfo, err := os.Stat(udsPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), udsInfo.Mode().Perm())

	tokInfo, err := os.Stat(tokenPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), tokInfo.Mode().Perm())

	token1Bytes, err := os.ReadFile(tokenPath)
	require.NoError(t, err)
	token1 := string(token1Bytes)
	assert.Len(t, token1, caTokenNumBytes*2)

	// 1. UDS xDS path: two overlapping streams (with and without AUTH_TOKEN
	// metadata, matching both default and external-CA ztunnel configurations).
	dialUDS := func(ctx context.Context) (*grpc.ClientConn, v3.AggregatedDiscoveryService_DeltaAggregatedResourcesClient) {
		conn, err := grpc.NewClient(
			"unix://"+udsPath,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		)
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })

		client := v3.NewAggregatedDiscoveryServiceClient(conn)
		stream, err := client.DeltaAggregatedResources(ctx)
		require.NoError(t, err)
		return conn, stream
	}

	_, s1 := dialUDS(context.Background())
	udsAuthCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"authorization", "Bearer "+token1,
		"clusterid", "Kubernetes",
	))
	_, s2 := dialUDS(udsAuthCtx)

	require.Eventually(t, func() bool {
		return len(srv.snapshotStreams()) == 2
	}, 3*time.Second, 10*time.Millisecond)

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

	// 2. Legacy host-networked loopback TLS listener: serves BOTH CA and xDS
	// without requiring a bearer token.
	require.Len(t, srv.loopbackLs, 1)
	loopConn, err := grpc.NewClient(
		srv.loopbackLs[0].Addr().String(),
		grpc.WithTransportCredentials(clientCreds),
	)
	require.NoError(t, err)
	defer loopConn.Close()

	loopCAClient := pb.NewIstioCertificateServiceClient(loopConn)
	caResp, err := loopCAClient.CreateCertificate(context.Background(), &pb.IstioCertificateRequest{Csr: "dummy"})
	require.NoError(t, err)
	assert.Equal(t, []string{"test-cert"}, caResp.CertChain)

	loopXDSClient := v3.NewAggregatedDiscoveryServiceClient(loopConn)
	loopStream, err := loopXDSClient.DeltaAggregatedResources(context.Background())
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return len(srv.snapshotStreams()) == 2
	}, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, loopStream.CloseSend())
	require.Eventually(t, func() bool {
		return len(srv.snapshotStreams()) == 1
	}, 3*time.Second, 10*time.Millisecond)

	// 3. Node-IP CA-only TLS listener: requires valid per-node bearer token and
	// NEVER exposes xDS, even to callers holding the CA bearer token or matching
	// local endpoint IP/labels.
	require.Len(t, srv.nodeCALs, 1)
	nodeCAConn, err := grpc.NewClient(
		srv.nodeCALs[0].Addr().String(),
		grpc.WithTransportCredentials(clientCreds),
	)
	require.NoError(t, err)
	defer nodeCAConn.Close()

	nodeCAClient := pb.NewIstioCertificateServiceClient(nodeCAConn)

	// Unauthorized CA calls must fail with Unauthenticated.
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{name: "no token", ctx: context.Background()},
		{name: "wrong token", ctx: metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer wrong-token"))},
		{name: "literal token path (StaticToken)", ctx: metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+tokenPath))},
		{name: "duplicate headers", ctx: metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer wrong", "authorization", "Bearer "+token1))},
	} {
		t.Run("node_ca_reject_"+tc.name, func(t *testing.T) {
			_, err := nodeCAClient.CreateCertificate(tc.ctx, &pb.IstioCertificateRequest{Csr: "dummy"})
			require.Error(t, err)
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
		})
	}

	// Authorized CA call with the token read from tokenPath succeeds.
	validAuthCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"authorization", "Bearer "+token1,
		"clusterid", "Kubernetes",
	))
	nodeCAResp, err := nodeCAClient.CreateCertificate(validAuthCtx, &pb.IstioCertificateRequest{Csr: "dummy"})
	require.NoError(t, err)
	assert.Equal(t, []string{"test-cert"}, nodeCAResp.CertChain)

	// xDS must NOT be registered on the node-IP CA listener (both without and with valid CA token).
	nodeXDSClient := v3.NewAggregatedDiscoveryServiceClient(nodeCAConn)
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{name: "unauthenticated", ctx: context.Background()},
		{name: "with valid CA bearer token", ctx: validAuthCtx},
	} {
		t.Run("node_ca_no_xds_"+tc.name, func(t *testing.T) {
			deltaStream, err := nodeXDSClient.DeltaAggregatedResources(tc.ctx)
			require.NoError(t, err)
			_, err = deltaStream.Recv()
			require.Error(t, err)
			assert.Equal(t, codes.Unimplemented, status.Code(err))

			sotwStream, err := nodeXDSClient.StreamAggregatedResources(tc.ctx)
			require.NoError(t, err)
			_, err = sotwStream.Recv()
			require.Error(t, err)
			assert.Equal(t, codes.Unimplemented, status.Code(err))
		})
	}

	// 4. GracefulStop cancels active streams promptly, removes the UDS socket,
	// and preserves tokenPath on disk for atomic rotation on restart.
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

	_, err = os.Stat(udsPath)
	assert.ErrorIs(t, err, os.ErrNotExist)
	preservedInfo, err := os.Stat(tokenPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), preservedInfo.Mode().Perm())

	// 5. Restarting the server rotates the CA token; old token is rejected and
	// newly written token succeeds.
	srv2 := newTestServer()
	require.NoError(t, srv2.Serve(context.Background()))
	t.Cleanup(srv2.GracefulStop)

	token2Bytes, err := os.ReadFile(tokenPath)
	require.NoError(t, err)
	token2 := string(token2Bytes)
	assert.Len(t, token2, caTokenNumBytes*2)
	assert.NotEqual(t, token1, token2)

	restartedConn, err := grpc.NewClient(
		srv2.nodeCALs[0].Addr().String(),
		grpc.WithTransportCredentials(clientCreds),
	)
	require.NoError(t, err)
	defer restartedConn.Close()

	restartedCAClient := pb.NewIstioCertificateServiceClient(restartedConn)

	oldTokenCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"authorization", "Bearer "+token1,
	))
	_, err = restartedCAClient.CreateCertificate(oldTokenCtx, &pb.IstioCertificateRequest{Csr: "dummy"})
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	newTokenCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"authorization", "Bearer "+token2,
		"clusterid", "Kubernetes",
	))
	restartedResp, err := restartedCAClient.CreateCertificate(newTokenCtx, &pb.IstioCertificateRequest{Csr: "dummy"})
	require.NoError(t, err)
	assert.Equal(t, []string{"test-cert"}, restartedResp.CertChain)
}

func TestServeFailsClosedWithoutCATokenPath(t *testing.T) {
	db := statedb.New()
	tbl, err := table.NewEnrolledNamespacesTable(db)
	require.NoError(t, err)

	udsPath := filepath.Join(t.TempDir(), "ztunnel-xds.sock")
	serverCreds, _ := makeSelfSignedTLSCreds(t)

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
	srv.udsAddr = udsPath
	srv.caTokenPath = ""
	srv.loopbackListenAddrs = []string{"127.0.0.1:0"}
	srv.nodeCAListenAddrs = []string{"127.0.0.1:0"}
	srv.caServer = &stubCAServer{}
	srv.tlsCreds = serverCreds
	t.Cleanup(srv.GracefulStop)

	err = srv.Serve(context.Background())
	require.Error(t, err)
	assert.Empty(t, srv.caToken)
	assert.Nil(t, srv.udsServer)
	assert.Nil(t, srv.loopbackServer)
	assert.Nil(t, srv.nodeCAServer)
	_, statErr := os.Stat(udsPath)
	assert.ErrorIs(t, statErr, os.ErrNotExist)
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

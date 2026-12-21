// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package envoy

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"
	"testing/synctest"

	"github.com/cilium/hive/hivetest"
	envoy_config_cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpoint "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	cache_types "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"github.com/envoyproxy/go-control-plane/pkg/server/sotw/v3"
	envoy_server "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/common/expfmt"
	"github.com/stretchr/testify/require"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/envoy/config"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/envoy/xdsnew"
	"github.com/cilium/cilium/pkg/envoy/xdsnew/typeurl"
	"github.com/cilium/cilium/pkg/time"
)

func newTestADSClient(t *testing.T, server *adsServer) discovery.AggregatedDiscoveryServiceClient {
	t.Helper()
	transport := bufconn.Listen(1024 * 1024)
	t.Cleanup(func() { require.NoError(t, transport.Close()) })
	grpcServer := grpc.NewServer()
	discovery.RegisterAggregatedDiscoveryServiceServer(grpcServer, envoy_server.NewServer(t.Context(), server.cache.GetSnapshotCache(), server.newCallbacks(),
		sotw.WithOrderedADS(),
		sotw.DeactivateLegacyWildcardForTypes([]string{EndpointTypeURL, RouteTypeURL, SecretTypeURL}),
	))
	go func() { _ = grpcServer.Serve(transport) }()
	t.Cleanup(grpcServer.Stop)
	conn, err := grpc.NewClient("passthrough:///ads-test", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return transport.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return discovery.NewAggregatedDiscoveryServiceClient(conn)
}

// Cache relays buffer SetSnapshot's synchronous responses until the cache locks
// can be released. The buffer assumes one watch per TypeURL per stream, however
// many resource names are subscribed. One response per name could fill the relay
// and block SetSnapshot before collection, even with a receiving gRPC client.
// Exercise the real go-control-plane ADS loop so an upstream change to watch
// replacement or response-channel ownership fails here. Investigate that contract
// before increasing buffer sizes; a larger fixed buffer would only move the limit.
func TestADSNamedSubscriptionsShareWatch(t *testing.T) {
	tests := []struct {
		name  string
		delta bool
	}{
		{name: "sotw"},
		{name: "delta", delta: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := hivetest.Logger(t)
			cache := xdsnew.NewCache(logger, xdsnew.WithNodeIDs(localNodeID), xdsnew.WithDeltaADS())
			server := newTestADSServerWithCache(t, cache, logger, nil, nil, xdsServerConfig{}, nil, nil)
			client := newTestADSClient(t, server)
			// Bound blocked RPCs and publication on regression; successful runs
			// finish as soon as their responses arrive.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			// Exceed both the upstream stream buffers and Cilium's relay minimum.
			const resourceCount = 4 * max(int(cache_types.UnknownType), int(typeurl.Count))
			initial := xds.Resources{Endpoints: make(map[string]*endpoint.ClusterLoadAssignment, resourceCount)}
			updated := xds.Resources{Endpoints: make(map[string]*endpoint.ClusterLoadAssignment, resourceCount)}
			for i := range resourceCount {
				name := fmt.Sprintf("endpoint-%d", i)
				initial.Endpoints[name] = &endpoint.ClusterLoadAssignment{ClusterName: name}
				updated.Endpoints[name] = &endpoint.ClusterLoadAssignment{
					ClusterName: name, Endpoints: []*endpoint.LocalityLbEndpoints{{Priority: 1}},
				}
			}
			require.NoError(t, cache.ApplyResources(ctx, localNodeID, xdsnew.ResourceMutations{Upserted: initial}, nil, typeurl.Set{}))

			var nonce, version string
			var send func([]string) error
			var receive func() []*anypb.Any
			var watchCount func() int
			if tt.delta {
				stream, err := client.DeltaAggregatedResources(ctx)
				require.NoError(t, err)
				send = func(names []string) error {
					return stream.Send(&discovery.DeltaDiscoveryRequest{
						Node: &core.Node{Id: localNodeID}, TypeUrl: EndpointTypeURL,
						ResourceNamesSubscribe: names, ResponseNonce: nonce,
					})
				}
				receive = func() []*anypb.Any {
					t.Helper()
					response, err := stream.Recv()
					require.NoError(t, err)
					require.Equal(t, EndpointTypeURL, response.GetTypeUrl())
					require.Empty(t, response.GetRemovedResources())
					nonce = response.GetNonce()
					resources := make([]*anypb.Any, 0, len(response.GetResources()))
					for _, resource := range response.GetResources() {
						resources = append(resources, resource.GetResource())
					}
					return resources
				}
				watchCount = func() int { return cache.GetSnapshotCache().GetStatusInfo(localNodeID).GetNumDeltaWatches() }
			} else {
				stream, err := client.StreamAggregatedResources(ctx)
				require.NoError(t, err)
				send = func(names []string) error {
					return stream.Send(&discovery.DiscoveryRequest{
						Node: &core.Node{Id: localNodeID}, TypeUrl: EndpointTypeURL,
						ResourceNames: names, VersionInfo: version, ResponseNonce: nonce,
					})
				}
				receive = func() []*anypb.Any {
					t.Helper()
					response, err := stream.Recv()
					require.NoError(t, err)
					require.Equal(t, EndpointTypeURL, response.GetTypeUrl())
					nonce, version = response.GetNonce(), response.GetVersionInfo()
					return response.GetResources()
				}
				watchCount = func() int { return cache.GetSnapshotCache().GetStatusInfo(localNodeID).GetNumWatches() }
			}

			var names []string
			for i := range resourceCount {
				name := fmt.Sprintf("endpoint-%d", i)
				names = append(names, name)
				subscribed := names
				if tt.delta {
					// Delta adds a name; SotW replaces the complete subscription.
					subscribed = names[len(names)-1:]
				}

				require.NoError(t, send(subscribed))
				// At an unchanged version, go-control-plane sends only the newly subscribed name.
				resources := receive()
				require.Len(t, resources, 1)
				var assignment endpoint.ClusterLoadAssignment
				require.NoError(t, resources[0].UnmarshalTo(&assignment))
				require.Equal(t, name, assignment.GetClusterName())
			}
			if tt.delta {
				names = nil // An ACK retains the existing Delta subscription.
			}
			require.NoError(t, send(names))
			// Send returning does not prove the server has processed the ACK.
			// Wait for its deferred watch before publishing; otherwise an immediate
			// CreateWatch response could bypass the publication path under scrutiny.
			require.Eventually(t, func() bool { return watchCount() == 1 }, 5*time.Second, time.Millisecond,
				"go-control-plane must replace the EDS watch when subscriptions change, rather than retain a watch per resource name")

			require.NoError(t, cache.ApplyResources(ctx, localNodeID, xdsnew.ResourceMutations{Upserted: updated}, nil, typeurl.Set{}),
				"publication must fit in the relay before responses can be collected; check watch replacement and response-channel ownership")
			resources := receive()
			require.Len(t, resources, resourceCount)
			var seen set.Set[string]
			for _, resource := range resources {
				var assignment endpoint.ClusterLoadAssignment
				require.NoError(t, resource.UnmarshalTo(&assignment))
				require.False(t, seen.Has(assignment.GetClusterName()), "each subscribed name must be delivered once")
				seen.Insert(assignment.GetClusterName())
				require.True(t, proto.Equal(updated.Endpoints[assignment.GetClusterName()], &assignment),
					"the response must contain the updated assignment for %q", assignment.GetClusterName())
			}
		})
	}
}

func TestADSEmptyNamedSubscriptionStillProcessesACK(t *testing.T) {
	for _, test := range []struct {
		typeURL typeurl.Index
		initial proto.Message
		updated proto.Message
	}{
		{
			typeURL: typeurl.Endpoint,
			initial: &endpoint.ClusterLoadAssignment{ClusterName: "resource"},
			updated: &endpoint.ClusterLoadAssignment{ClusterName: "resource", Endpoints: []*endpoint.LocalityLbEndpoints{{Priority: 1}}},
		},
		{
			typeURL: typeurl.Route,
			initial: &route.RouteConfiguration{Name: "resource"},
			updated: &route.RouteConfiguration{Name: "resource", IgnorePortInHostMatching: true},
		},
		{
			typeURL: typeurl.Secret,
			initial: &tls.Secret{Name: "resource"},
			updated: &tls.Secret{Name: "resource", Type: &tls.Secret_GenericSecret{GenericSecret: &tls.GenericSecret{}}},
		},
	} {
		t.Run(test.typeURL.URL(), func(t *testing.T) {
			server := newTestADSServer(t, hivetest.Logger(t), nil, nil, xdsServerConfig{}, nil, nil)
			client := newTestADSClient(t, server)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			wg := completion.NewWaitGroup(ctx)
			t.Cleanup(wg.Cancel)
			// The bulk server API does not wait for EDS/RDS/SDS. Use the
			// production cache API to observe ACK handling through real gRPC.
			require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, test.typeURL, "resource", test.initial, wg))
			stream, err := client.StreamAggregatedResources(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
				Node: &core.Node{Id: localNodeID}, TypeUrl: test.typeURL.URL(),
			}))
			// A response to the following LDS request proves the preceding empty
			// subscription was processed without responding. Requests on this ADS
			// stream are handled in order, so no sleeps or receive timeouts are needed.
			require.NoError(t, stream.Send(&discovery.DiscoveryRequest{TypeUrl: ListenerTypeURL}))
			marker, err := stream.Recv()
			require.NoError(t, err)
			require.Equal(t, ListenerTypeURL, marker.GetTypeUrl())
			require.Equal(t, 1, server.cache.GetCompletionCallbacks().PendingCompletionCount(), "an empty subscription must not complete the update")

			require.NoError(t, stream.Send(&discovery.DiscoveryRequest{TypeUrl: test.typeURL.URL(), ResourceNames: []string{"resource"}}))
			response, err := stream.Recv()
			require.NoError(t, err)
			require.Equal(t, test.typeURL.URL(), response.GetTypeUrl())
			require.Len(t, response.GetResources(), 1)
			require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
				TypeUrl: test.typeURL.URL(), VersionInfo: response.GetVersionInfo(), ResponseNonce: response.GetNonce(),
			}))
			// This request ACKs the response and unsubscribes at the same time.
			// CDS provides another ordered marker, proving that ACK processing
			// occurred even though no new watch or full-state response was created.
			require.NoError(t, stream.Send(&discovery.DiscoveryRequest{TypeUrl: ClusterTypeURL}))
			marker, err = stream.Recv()
			require.NoError(t, err)
			require.Equal(t, ClusterTypeURL, marker.GetTypeUrl())
			require.NoError(t, wg.Wait())
			require.Zero(t, server.cache.GetCompletionCallbacks().PendingCompletionCount())

			require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, test.typeURL, "resource", test.updated, nil))
			require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
				TypeUrl: test.typeURL.URL(), ResourceNames: []string{"resource"}, VersionInfo: response.GetVersionInfo(),
			}))
			response, err = stream.Recv()
			require.NoError(t, err)
			require.Equal(t, test.typeURL.URL(), response.GetTypeUrl())
			require.Len(t, response.GetResources(), 1)
			resource, err := response.GetResources()[0].UnmarshalNew()
			require.NoError(t, err)
			require.True(t, proto.Equal(test.updated, resource), "resubscribing must return the latest resource")
		})
	}
}

type adsNACKStream = discovery.AggregatedDiscoveryService_StreamAggregatedResourcesClient

// adsNACKScenario exercises ADS ACK/NACK timing through an in-memory gRPC server.
// It seeds a listener and provides helpers to open streams, receive xDS
// responses, and send ACK/NACK requests before checking waiter outcomes.
type adsNACKScenario struct {
	t         *testing.T
	ctx       context.Context
	server    *adsServer
	client    discovery.AggregatedDiscoveryServiceClient
	resources xds.Resources
	names     []string
}

func newADSNACKScenario(t *testing.T, names []string) *adsNACKScenario {
	t.Helper()
	server := newTestADSServer(t, hivetest.Logger(t), nil, nil, xdsServerConfig{}, nil, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	resources := xds.Resources{Listeners: map[string]*listener.Listener{"example": {Name: "example"}}}
	require.NoError(t, server.UpdateEnvoyResources(ctx, xds.Resources{}, resources, nil))
	return &adsNACKScenario{
		t: t, ctx: ctx, server: server, client: newTestADSClient(t, server),
		resources: resources, names: names,
	}
}

func (s *adsNACKScenario) receive(stream adsNACKStream, typeURL string) *discovery.DiscoveryResponse {
	s.t.Helper()
	response, err := stream.Recv()
	require.NoError(s.t, err)
	require.Equal(s.t, typeURL, response.GetTypeUrl())
	return response
}

func (s *adsNACKScenario) open() (adsNACKStream, context.CancelFunc, *discovery.DiscoveryResponse) {
	s.t.Helper()
	streamCtx, closeStream := context.WithCancel(s.ctx)
	s.t.Cleanup(closeStream)
	stream, err := s.client.StreamAggregatedResources(streamCtx)
	require.NoError(s.t, err)
	require.NoError(s.t, stream.Send(&discovery.DiscoveryRequest{
		Node: &core.Node{Id: localNodeID}, TypeUrl: ListenerTypeURL, ResourceNames: s.names,
	}))
	response := s.receive(stream, ListenerTypeURL)
	require.NotEmpty(s.t, response.GetResources())
	return stream, closeStream, response
}

func (s *adsNACKScenario) reply(stream adsNACKStream, response *discovery.DiscoveryResponse, rejection *status.Status, names ...string) {
	s.t.Helper()
	if len(names) == 0 {
		names = s.names
	}
	request := &discovery.DiscoveryRequest{
		TypeUrl: ListenerTypeURL, ResponseNonce: response.GetNonce(), ResourceNames: names,
	}
	if rejection != nil {
		request.ErrorDetail = rejection.Proto()
	} else {
		request.VersionInfo = response.GetVersionInfo()
	}
	require.NoError(s.t, stream.Send(request))
	// advance simulated synctest clock
	synctest.Wait()
}

func (s *adsNACKScenario) reopenAfterACK() (adsNACKStream, context.CancelFunc, *discovery.DiscoveryResponse) {
	s.t.Helper()
	stream, closeStream, accepted := s.open()
	// Settle the initial update's rollback before rejecting its replay.
	s.reply(stream, accepted, nil)
	closeStream()
	stream, closeStream, response := s.open()
	require.Equal(s.t, accepted.GetVersionInfo(), response.GetVersionInfo())
	return stream, closeStream, response
}

// Check that ADS reverts resources initialized via UpdateEnvoyResources based
// on received NACK on the initial response.
func TestADSInitialNACKRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// initialize the cache with the "example" listener
		scenario := newADSNACKScenario(t, nil)
		// open stream and receive the first ADS response
		stream, _, rejected := scenario.open()
		// reply with a NACK
		scenario.reply(stream, rejected, status.New(codes.InvalidArgument, "rejected listener"))
		// receive the new response with the NACKed resources removed
		corrective := scenario.receive(stream, ListenerTypeURL)

		require.NotEqual(t, rejected.GetVersionInfo(), corrective.GetVersionInfo())
		require.Empty(t, corrective.GetResources())
		// ack the empty response
		scenario.reply(stream, corrective, nil)
		requireNoCachedResource(t, scenario.server.cache, localNodeID, ListenerTypeURL, "example")

		wg := completion.NewWaitGroup(scenario.ctx)
		// republish the same listener
		require.NoError(t, scenario.server.UpdateEnvoyResources(scenario.ctx, scenario.resources, scenario.resources, wg))
		done := waitForADSCompletion(t, wg)
		// advance simulated synctest clock
		synctest.Wait()
		// validate that the completion is still pending when the ACK has not been received yet
		requireADSCompletionPending(t, done)

		// receive retry ADS response
		retry := scenario.receive(stream, ListenerTypeURL)
		require.NotEqual(t, rejected.GetVersionInfo(), retry.GetVersionInfo())
		// ack the retry ADS response
		scenario.reply(stream, retry, nil)
		// wait for the completion without an error
		require.NoError(t, <-done)
	})
}

func TestADSLateWaiterReceivesNACK(t *testing.T) {
	for _, tt := range []struct {
		name   string
		names  []string
		detail string
	}{
		{name: "with detail", detail: "rejected listener"},
		{name: "without detail on wildcard", names: []string{"*"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				scenario := newADSNACKScenario(t, tt.names)
				stream, _, rejected := scenario.reopenAfterACK()
				scenario.reply(stream, rejected, status.New(codes.InvalidArgument, tt.detail))
				// An unchanged LDS snapshot must not be resent after the NACK.
				require.NoError(t, stream.Send(&discovery.DiscoveryRequest{TypeUrl: ClusterTypeURL}))
				scenario.receive(stream, ClusterTypeURL)

				wg := completion.NewWaitGroup(scenario.ctx)
				require.NoError(t, scenario.server.UpdateEnvoyResources(scenario.ctx, scenario.resources, scenario.resources, wg))
				require.ErrorIs(t, wg.Wait(), xds.ErrNackReceived)
			})
		})
	}
}

func TestADSWaitAfterSupersededNACK(t *testing.T) {
	for _, tt := range []struct {
		name     string
		delivery string
	}{
		{name: "newer version", delivery: "newer"},
		{name: "same version resent", delivery: "resend"},
		{name: "NACK from older stream after resend", delivery: "older stream"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				scenario := newADSNACKScenario(t, nil)
				stream, closeStream, rejected := scenario.reopenAfterACK()
				retryStream := stream
				var retry *discovery.DiscoveryResponse
				if tt.delivery == "older stream" {
					retryStream, _, retry = scenario.open()
					require.Equal(t, rejected.GetVersionInfo(), retry.GetVersionInfo())
				}
				scenario.reply(stream, rejected, status.New(codes.InvalidArgument, "rejected listener"))
				// An unchanged LDS snapshot must not be resent after the NACK.
				require.NoError(t, stream.Send(&discovery.DiscoveryRequest{TypeUrl: ClusterTypeURL}))
				scenario.receive(stream, ClusterTypeURL)

				switch tt.delivery {
				case "newer":
					more := xds.Resources{Listeners: map[string]*listener.Listener{"another": {Name: "another"}}}
					require.NoError(t, scenario.server.UpsertEnvoyResources(scenario.ctx, more, nil))
				case "resend":
					closeStream()
					retryStream, _, retry = scenario.open()
					require.Equal(t, rejected.GetVersionInfo(), retry.GetVersionInfo())
				}

				wg := completion.NewWaitGroup(scenario.ctx)
				require.NoError(t, scenario.server.UpdateEnvoyResources(scenario.ctx, scenario.resources, scenario.resources, wg))
				done := waitForADSCompletion(t, wg)
				// advance simulated synctest clock
				synctest.Wait()
				requireADSCompletionPending(t, done)

				if retry == nil {
					retry = scenario.receive(retryStream, ListenerTypeURL)
					require.NotEqual(t, rejected.GetVersionInfo(), retry.GetVersionInfo())
				}
				scenario.reply(retryStream, retry, nil)
				require.NoError(t, <-done)
			})
		})
	}
}

func TestADSWaitAfterNACKSubscriptionChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scenario := newADSNACKScenario(t, nil)
		stream, _, rejected := scenario.reopenAfterACK()
		names := []string{"example"}
		scenario.reply(stream, rejected, status.New(codes.InvalidArgument, "rejected listener"), names...)
		retry := scenario.receive(stream, ListenerTypeURL)
		require.Equal(t, rejected.GetVersionInfo(), retry.GetVersionInfo())

		wg := completion.NewWaitGroup(scenario.ctx)
		require.NoError(t, scenario.server.UpdateEnvoyResources(scenario.ctx, scenario.resources, scenario.resources, wg))
		done := waitForADSCompletion(t, wg)
		// advance simulated synctest clock
		synctest.Wait()
		requireADSCompletionPending(t, done)

		scenario.reply(stream, retry, nil, names...)
		require.NoError(t, <-done)
	})
}

func TestADSSecretNACKMetric(t *testing.T) {
	metrics := xds.NewXDSMetric()
	const metricName = "cilium_xds_events_count"
	collected, err := testutil.CollectAndFormat(metrics.EventCount, expfmt.TypeTextPlain, metricName)
	require.NoError(t, err)
	require.Contains(t, string(collected), fmt.Sprintf("%s{status=%q,type_url=%q} 0\n", metricName, "nack", SecretTypeURL))
	acks := metrics.EventCount.WithLabelValues(SecretTypeURL, "ack")
	nacks := metrics.EventCount.WithLabelValues(SecretTypeURL, "nack")

	server := newTestADSServer(t, hivetest.Logger(t), nil, nil, xdsServerConfig{metrics: metrics}, nil, nil)
	client := newTestADSClient(t, server)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	const name = "test-secret"
	resources := xds.Resources{Secrets: map[string]*tls.Secret{
		name: {Name: name, Type: &tls.Secret_GenericSecret{GenericSecret: &tls.GenericSecret{
			Secret: &core.DataSource{Specifier: &core.DataSource_InlineString{InlineString: "initial"}},
		}}},
	}}
	require.NoError(t, server.UpsertEnvoyResources(ctx, resources, nil))

	stream, err := client.StreamAggregatedResources(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
		Node: &core.Node{Id: localNodeID}, TypeUrl: SecretTypeURL, ResourceNames: []string{name},
	}))
	initial, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, SecretTypeURL, initial.GetTypeUrl())
	require.Len(t, initial.GetResources(), 1)

	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
		TypeUrl: SecretTypeURL, ResourceNames: []string{name},
		ResponseNonce: initial.GetNonce(), VersionInfo: initial.GetVersionInfo(),
	}))

	// Secret sync publishes with no completion wait.
	resources.Secrets[name] = &tls.Secret{Name: name, Type: &tls.Secret_GenericSecret{GenericSecret: &tls.GenericSecret{
		Secret: &core.DataSource{Specifier: &core.DataSource_InlineString{InlineString: "replacement"}},
	}}}
	require.NoError(t, server.UpsertEnvoyResources(ctx, resources, nil))
	update, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, SecretTypeURL, update.GetTypeUrl())
	require.Len(t, update.GetResources(), 1)
	require.NotEqual(t, initial.GetNonce(), update.GetNonce())

	rejection := &statuspb.Status{Code: int32(codes.InvalidArgument), Message: "rejected test update"}
	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
		TypeUrl: SecretTypeURL, ResourceNames: []string{name}, ResponseNonce: initial.GetNonce(),
		VersionInfo: initial.GetVersionInfo(), ErrorDetail: rejection,
	}))
	// Responses on another type mark progress through the preceding requests.
	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{TypeUrl: ListenerTypeURL}))
	marker, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, ListenerTypeURL, marker.GetTypeUrl())
	require.Zero(t, testutil.ToFloat64(nacks), "the ACK and stale nonce do not count as rejections")

	nack := &discovery.DiscoveryRequest{
		TypeUrl: SecretTypeURL, ResponseNonce: update.GetNonce(),
		VersionInfo: initial.GetVersionInfo(), ErrorDetail: rejection,
	}
	require.NoError(t, stream.Send(nack))
	require.NoError(t, stream.Send(nack))
	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{TypeUrl: ClusterTypeURL}))
	marker, err = stream.Recv()
	require.NoError(t, err)
	require.Equal(t, ClusterTypeURL, marker.GetTypeUrl())
	require.Equal(t, float64(1), testutil.ToFloat64(acks), "the accepted Secret is counted without a caller completion")
	require.Equal(t, float64(1), testutil.ToFloat64(nacks), "the rejected Secret is counted once")
}

func TestADSRejectsUnknownNodes(t *testing.T) {
	for _, strictADS := range []bool{false, true} {
		mode := config.EnvoyXDSModeADS
		if strictADS {
			mode = config.EnvoyXDSModeStrictADS
		}
		t.Run(string(mode), func(t *testing.T) {
			ipCache := &mockIPCacheEventSource{}
			server := newTestADSServer(t, hivetest.Logger(t), ipCache, nil, xdsServerConfig{envoyXDSMode: mode}, nil, nil)
			client := newTestADSClient(t, server)
			for _, test := range []struct {
				name string
				node *core.Node
				code codes.Code
			}{
				{"unknown", &core.Node{Id: "unknown-node"}, codes.NotFound},
				{"empty", &core.Node{}, codes.InvalidArgument},
				{"missing", nil, codes.InvalidArgument},
			} {
				t.Run(test.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					stream, err := client.StreamAggregatedResources(ctx)
					require.NoError(t, err)
					require.NoError(t, stream.Send(&discovery.DiscoveryRequest{Node: test.node, TypeUrl: NetworkPolicyHostsTypeURL}))
					_, err = stream.Recv()
					require.Equal(t, test.code, status.Code(err))
					require.Nil(t, server.cache.GetSnapshotCache().GetStatusInfo(test.node.GetId()))
					_, err = server.cache.GetSnapshotCache().GetSnapshot(test.node.GetId())
					require.Error(t, err, "rejected requests must not initialize cache state")
				})
			}
			require.Zero(t, ipCache.listenerCount, "rejected NPHDS requests must not start the IPCache listener")
		})
	}
}

func TestADSKnownNodeEmptyStateAndReconnect(t *testing.T) {
	server := newTestADSServer(t, hivetest.Logger(t), nil, nil, xdsServerConfig{}, nil, nil)
	client := newTestADSClient(t, server)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := client.StreamAggregatedResources(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
		Node: &core.Node{Id: localNodeID}, TypeUrl: ListenerTypeURL, VersionInfo: "stale-version",
	}))
	empty, err := stream.Recv()
	require.NoError(t, err)
	require.Empty(t, empty.GetResources())
	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
		// A subsequent request can omit Node; go-control-plane retains it.
		TypeUrl: ListenerTypeURL, VersionInfo: empty.GetVersionInfo(), ResponseNonce: empty.GetNonce(),
	}))
	resources := xds.NewResources()
	resources.Listeners["listener"] = &listener.Listener{Name: "listener"}
	require.NoError(t, server.UpsertEnvoyResources(t.Context(), resources, nil))
	added, err := stream.Recv()
	require.NoError(t, err)
	require.Len(t, added.GetResources(), 1)
	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
		TypeUrl: ListenerTypeURL, VersionInfo: added.GetVersionInfo(), ResponseNonce: added.GetNonce(),
	}))
	require.NoError(t, server.DeleteEnvoyResources(t.Context(), resources, nil))
	removed, err := stream.Recv()
	require.NoError(t, err)
	require.Empty(t, removed.GetResources())
	cancel()

	ctx, cancel = context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	stream, err = client.StreamAggregatedResources(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{
		Node: &core.Node{Id: localNodeID}, TypeUrl: ListenerTypeURL, VersionInfo: added.GetVersionInfo(),
	}))
	reconnected, err := stream.Recv()
	require.NoError(t, err)
	require.Empty(t, reconnected.GetResources(), "the empty local node remains known across disconnects")
}

// Envoy's bootstrap and the agent restart separately, so during a mode change
// or an upgrade Envoy can connect with either transport. Every ADS mode must
// serve both.
func TestADSModesServeSotWAndDeltaStreams(t *testing.T) {
	for _, mode := range []config.XDSMode{config.EnvoyXDSModeADS, config.EnvoyXDSModeStrictADS, config.EnvoyXDSModeDeltaADS} {
		t.Run(string(mode), func(t *testing.T) {
			server := newTestADSServer(t, hivetest.Logger(t), nil, nil, xdsServerConfig{envoyXDSMode: mode}, nil, nil)
			client := newTestADSClient(t, server)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			resource := &listener.Listener{Name: "listener"}
			require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, typeurl.Listener, resource.Name, resource, nil))

			sotw, err := client.StreamAggregatedResources(ctx)
			require.NoError(t, err)
			require.NoError(t, sotw.Send(&discovery.DiscoveryRequest{Node: &core.Node{Id: localNodeID}, TypeUrl: ListenerTypeURL}))
			sotwResponse, err := sotw.Recv()
			require.NoError(t, err)
			require.Len(t, sotwResponse.GetResources(), 1)

			delta, err := client.DeltaAggregatedResources(ctx)
			require.NoError(t, err)
			require.NoError(t, delta.Send(&discovery.DeltaDiscoveryRequest{Node: &core.Node{Id: localNodeID}, TypeUrl: ListenerTypeURL}))
			deltaResponse, err := delta.Recv()
			require.NoError(t, err, "Delta ADS must not be rejected in %s mode", mode)
			require.Equal(t, []string{resource.Name}, deltaResponseResourceNames(deltaResponse))
		})
	}
}

func TestDeltaADSIncrementalACKAndNACKRollback(t *testing.T) {
	server := newTestADSServer(t, hivetest.Logger(t), nil, nil, xdsServerConfig{
		envoyXDSMode: config.EnvoyXDSModeDeltaADS,
	}, nil, nil)
	client := newTestADSClient(t, server)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	baseline := &listener.Listener{Name: "listener-a"}
	unchanged := &listener.Listener{Name: "listener-b"}
	marker := &envoy_config_cluster.Cluster{Name: "ack-marker"}
	require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, typeurl.Listener, baseline.Name, baseline, nil))
	require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, typeurl.Listener, unchanged.Name, unchanged, nil))
	require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, typeurl.Cluster, marker.Name, marker, nil))

	stream, err := client.DeltaAggregatedResources(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&discovery.DeltaDiscoveryRequest{
		Node: &core.Node{Id: localNodeID}, TypeUrl: ListenerTypeURL,
	}))
	initial, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, ListenerTypeURL, initial.GetTypeUrl())
	require.ElementsMatch(t, []string{baseline.Name, unchanged.Name}, deltaResponseResourceNames(initial))
	require.Empty(t, initial.GetRemovedResources())

	// ACK the initial LDS state. The following CDS request is an ordered marker
	// proving that the ACK has been processed before the update is applied.
	require.NoError(t, stream.Send(&discovery.DeltaDiscoveryRequest{
		TypeUrl: ListenerTypeURL, ResponseNonce: initial.GetNonce(),
	}))
	require.NoError(t, stream.Send(&discovery.DeltaDiscoveryRequest{TypeUrl: ClusterTypeURL}))
	markerResponse, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, ClusterTypeURL, markerResponse.GetTypeUrl())
	require.Equal(t, []string{marker.Name}, deltaResponseResourceNames(markerResponse))

	updated := &listener.Listener{
		Name: baseline.Name, TrafficDirection: core.TrafficDirection_OUTBOUND,
	}
	wg := completion.NewWaitGroup(ctx)
	require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, typeurl.Listener, updated.Name, updated, wg))
	done := waitForADSCompletion(t, wg)

	updateResponse, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, ListenerTypeURL, updateResponse.GetTypeUrl())
	require.Equal(t, []string{updated.Name}, deltaResponseResourceNames(updateResponse),
		"Delta ADS must not resend an unchanged listener")
	require.True(t, proto.Equal(updated, deltaResponseListener(t, updateResponse)))
	requireADSCompletionPending(t, done)

	require.NoError(t, stream.Send(&discovery.DeltaDiscoveryRequest{
		TypeUrl:       ListenerTypeURL,
		ResponseNonce: updateResponse.GetNonce(),
		ErrorDetail:   &statuspb.Status{Message: "rejected listener"},
	}))
	reverted, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, []string{baseline.Name}, deltaResponseResourceNames(reverted))
	require.True(t, proto.Equal(baseline, deltaResponseListener(t, reverted)))
	require.ErrorContains(t, <-done, "rejected listener")

	cached, ok := server.cache.GetResource(localNodeID, typeurl.Listener, baseline.Name).(*listener.Listener)
	require.True(t, ok)
	require.True(t, proto.Equal(baseline, cached), "a Delta NACK must restore the accepted resource")
}

func TestDeltaADSRemovalNACKRestoresResource(t *testing.T) {
	for _, test := range []struct {
		name     string
		typeURL  typeurl.Index
		resource proto.Message
	}{
		{
			name:     "endpoint",
			typeURL:  typeurl.Endpoint,
			resource: &endpoint.ClusterLoadAssignment{ClusterName: "resource"},
		},
		{
			name:     "route",
			typeURL:  typeurl.Route,
			resource: &route.RouteConfiguration{Name: "resource"},
		},
		{
			name:     "secret",
			typeURL:  typeurl.Secret,
			resource: &tls.Secret{Name: "resource"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := newTestADSServer(t, hivetest.Logger(t), nil, nil, xdsServerConfig{
				envoyXDSMode: config.EnvoyXDSModeDeltaADS,
			}, nil, nil)
			client := newTestADSClient(t, server)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			const resourceName = "resource"
			marker := &envoy_config_cluster.Cluster{Name: "ack-marker"}
			require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, test.typeURL, resourceName, test.resource, nil))
			require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, typeurl.Cluster, marker.Name, marker, nil))

			stream, err := client.DeltaAggregatedResources(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.Send(&discovery.DeltaDiscoveryRequest{
				Node:                   &core.Node{Id: localNodeID},
				TypeUrl:                test.typeURL.URL(),
				ResourceNamesSubscribe: []string{resourceName},
			}))
			initial, err := stream.Recv()
			require.NoError(t, err)
			require.Equal(t, []string{resourceName}, deltaResponseResourceNames(initial))

			require.NoError(t, stream.Send(&discovery.DeltaDiscoveryRequest{
				TypeUrl: test.typeURL.URL(), ResponseNonce: initial.GetNonce(),
			}))
			require.NoError(t, stream.Send(&discovery.DeltaDiscoveryRequest{TypeUrl: ClusterTypeURL}))
			markerResponse, err := stream.Recv()
			require.NoError(t, err)
			require.Equal(t, []string{marker.Name}, deltaResponseResourceNames(markerResponse))

			wg := completion.NewWaitGroup(ctx)
			require.NoError(t, server.cache.ApplyResource(ctx, localNodeID, test.typeURL, resourceName, nil, wg))
			done := waitForADSCompletion(t, wg)
			removed, err := stream.Recv()
			require.NoError(t, err)
			require.Empty(t, removed.GetResources())
			require.Equal(t, []string{resourceName}, removed.GetRemovedResources())

			require.NoError(t, stream.Send(&discovery.DeltaDiscoveryRequest{
				TypeUrl:       test.typeURL.URL(),
				ResponseNonce: removed.GetNonce(),
				ErrorDetail:   &statuspb.Status{Message: "rejected removal"},
			}))
			restored, err := stream.Recv()
			require.NoError(t, err)
			require.Equal(t, []string{resourceName}, deltaResponseResourceNames(restored))
			require.Empty(t, restored.GetRemovedResources())
			restoredResource, err := restored.GetResources()[0].GetResource().UnmarshalNew()
			require.NoError(t, err)
			require.True(t, proto.Equal(test.resource, restoredResource))
			require.ErrorContains(t, <-done, "rejected removal")
			require.True(t, proto.Equal(test.resource, server.cache.GetResource(localNodeID, test.typeURL, resourceName)))
		})
	}
}

func TestDeltaADSRejectsUnknownNodes(t *testing.T) {
	server := newTestADSServer(t, hivetest.Logger(t), nil, nil, xdsServerConfig{
		envoyXDSMode: config.EnvoyXDSModeDeltaADS,
	}, nil, nil)
	client := newTestADSClient(t, server)
	for _, test := range []struct {
		name string
		node *core.Node
		code codes.Code
	}{
		{"unknown", &core.Node{Id: "unknown-node"}, codes.NotFound},
		{"empty", &core.Node{}, codes.InvalidArgument},
		{"missing", nil, codes.InvalidArgument},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			stream, err := client.DeltaAggregatedResources(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.Send(&discovery.DeltaDiscoveryRequest{
				Node: test.node, TypeUrl: ListenerTypeURL,
			}))
			_, err = stream.Recv()
			require.Equal(t, test.code, status.Code(err))
			require.Nil(t, server.cache.GetSnapshotCache().GetStatusInfo(test.node.GetId()))
			_, err = server.cache.GetSnapshotCache().GetSnapshot(test.node.GetId())
			require.Error(t, err, "rejected requests must not initialize cache state")
		})
	}
}

func deltaResponseResourceNames(response *discovery.DeltaDiscoveryResponse) []string {
	names := make([]string, 0, len(response.GetResources()))
	for _, resource := range response.GetResources() {
		names = append(names, resource.GetName())
	}
	return names
}

func deltaResponseListener(t *testing.T, response *discovery.DeltaDiscoveryResponse) *listener.Listener {
	t.Helper()
	require.Len(t, response.GetResources(), 1)
	resource := &listener.Listener{}
	require.NoError(t, response.GetResources()[0].GetResource().UnmarshalTo(resource))
	return resource
}

func TestADSRecognizesInitializedNodes(t *testing.T) {
	const nodeID = "another-known-node"
	logger := hivetest.Logger(t)
	cache := xdsnew.NewCache(logger, xdsnew.WithNodeIDs(localNodeID, nodeID))
	server := newTestADSServerWithCache(t, cache, logger, nil, nil, xdsServerConfig{}, nil, nil)
	require.NoError(t, cache.ApplyResource(t.Context(), nodeID, typeurl.Listener, "listener", &listener.Listener{Name: "listener"}, nil))
	client := newTestADSClient(t, server)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	stream, err := client.StreamAggregatedResources(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&discovery.DiscoveryRequest{Node: &core.Node{Id: nodeID}, TypeUrl: ListenerTypeURL}))
	response, err := stream.Recv()
	require.NoError(t, err)
	require.Len(t, response.GetResources(), 1, "initialized node state, not the local node ID, establishes a known node")
	var received listener.Listener
	require.NoError(t, response.GetResources()[0].UnmarshalTo(&received))
	require.Equal(t, "listener", received.GetName())
}

func TestADSGRPCServerStopsOnContextCancel(t *testing.T) {
	logger := hivetest.Logger(t)
	server := newTestADSServer(t, logger, nil, nil, xdsServerConfig{
		envoySocketDir:       t.TempDir(),
		proxyGID:             os.Getgid(),
		policyRestoreTimeout: time.Second,
	}, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.run(ctx)
	}()

	require.Eventually(t, func() bool {
		_, err := os.Stat(server.socketPath)
		return err == nil
	}, time.Second, 10*time.Millisecond)

	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("ADS gRPC server did not stop after context cancellation")
	}

	_, err := os.Stat(server.socketPath)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestADSCallbacksPinStreamNode(t *testing.T) {
	logger := hivetest.Logger(t)
	server := newTestADSServerWithCache(t, newADSCache(logger, nil), logger, nil, nil, xdsServerConfig{}, nil, nil)
	cbs := server.newCallbacks()
	local := &core.Node{Id: localNodeID}
	other := &core.Node{Id: "other-node"}

	t.Run("sotw", func(t *testing.T) {
		require.NoError(t, cbs.OnStreamRequest(t.Context(), 5, &discovery.DiscoveryRequest{Node: local, TypeUrl: ListenerTypeURL}))
		err := cbs.OnStreamRequest(t.Context(), 5, &discovery.DiscoveryRequest{Node: other, TypeUrl: ListenerTypeURL})
		require.Equal(t, codes.InvalidArgument, status.Code(err), "a stream cannot change its node")
		require.NoError(t, cbs.OnStreamRequest(t.Context(), 5, &discovery.DiscoveryRequest{Node: local, TypeUrl: ListenerTypeURL}))
	})

	t.Run("delta", func(t *testing.T) {
		// SotW stream 5 remains pinned; Delta stream 5 is independent of it.
		err := cbs.OnStreamDeltaRequest(t.Context(), 5, &discovery.DeltaDiscoveryRequest{Node: other, TypeUrl: ListenerTypeURL})
		require.Equal(t, codes.NotFound, status.Code(err))
		require.NoError(t, cbs.OnStreamDeltaRequest(t.Context(), 5, &discovery.DeltaDiscoveryRequest{Node: local, TypeUrl: ListenerTypeURL}))

		// Delta invokes callbacks before go-control-plane restores an omitted node.
		req := &discovery.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL}
		require.NoError(t, cbs.OnStreamDeltaRequest(t.Context(), 5, req))
		require.Same(t, local, req.GetNode())

		err = cbs.OnStreamDeltaRequest(t.Context(), 5, &discovery.DeltaDiscoveryRequest{Node: other, TypeUrl: ListenerTypeURL})
		require.Equal(t, codes.InvalidArgument, status.Code(err), "a stream cannot change its node")
	})

	t.Run("close", func(t *testing.T) {
		cbs.OnStreamClosed(t.Context(), 5, local)
		cbs.OnDeltaStreamClosed(t.Context(), 5, local)
		// Reused stream IDs start without a pinned node.
		require.Equal(t, codes.NotFound, status.Code(cbs.OnStreamRequest(t.Context(), 5, &discovery.DiscoveryRequest{Node: other, TypeUrl: ListenerTypeURL})))
		require.Equal(t, codes.NotFound, status.Code(cbs.OnStreamDeltaRequest(t.Context(), 5, &discovery.DeltaDiscoveryRequest{Node: other, TypeUrl: ListenerTypeURL})))
	})
}

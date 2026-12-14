// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xds

import (
	"context"
	"log/slog"
	"sort"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cilium/hive/hivetest"
	cilium "github.com/cilium/proxy/go/cilium/api"
	envoy_config_cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_config_route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoy_config_tcp "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	envoy_service_discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	xdsresource "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/cilium/cilium/pkg/completion"
)

const (
	TestTimeout                 = 10 * time.Second
	StreamTimeout               = 4 * time.Second
	noResponseTestStreamTimeout = 100 * time.Millisecond
)

var (
	nodes = map[string]*envoy_config_core.Node{
		node0: {Id: "node0~10.0.0.0~node0~bar"},
		node1: {Id: "node1~10.0.0.1~node1~bar"},
		node2: {Id: "node2~10.0.0.2~node2~bar"},
	}
)

var resources = []*envoy_config_route.RouteConfiguration{
	{Name: "resource0"},
	{Name: "resource1"},
	{Name: "resource2"},
}

func responseCheck(response *envoy_service_discovery.DiscoveryResponse,
	versionInfo string, resources []proto.Message, canary bool, typeURL string) assert.Comparison {
	return func() bool {
		result := response.VersionInfo == versionInfo &&
			len(response.Resources) == len(resources) &&
			response.Canary == canary &&
			response.TypeUrl == typeURL

		if result && len(resources) > 0 {
			// Convert the resources into Any protocol buffer messages, which is
			// the type of Resources in the response, so that we can compare them.
			resourcesAny := make([]*anypb.Any, 0, len(resources))
			for _, res := range resources {
				a, err := anypb.New(res)
				if err != nil {
					return false
				}
				resourcesAny = append(resourcesAny, a)
			}
			// Sort both lists.
			sort.Slice(response.Resources, func(i, j int) bool {
				return response.Resources[i].String() < response.Resources[j].String()
			})
			sort.Slice(resourcesAny, func(i, j int) bool {
				return resourcesAny[i].String() < resourcesAny[j].String()
			})
			result = assert.ObjectsAreEqual(response.Resources, resourcesAny)
		}

		return result
	}
}

func requireDeltaResponse(t *testing.T, resp *envoy_service_discovery.DeltaDiscoveryResponse, typeURL, wantSystemVersion string, wantResourceVersions map[string]string, wantRemoved []string) {
	t.Helper()

	require.Equal(t, typeURL, resp.TypeUrl)
	require.NotEmpty(t, resp.Nonce)
	require.Equal(t, wantSystemVersion, resp.SystemVersionInfo)

	gotResourceVersions := make(map[string]string, len(resp.Resources))
	for _, res := range resp.Resources {
		require.NotEmpty(t, res.Version)
		_, err := strconv.ParseUint(res.Version, 10, 64)
		require.NoError(t, err)
		gotResourceVersions[res.Name] = res.Version
	}
	require.Equal(t, wantResourceVersions, gotResourceVersions)

	gotRemoved := append([]string(nil), resp.RemovedResources...)
	sort.Strings(gotRemoved)
	wantRemoved = append([]string(nil), wantRemoved...)
	sort.Strings(wantRemoved)
	require.Equal(t, wantRemoved, gotRemoved)
}

type ackEvent struct {
	ackVersion      uint64
	responseVersion uint64
	isNACK          bool
	nodeIP          string
	resourceNames   []string
	typeURL         string
	detail          string
}

type spyAckObserver struct {
	events chan ackEvent
}

func newSpyAckObserver() *spyAckObserver {
	return &spyAckObserver{
		events: make(chan ackEvent, 8),
	}
}

func (s *spyAckObserver) HandleResourceVersionAck(nodeIP string, ackVersion uint64, responseVersion uint64, isNACK bool, errorDetail string, typeURL string, resourceNames []string) {
	names := append([]string(nil), resourceNames...)
	sort.Strings(names)
	s.events <- ackEvent{
		ackVersion:      ackVersion,
		responseVersion: responseVersion,
		isNACK:          isNACK,
		nodeIP:          nodeIP,
		resourceNames:   names,
		typeURL:         typeURL,
		detail:          errorDetail,
	}
}

func (*spyAckObserver) MarkRestorePending() {}

func (*spyAckObserver) MarkRestoreCompleted() {}

func (*spyAckObserver) WaitForFirstAck(ctx context.Context, node string, typeURL string) {}

func TestWaitAfterNACK(t *testing.T) {
	t.Run("SotW", func(t *testing.T) { testWaitAfterNACK(t, false) })
	t.Run("Delta", func(t *testing.T) { testWaitAfterNACK(t, true) })
}

func testWaitAfterNACK(t *testing.T, delta bool) {
	const nackDetail = "rejected initial configuration"
	tests := []struct {
		name         string
		typeURL      string
		resource     proto.Message
		newer        proto.Message
		resend       bool
		lateNACK     bool
		nackOther    bool
		wrapObserver bool
		reconnect    bool
		detail       string
		expectNACK   bool
	}{
		{
			name:         "NACK before registration",
			typeURL:      xdsresource.ListenerType,
			resource:     &envoy_config_listener.Listener{Name: "example"},
			detail:       nackDetail,
			wrapObserver: true,
			expectNACK:   true,
		},
		{
			name:         "LDS NACK without detail before registration",
			typeURL:      xdsresource.ListenerType,
			resource:     &envoy_config_listener.Listener{Name: "example"},
			wrapObserver: true,
			expectNACK:   true,
		},
		{
			name:         "CDS NACK before registration",
			typeURL:      xdsresource.ClusterType,
			resource:     &envoy_config_cluster.Cluster{Name: "example"},
			wrapObserver: true,
			reconnect:    true,
			detail:       nackDetail,
		},
		{
			name:     "newer version",
			typeURL:  xdsresource.ClusterType,
			resource: &envoy_config_cluster.Cluster{Name: "example"},
			newer:    &envoy_config_cluster.Cluster{Name: "another"},
			detail:   nackDetail,
		},
		{
			name:     "same version resent",
			typeURL:  xdsresource.ListenerType,
			resource: &envoy_config_listener.Listener{Name: "example"},
			resend:   true,
			detail:   nackDetail,
		},
		{
			name:     "NACK from older stream after resend",
			typeURL:  xdsresource.ListenerType,
			resource: &envoy_config_listener.Listener{Name: "example"},
			lateNACK: true,
			detail:   nackDetail,
		},
		{
			name:      "NACK for another resource",
			typeURL:   xdsresource.ListenerType,
			resource:  &envoy_config_listener.Listener{Name: "example"},
			nackOther: true,
			detail:    nackDetail,
		},
		{
			name:      "NPDS NACK before registration",
			typeURL:   "type.googleapis.com/cilium.NetworkPolicy",
			resource:  &cilium.NetworkPolicy{},
			reconnect: true,
			detail:    nackDetail,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				logger := hivetest.Logger(t)
				metrics := newMockMetrics()
				cache := NewCache(logger)
				mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
				var observer ResourceVersionAckObserver = mutator
				if tt.wrapObserver {
					observer = struct{ *AckingResourceMutatorWrapper }{mutator}
				}
				server := NewServer(logger, map[string]*ResourceTypeConfiguration{
					tt.typeURL: {Source: cache, AckObserver: observer},
				}, nil, metrics)
				nodeIDs := []string{node0}
				mutator.Upsert(tt.typeURL, "example", tt.resource, nodeIDs, nil)

				var names []string
				if tt.nackOther {
					mutator.Upsert(tt.typeURL, "another", &envoy_config_listener.Listener{Name: "another"}, nodeIDs, nil)
					names = []string{"another"}
				}

				openStream := func(lastAccepted string, names []string) (context.CancelFunc, string, func(*status.Status) error) {
					ctx, cancel := context.WithCancel(ctx)
					t.Cleanup(cancel)
					if delta {
						stream := NewMockDeltaStream(ctx, 1, 1, StreamTimeout)
						go func() {
							assert.NoError(t, server.HandleDeltaRequestStream(ctx, stream, tt.typeURL, ""))
						}()
						require.NoError(t, stream.SendRequest(&envoy_service_discovery.DeltaDiscoveryRequest{
							Node:                   nodes[node0],
							ResourceNamesSubscribe: names,
						}))
						response, err := stream.RecvResponse()
						require.NoError(t, err)
						return cancel, response.GetSystemVersionInfo(), func(detail *status.Status) error {
							return stream.SendRequest(&envoy_service_discovery.DeltaDiscoveryRequest{
								ResponseNonce: response.GetNonce(),
								ErrorDetail:   detail,
							})
						}
					}

					stream := NewMockStream(ctx, 1, 1, StreamTimeout)
					go func() {
						assert.NoError(t, server.HandleRequestStream(ctx, stream, tt.typeURL, ""))
					}()
					require.NoError(t, stream.SendRequest(&envoy_service_discovery.DiscoveryRequest{
						Node:          nodes[node0],
						VersionInfo:   lastAccepted,
						ResourceNames: names,
					}))
					response, err := stream.RecvResponse()
					require.NoError(t, err)
					return cancel, response.GetVersionInfo(), func(detail *status.Status) error {
						version := response.GetVersionInfo()
						if detail != nil {
							version = lastAccepted
						}
						return stream.SendRequest(&envoy_service_discovery.DiscoveryRequest{
							VersionInfo:   version,
							ResponseNonce: response.GetNonce(),
							ResourceNames: names,
							ErrorDetail:   detail,
						})
					}
				}

				// SotW reconnects can advertise a version ahead of the restored cache.
				// The server assigns a newer wire version to the first response.
				closeStream, rejected, reply := openStream("20", names)
				if !delta {
					require.Equal(t, "21", rejected)
				}
				replyToOriginal := reply
				if tt.lateNACK {
					var version string
					_, version, reply = openStream("", nil)
					require.Equal(t, rejected, version)
				}
				require.NoError(t, replyToOriginal(&status.Status{Message: tt.detail}))
				synctest.Wait()
				require.Equal(t, 1, metrics.nack[tt.typeURL])

				if tt.newer != nil || tt.resend || tt.lateNACK || tt.nackOther {
					closeStream()
				}
				if tt.resend {
					var version string
					_, version, reply = openStream("", nil)
					require.Equal(t, rejected, version)
				}
				if tt.newer != nil {
					// Leave the newer version unsent when registering the wait.
					mutator.Upsert(tt.typeURL, "another", tt.newer, nodeIDs, nil)
				}

				wg := completion.NewWaitGroup(ctx)
				mutator.Upsert(tt.typeURL, "example", tt.resource, nodeIDs, wg)
				result := make(chan error, 1)
				go func() { result <- wg.Wait() }()
				synctest.Wait()
				if tt.expectNACK {
					select {
					case err := <-result:
						require.Equal(t, &ProxyError{Err: ErrNackReceived, Detail: tt.detail}, err)
					default:
						t.Fatal("waiter missed the NACK")
					}
					return
				}

				select {
				case err := <-result:
					t.Fatalf("wait completed before the new response was ACKed: %v", err)
				default:
				}
				if tt.newer != nil || tt.nackOther || tt.reconnect {
					closeStream()
					var version string
					_, version, reply = openStream("", nil)
					if tt.newer != nil {
						require.NotEqual(t, rejected, version)
					} else {
						require.Equal(t, rejected, version)
					}
				}
				require.NoError(t, reply(nil))
				synctest.Wait()
				select {
				case err := <-result:
					require.NoError(t, err)
				default:
					t.Fatal("waiter missed the ACK")
				}
			})
		})
	}
}

func TestRequestAllResources(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse
	var v uint64
	var mod bool

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Request all resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting an empty response.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Condition(t, responseCheck(resp, "1", nil, false, typeURL))
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 2 with resource 0.
	v, mod, _ = cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.Equal(t, uint64(2), v)
	require.True(t, mod)

	// Expecting a response with that resource.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[0]}, false, typeURL))
	require.Equal(t, 1, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Create version 3 with resources 0 and 1.
	// This time, update the cache before sending the request.
	v, mod, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.Equal(t, uint64(3), v)
	require.True(t, mod)
	require.Equal(t, 1, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting a response with both resources.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[0], resources[1]}, false, typeURL))
	require.Equal(t, 2, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 4 with resource 1.
	v, mod, _ = cache.Delete(typeURL, resources[0].Name)
	require.Equal(t, uint64(4), v)
	require.True(t, mod)

	// Expecting a response with that resource.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "4", []proto.Message{resources[1]}, false, typeURL))
	require.Equal(t, 3, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Close the stream.
	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestAck(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Request all resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting an empty response.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "1", nil, false, typeURL))
	require.Condition(t, responseCheck(resp, "1", nil, false, typeURL))

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 2 with resource 0.
	comp1WG, comp1 := newCompletionWait(t, ctx)
	mutator.Upsert(typeURL, resources[0].Name, resources[0], []string{node0}, comp1WG)
	require.Condition(t, doesNotCompleteComparison(comp1))

	// Expecting a response with that resource.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[0]}, false, typeURL))

	// Create version 3 with resources 0 and 1.
	// This time, update the cache before sending the request.
	comp2WG, comp2 := newCompletionWait(t, ctx)
	mutator.Upsert(typeURL, resources[1].Name, resources[1], []string{node0}, comp2WG)
	require.Condition(t, doesNotCompleteComparison(comp2))

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting a response with both resources.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[0], resources[1]}, false, typeURL))

	// Version 2 was ACKed by the last request.
	require.Condition(t, completedComparison(comp1))
	require.Condition(t, doesNotCompleteComparison(comp2))

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Version 3 was ACKed by the last request.
	require.Condition(t, completedComparison(comp2))

	// Close the stream.
	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestRequestSomeResources(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse
	var v uint64
	var mod bool

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Request resources 1 and 2 (not 0).
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting an empty response.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "1", nil, false, typeURL))
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 2 with resource 0.
	v, mod, _ = cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.Equal(t, uint64(2), v)
	require.True(t, mod)

	// There should be a response with no resources.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", nil, false, typeURL))
	require.Equal(t, 1, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Create version 3 with resource 0 and 1.
	// This time, update the cache before sending the request.
	v, mod, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.Equal(t, uint64(3), v)
	require.True(t, mod)

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting a response with one resource.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[1]}, false, typeURL))
	require.Equal(t, 2, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 4 with resources 0, 1 and 2.
	v, mod, _ = cache.Upsert(typeURL, resources[2].Name, resources[2])
	require.Equal(t, uint64(4), v)
	require.True(t, mod)

	// Expecting a response with resources 1 and 2.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "4", []proto.Message{resources[1], resources[2]}, false, typeURL))
	require.Equal(t, 3, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 5 with resources 1 and 2.
	v, mod, _ = cache.Delete(typeURL, resources[0].Name)
	require.Equal(t, uint64(5), v)
	require.True(t, mod)

	// Expecting no response for version 5, since neither resources 1 and 2
	// have changed.

	// Updating resource 2 with the exact same value won't increase the version
	// number. Remain at version 5.
	v, mod, _ = cache.Upsert(typeURL, resources[2].Name, resources[2])
	require.Equal(t, uint64(5), v)
	require.False(t, mod)

	// Create version 6 with resource 1.
	v, mod, _ = cache.Delete(typeURL, resources[1].Name)
	require.Equal(t, uint64(6), v)
	require.True(t, mod)

	// Expecting a response with resource 2.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "6", []proto.Message{resources[2]}, false, typeURL))
	require.Equal(t, 4, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Resource 1 has been deleted; Resource 2 exists. Confirm using Lookup().
	rsrc := cache.Lookup(typeURL, resources[1].Name)
	require.Nil(t, rsrc)

	rsrc = cache.Lookup(typeURL, resources[2].Name)
	require.NotNil(t, rsrc)
	require.Equal(t, resources[2], rsrc.(*envoy_config_route.RouteConfiguration))
	require.Equal(t, 4, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Close the stream.
	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestUpdateRequestResources(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse
	var v uint64
	var mod bool

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Create version 2 with resources 0 and 1.
	v, mod, _ = cache.TX(typeURL, map[string]proto.Message{
		resources[0].Name: resources[0],
		resources[1].Name: resources[1],
	}, nil)
	require.Equal(t, uint64(2), v)
	require.True(t, mod)

	// Request resource 1.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name},
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting a response with resource 1.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[1]}, false, typeURL))
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resource 1.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 3 with resource 0, 1 and 2.
	v, mod, _ = cache.Upsert(typeURL, resources[2].Name, resources[2])
	require.Equal(t, uint64(3), v)
	require.True(t, mod)

	// Not expecting any response since resource 1 didn't change in version 3.

	// Send an updated request for both resource 1 and 2.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting a response with resources 1 and 2.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[1], resources[2]}, false, typeURL))
	require.Equal(t, 2, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Close the stream.
	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestUpdateRequestResourcesWithoutCacheChangeRespondsImmediately(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	version, updated, _ := cache.TX(typeURL, map[string]proto.Message{
		resources[1].Name: resources[1],
		resources[2].Name: resources[2],
	}, nil)
	require.True(t, updated)
	require.Equal(t, uint64(2), version)

	req := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name},
		ResponseNonce: "",
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[1]}, false, typeURL))

	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo,
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[1], resources[2]}, false, typeURL))

	closeStream()
	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestUpdateRequestResourcesUsesCurrentVersionWhenCacheAlreadyAdvanced(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	version, updated, _ := cache.TX(typeURL, map[string]proto.Message{
		resources[0].Name: resources[0],
		resources[1].Name: resources[1],
		resources[2].Name: resources[2],
	}, nil)
	require.True(t, updated)
	require.Equal(t, uint64(2), version)

	req := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name},
		ResponseNonce: "",
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[1]}, false, typeURL))

	resource0Updated := &envoy_config_route.RouteConfiguration{
		Name:         resources[0].Name,
		VirtualHosts: []*envoy_config_route.VirtualHost{{Name: "vh0"}},
	}
	version, updated, _ = cache.Upsert(typeURL, resource0Updated.Name, resource0Updated)
	require.True(t, updated)
	require.Equal(t, uint64(3), version)

	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo,
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[1], resources[2]}, false, typeURL))

	closeStream()
	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestUpdateRequestResourcesWithRemovalAndAdditionRespondsImmediately(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	version, updated, _ := cache.TX(typeURL, map[string]proto.Message{
		resources[0].Name: resources[0],
		resources[1].Name: resources[1],
		resources[2].Name: resources[2],
	}, nil)
	require.True(t, updated)
	require.Equal(t, uint64(2), version)

	req := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: []string{resources[0].Name, resources[1].Name},
		ResponseNonce: "",
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[0], resources[1]}, false, typeURL))

	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo,
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[1], resources[2]}, false, typeURL))

	closeStream()
	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestUpdateRequestResourcesRemovalOnlyWaitsForChange(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	version, updated, _ := cache.TX(typeURL, map[string]proto.Message{
		resources[1].Name: resources[1],
		resources[2].Name: resources[2],
	}, nil)
	require.True(t, updated)
	require.Equal(t, uint64(2), version)

	req := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: "",
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[1], resources[2]}, false, typeURL))

	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo,
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	resource1Updated := &envoy_config_route.RouteConfiguration{
		Name:         resources[1].Name,
		VirtualHosts: []*envoy_config_route.VirtualHost{{Name: "vh1"}},
	}
	version, updated, _ = cache.Upsert(typeURL, resource1Updated.Name, resource1Updated)
	require.True(t, updated)
	require.Equal(t, uint64(3), version)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resource1Updated}, false, typeURL))

	closeStream()
	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestUpdateRequestResourcesSameMissingSetDoesNotRetriggerImmediateResponse(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	version, updated, _ := cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)
	require.Equal(t, uint64(2), version)

	req := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: "",
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[1]}, false, typeURL))

	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo,
		Node:          nodes[node0],
		ResourceNames: []string{resources[1].Name, resources[2].Name},
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	version, updated, _ = cache.Upsert(typeURL, resources[2].Name, resources[2])
	require.True(t, updated)
	require.Equal(t, uint64(3), version)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[1], resources[2]}, false, typeURL))

	closeStream()
	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestRequestStaleNonce(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse
	var v uint64
	var mod bool

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Request all resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting an empty response.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "1", nil, false, typeURL))
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 2 with resource 0.
	v, mod, _ = cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.Equal(t, uint64(2), v)
	require.True(t, mod)

	// Expecting a response with that resource.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[0]}, false, typeURL))
	require.Equal(t, 1, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Create version 3 with resources 0 and 1.
	// This time, update the cache before sending the request.
	v, mod, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.Equal(t, uint64(3), v)
	require.True(t, mod)

	// Request the next version of resources, with a stale nonce and version.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "1",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "1",
	}
	// Do not update the nonce.
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Server correctly detects stale Nonce and sends response.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[0], resources[1]}, false, typeURL))
	require.Equal(t, 2, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 4 with resource 1.
	v, mod, _ = cache.Delete(typeURL, resources[0].Name)
	require.Equal(t, uint64(4), v)
	require.True(t, mod)

	// Expecting a response with that resource.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "4", []proto.Message{resources[1]}, false, typeURL))
	require.Equal(t, 3, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Close the stream.
	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaUnsubscribeStopsResourceUpdates(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 2, 2, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name, resources[1].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
		resources[1].Name: "3",
	}, nil)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                  typeURL,
		ResourceNamesUnsubscribe: []string{resources[0].Name},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	resource0Updated := proto.Clone(resources[0]).(*envoy_config_route.RouteConfiguration)
	resource0Updated.VirtualHosts = []*envoy_config_route.VirtualHost{{Name: "vh0"}}
	_, updated, _ = cache.Upsert(typeURL, resource0Updated.Name, resource0Updated)
	require.True(t, updated)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	resource1Updated := proto.Clone(resources[1]).(*envoy_config_route.RouteConfiguration)
	resource1Updated.VirtualHosts = []*envoy_config_route.VirtualHost{{Name: "vh1"}}
	_, updated, _ = cache.Upsert(typeURL, resource1Updated.Name, resource1Updated)
	require.True(t, updated)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "5", map[string]string{
		resources[1].Name: "5",
	}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaSubscribeWithoutNonceWaitsForAckBeforeResponding(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 2, 2, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
	}, nil)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		ResourceNamesSubscribe: []string{resources[1].Name},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[1].Name: "3",
	}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaSubscriptionUpdateWithStaleNonceStartsWatch(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 3, 2, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
	}, nil)
	staleNonce := resp.Nonce

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		ResponseNonce: staleNonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// Subscription updates are independent of ACKs. Reusing the now-stale
	// nonce must not close the stream or prevent a new watch from responding.
	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		ResponseNonce:          staleNonce,
		ResourceNamesSubscribe: []string{resources[1].Name},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.NotEqual(t, staleNonce, resp.Nonce)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[1].Name: "3",
	}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaCoalescesNonceLessSubscriptionUpdatesWhileWaitingForAck(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 3, 2, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
	}, nil)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		ResourceNamesSubscribe: []string{resources[1].Name},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                  typeURL,
		ResourceNamesUnsubscribe: []string{resources[0].Name},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[1].Name: "3",
	}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaQueuedSubscribeAfterDeletePreservesRemovedResourcesUntilAck(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	observer := newSpyAckObserver()
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: observer}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 2, 2, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
	}, nil)

	version, updated, _ := cache.Delete(typeURL, resources[0].Name)
	require.Equal(t, uint64(4), version)
	require.True(t, updated)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		ResourceNamesSubscribe: []string{resources[1].Name},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "4", map[string]string{
		resources[1].Name: "3",
	}, []string{resources[0].Name})

	// ACK the follow-up response containing an accepted resource and a removal.
	require.NoError(t, stream.SendRequest(&envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl: typeURL, ResponseNonce: resp.Nonce,
	}))
	for range 2 {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for delta ACK observer")
		case <-observer.events:
		}
	}

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaAckObserverUsesOutstandingResponseResourceNamesBeforeQueuedFollowUp(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	spyObserver := newSpyAckObserver()
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: spyObserver}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 3, 2, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
	}, nil)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		ResourceNamesSubscribe: []string{resources[1].Name},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	select {
	case <-ctx.Done():
		t.Fatal("timed out waiting for ACK observer event")
	case event := <-spyObserver.events:
		require.Equal(t, uint64(3), event.ackVersion)
		require.Equal(t, uint64(3), event.responseVersion)
		require.False(t, event.isNACK)
		require.Equal(t, node0, event.nodeIP)
		require.Equal(t, typeURL, event.typeURL)
		require.Equal(t, []string{resources[0].Name}, event.resourceNames)
	}

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[1].Name: "3",
	}, nil)

	// The subscription update produced a response with a fresh nonce but no
	// cache version advancement. Ensure its NACK remains distinguishable from
	// the preceding ACK of version 3.
	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		ResponseNonce: resp.Nonce,
		ErrorDetail:   &status.Status{Message: "NACKNACK"},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	select {
	case <-ctx.Done():
		t.Fatal("timed out waiting for NACK observer event")
	case event := <-spyObserver.events:
		require.Equal(t, uint64(3), event.ackVersion)
		require.Equal(t, uint64(3), event.responseVersion)
		require.True(t, event.isNACK)
		require.Equal(t, node0, event.nodeIP)
		require.Equal(t, typeURL, event.typeURL)
		require.Equal(t, []string{resources[1].Name}, event.resourceNames)
		require.Equal(t, "NACKNACK", event.detail)
	}

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaRemoveThenAddForcesResend(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 3, 2, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "2", map[string]string{
		resources[0].Name: "2",
	}, nil)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                  typeURL,
		ResponseNonce:            resp.Nonce,
		ResourceNamesUnsubscribe: []string{resources[0].Name},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "2", map[string]string{
		resources[0].Name: "2",
	}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaEmptySubscriptionsBehaveAsWildcard(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl: typeURL,
		Node:    nodes[node0],
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
		resources[1].Name: "3",
	}, nil)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaRestartedStreamEmptySubscriptionsBehaveAsWildcard(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	runStream := func() (*MockDeltaStream, context.CancelFunc, <-chan struct{}) {
		streamCtx, closeStream := context.WithCancel(ctx)
		stream := NewMockDeltaStream(streamCtx, 1, 1, StreamTimeout)

		streamDone := make(chan struct{})
		go func() {
			defer close(streamDone)
			err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
			require.NoError(t, err)
		}()

		return stream, closeStream, streamDone
	}

	stream, closeStream, streamDone := runStream()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl: typeURL,
		Node:    nodes[node0],
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
		resources[1].Name: "3",
	}, nil)

	closeStream()
	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after first stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
	stream.Close()

	stream, closeStream, streamDone = runStream()
	defer stream.Close()

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl: typeURL,
		Node:    nodes[node0],
		InitialResourceVersions: map[string]string{
			resources[0].Name: "2",
			resources[1].Name: "3",
		},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
		resources[1].Name: "3",
	}, nil)

	closeStream()
	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after restarted stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaWildcardSubscriptionReturnsAllResources(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{"*", resources[0].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
		resources[1].Name: "3",
	}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaWildcardNamedUnsubscribeResolvesResource(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		deleteBeforeRequest  bool
		wantSystemVersion    string
		wantResourceVersions map[string]string
		wantRemoved          []string
	}{
		{
			name:                 "existing resource is resent",
			wantSystemVersion:    "3",
			wantResourceVersions: map[string]string{resources[0].Name: "2"},
		},
		{
			name:                 "missing resource is removed",
			deleteBeforeRequest:  true,
			wantSystemVersion:    "4",
			wantResourceVersions: map[string]string{},
			wantRemoved:          []string{resources[0].Name},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := hivetest.Logger(t)
			typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
			metrics := newMockMetrics()

			ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
			defer cancel()

			cache := NewCache(logger)
			mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
			server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

			_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
			require.True(t, updated)
			_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
			require.True(t, updated)

			streamCtx, closeStream := context.WithCancel(ctx)
			stream := NewMockDeltaStream(streamCtx, 2, 2, StreamTimeout)
			defer stream.Close()

			streamDone := make(chan struct{})
			go func() {
				defer close(streamDone)
				err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
				require.NoError(t, err)
			}()

			req := &envoy_service_discovery.DeltaDiscoveryRequest{
				TypeUrl:                typeURL,
				Node:                   nodes[node0],
				ResourceNamesSubscribe: []string{"*", resources[0].Name},
			}
			err := stream.SendRequest(req)
			require.NoError(t, err)

			resp, err := stream.RecvResponse()
			require.NoError(t, err)
			require.Equal(t, "1", resp.Nonce)
			requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
				resources[0].Name: "2",
				resources[1].Name: "3",
			}, nil)

			if tc.deleteBeforeRequest {
				_, updated, _ = cache.Delete(typeURL, resources[0].Name)
				require.True(t, updated)
			}

			req = &envoy_service_discovery.DeltaDiscoveryRequest{
				TypeUrl:                  typeURL,
				ResponseNonce:            resp.Nonce,
				ResourceNamesUnsubscribe: []string{resources[0].Name},
			}
			err = stream.SendRequest(req)
			require.NoError(t, err)

			resp, err = stream.RecvResponse()
			require.NoError(t, err)
			require.Equal(t, "2", resp.Nonce)
			requireDeltaResponse(t, resp, typeURL, tc.wantSystemVersion, tc.wantResourceVersions, tc.wantRemoved)

			closeStream()
			select {
			case <-ctx.Done():
				t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
			case <-streamDone:
			}
		})
	}
}

func TestDeltaNamedSubscriptionSurvivesWildcardUnsubscribe(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = cache.Upsert(typeURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 2, 2, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{"*", resources[1].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "3", map[string]string{
		resources[0].Name: "2",
		resources[1].Name: "3",
	}, nil)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                  typeURL,
		ResponseNonce:            resp.Nonce,
		ResourceNamesUnsubscribe: []string{"*"},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	resource0Updated := proto.Clone(resources[0]).(*envoy_config_route.RouteConfiguration)
	resource0Updated.VirtualHosts = []*envoy_config_route.VirtualHost{{Name: "vh0"}}
	_, updated, _ = cache.Upsert(typeURL, resource0Updated.Name, resource0Updated)
	require.True(t, updated)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	resource1Updated := proto.Clone(resources[1]).(*envoy_config_route.RouteConfiguration)
	resource1Updated.VirtualHosts = []*envoy_config_route.VirtualHost{{Name: "vh1"}}
	_, updated, _ = cache.Upsert(typeURL, resource1Updated.Name, resource1Updated)
	require.True(t, updated)

	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "5", map[string]string{
		resources[1].Name: "5",
	}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaInitialResourceVersionsRemoveStaleResourcesOnWildcardReconnect(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl: typeURL,
		Node:    nodes[node0],
		InitialResourceVersions: map[string]string{
			resources[0].Name: "999",
			"stale-resource":  "777",
		},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "2", map[string]string{
		resources[0].Name: "2",
	}, []string{"stale-resource"})

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaResourceLocatorsIgnored(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                   typeURL,
		Node:                      nodes[node0],
		ResourceNamesSubscribe:    []string{resources[0].Name},
		ResourceLocatorsSubscribe: []*envoy_service_discovery.ResourceLocator{{Name: "xdstp://ignored"}},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "2", map[string]string{
		resources[0].Name: "2",
	}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaRequestWithUnexpectedNonceClosesStream(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache}}, nil, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan error, 1)
	go func() {
		streamDone <- server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		Node:          nodes[node0],
		ResponseNonce: "1",
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	select {
	case <-ctx.Done():
		t.Fatal("timed out waiting for invalid-nonce stream failure")
	case err := <-streamDone:
		require.ErrorIs(t, err, ErrInvalidResponseNonce)
	}

	closeStream()
}

func TestDeltaRequestWithMismatchedOutstandingNonceClosesStream(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache}}, nil, metrics)
	_, updated, _ := cache.Upsert(typeURL, resources[0].Name, resources[0])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 2, 1, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan error, 1)
	go func() {
		streamDone <- server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	resp, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, resp, typeURL, "2", map[string]string{
		resources[0].Name: "2",
	}, nil)

	req = &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		ResponseNonce: "999",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	select {
	case <-ctx.Done():
		t.Fatal("timed out waiting for mismatched-nonce stream failure")
	case err := <-streamDone:
		require.ErrorIs(t, err, ErrInvalidResponseNonce)
	}

	closeStream()
}

func TestDeltaRequestWithErrorDetailWithoutNonceClosesStream(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache}}, nil, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan error, 1)
	go func() {
		streamDone <- server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:     typeURL,
		Node:        nodes[node0],
		ErrorDetail: &status.Status{Message: "bad"},
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	select {
	case <-ctx.Done():
		t.Fatal("timed out waiting for missing-nonce error-detail stream failure")
	case err := <-streamDone:
		require.ErrorIs(t, err, ErrInvalidResponseNonce)
	}

	closeStream()
}

func TestDeltaRequestWithUnexpectedStringNonceClosesStream(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache}}, nil, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	streamDone := make(chan error, 1)
	go func() {
		streamDone <- server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
	}()

	req := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:       typeURL,
		Node:          nodes[node0],
		ResponseNonce: "abc",
	}
	err := stream.SendRequest(req)
	require.NoError(t, err)

	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	select {
	case <-ctx.Done():
		t.Fatal("timed out waiting for unexpected nonce stream failure")
	case err := <-streamDone:
		require.ErrorIs(t, err, ErrInvalidResponseNonce)
	}

	closeStream()
}

func TestDeltaADSPerTypeOutstandingNonceStateDoesNotLeak(t *testing.T) {
	logger := hivetest.Logger(t)
	typeAURL := "type.googleapis.com/envoy.config.v3.TypeAConfiguration"
	typeBURL := "type.googleapis.com/envoy.config.v3.TypeBConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	typeACache := NewCache(logger)
	typeBCache := NewCache(logger)
	_, updated, _ := typeACache.Upsert(typeAURL, resources[0].Name, resources[0])
	require.True(t, updated)
	_, updated, _ = typeBCache.Upsert(typeBURL, resources[2].Name, resources[2])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 2, 2, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{
		typeAURL: {Source: typeACache},
		typeBURL: {Source: typeBCache},
	}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	reqA := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeAURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err := stream.SendRequest(reqA)
	require.NoError(t, err)

	respA, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, "1", respA.Nonce)
	requireDeltaResponse(t, respA, typeAURL, "2", map[string]string{
		resources[0].Name: "2",
	}, nil)

	reqB := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeBURL,
		ResourceNamesSubscribe: []string{resources[2].Name},
	}
	err = stream.SendRequest(reqB)
	require.NoError(t, err)

	respB, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, "2", respB.Nonce)
	requireDeltaResponse(t, respB, typeBURL, "2", map[string]string{
		resources[2].Name: "2",
	}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestDeltaADSInitialEmptyResponseIsPerType(t *testing.T) {
	logger := hivetest.Logger(t)
	typeAURL := "type.googleapis.com/envoy.config.v3.TypeAConfiguration"
	typeBURL := "type.googleapis.com/envoy.config.v3.TypeBConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	typeACache := NewCache(logger)
	typeBCache := NewCache(logger)
	_, updated, _ := typeACache.Upsert(typeAURL, resources[0].Name, resources[0])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockDeltaStream(streamCtx, 2, 2, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{
		typeAURL: {Source: typeACache},
		typeBURL: {Source: typeBCache},
	}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleDeltaRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	reqA := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl:                typeAURL,
		Node:                   nodes[node0],
		ResourceNamesSubscribe: []string{resources[0].Name},
	}
	err := stream.SendRequest(reqA)
	require.NoError(t, err)

	respA, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, respA, typeAURL, "2", map[string]string{
		resources[0].Name: "2",
	}, nil)

	reqB := &envoy_service_discovery.DeltaDiscoveryRequest{
		TypeUrl: typeBURL,
	}
	err = stream.SendRequest(reqB)
	require.NoError(t, err)

	respB, err := stream.RecvResponse()
	require.NoError(t, err)
	requireDeltaResponse(t, respB, typeBURL, "1", map[string]string{}, nil)

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleDeltaRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestNAck(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Request all resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting an empty response.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "1", nil, false, typeURL))
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	ackedVersion := resp.VersionInfo
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 2 with resource 0.
	comp1WG, comp1 := newCompletionWait(t, ctx)
	mutator.Upsert(typeURL, resources[0].Name, resources[0], []string{node0}, comp1WG)
	require.Condition(t, doesNotCompleteComparison(comp1))

	// Expecting a response with that resource.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[0]}, false, typeURL))
	require.Equal(t, 1, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// NACK the received version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   ackedVersion, // NACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
		ErrorDetail:   &status.Status{Message: "NACKNACK"},
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Create version 3 with resources 0 and 1.
	comp2WG, comp2 := newCompletionWait(t, ctx)
	mutator.Upsert(typeURL, resources[1].Name, resources[1], []string{node0}, comp2WG)
	require.Condition(t, doesNotCompleteComparison(comp2))

	// Version 2 was NACKed by the last request, so comp1 must NOT be completedInTime ever.
	require.Condition(t, doesNotCompleteComparison(comp1))
	require.EqualValues(t, &ProxyError{Err: ErrNackReceived, Detail: "NACKNACK"}, comp1.Err())

	// Expecting a response with both resources.
	// Note that the stream should not have a message that repeats the previous one!
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[0], resources[1]}, false, typeURL))

	require.Condition(t, doesNotCompleteComparison(comp1))
	require.Condition(t, doesNotCompleteComparison(comp2))
	require.Equal(t, 1, metrics.ack[typeURL])
	require.Equal(t, 1, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	require.Condition(t, doesNotCompleteComparison(comp1))
	require.Condition(t, completedComparison(comp2))

	// Wait for the stream handler to finish; it records metrics after signaling completion.
	closeStream()

	select {
	case <-ctx.Done():
		t.Fatalf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}

	require.Equal(t, 2, metrics.ack[typeURL])
	require.Equal(t, 1, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])
}

func TestNAckFromTheStart(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Request all resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting an empty response.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "1", nil, false, typeURL))
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Create version 2 with resource 0.
	comp1WG, comp1 := newCompletionWait(t, ctx)
	mutator.Upsert(typeURL, resources[0].Name, resources[0], []string{node0}, comp1WG)
	require.Condition(t, doesNotCompleteComparison(comp1))

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "", // NACK all received versions.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting a response with that resource.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "2", []proto.Message{resources[0]}, false, typeURL))
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 1, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// NACK the received version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "", // NACK all received versions.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Version 2 was NACKed by the last request, so it must NOT be completedInTime successfully.
	require.Condition(t, doesNotCompleteComparison(comp1))

	// The rejected update completes with the proxy's error.
	require.Error(t, comp1.Err())
	require.EqualValues(t, &ProxyError{Err: ErrNackReceived}, comp1.Err())

	// Create version 3 with resources 0 and 1.
	comp2WG, comp2 := newCompletionWait(t, ctx)
	mutator.Upsert(typeURL, resources[1].Name, resources[1], []string{node0}, comp2WG)
	require.Condition(t, doesNotCompleteComparison(comp2))

	// Expecting a response with both resources.
	// Note that the stream should not have a message that repeats the previous one!
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[0], resources[1]}, false, typeURL))
	require.NotEmpty(t, resp.Nonce)

	require.Condition(t, doesNotCompleteComparison(comp2))
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 2, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Request the next version of resources.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   resp.VersionInfo, // ACK the received version.
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: resp.Nonce,
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Version 3 was ACKed by the last request.
	require.Condition(t, completedComparison(comp2))

	// Wait for the stream handler to finish; it records metrics after signaling completion.
	closeStream()

	select {
	case <-ctx.Done():
		t.Fatalf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}

	require.Equal(t, 1, metrics.ack[typeURL])
	require.Equal(t, 2, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])
}

func TestRequestHighVersionFromTheStart(t *testing.T) {
	logger := hivetest.Logger(t)
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Create version 2 with resource 0.
	comp1WG, comp1 := newCompletionWait(t, ctx)
	mutator.Upsert(typeURL, resources[0].Name, resources[0], []string{node0}, comp1WG)
	require.Condition(t, doesNotCompleteComparison(comp1))

	// Request all resources, with a version higher than the version currently
	// in Cilium's cache. This happens after the server restarts but the
	// xDS client survives and continues to request the same version.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "64",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting a response with that resource, and an updated version.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Condition(t, responseCheck(resp, "65", []proto.Message{resources[0]}, false, typeURL))
	require.NotEmpty(t, resp.Nonce)
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Close the stream.
	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestTheSameVersionOnRestart(t *testing.T) {
	logger := hivetest.Logger(t)
	// This is a special case similar to the TestRequestHighVersionFromTheStart.
	// We check that if new stream is established with accidentally the
	// same version as previously, we still receive response.
	// It can happen especially with Listeners as we have fixed number
	// of listeners and we can hit this edge case.
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Create version 2 with resource 0.
	comp1WG, comp1 := newCompletionWait(t, ctx)
	mutator.Upsert(typeURL, resources[0].Name, resources[0], []string{node0}, comp1WG)
	require.Condition(t, doesNotCompleteComparison(comp1))

	// Close previous stream and create a new one.
	closeStream()
	streamCtx, closeStream = context.WithCancel(ctx)
	stream = NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}

	streamDone = make(chan struct{})
	// Start processing new stream
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Request all resources, with a version equal to the version currently
	// in Cilium's cache. This happens after the server restarts but the
	// xDS client survives and continues to request the same version.
	// Nonce is empty though as it's a new stream.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "2",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting a response with that resource, and an updated version.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Condition(t, responseCheck(resp, "3", []proto.Message{resources[0]}, false, typeURL))
	require.NotEmpty(t, resp.Nonce)
	require.Equal(t, 0, metrics.ack[typeURL])
	require.Equal(t, 0, metrics.nack[typeURL])
	require.Equal(t, 0, metrics.cancel[typeURL])

	// Close the stream.
	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestNotAckedAfterRestart(t *testing.T) {
	logger := hivetest.Logger(t)
	// Similar to test case TestNAckFromTheStart
	// But here we are making sure that we don't issue incorrect ACKs
	typeURL := "type.googleapis.com/envoy.config.v3.DummyConfiguration"
	metrics := newMockMetrics()

	var err error
	var req *envoy_service_discovery.DiscoveryRequest
	var resp *envoy_service_discovery.DiscoveryResponse

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	cache := NewCache(logger)
	mutator := NewAckingResourceMutatorWrapper(logger, cache, metrics)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 1, 1, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{typeURL: {Source: cache, AckObserver: mutator}}, nil, metrics)

	streamDone := make(chan struct{})

	// Run the server's stream handler concurrently.
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	// Create version 2 with resource 0.
	comp1WG, comp1 := newCompletionWait(t, ctx)
	mutator.Upsert(typeURL, resources[0].Name, resources[0], []string{node0}, comp1WG)
	require.Condition(t, doesNotCompleteComparison(comp1))

	// Request all resources, with a version higher than the version currently
	// in Cilium's cache. This happens after the server restarts but the
	// xDS client survives and continues to request the same version.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "64",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Expecting a response with that resource.
	resp, err = stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "65", []proto.Message{resources[0]}, false, typeURL))

	// Version 2 was not ACKED by the last request, so it must NOT be completedInTime successfully.
	require.Condition(t, doesNotCompleteComparison(comp1))
	// Check that the completion was not NACKed
	require.NoError(t, comp1.Err())
	// Simulate that first request on a new stream was NACKed.
	req = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeURL,
		VersionInfo:   "64",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "65",
	}
	err = stream.SendRequest(req)
	require.NoError(t, err)

	// Since we don't update resources, we expect that we will not receive
	// any response. However, we want to make sure that previously
	// pending completions are still not ACKed, but they are NACKed.
	_, err = stream.RecvResponseWithTimeout(noResponseTestStreamTimeout)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	// IsCompleted is true only for completions without error
	require.Condition(t, doesNotCompleteComparison(comp1))
	// Check that the completion was NACKed
	require.Error(t, comp1.Err())

	// Close the stream.
	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func toAny(pb proto.Message) *anypb.Any {
	a, err := anypb.New(pb)
	if err != nil {
		panic(err.Error())
	}
	return a
}

func TestWaitForAck(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	ListenerTypeURL := "type.googleapis.com/envoy.config.listener.v3.Listener"
	ClusterTypeURL := "type.googleapis.com/envoy.config.cluster.v3.Cluster"

	// Test the case where the xDS server receives request for Listeners before Clusters, where
	// we must wait responding on Listeners stream for the first ACK on the Clusters stream to
	// have been received.

	metrics := newMockMetrics()

	var err error
	var resp *envoy_service_discovery.DiscoveryResponse

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	ldsCache := NewCache(logger)
	ldsMutator := NewAckingResourceMutatorWrapper(logger, ldsCache, metrics)
	ldsStreamCtx, ldsCloseStream := context.WithCancel(ctx)
	ldsStream := NewMockStream(ldsStreamCtx, 1, 1, StreamTimeout)
	defer ldsStream.Close()
	ldsStreamDone := make(chan struct{})

	cdsCache := NewCache(logger)
	cdsMutator := NewAckingResourceMutatorWrapper(logger, cdsCache, metrics)
	cdsStreamCtx, cdsCloseStream := context.WithCancel(ctx)
	cdsStream := NewMockStream(cdsStreamCtx, 1, 1, StreamTimeout)
	defer cdsStream.Close()
	cdsStreamDone := make(chan struct{})

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{
		ListenerTypeURL: {Source: ldsCache, AckObserver: ldsMutator},
		ClusterTypeURL:  {Source: cdsCache, AckObserver: cdsMutator},
	},
		nil, metrics)

	// Run the server's stream handlers concurrently.
	go func() {
		defer close(ldsStreamDone)
		logger.Info("Serving LDS...")
		err := server.HandleRequestStream(ctx, ldsStream, ListenerTypeURL, ClusterTypeURL)
		require.NoError(t, err)
	}()
	go func() {
		defer close(cdsStreamDone)
		logger.Info("Serving CDS...")
		err := server.HandleRequestStream(ctx, cdsStream, ClusterTypeURL, "")
		require.NoError(t, err)
	}()

	// Create Listener with reference to a cluster
	clusterName := "cluster1"

	clusterConf := &envoy_config_cluster.Cluster{
		Name: clusterName,
	}

	listenerConf := &envoy_config_listener.Listener{
		Name: "listener1",
		FilterChains: []*envoy_config_listener.FilterChain{{
			Filters: []*envoy_config_listener.Filter{{
				Name: "envoy.filters.network.tcp_proxy",
				ConfigType: &envoy_config_listener.Filter_TypedConfig{
					TypedConfig: toAny(&envoy_config_tcp.TcpProxy{
						StatPrefix: "tcp_proxy",
						ClusterSpecifier: &envoy_config_tcp.TcpProxy_Cluster{
							Cluster: clusterName,
						},
					}),
				},
			}},
		}},
	}

	cdsCompWG, cdsComp := newCompletionWait(t, ctx)
	cdsMutator.Upsert(ClusterTypeURL, clusterConf.Name, clusterConf, []string{node0}, cdsCompWG)
	require.Condition(t, doesNotCompleteComparison(cdsComp))

	ldsCompWG, ldsComp := newCompletionWait(t, ctx)
	ldsMutator.Upsert(ListenerTypeURL, listenerConf.Name, listenerConf, []string{node0}, ldsCompWG)
	require.Condition(t, doesNotCompleteComparison(ldsComp))

	// Request listener resources, with a version higher than the version currently
	// in Cilium's cache. This happens after the server restarts but the
	// xDS client survives and continues to request the same version.
	// First request on a new stream has an empty ResponseNonce!
	ldsReq := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       ListenerTypeURL,
		VersionInfo:   "15",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	logger.Info("Sending LDS request.")
	err = ldsStream.SendRequest(ldsReq)
	require.NoError(t, err)

	// Expecting a LDS response in a goroutine
	ldsDoneCh := make(chan struct{})
	go func() {
		logger.Info("Expecting LDS response...")
		resp, err = ldsStream.RecvResponse()
		require.NoError(t, err)
		require.Equal(t, resp.VersionInfo, resp.Nonce)
		require.Condition(t, responseCheck(resp, "16", []proto.Message{listenerConf}, false, ListenerTypeURL))

		// Check that the completion was not NACKed
		require.NoError(t, ldsComp.Err())

		// send LDS ACK
		ldsReq = &envoy_service_discovery.DiscoveryRequest{
			TypeUrl:       ListenerTypeURL,
			VersionInfo:   "16",
			Node:          nodes[node0],
			ResourceNames: nil,
			ResponseNonce: "16",
		}
		logger.Info("Sending LDS ACK...")
		err = ldsStream.SendRequest(ldsReq)
		require.NoError(t, err)

		close(ldsDoneCh)
	}()

	logger.Info("Sleeping before sending CDS request...")
	time.Sleep(time.Millisecond)

	// Request cluster resources, with a version higher than the version currently
	// in Cilium's cache. This happens after the server restarts but the
	// xDS client survives and continues to request the same version.
	// First request on a new stream has an empty ResponseNonce!
	cdsReq := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       ClusterTypeURL,
		VersionInfo:   "30",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	logger.Info("Sending CDS request...")
	err = cdsStream.SendRequest(cdsReq)
	require.NoError(t, err)

	// Expecting a CDS response
	logger.Info("Expecting CDS response...")
	resp, err = cdsStream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "31", []proto.Message{clusterConf}, false, ClusterTypeURL))

	// Check that the completion was not NACKed
	require.NoError(t, cdsComp.Err())

	// Check that LDS response has not been received before the CDS ACK is sent
	ldsResponseReceived := false
	select {
	case <-ldsDoneCh:
		ldsResponseReceived = true
	default:
	}
	require.False(t, ldsResponseReceived)

	// send CDS ACK
	cdsReq = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       ClusterTypeURL,
		VersionInfo:   "31",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "31",
	}
	logger.Info("Sending CDS ACK...")
	err = cdsStream.SendRequest(cdsReq)
	require.NoError(t, err)

	// Wait for the LDS goroutine to be done
	select {
	case <-ctx.Done():
		t.Errorf("LDS goroutine did not end in time")
	case <-ldsDoneCh:
	}

	// Wait for the ACKs to have been processed
	require.Condition(t, completedComparison(cdsComp))
	require.Condition(t, completedComparison(ldsComp))

	// Close the streams.
	cdsCloseStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", ClusterTypeURL)
	case <-cdsStreamDone:
	}

	ldsCloseStream()
	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", ListenerTypeURL)
	case <-ldsStreamDone:
	}
}

func TestWaitForAckNoClusters(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	ListenerTypeURL := "type.googleapis.com/envoy.config.listener.v3.Listener"
	ClusterTypeURL := "type.googleapis.com/envoy.config.cluster.v3.Cluster"

	// Test the case where the xDS server receives request for Listeners when there are no
	// clusters. In this case the listener response must be sent without any wait.

	metrics := newMockMetrics()

	var err error
	var resp *envoy_service_discovery.DiscoveryResponse

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	ldsCache := NewCache(logger)
	ldsMutator := NewAckingResourceMutatorWrapper(logger, ldsCache, metrics)
	ldsStreamCtx, ldsCloseStream := context.WithCancel(ctx)
	ldsStream := NewMockStream(ldsStreamCtx, 1, 1, StreamTimeout)
	defer ldsStream.Close()
	ldsStreamDone := make(chan struct{})

	cdsCache := NewCache(logger)
	cdsMutator := NewAckingResourceMutatorWrapper(logger, cdsCache, metrics)
	cdsStreamCtx, cdsCloseStream := context.WithCancel(ctx)
	cdsStream := NewMockStream(cdsStreamCtx, 1, 1, StreamTimeout)
	defer cdsStream.Close()
	cdsStreamDone := make(chan struct{})

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{
		ListenerTypeURL: {Source: ldsCache, AckObserver: ldsMutator},
		ClusterTypeURL:  {Source: cdsCache, AckObserver: cdsMutator},
	},
		nil, metrics)

	// Run the server's stream handlers concurrently.
	go func() {
		defer close(ldsStreamDone)
		logger.Info("Serving LDS...")
		err := server.HandleRequestStream(ctx, ldsStream, ListenerTypeURL, ClusterTypeURL)
		require.NoError(t, err)
	}()
	go func() {
		defer close(cdsStreamDone)
		logger.Info("Serving CDS...")
		err := server.HandleRequestStream(ctx, cdsStream, ClusterTypeURL, "")
		require.NoError(t, err)
	}()

	// Create Listener with reference to a static cluster
	clusterName := "static_cluster"

	listenerConf := &envoy_config_listener.Listener{
		Name: "listener1",
		FilterChains: []*envoy_config_listener.FilterChain{{
			Filters: []*envoy_config_listener.Filter{{
				Name: "envoy.filters.network.tcp_proxy",
				ConfigType: &envoy_config_listener.Filter_TypedConfig{
					TypedConfig: toAny(&envoy_config_tcp.TcpProxy{
						StatPrefix: "tcp_proxy",
						ClusterSpecifier: &envoy_config_tcp.TcpProxy_Cluster{
							Cluster: clusterName,
						},
					}),
				},
			}},
		}},
	}

	ldsCompWG, ldsComp := newCompletionWait(t, ctx)
	ldsMutator.Upsert(ListenerTypeURL, listenerConf.Name, listenerConf, []string{node0}, ldsCompWG)
	require.Condition(t, doesNotCompleteComparison(ldsComp))

	// Request listener resources, with a version higher than the version currently
	// in Cilium's cache. This happens after the server restarts but the
	// xDS client survives and continues to request the same version.
	// First request on a new stream has an empty ResponseNonce!
	ldsReq := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       ListenerTypeURL,
		VersionInfo:   "15",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	logger.Info("Sending LDS request.")
	err = ldsStream.SendRequest(ldsReq)
	require.NoError(t, err)

	// Expecting a LDS response
	logger.Info("Expecting LDS response...")
	resp, err = ldsStream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, resp.VersionInfo, resp.Nonce)
	require.Condition(t, responseCheck(resp, "16", []proto.Message{listenerConf}, false, ListenerTypeURL))

	// Check that the completion was not NACKed
	require.NoError(t, ldsComp.Err())

	// send LDS ACK
	ldsReq = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       ListenerTypeURL,
		VersionInfo:   "16",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "16",
	}
	logger.Info("Sending LDS ACK...")
	err = ldsStream.SendRequest(ldsReq)
	require.NoError(t, err)

	// Wait for the ACKs to have been processed
	require.Condition(t, completedComparison(ldsComp))

	// Close the streams.
	cdsCloseStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", ClusterTypeURL)
	case <-cdsStreamDone:
	}

	ldsCloseStream()
	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", ListenerTypeURL)
	case <-ldsStreamDone:
	}
}

func TestADSPerTypeAckStateDoesNotLeakAfterAck(t *testing.T) {
	logger := hivetest.Logger(t)
	typeAURL := "type.googleapis.com/envoy.config.v3.TypeAConfiguration"
	typeBURL := "type.googleapis.com/envoy.config.v3.TypeBConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	typeACache := NewCache(logger)
	typeBCache := NewCache(logger)
	_, updated, _ := typeBCache.Upsert(typeBURL, resources[1].Name, resources[1])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 4, 4, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{
		typeAURL: {Source: typeACache},
		typeBURL: {Source: typeBCache},
	}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	reqA := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeAURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err := stream.SendRequest(reqA)
	require.NoError(t, err)

	respA, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, respA.VersionInfo, respA.Nonce)
	require.Condition(t, responseCheck(respA, "1", nil, false, typeAURL))

	reqA = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeAURL,
		VersionInfo:   respA.VersionInfo,
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: respA.Nonce,
	}
	err = stream.SendRequest(reqA)
	require.NoError(t, err)

	reqB := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeBURL,
		VersionInfo:   "7",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(reqB)
	require.NoError(t, err)

	respB, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, respB.VersionInfo, respB.Nonce)
	require.Condition(t, responseCheck(respB, "8", []proto.Message{resources[1]}, false, typeBURL))

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestADSPerTypeSeenResponseStateDoesNotLeakBeforeAck(t *testing.T) {
	logger := hivetest.Logger(t)
	typeAURL := "type.googleapis.com/envoy.config.v3.TypeAConfiguration"
	typeBURL := "type.googleapis.com/envoy.config.v3.TypeBConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	typeACache := NewCache(logger)
	typeBCache := NewCache(logger)
	_, updated, _ := typeBCache.Upsert(typeBURL, resources[2].Name, resources[2])
	require.True(t, updated)

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 4, 4, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{
		typeAURL: {Source: typeACache},
		typeBURL: {Source: typeBCache},
	}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	reqA := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeAURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err := stream.SendRequest(reqA)
	require.NoError(t, err)

	respA, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, respA.VersionInfo, respA.Nonce)
	require.Condition(t, responseCheck(respA, "1", nil, false, typeAURL))

	reqA = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeAURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: respA.Nonce,
	}
	err = stream.SendRequest(reqA)
	require.NoError(t, err)

	reqB := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeBURL,
		VersionInfo:   "7",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(reqB)
	require.NoError(t, err)

	respB, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, respB.VersionInfo, respB.Nonce)
	require.Condition(t, responseCheck(respB, "8", []proto.Message{resources[2]}, false, typeBURL))

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

func TestADSPerTypeAckObserverStateDoesNotLeak(t *testing.T) {
	logger := hivetest.Logger(t)
	typeAURL := "type.googleapis.com/envoy.config.v3.TypeAConfiguration"
	typeBURL := "type.googleapis.com/envoy.config.v3.TypeBConfiguration"
	metrics := newMockMetrics()

	ctx, cancel := context.WithTimeout(context.Background(), TestTimeout)
	defer cancel()

	typeACache := NewCache(logger)
	typeBCache := NewCache(logger)
	_, updated, _ := typeBCache.Upsert(typeBURL, resources[0].Name, resources[0])
	require.True(t, updated)
	spyObserver := newSpyAckObserver()

	streamCtx, closeStream := context.WithCancel(ctx)
	stream := NewMockStream(streamCtx, 6, 6, StreamTimeout)
	defer stream.Close()

	server := NewServer(logger, map[string]*ResourceTypeConfiguration{
		typeAURL: {Source: typeACache},
		typeBURL: {Source: typeBCache, AckObserver: spyObserver},
	}, nil, metrics)

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		err := server.HandleRequestStream(ctx, stream, AnyTypeURL, "")
		require.NoError(t, err)
	}()

	reqA := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeAURL,
		VersionInfo:   "",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err := stream.SendRequest(reqA)
	require.NoError(t, err)

	respA, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, respA.VersionInfo, respA.Nonce)
	require.Condition(t, responseCheck(respA, "1", nil, false, typeAURL))

	reqA = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeAURL,
		VersionInfo:   respA.VersionInfo,
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: respA.Nonce,
	}
	err = stream.SendRequest(reqA)
	require.NoError(t, err)

	reqB := &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeBURL,
		VersionInfo:   "7",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: "",
	}
	err = stream.SendRequest(reqB)
	require.NoError(t, err)

	respB, err := stream.RecvResponse()
	require.NoError(t, err)
	require.Equal(t, respB.VersionInfo, respB.Nonce)
	require.Condition(t, responseCheck(respB, "8", []proto.Message{resources[0]}, false, typeBURL))

	reqB = &envoy_service_discovery.DiscoveryRequest{
		TypeUrl:       typeBURL,
		VersionInfo:   "7",
		Node:          nodes[node0],
		ResourceNames: nil,
		ResponseNonce: respB.Nonce,
	}
	err = stream.SendRequest(reqB)
	require.NoError(t, err)

	select {
	case <-ctx.Done():
		t.Fatal("timed out waiting for ACK observer event")
	case event := <-spyObserver.events:
		require.Equal(t, uint64(0), event.ackVersion)
		require.Equal(t, uint64(8), event.responseVersion)
		require.True(t, event.isNACK)
		require.Equal(t, node0, event.nodeIP)
		require.Equal(t, typeBURL, event.typeURL)
		require.Empty(t, event.detail)
		require.Equal(t, []string{resources[0].Name}, event.resourceNames)
	}

	closeStream()

	select {
	case <-ctx.Done():
		t.Errorf("HandleRequestStream(%v, %v, %v) took too long to return after stream was closed", "ctx", "stream", AnyTypeURL)
	case <-streamDone:
	}
}

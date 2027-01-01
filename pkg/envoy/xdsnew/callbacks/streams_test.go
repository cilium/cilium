// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xdsnew

import (
	"bytes"
	"fmt"
	"log/slog"
	"testing"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	cache_types "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/status"

	"github.com/cilium/cilium/pkg/envoy/xdsnew/typeurl"
)

type streamLifecycleEvent struct {
	streamID int64
	nodeID   string
	mode     StreamMode
}

type testStreamLifecycleHandler struct {
	testNACKHandler
	started []streamLifecycleEvent
	closed  []streamLifecycleEvent
}

func (handler *testStreamLifecycleHandler) StreamStarted(streamID int64, nodeID string, mode StreamMode) {
	handler.started = append(handler.started, streamLifecycleEvent{streamID: streamID, nodeID: nodeID, mode: mode})
}

func (handler *testStreamLifecycleHandler) StreamClosed(streamID int64, nodeID string, mode StreamMode) {
	handler.closed = append(handler.closed, streamLifecycleEvent{streamID: streamID, nodeID: nodeID, mode: mode})
}

func TestStreamLifecycleHandler(t *testing.T) {
	for _, firstRequest := range []string{"subscription", "nack"} {
		t.Run(firstRequest, func(t *testing.T) {
			handler := &testStreamLifecycleHandler{}
			cb := NewCompletionCallbacks(slog.New(slog.DiscardHandler), handler, nil)
			chained := ChainedCallbacks{cb}

			require.NoError(t, chained.OnStreamOpen(t.Context(), 7, ""))
			sotwRequest := &discovery.DiscoveryRequest{
				Node:    &core.Node{Id: "node-1"},
				TypeUrl: typeurl.NetworkPolicy.URL(),
			}
			if firstRequest == "nack" {
				// Even a stale NACK can be the first request identifying a node.
				// Its early-return path must still register the stream lifecycle.
				sotwRequest.ResponseNonce = "stale"
				sotwRequest.ErrorDetail = &status.Status{Message: "rejected policy"}
			}
			require.NoError(t, chained.OnStreamRequest(t.Context(), 7, sotwRequest))
			require.Equal(t, []streamLifecycleEvent{{streamID: 7, nodeID: "node-1", mode: StreamModeSotW}}, handler.started)
			// A later request on the same stream must not increment the node's
			// stream count again.
			require.NoError(t, chained.OnStreamRequest(t.Context(), 7, &discovery.DiscoveryRequest{TypeUrl: sotwRequest.TypeUrl}))
			require.Len(t, handler.started, 1)

			chained.OnStreamClosed(t.Context(), 7, nil)
			require.Equal(t, []streamLifecycleEvent{{streamID: 7, nodeID: "node-1", mode: StreamModeSotW}}, handler.closed)
		})
	}
}

func TestDeltaStreamLifecycleHandler(t *testing.T) {
	for _, firstRequest := range []string{"subscription", "nack"} {
		t.Run(firstRequest, func(t *testing.T) {
			handler := &testStreamLifecycleHandler{}
			cb := NewCompletionCallbacks(slog.New(slog.DiscardHandler), handler, nil)
			chained := ChainedCallbacks{cb}

			require.NoError(t, chained.OnDeltaStreamOpen(t.Context(), 7, ""))
			deltaRequest := &discovery.DeltaDiscoveryRequest{
				Node:    &core.Node{Id: "node-1"},
				TypeUrl: typeurl.NetworkPolicy.URL(),
			}
			if firstRequest == "nack" {
				// Even a stale NACK can be the first request identifying a node.
				deltaRequest.ResponseNonce = "stale"
				deltaRequest.ErrorDetail = &status.Status{Message: "rejected policy"}
			}
			require.NoError(t, chained.OnStreamDeltaRequest(t.Context(), 7, deltaRequest))
			require.Equal(t, []streamLifecycleEvent{{
				streamID: 7, nodeID: "node-1", mode: StreamModeDelta,
			}}, handler.started)
			// SotW and Delta stream counters may reuse the same numeric ID without
			// colliding, and a repeated Delta request starts no second lifecycle.
			require.NoError(t, chained.OnStreamDeltaRequest(t.Context(), 7, &discovery.DeltaDiscoveryRequest{
				TypeUrl: deltaRequest.TypeUrl,
			}))
			require.Len(t, handler.started, 1)

			chained.OnDeltaStreamClosed(t.Context(), 7, nil)
			require.Equal(t, []streamLifecycleEvent{{
				streamID: 7, nodeID: "node-1", mode: StreamModeDelta,
			}}, handler.closed)
		})
	}
}

func TestDeltaStreamCloseDiscardsUndeliveredResponseMetadata(t *testing.T) {
	cb := NewCompletionCallbacks(slog.New(slog.DiscardHandler), &testStreamLifecycleHandler{}, nil)
	request := &discovery.DeltaDiscoveryRequest{
		Node:    &core.Node{Id: "node-1"},
		TypeUrl: typeurl.Listener.URL(),
	}
	require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 7, request))

	require.Equal(t, int64(7), cb.StreamIDForDeltaRequest(request))
	cb.RegisterDeltaResponse(7, &discovery.DeltaDiscoveryResponse{
		TypeUrl: request.TypeUrl, SystemVersionInfo: "e1:g1",
	}, WithSnapshotGeneration(t.Context(), 1))
	cb.mutex.Lock()
	require.NotNil(t, cb.streams[streamKey{streamID: 7, mode: StreamModeDelta}].preparedDeltaResponse.response)
	cb.mutex.Unlock()

	cb.OnDeltaStreamClosed(t.Context(), 7, nil)
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	require.Empty(t, cb.streams)
}

func TestDeltaStreamCloseBeforeResponseDeliveryDiscardsMetadata(t *testing.T) {
	cb := NewCompletionCallbacks(slog.New(slog.DiscardHandler), &testStreamLifecycleHandler{}, nil)
	request := &discovery.DeltaDiscoveryRequest{
		Node: &core.Node{Id: "node-1"}, TypeUrl: typeurl.Listener.URL(),
	}
	require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 7, request))

	streamID := cb.StreamIDForDeltaRequest(request)
	require.Equal(t, int64(7), streamID)
	cb.mutex.Lock()
	closedStream := cb.streams[streamKey{streamID: streamID, mode: StreamModeDelta}]
	cb.mutex.Unlock()

	// Closing can race with encoding a response for the original watch.
	// Late registration must neither retain metadata nor recreate the stream.
	cb.OnDeltaStreamClosed(t.Context(), streamID, nil)
	cb.RegisterDeltaResponse(streamID, &discovery.DeltaDiscoveryResponse{
		TypeUrl: request.TypeUrl, SystemVersionInfo: "e1:g1",
	}, WithSnapshotGeneration(t.Context(), 1))

	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	require.Empty(t, closedStream.preparedDeltaResponse)
	require.Empty(t, cb.streams)
}

func TestTakePendingResponsePreservesStreamOwnership(t *testing.T) {
	key := streamKey{streamID: 7, mode: StreamModeDelta}
	for _, owner := range []streamKey{
		key,
		{streamID: 8, mode: StreamModeDelta},
		{streamID: 7, mode: StreamModeSotW},
	} {
		t.Run(fmt.Sprintf("mode-%d/stream-%d", owner.mode, owner.streamID), func(t *testing.T) {
			pending := pendingResponse{
				pendingVersion: "e1:g2", pendingGeneration: 2, pendingNonce: "nonce-2",
				coverage: &responseCoverage{typeURL: typeurl.Listener, delta: true},
			}
			coverage := pending.coverage
			state := responseState{
				pendingResponse: pending, pendingStreamKey: owner,
				acceptedGeneration: 1, acceptedVersion: "e1:g1", rejectedVersion: "rejected",
			}
			expected := state
			if owner == key {
				expected.pendingResponse = pendingResponse{}
				expected.pendingStreamKey = streamKey{}
			}
			cb := newTestCompletionCallbacks()
			cb.mutex.Lock()
			taken := state.takePendingResponseLocked(key, &pending)
			cb.mutex.Unlock()
			require.Equal(t, "e1:g2", taken.pendingVersion)
			require.Equal(t, Generation(2), taken.pendingGeneration)
			require.Equal(t, "nonce-2", taken.pendingNonce)
			require.Same(t, coverage, taken.coverage)
			require.Empty(t, pending)
			require.Equal(t, expected, state)
		})
	}
}

type testNACKHandlerFunc func(string, func(RevertBatch) error) error

func (handler testNACKHandlerFunc) HandleNACK(nodeID string, process func(RevertBatch) error) error {
	return handler(nodeID, process)
}

func TestDeltaNACKRevalidatesAfterRequestInitialization(t *testing.T) {
	for _, transition := range []string{"closed", "newer-response"} {
		t.Run(transition, func(t *testing.T) {
			handler := &testStreamLifecycleHandler{}
			cb := NewCompletionCallbacks(slog.New(slog.DiscardHandler), handler, nil)
			key := streamKey{streamID: 7, mode: StreamModeDelta}
			req := &discovery.DeltaDiscoveryRequest{
				Node: &core.Node{Id: "node-1"}, TypeUrl: typeurl.Listener.URL(),
				ResponseNonce: "old", ErrorDetail: &status.Status{Message: "rejected listener"},
			}
			cb.mutex.Lock()
			stream, _ := cb.streamForRequest(key, "")
			stream.responses[typeurl.Listener] = pendingResponse{pendingNonce: "old", pendingGeneration: 1}
			cb.mutex.Unlock()
			cb.nackHandler = testNACKHandlerFunc(func(nodeID string, process func(RevertBatch) error) error {
				require.Equal(t, "node-1", nodeID)
				require.Len(t, handler.started, 1, "register the lifecycle before acquiring the cache lock")
				cb.mutex.Lock()
				require.Same(t, req, cb.streams[key].deltaRequest)
				if transition == "newer-response" {
					cb.streams[key].responses[typeurl.Listener].pendingNonce = "new"
				}
				cb.mutex.Unlock()
				if transition == "closed" {
					cb.OnDeltaStreamClosed(t.Context(), key.streamID, nil)
				}
				return process(func([]Rollback) error {
					t.Fatal("a stale response must not be reverted")
					return nil
				})
			})
			require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), key.streamID, req))
			cb.mutex.Lock()
			defer cb.mutex.Unlock()
			if transition == "closed" {
				require.NotContains(t, cb.streams, key)
			} else {
				require.Equal(t, "new", cb.streams[key].responses[typeurl.Listener].pendingNonce)
			}
		})
	}
}

func TestUnsupportedDeltaRequestInitializesStream(t *testing.T) {
	for _, nack := range []bool{false, true} {
		t.Run(fmt.Sprintf("nack-%t", nack), func(t *testing.T) {
			handler := &testStreamLifecycleHandler{}
			cb := NewCompletionCallbacks(slog.New(slog.DiscardHandler), handler, nil)
			req := &discovery.DeltaDiscoveryRequest{Node: &core.Node{Id: "node-1"}, TypeUrl: "unsupported"}
			if nack {
				req.ResponseNonce = "stale"
				req.ErrorDetail = &status.Status{Message: "rejected"}
			}
			require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 7, req))
			require.Equal(t, []streamLifecycleEvent{{streamID: 7, nodeID: "node-1", mode: StreamModeDelta}}, handler.started)
			cb.mutex.Lock()
			defer cb.mutex.Unlock()
			require.Empty(t, cb.streams[streamKey{streamID: 7, mode: StreamModeDelta}].deltaRequest)
		})
	}
}

func TestStreamCallbacksLogLevels(t *testing.T) {
	var logs bytes.Buffer
	var level slog.LevelVar
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: &level}))
	cb := ChainedCallbacks{LoggingCallbacks{Log: logger}, NewCompletionCallbacks(logger, testNACKHandler{}, nil)}
	for _, tt := range []struct {
		name  string
		level slog.Level
	}{
		{name: "initially disabled", level: slog.LevelInfo},
		{name: "enabled", level: slog.LevelDebug},
		{name: "disabled again", level: slog.LevelInfo},
		{name: "re-enabled", level: slog.LevelDebug},
	} {
		t.Run(tt.name, func(t *testing.T) {
			level.Set(tt.level)
			logs.Reset()
			typeURL := typeurl.Listener.URL()
			sotwReq := &discovery.DiscoveryRequest{Node: &core.Node{Id: "node-1"}, TypeUrl: typeURL}
			deltaReq := &discovery.DeltaDiscoveryRequest{Node: sotwReq.Node, TypeUrl: typeURL}
			require.NoError(t, cb.OnStreamOpen(t.Context(), 7, ""))
			require.NoError(t, cb.OnStreamRequest(t.Context(), 7, sotwReq))
			cb.OnStreamResponse(t.Context(), 7, sotwReq, &discovery.DiscoveryResponse{TypeUrl: typeURL, VersionInfo: "v1"})
			cb.OnStreamClosed(t.Context(), 7, nil)
			require.NoError(t, cb.OnDeltaStreamOpen(t.Context(), 7, ""))
			require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 7, deltaReq))
			cb.OnStreamDeltaResponse(t.Context(), 7, deltaReq, &discovery.DeltaDiscoveryResponse{TypeUrl: typeURL, SystemVersionInfo: "v1"})
			cb.OnDeltaStreamClosed(t.Context(), 7, nil)
			if tt.level == slog.LevelInfo {
				// Stream lifecycle stays visible; per-request traffic does not.
				require.Equal(t, 4, bytes.Count(logs.Bytes(), []byte("\n")), "log each stream open and close once")
				for _, msg := range []string{"OnStreamOpen", "OnStreamClosed", "OnDeltaStreamOpen", "OnDeltaStreamClosed"} {
					require.Contains(t, logs.String(), "msg="+msg+" ")
				}
			} else {
				require.Equal(t, 8, bytes.Count(logs.Bytes(), []byte("\n")), "log each transport event once")
			}
		})
	}
}

func TestDeltaRequestStreamIndexIsBoundedPerStream(t *testing.T) {
	cb := NewCompletionCallbacks(slog.New(slog.DiscardHandler), &testStreamLifecycleHandler{}, nil)
	newRequest := func() *discovery.DeltaDiscoveryRequest {
		return &discovery.DeltaDiscoveryRequest{Node: &core.Node{Id: "node-1"}, TypeUrl: typeurl.Listener.URL()}
	}
	indexed := func() int {
		cb.mutex.Lock()
		defer cb.mutex.Unlock()
		return len(cb.deltaRequestStreams)
	}

	// A request whose watch is never created is replaced by the next one.
	first, second := newRequest(), newRequest()
	require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 7, first))
	require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 7, second))
	require.Equal(t, 1, indexed())
	require.Zero(t, cb.StreamIDForDeltaRequest(first))
	require.Equal(t, int64(7), cb.StreamIDForDeltaRequest(second))
	require.Zero(t, indexed(), "watch creation consumes the association")
	require.Zero(t, cb.StreamIDForDeltaRequest(second))

	// Streams are indexed independently and closing releases their entry.
	require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 7, newRequest()))
	other := newRequest()
	require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 8, other))
	require.Equal(t, 2, indexed())
	cb.OnDeltaStreamClosed(t.Context(), 7, nil)
	require.Equal(t, 1, indexed())
	require.Equal(t, int64(8), cb.StreamIDForDeltaRequest(other))
	cb.OnDeltaStreamClosed(t.Context(), 8, nil)
	require.Zero(t, indexed())
}

func TestDeltaInitialVersionsResendUnacknowledged(t *testing.T) {
	cb := NewCompletionCallbacks(slog.New(slog.DiscardHandler), &testStreamLifecycleHandler{}, nil)
	newRequest := func() *discovery.DeltaDiscoveryRequest {
		return &discovery.DeltaDiscoveryRequest{
			Node: &core.Node{Id: "node-1"}, TypeUrl: typeurl.Listener.URL(),
			InitialResourceVersions: map[string]string{"acked": "e1:g1", "in-flight": "e1:g2", "stale": "e1:g1"},
		}
	}
	req := newRequest()
	require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 7, req))
	require.Equal(t, map[string]string{"acked": "", "in-flight": "", "stale": ""}, req.InitialResourceVersions,
		"without acceptance, reported resources must be resent but remain removable")

	// Stream 7 stays open, as when Envoy reconnects before the old stream is torn
	// down. Its acceptance covers "acked" at the reported version and "stale" at
	// an older one; the response carrying "in-flight" was never ACKed.
	cb.mutex.Lock()
	accepted := &cb.ensureTypeURLState("node-1", typeurl.Listener).acceptedResources
	accepted.generation = 1
	accepted.acceptResource("acked", cache_types.ResourceWithTTL{Resource: &listener.Listener{Name: "acked"}}, 1, "e1:g1")
	accepted.acceptResource("stale", cache_types.ResourceWithTTL{Resource: &listener.Listener{Name: "stale"}}, 1, "e1:g0")
	cb.mutex.Unlock()
	req = newRequest()
	require.NoError(t, cb.OnStreamDeltaRequest(t.Context(), 8, req))
	require.Equal(t, map[string]string{"acked": "e1:g1", "in-flight": "", "stale": ""}, req.InitialResourceVersions,
		"only versions this node ACKed for that name may suppress a resend")
}

func TestDeltaEarlierResponsesAreAnsweredInOrder(t *testing.T) {
	var stream callbackStreamState
	var state responseState
	key := streamKey{streamID: 1, mode: StreamModeDelta}
	latest := maxEarlierDeltaResponses + 3
	for i := 1; i <= latest; i++ {
		response := pendingResponse{pendingNonce: fmt.Sprint(i), pendingVersion: "v", pendingGeneration: Generation(i)}
		stream.recordResponse(key.mode, typeurl.Listener, response)
		state.pendingResponse, state.pendingStreamKey = response, key
	}
	nonces := func() (out []string) {
		for _, response := range stream.earlierDeltaResponses[typeurl.Listener] {
			out = append(out, response.pendingNonce)
		}
		return out
	}
	require.Len(t, nonces(), maxEarlierDeltaResponses)
	require.Nil(t, stream.outstandingResponse(typeurl.Listener, "1"), "responses beyond the bound are dropped")

	// Answering an earlier response drops older ones but keeps the summary of
	// the latest, which Envoy has yet to answer.
	middle := fmt.Sprint(latest - 2)
	taken := stream.takeResponseLocked(key, typeurl.Listener, stream.outstandingResponse(typeurl.Listener, middle), &state)
	require.Equal(t, middle, taken.pendingNonce)
	require.Equal(t, []string{fmt.Sprint(latest - 1)}, nonces())
	require.Equal(t, fmt.Sprint(latest), state.pendingNonce)

	// Answering the latest drops the rest and ends the summary.
	stream.takeResponseLocked(key, typeurl.Listener, stream.outstandingResponse(typeurl.Listener, fmt.Sprint(latest)), &state)
	require.Empty(t, nonces())
	require.Empty(t, stream.responses[typeurl.Listener])
	require.Empty(t, state.pendingNonce)
	require.Nil(t, stream.outstandingResponse(typeurl.Listener, fmt.Sprint(latest-1)))

	// SotW keeps only the latest response.
	sotw := streamKey{streamID: 1, mode: StreamModeSotW}
	stream.recordResponse(sotw.mode, typeurl.Listener, pendingResponse{pendingNonce: "a"})
	stream.recordResponse(sotw.mode, typeurl.Listener, pendingResponse{pendingNonce: "b"})
	require.Empty(t, nonces())
	require.Nil(t, stream.outstandingResponse(typeurl.Listener, "a"))
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xdsnew

import (
	"context"
	"slices"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/genproto/googleapis/rpc/status"

	"github.com/cilium/cilium/pkg/envoy/xdsnew/typeurl"
)

// StreamMode distinguishes go-control-plane's independently numbered SotW and
// Delta stream spaces.
type StreamMode uint8

const (
	StreamModeSotW StreamMode = iota
	StreamModeDelta
	StreamModeCount
)

// StreamLifecycleHandler maintains cache-side state for streams after their
// first request identifies a node and when they close.
type StreamLifecycleHandler interface {
	StreamStarted(streamID int64, nodeID string, mode StreamMode)
	StreamClosed(streamID int64, nodeID string, mode StreamMode)
}

// streamKey includes the mode because go-control-plane allocates SotW and Delta
// stream IDs independently, while both servers share CompletionCallbacks.
type streamKey struct {
	streamID int64
	mode     StreamMode
}

// streamRequest normalizes transport fields for shared ACK/NACK processing.
// Delta has no echoed version; a matching nonce identifies its response instead.
// Resource names come from the recorded response, never from ACK/NACK requests.
type streamRequest struct {
	nodeID, typeURL, version, nonce string
	errorDetail                     *status.Status
	// Retain the original Delta request to associate its subsequent cache watch.
	deltaRequest *discovery.DeltaDiscoveryRequest
	// Retain the original SotW request: go-control-plane reuses it to open the
	// next watch, so a NACK may rewrite its version.
	sotwRequest *discovery.DiscoveryRequest
}

// maxEarlierDeltaResponses bounds the unanswered Delta responses retained per
// type behind the latest one. Envoy answers every Delta response in order, so
// only a client that stops answering would reach it.
const maxEarlierDeltaResponses = 16

type callbackStreamState struct {
	nodeID string
	// responses holds the latest unanswered response of each type.
	responses typeurl.Slots[pendingResponse]
	// earlierDeltaResponses holds older unanswered Delta responses, oldest
	// first. go-control-plane checks no Delta nonces and serves every request,
	// including a subscription change that carries no ACK, with a new watch, so
	// a response can be sent before Envoy answers the previous one. Delta
	// responses are not cumulative, so each answer must reach the response it
	// names. SotW keeps only the latest: each response carries the full state
	// and go-control-plane discards answers to superseded SotW responses.
	earlierDeltaResponses typeurl.Slots[[]pendingResponse]
	// deltaRequest associates the next cache watch with this stream. Request
	// handling and watch creation run consecutively on the stream goroutine.
	deltaRequest *discovery.DeltaDiscoveryRequest
	// Encoding transfers metadata only for the response this stream will
	// immediately report through OnStreamDeltaResponse.
	preparedDeltaResponse deltaResponseMetadata
}

// streamForRequest remembers the request's node ID. Subsequent requests may
// omit Node. started reports the first association of this stream with a node.
// Caller must hold cb.mutex.
func (cb *CompletionCallbacks) streamForRequest(key streamKey, nodeID string) (*callbackStreamState, bool) {
	stream := cb.streams[key]
	if stream == nil {
		stream = &callbackStreamState{}
		cb.streams[key] = stream
	}
	started := stream.nodeID == "" && nodeID != ""
	if nodeID != "" {
		stream.nodeID = nodeID
	}
	return stream, started
}

// OnStreamOpen is called once an xDS stream is open with a stream ID and the type URL (or "" for ADS).
// Returning an error will end processing and close the stream. OnStreamClosed will still be called.
func (cb *CompletionCallbacks) OnStreamOpen(ctx context.Context, streamID int64, typ string) error {
	return nil
}

// OnStreamClosed is called immediately prior to closing an xDS stream with a stream ID.
func (cb *CompletionCallbacks) OnStreamClosed(_ context.Context, streamID int64, node *core.Node) {
	cb.closeStream(streamID, node, StreamModeSotW)
}

func (cb *CompletionCallbacks) closeStream(streamID int64, node *core.Node, mode StreamMode) {
	key := streamKey{streamID: streamID, mode: mode}
	cb.mutex.Lock()
	var nodeID string
	stream := cb.streams[key]
	if stream != nil {
		nodeID = stream.nodeID
		cb.setDeltaRequestLocked(streamID, stream, nil)
	}
	if nodeID == "" && node != nil {
		nodeID = node.GetId()
	}
	delete(cb.streams, key)
	if nodeState := cb.nodes[nodeID]; nodeState != nil {
		for typeURL := range typeurl.Count {
			state := &nodeState.typeURLs[typeURL].response
			if state.pendingStreamKey == key {
				state.clearPending()
			}
		}
	}

	streamStillOpen := false
	for _, openStream := range cb.streams {
		if openStream.nodeID == nodeID {
			streamStillOpen = true
			break
		}
	}
	if nodeID != "" && !streamStillOpen {
		if nodeState := cb.nodes[nodeID]; nodeState != nil {
			for typeURL := range typeurl.Count {
				typeState := &nodeState.typeURLs[typeURL]
				typeState.response.clearPending()
				typeState.response.acceptedVersion = ""
				typeState.response.acceptedGeneration = 0
				typeState.acceptedResources = acceptedResourceGroup{}
			}
		}
	}
	cb.mutex.Unlock()
	if cb.streamLifecycle != nil && nodeID != "" {
		cb.streamLifecycle.StreamClosed(streamID, nodeID, mode)
	}
}

func (cb *CompletionCallbacks) OnDeltaStreamOpen(ctx context.Context, streamID int64, typeURL string) error {
	return nil
}

// OnDeltaStreamClosed invokes DeltaStreamClosedFunc.
func (cb *CompletionCallbacks) OnDeltaStreamClosed(_ context.Context, streamID int64, node *core.Node) {
	cb.closeStream(streamID, node, StreamModeDelta)
}

// setDeltaRequestLocked records req as the stream's latest Delta request,
// replacing any request whose watch was not created. Caller holds cb.mutex.
func (cb *CompletionCallbacks) setDeltaRequestLocked(streamID int64, stream *callbackStreamState, req *discovery.DeltaDiscoveryRequest) {
	if stream.deltaRequest != nil {
		delete(cb.deltaRequestStreams, stream.deltaRequest)
	}
	stream.deltaRequest = req
	if req != nil {
		cb.deltaRequestStreams[req] = streamID
	}
}

// StreamIDForDeltaRequest associates a cache watch with its originating stream.
// The watch retains the ID because another request can arrive before delivery.
// go-control-plane handles each request and creates its watch consecutively.
func (cb *CompletionCallbacks) StreamIDForDeltaRequest(req *discovery.DeltaDiscoveryRequest) int64 {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	streamID, ok := cb.deltaRequestStreams[req]
	if !ok {
		return 0
	}
	if stream := cb.streams[streamKey{streamID: streamID, mode: StreamModeDelta}]; stream != nil {
		cb.setDeltaRequestLocked(streamID, stream, nil)
	}
	return streamID
}

// recordResponse makes response the latest for its type. A Delta response
// keeps the previous one outstanding until Envoy answers it.
func (stream *callbackStreamState) recordResponse(mode StreamMode, typeIndex typeurl.Index, response pendingResponse) {
	if previous := stream.responses[typeIndex]; mode == StreamModeDelta && previous.pendingNonce != "" {
		earlier := append(stream.earlierDeltaResponses[typeIndex], previous)
		if excess := len(earlier) - maxEarlierDeltaResponses; excess > 0 {
			earlier = slices.Delete(earlier, 0, excess)
		}
		stream.earlierDeltaResponses[typeIndex] = earlier
	}
	stream.responses[typeIndex] = response
}

// outstandingResponse returns the unanswered response of the type sent with
// nonce, or nil. The pointer is valid until the stream's responses change.
func (stream *callbackStreamState) outstandingResponse(typeIndex typeurl.Index, nonce string) *pendingResponse {
	if nonce == "" {
		return nil
	}
	if stream.responses[typeIndex].pendingNonce == nonce {
		return &stream.responses[typeIndex]
	}
	earlier := stream.earlierDeltaResponses[typeIndex]
	for i := range earlier {
		if earlier[i].pendingNonce == nonce {
			return &earlier[i]
		}
	}
	return nil
}

// takeResponseLocked consumes the answered response, which must come from
// outstandingResponse. Envoy answers Delta responses in order, so responses
// sent before it can no longer be answered and are dropped as well. Caller
// holds CompletionCallbacks.mutex.
func (stream *callbackStreamState) takeResponseLocked(key streamKey, typeIndex typeurl.Index, response *pendingResponse, state *responseState) pendingResponse {
	earlier := stream.earlierDeltaResponses[typeIndex]
	answered := len(earlier)
	if response != &stream.responses[typeIndex] {
		for i := range earlier {
			if &earlier[i] == response {
				answered = i
				break
			}
		}
	}
	for i := range answered {
		state.takePendingResponseLocked(key, &earlier[i])
	}
	taken := state.takePendingResponseLocked(key, response)
	if answered == len(earlier) {
		stream.earlierDeltaResponses[typeIndex] = nil
	} else {
		stream.earlierDeltaResponses[typeIndex] = slices.Clone(earlier[answered+1:])
	}
	return taken
}

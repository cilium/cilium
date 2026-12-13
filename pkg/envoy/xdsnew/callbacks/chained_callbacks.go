// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xdsnew

import (
	"context"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	envoy_xds "github.com/envoyproxy/go-control-plane/pkg/server/v3"
)

// ChainedCallbacks invokes callbacks in order. An error stops the chain before
// later callbacks can acquire state or perform other request side effects.
type ChainedCallbacks []envoy_xds.Callbacks

// OnFetchRequest implements server.Callbacks.
func (chainedCbs ChainedCallbacks) OnFetchRequest(ctx context.Context, req *discovery.DiscoveryRequest) error {
	for _, cb := range chainedCbs {
		if err := cb.OnFetchRequest(ctx, req); err != nil {
			return err
		}
	}
	return nil
}

// OnFetchResponse implements server.Callbacks.
func (chainedCbs ChainedCallbacks) OnFetchResponse(req *discovery.DiscoveryRequest, resp *discovery.DiscoveryResponse) {
	for _, cb := range chainedCbs {
		cb.OnFetchResponse(req, resp)
	}
}

// OnStreamDeltaRequest implements server.Callbacks.
func (chainedCbs ChainedCallbacks) OnStreamDeltaRequest(ctx context.Context, streamID int64, req *discovery.DeltaDiscoveryRequest) error {
	for _, cb := range chainedCbs {
		if err := cb.OnStreamDeltaRequest(ctx, streamID, req); err != nil {
			return err
		}
	}
	return nil
}

// OnStreamDeltaResponse implements server.Callbacks.
func (chainedCbs ChainedCallbacks) OnStreamDeltaResponse(ctx context.Context, streamID int64, req *discovery.DeltaDiscoveryRequest, resp *discovery.DeltaDiscoveryResponse) {
	for _, cb := range chainedCbs {
		cb.OnStreamDeltaResponse(ctx, streamID, req, resp)
	}
}

var _ envoy_xds.Callbacks = ChainedCallbacks{}

// OnStreamOpen is called once an xDS stream is open with a stream ID and the type URL (or "" for ADS).
// Returning an error will end processing and close the stream. OnStreamClosed will still be called.
func (chainedCbs ChainedCallbacks) OnStreamOpen(ctx context.Context, streamID int64, typ string) error {
	for _, cb := range chainedCbs {
		if err := cb.OnStreamOpen(ctx, streamID, typ); err != nil {
			return err
		}
	}
	return nil
}

// OnStreamClosed is called immediately prior to closing an xDS stream with a stream ID.
func (chainedCbs ChainedCallbacks) OnStreamClosed(ctx context.Context, streamID int64, node *core.Node) {
	for _, cb := range chainedCbs {
		cb.OnStreamClosed(ctx, streamID, node)
	}
}

// OnStreamRequest is called once a request is received on a stream.
// Returning an error will end processing and close the stream. OnStreamClosed will still be called.
func (chainedCbs ChainedCallbacks) OnStreamRequest(ctx context.Context, streamID int64, req *discovery.DiscoveryRequest) error {
	for _, cb := range chainedCbs {
		if err := cb.OnStreamRequest(ctx, streamID, req); err != nil {
			return err
		}
	}
	return nil
}

// OnStreamResponse is called immediately prior to sending a response on a stream.
func (chainedCbs ChainedCallbacks) OnStreamResponse(ctx context.Context, streamID int64, req *discovery.DiscoveryRequest, resp *discovery.DiscoveryResponse) {
	for _, cb := range chainedCbs {
		cb.OnStreamResponse(ctx, streamID, req, resp)
	}
}

func (chainedCbs ChainedCallbacks) OnDeltaStreamOpen(ctx context.Context, streamID int64, typeURL string) error {
	for _, cb := range chainedCbs {
		if err := cb.OnDeltaStreamOpen(ctx, streamID, typeURL); err != nil {
			return err
		}
	}
	return nil
}

// OnDeltaStreamClosed invokes DeltaStreamClosedFunc.
func (chainedCbs ChainedCallbacks) OnDeltaStreamClosed(ctx context.Context, streamID int64, node *core.Node) {
	for _, cb := range chainedCbs {
		cb.OnDeltaStreamClosed(ctx, streamID, node)
	}
}

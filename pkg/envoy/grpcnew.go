// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package envoy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_service_discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/server/sotw/v3"
	envoy_server "github.com/envoyproxy/go-control-plane/pkg/server/v3"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"

	callbacks "github.com/cilium/cilium/pkg/envoy/xdsnew/callbacks"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

// startAdsGRPCServer runs a gRPC server to serve ADS APIs. Returns on error or
// when ctx is cancelled.
func (s *adsServer) startAdsGRPCServer(ctx context.Context) error {
	listener, err := s.newSocketListener()
	if err != nil {
		return fmt.Errorf("failed to create socket listener: %w", err)
	}

	server := envoy_server.NewServer(context.Background(), s.cache.GetSnapshotCache(), s.newCallbacks(),
		sotw.WithOrderedADS(),
		// EDS, RDS and SDS use named subscriptions; an initial empty list
		// means no subscription. LDS, CDS, NPDS and NPHDS retain wildcard mode.
		sotw.DeactivateLegacyWildcardForTypes([]string{EndpointTypeURL, RouteTypeURL, SecretTypeURL}),
	)

	grpcServer := grpc.NewServer()
	envoy_service_discovery.RegisterAggregatedDiscoveryServiceServer(grpcServer, server)

	reflection.Register(grpcServer)

	restoreCtx, cancel := context.WithTimeout(ctx, s.config.policyRestoreTimeout)
	defer cancel()
	s.stopFunc = grpcServer.Stop

	s.mutex.Lock()
	restorerPromise := s.restorerPromise
	s.mutex.Unlock()
	if restorerPromise != nil {
		s.logger.Info("Envoy: Waiting for endpoint restorer before serving xDS resources...")
		restorer, err := restorerPromise.Await(restoreCtx)
		if err == nil && restorer != nil {
			s.logger.Info("Envoy: Waiting for endpoint restoration before serving xDS resources...")
			err = restorer.WaitForInitialPolicy(restoreCtx)
		}
		if errors.Is(err, context.Canceled) {
			s.logger.Debug("Envoy: xDS server stopped before started serving")
			return err
		}
		if errors.Is(err, context.DeadlineExceeded) {
			s.logger.Warn("Envoy: Endpoint policy restoration took longer than configured restore timeout, starting serving resources to Envoy",
				logfields.Duration, s.config.policyRestoreTimeout,
			)
		}
		s.markRestoreCompleted()
	}

	s.logger.Info("Envoy: Starting xDS gRPC server listening",
		logfields.Address, listener.Addr(),
	)

	ctx, cancel = context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		grpcServer.Stop()
		if s.socketPath != "" {
			_ = os.Remove(s.socketPath)
		}
	}()

	if s.config.serving != nil {
		close(s.config.serving)
	}
	if err := grpcServer.Serve(listener); err != nil && !errors.Is(err, net.ErrClosed) {
		s.logger.Error("Envoy: Failed to serve xDS gRPC API",
			logfields.Error, err,
		)
	}

	return nil
}

func (s *adsServer) newCallbacks() callbacks.ChainedCallbacks {
	// streamNodes pins each stream to the node of its first request. SotW and
	// Delta number streams independently, so the transport is part of the key.
	type streamNodeKey struct {
		streamID int64
		mode     callbacks.StreamMode
	}
	var streamNodesMutex lock.Mutex
	streamNodes := make(map[streamNodeKey]*envoy_config_core.Node)
	// validateStreamNode returns the node to use for the request. Completion
	// state is keyed by the node first associated with a stream, so reject a
	// request naming a different node. go-control-plane would otherwise adopt
	// the new node for SotW. Delta invokes callbacks before restoring an
	// omitted node, so restore it here. Validate before any callback creates
	// completion state or starts the NPHDS IPCache dump.
	validateStreamNode := func(key streamNodeKey, node *envoy_config_core.Node) (*envoy_config_core.Node, error) {
		streamNodesMutex.Lock()
		defer streamNodesMutex.Unlock()
		if previous := streamNodes[key]; previous != nil {
			if node == nil {
				node = previous
			} else if node.GetId() != previous.GetId() {
				return nil, status.Error(codes.InvalidArgument, "xDS node ID cannot change within a stream")
			}
		}
		nodeID := node.GetId()
		if nodeID == "" {
			return nil, status.Error(codes.InvalidArgument, "xDS node ID is required")
		}
		if !s.cache.HasNode(nodeID) {
			return nil, status.Errorf(codes.NotFound, "unknown xDS node %q", nodeID)
		}
		streamNodes[key] = node
		return node, nil
	}
	closeStream := func(key streamNodeKey) {
		streamNodesMutex.Lock()
		delete(streamNodes, key)
		streamNodesMutex.Unlock()
	}
	return callbacks.ChainedCallbacks{
		envoy_server.CallbackFuncs{
			StreamRequestFunc: func(_ context.Context, streamID int64, req *envoy_service_discovery.DiscoveryRequest) error {
				_, err := validateStreamNode(streamNodeKey{streamID: streamID, mode: callbacks.StreamModeSotW}, req.GetNode())
				return err
			},
			StreamDeltaRequestFunc: func(_ context.Context, streamID int64, req *envoy_service_discovery.DeltaDiscoveryRequest) error {
				node, err := validateStreamNode(streamNodeKey{streamID: streamID, mode: callbacks.StreamModeDelta}, req.GetNode())
				if err != nil {
					return err
				}
				req.Node = node
				return nil
			},
			StreamClosedFunc: func(_ context.Context, streamID int64, _ *envoy_config_core.Node) {
				closeStream(streamNodeKey{streamID: streamID, mode: callbacks.StreamModeSotW})
			},
			DeltaStreamClosedFunc: func(_ context.Context, streamID int64, _ *envoy_config_core.Node) {
				closeStream(streamNodeKey{streamID: streamID, mode: callbacks.StreamModeDelta})
			},
		},
		callbacks.LoggingCallbacks{Log: s.logger},
		s.cache.GetCompletionCallbacks(),
		newNPHDSIPCacheListenerCallbacks(s.logger, s.ipCache, s),
	}
}

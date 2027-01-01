// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import (
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	apiv1 "github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/endpoint"
)

type creationSubscriber struct{ onCreate func(*endpoint.Endpoint) }

func (s *creationSubscriber) EndpointCreated(ep *endpoint.Endpoint)                   { s.onCreate(ep) }
func (*creationSubscriber) EndpointDeleted(*endpoint.Endpoint, endpoint.DeleteConfig) {}
func (*creationSubscriber) EndpointRestored(*endpoint.Endpoint)                       {}

func setupCreationTest(t *testing.T) (*endpointManager, func() *endpoint.Endpoint) {
	t.Helper()
	suite := setupEndpointManagerSuite(t)
	logger := hivetest.Logger(t)
	mgr := New(logger, nil, &dummyEpSyncher{}, nil, nil, noopMonitorAgent{}, defaultEndpointManagerConfig)
	return mgr, func() *endpoint.Endpoint {
		t.Helper()
		ep, err := endpoint.NewEndpointFromChangeModel(makeTestEndpointParams(logger, suite),
			nil, &endpoint.FakeEndpointProxy{}, &apiv1.EndpointChangeRequest{}, nil)
		require.NoError(t, err)
		return ep
	}
}

func TestEndpointCreatedDoesNotHoldManagerLock(t *testing.T) {
	mgr, newEndpoint := setupCreationTest(t)
	add := func() {
		t.Helper()
		ep := newEndpoint()
		require.NoError(t, mgr.AddEndpoint(ep))
		t.Cleanup(func() { mgr.WaitEndpointRemoved(ep) })
	}

	// Block whichever subscriber runs first. Unsubscribe needs the same
	// write lock as a concurrent AddEndpoint and must be able to finish.
	started := make(chan struct{})
	unsubscribed := make(chan struct{})
	var calls []int
	var subs [2]*creationSubscriber
	for i := range subs {
		subs[i] = &creationSubscriber{onCreate: func(*endpoint.Endpoint) {
			calls = append(calls, i)
			if len(calls) == 1 {
				close(started)
				select {
				case <-unsubscribed:
				case <-time.After(5 * time.Second):
					t.Error("Unsubscribe blocked while EndpointCreated was running")
				}
			}
		}}
		mgr.Subscribe(subs[i])
	}
	go func() {
		select {
		case <-started:
		case <-t.Context().Done():
			return
		}
		for _, sub := range subs {
			mgr.Unsubscribe(sub)
		}
		close(unsubscribed)
	}()

	add()
	// Both callbacks belong to the first snapshot, even though the second
	// callback starts after Unsubscribe returns. Neither sees the next event.
	require.ElementsMatch(t, []int{0, 1}, calls)
	<-unsubscribed
	calls = nil
	add()
	require.Empty(t, calls)
}

func TestEndpointCreatedOrdersRemovalPerEndpoint(t *testing.T) {
	mgr, newEndpoint := setupCreationTest(t)
	first, other := newEndpoint(), newEndpoint()

	entered := make(chan struct{})
	release := make(chan struct{})
	callbackDone := make(chan struct{})
	sub := &creationSubscriber{onCreate: func(ep *endpoint.Endpoint) {
		if ep == first {
			close(entered)
			<-release
			close(callbackDone)
		}
	}}
	mgr.Subscribe(sub)
	defer mgr.Unsubscribe(sub)

	added := make(chan error, 1)
	go func() { added <- mgr.AddEndpoint(first) }()
	select {
	case <-entered:
	case err := <-added:
		require.NoError(t, err)
		t.Fatal("AddEndpoint returned without waiting for EndpointCreated")
	}

	// Exercise the same unexpose path as RemoveEndpoint without running
	// the datapath teardown in ep.Delete.
	removing := make(chan struct{})
	removed := make(chan struct{})
	go func() {
		close(removing)
		mgr.WaitEndpointRemoved(first)
		select {
		case <-callbackDone:
		default:
			t.Error("removed the endpoint before EndpointCreated returned")
		}
		close(removed)
	}()
	<-removing

	// An unrelated creation must finish while the first callback is blocked.
	otherAdded := make(chan struct{})
	var otherErr error
	go func() {
		otherErr = mgr.AddEndpoint(other)
		close(otherAdded)
	}()
	select {
	case <-otherAdded:
		if mgr.LookupCiliumID(first.ID) != first {
			t.Error("endpoint disappeared while EndpointCreated was running")
		}
	case <-time.After(5 * time.Second):
		t.Error("EndpointCreated blocked an unrelated endpoint")
	}
	close(release)
	<-removed
	<-otherAdded
	require.NoError(t, otherErr)
	defer mgr.WaitEndpointRemoved(other)
	require.NoError(t, <-added)
	require.Nil(t, mgr.LookupCiliumID(first.ID))
}

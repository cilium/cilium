// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import "github.com/cilium/cilium/pkg/endpoint"

// Subscribers may register via Subscribe() to be notified when events occur.
// The manager snapshots the subscribers under its lock, then releases it
// before invoking callbacks synchronously. A callback from that snapshot
// may start or finish after Unsubscribe returns.
// Callbacks must not perform write operations on the EndpointManager.
type Subscriber interface {
	// EndpointCreated is called at the end of endpoint creation.
	EndpointCreated(ep *endpoint.Endpoint)

	// EndpointDeleted is called at the end of endpoint deletion.
	EndpointDeleted(ep *endpoint.Endpoint, conf endpoint.DeleteConfig)

	// EndpointRestored is called at the end of endpoint restoration.
	EndpointRestored(ep *endpoint.Endpoint)
}

func (mgr *endpointManager) Subscribe(s Subscriber) {
	mgr.mutex.Lock()
	defer mgr.mutex.Unlock()

	mgr.subscribers[s] = struct{}{}
}

func (mgr *endpointManager) Unsubscribe(s Subscriber) {
	mgr.mutex.Lock()
	defer mgr.mutex.Unlock()
	delete(mgr.subscribers, s)
}

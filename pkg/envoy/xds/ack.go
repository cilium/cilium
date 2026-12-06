// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xds

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	proxytypes "github.com/cilium/cilium/pkg/proxy/types"
)

// ProxyError wraps the error and the detail received from the proxy in to a new type
// that implements the error interface.
type ProxyError struct {
	Err    error
	Detail string
}

func (pe *ProxyError) Error() string {
	return pe.Err.Error() + ": " + pe.Detail
}

func (pe *ProxyError) Unwrap() error {
	return pe.Err
}

var ErrNackReceived = proxytypes.ErrNackReceived

// ResourceVersionAckObserver defines the HandleResourceVersionAck method
// which is called whenever a node acknowledges having applied a version of
// the resources of a given type.
type ResourceVersionAckObserver interface {
	// HandleResourceVersionAck reports whether the node with the given NodeIP
	// ACKed or NACKed the resources included in a response.
	// Calls to this function must not block.
	HandleResourceVersionAck(nodeIP string, ackVersion uint64, responseVersion uint64, isNACK bool, errorDetail string, typeURL string, resourceNames []string)

	// MarkRestorePending informs the observer about a pending state restoration.
	MarkRestorePending()

	// MarkRestoreCompleted clears the 'restore' state so that updates are acked normally.
	MarkRestoreCompleted()

	// WaitForFirstAck() blocks until the given node has acked the first ACK.
	WaitForFirstAck(ctx context.Context, node string, typeURL string)
}

// AckingResourceMutatorRevertFunc is a function which reverts the effects of
// an update on a AckingResourceMutator.
type AckingResourceMutatorRevertFunc func()

type AckingResourceMutatorRevertFuncList []AckingResourceMutatorRevertFunc

func (rl AckingResourceMutatorRevertFuncList) Revert() {
	// Revert the listed functions in reverse order
	for _, f := range slices.Backward(rl) {
		f()
	}
}

// AckingResourceMutator allows callers to wait for resource updates to be
// acknowledged by a set of Envoy nodes.
type AckingResourceMutator interface {
	// Upsert inserts or updates a resource from this set by name and increases
	// the set's version number atomically if the resource is actually inserted
	// or updated.
	// The WaitGroup completes when the new upserted resources' version is
	// ACKed by the Envoy nodes which IDs are given in nodeIDs.
	// A call to the returned revert function reverts the effects of this
	// method call.
	Upsert(typeURL string, resourceName string, resource proto.Message, nodeIDs []string, wg *completion.WaitGroup) AckingResourceMutatorRevertFunc

	// UpsertWithNACKRemoval additionally removes the resource if a node rejects
	// a response containing it, unless a later mutation has taken ownership.
	// Recovery survives caller cancellation and restoration without a WaitGroup.
	// An ACK releases recovery. Subsequent mutations, including semantic no-ops
	// and caller reverts, must go through this wrapper to invalidate recovery.
	UpsertWithNACKRemoval(typeURL string, resourceName string, resource proto.Message, nodeIDs []string, wg *completion.WaitGroup) AckingResourceMutatorRevertFunc

	// Delete deletes a resource from this set by name and increases the cache's
	// version number atomically if the resource is actually deleted.
	// The WaitGroup completes when the new deleted resources' version is
	// ACKed by the Envoy nodes which IDs are given in nodeIDs.
	// A call to the returned revert function reverts the effects of this
	// method call.
	Delete(typeURL string, resourceName string, nodeIDs []string, wg *completion.WaitGroup) AckingResourceMutatorRevertFunc

	// CancelCompletions completes all pending completions on the given TypeURL.
	// Called only when it is known that the TypeURL client has stopped processing updates.
	// Completions are completed without an error, as the resource updater can not react in
	// any way to the resource client going away.
	CancelCompletions(typeURL string)
}

// AckingResourceMutatorWrapper is an AckingResourceMutator which wraps a
// ResourceMutator to notify callers when resource updates are ACKed by
// nodes.
// AckingResourceMutatorWrapper also implements ResourceVersionAckObserver in
// order to be notified of ACKs from nodes.
type AckingResourceMutatorWrapper struct {
	logger *slog.Logger
	// mutator is the wrapped resource mutator.
	mutator ResourceMutator

	// locker locks all accesses to the remaining fields.
	locker lock.Mutex

	// Last version stored by 'mutator'
	version uint64

	// ackedVersions is the last version acked by a node for this cache.
	// The key is the IPv4 address of the Envoy instance in string format.
	// e.g. "127.0.0.1" for the host proxy.
	ackedVersions map[string]uint64

	// responses tracks the latest delivery per node for the registered TypeURL.
	// Production waiters use wildcard LDS, CDS and NPDS subscriptions.
	// Named EDS, RDS and SDS updates do not register waits.
	responses map[string]responseState

	// ackedNodes has a channel for each node for which someone is waiting for the first ACK to
	// be received. The channel is closed after the first ACK has been received, and set to
	// 'nil' to avoid closing the channel more than once.
	ackedNodes map[string]chan struct{}

	// pendingCompletions associates caller waits with their node/resource ACK state.
	pendingCompletions map[*completion.Completion]*pendingCompletion

	// nackRemovals is opt-in response recovery for diagnostic listeners. It
	// outlives caller waits and is invalidated by any later mutation of the name,
	// including caller reverts. Wire-only EnsureVersion changes preserve ownership.
	// All access and cache mutations are serialized by locker.
	nackRemovals map[cacheKey]nackRemoval

	// restoring controls waiting for acks. When 'true' updates do not wait for acks from the xDS client,
	// as xDS caches are pre-populated before passing any resources to xDS clients.
	restoring bool

	metrics Metrics
}

type responseState struct {
	version  uint64
	streamID uint64
	nack     *responseNACK // Set when Envoy rejects this delivery.
}

type responseNACK struct {
	detail string
	// A wildcard Delta response can omit unchanged names.
	names []string
}

type nackRemoval struct {
	version uint64
	nodes   set.Set[string]
}

// pendingCompletion is an update that is pending completion.
type pendingCompletion struct {
	// owner is the mutator wrapper that owns the pending completion.
	owner *AckingResourceMutatorWrapper

	// version is the version to be ACKed.
	version uint64

	// typeURL is the type URL of the resources to be ACKed.
	typeURL string

	// remainingNodesResources maps each pending node ID to pending resource
	// name.
	remainingNodesResources map[string]map[string]struct{}
}

func (pc *pendingCompletion) remainingString() string {
	var sb strings.Builder

	sb.WriteString("version:")
	sb.WriteString(strconv.FormatUint(pc.version, 10))
	sb.WriteString(",typeURL:")
	sb.WriteString(pc.typeURL)
	sb.WriteString(",remaining:[")
	for i, node := range slices.Sorted(maps.Keys(pc.remainingNodesResources)) {
		if i > 0 {
			sb.WriteRune(',')
		}
		sb.WriteString(node)
		sb.WriteString(":[")
		for j, name := range slices.Sorted(maps.Keys(pc.remainingNodesResources[node])) {
			if j > 0 {
				sb.WriteRune(',')
			}
			sb.WriteString(name)
		}
		sb.WriteString("]")
	}
	sb.WriteString("]")
	return sb.String()
}

func (pc *pendingCompletion) ID() string {
	return pc.remainingString()
}

func (pc *pendingCompletion) CleanupAfterWait(comp *completion.Completion) {
	if pc.owner == nil {
		return
	}
	pc.owner.locker.Lock()
	defer pc.owner.locker.Unlock()
	delete(pc.owner.pendingCompletions, comp)
}

// NewAckingResourceMutatorWrapper creates a new AckingResourceMutatorWrapper
// to wrap the given ResourceMutator.
func NewAckingResourceMutatorWrapper(logger *slog.Logger, mutator ResourceMutator, metrics Metrics) *AckingResourceMutatorWrapper {
	return &AckingResourceMutatorWrapper{
		logger:             logger,
		mutator:            mutator,
		ackedVersions:      make(map[string]uint64),
		ackedNodes:         make(map[string]chan struct{}),
		pendingCompletions: make(map[*completion.Completion]*pendingCompletion),
		metrics:            metrics,
	}
}

func (m *AckingResourceMutatorWrapper) MarkRestorePending() {
	m.locker.Lock()
	defer m.locker.Unlock()

	m.restoring = true
}

// MarkRestoreCompleted clears the 'restore' state so that updates are acked normally.
func (m *AckingResourceMutatorWrapper) MarkRestoreCompleted() {
	m.locker.Lock()
	defer m.locker.Unlock()

	m.restoring = false
}

func (m *AckingResourceMutatorWrapper) WaitForFirstAck(ctx context.Context, node string, typeURL string) {
	// No wait if there are no resources of the given type
	if !m.mutator.HasAny(typeURL) {
		return
	}

	m.locker.Lock()
	ch, exists := m.ackedNodes[node]
	// This can happen before the first request from the node is received, so we must initialize
	// a channel here if one does not exist for the node.
	if !exists {
		ch = make(chan struct{})
		m.ackedNodes[node] = ch
	}
	m.locker.Unlock()

	logger := m.logger.With(
		logfields.XDSClientNode, node,
		logfields.XDSTypeURL, typeURL,
	)

	// ch can be 'nil' to avoid closing the channel more than once. If so, the first ACK has
	// already been received.
	if ch == nil {
		logger.Info("WaitForFirstAck: first ACK has already been received, no need to wait")
		return
	}

	logger.Info("WaitForFirstAck: Waiting until first ACK has been received")
	// wait after m.locker has been released!
	select {
	case <-ctx.Done():
		logger.Info("WaitForFirstAck: canceling wait for the first ACK due to expired context")
	case <-ch:
		// ACK was received
		logger.Info("WaitForFirstAck: resuming after receiving the first ACK")
	}
}

// addCurrentVersionCompletion adds a completion to wait for any ACK for the
// version and type URL for the given nodes, ignoring the ACKed resource names.
// Nodes that have already acked the version are skipped. No completion is added if all nodes have
// already acked the given version.
func (m *AckingResourceMutatorWrapper) addCurrentVersionCompletion(typeURL string, nodeIPs []string, wg *completion.WaitGroup) {
	remainingNodesResources := make(map[string]map[string]struct{}, len(nodeIPs))
	for _, nodeIP := range nodeIPs {
		if acked, exists := m.ackedVersions[nodeIP]; exists && acked >= m.version {
			m.logger.Debug("Skipping node that has already ACKed version",
				logfields.XDSCachedVersion, m.version,
				logfields.XDSAckedVersion, acked,
				logfields.XDSClientNode, nodeIP,
			)
			continue
		}
		remainingNodesResources[nodeIP] = nil
	}
	if len(remainingNodesResources) == 0 {
		return
	}

	comp := &pendingCompletion{
		owner:                   m,
		version:                 m.version,
		typeURL:                 typeURL,
		remainingNodesResources: remainingNodesResources,
	}
	c := wg.AddCompletion(comp)
	m.pendingCompletions[c] = comp
}

// CancelCompletions is called after it is known the xDS client has been terminated, so that waiting
// for any N/ACKs is futile. Full resource sync will happen when the xDS client start again (if it
// does). Completions are terminated without an error, as there is nothing do, even it an error
// status was used instead. This mirrors the behavior when it is known the xDS client has not yet
// been started, when we do not even try to wait for any N/ACKs.
func (m *AckingResourceMutatorWrapper) CancelCompletions(typeURL string) {
	scopedLogger := m.logger.With(
		logfields.XDSTypeURL, typeURL,
	)

	m.locker.Lock()
	defer m.locker.Unlock()

	for comp, pending := range m.pendingCompletions {
		if comp.Err() != nil {
			// Completion was canceled or timed out.
			// Remove from pending list.
			scopedLogger.Debug(
				"completion context was canceled",
				logfields.PendingCompletions, pending,
			)
			delete(m.pendingCompletions, comp)
			continue
		}

		if pending.typeURL == typeURL {
			clear(pending.remainingNodesResources)
			m.metrics.IncreaseCancel(typeURL)
			scopedLogger.Debug("completing cancel",
				logfields.WaitVersion, pending.version)
			comp.Complete(nil)
			delete(m.pendingCompletions, comp)
			continue
		}
	}
}

func (m *AckingResourceMutatorWrapper) Upsert(typeURL string, resourceName string, resource proto.Message, nodeIDs []string, wg *completion.WaitGroup) AckingResourceMutatorRevertFunc {
	return m.upsert(typeURL, resourceName, resource, nodeIDs, wg, false)
}

func (m *AckingResourceMutatorWrapper) UpsertWithNACKRemoval(typeURL string, resourceName string, resource proto.Message, nodeIDs []string, wg *completion.WaitGroup) AckingResourceMutatorRevertFunc {
	return m.upsert(typeURL, resourceName, resource, nodeIDs, wg, true)
}

func (m *AckingResourceMutatorWrapper) upsert(typeURL string, resourceName string, resource proto.Message, nodeIDs []string, wg *completion.WaitGroup, removeOnNACK bool) AckingResourceMutatorRevertFunc {
	m.locker.Lock()
	defer m.locker.Unlock()

	wait := wg != nil

	if m.restoring {
		// Do not wait for acks when restoring state
		m.logger.Debug("Upsert: Restoring, skipping wait for ACK",
			logfields.XDSTypeURL, typeURL,
			logfields.XDSResourceName, resourceName,
		)

		wait = false
	}

	var updated bool
	var revert ResourceMutatorRevertFunc
	m.version, updated, revert = m.mutator.Upsert(typeURL, resourceName, resource)
	key := cacheKey{typeURL: typeURL, resourceName: resourceName}
	delete(m.nackRemovals, key)
	if removeOnNACK && len(nodeIDs) > 0 {
		removal := nackRemoval{version: m.version}
		for _, nodeID := range nodeIDs {
			removal.nodes.Insert(nodeID)
		}
		if m.nackRemovals == nil {
			m.nackRemovals = make(map[cacheKey]nackRemoval)
		}
		m.nackRemovals[key] = removal
	}

	if !updated {
		// Wait for the current version even when this resource is unchanged.
		// Envoy can reject the first response before reconciliation registers
		// a wait for the resources added during startup.
		if wait {
			if len(m.responses) > 0 {
				for _, nodeIP := range nodeIDs {
					response := m.responses[nodeIP]
					if response.nack != nil && response.version == m.version && m.ackedVersions[nodeIP] < m.version &&
						slices.Contains(response.nack.names, resourceName) {
						wg.AddCompletion(nil).Complete(&ProxyError{Err: ErrNackReceived, Detail: response.nack.detail})
						return func() {}
					}
				}
			}
			m.addCurrentVersionCompletion(typeURL, nodeIDs, wg)
		}
		return func() {}
	}

	if wait {
		comp := &pendingCompletion{
			owner:                   m,
			version:                 m.version,
			typeURL:                 typeURL,
			remainingNodesResources: make(map[string]map[string]struct{}, len(nodeIDs)),
		}
		for _, nodeID := range nodeIDs {
			comp.remainingNodesResources[nodeID] = make(map[string]struct{}, 1)
			comp.remainingNodesResources[nodeID][resourceName] = struct{}{}
		}

		c := wg.AddCompletion(comp)
		m.pendingCompletions[c] = comp
	}

	if revert != nil {
		return func() {
			m.locker.Lock()
			defer m.locker.Unlock()
			delete(m.nackRemovals, key)
			m.version, _ = revert()
		}
	}
	return func() {}
}

func (m *AckingResourceMutatorWrapper) Delete(typeURL string, resourceName string, nodeIDs []string, wg *completion.WaitGroup) AckingResourceMutatorRevertFunc {
	m.locker.Lock()
	defer m.locker.Unlock()

	wait := wg != nil

	if m.restoring {
		// Do not wait for acks when restoring state
		m.logger.Debug("Delete: Restoring, skipping wait for ACK",
			logfields.XDSTypeURL, typeURL,
			logfields.XDSResourceName, resourceName,
		)

		wait = false
	}

	// Always delete the resource, even if the completion's context was
	// canceled before we even started, since we have no way to signal whether
	// the resource is actually deleted.

	// There is no explicit ACK for resource deletion in the xDS protocol.
	// As a best effort, just wait for any ACK for the version and type URL,
	// and ignore the ACKed resource names.

	updated, revert := m.deleteResourceLocked(typeURL, resourceName)
	if wait {
		m.addCurrentVersionCompletion(typeURL, nodeIDs, wg)
	}

	if updated && revert != nil {
		return func() {
			m.locker.Lock()
			defer m.locker.Unlock()
			delete(m.nackRemovals, cacheKey{typeURL: typeURL, resourceName: resourceName})
			m.version, _ = revert()
		}
	}
	return func() {}
}

// deleteResourceLocked preserves wait bookkeeping for both caller deletions and
// diagnostic NACK recovery. A different node may still be waiting for this name;
// after deletion, any subsequent response can settle that wait.
func (m *AckingResourceMutatorWrapper) deleteResourceLocked(typeURL, resourceName string) (updated bool, revert ResourceMutatorRevertFunc) {
	m.version, updated, revert = m.mutator.Delete(typeURL, resourceName)
	key := cacheKey{typeURL: typeURL, resourceName: resourceName}
	delete(m.nackRemovals, key)

	// remove any possible pending completions for the deleted resourceName
	for comp, pending := range m.pendingCompletions {
		if comp.Err() != nil {
			// Completion was canceled or timed out.
			// Remove from pending list.
			m.logger.Debug(
				"completion context was canceled",
				logfields.XDSResourceName, resourceName,
				logfields.XDSTypeURL, typeURL,
				logfields.PendingCompletions, pending,
			)
			delete(m.pendingCompletions, comp)
			continue
		}
		if pending.typeURL == typeURL {
			for _, resourceNames := range pending.remainingNodesResources {
				// resourceNames map is left in place even if empty, so that
				// it can be found by HandleResourceVersionAck to complete
				// the pending completion when an N/ACK is received
				delete(resourceNames, resourceName)
			}
		}
	}

	return updated, revert
}

func (m *AckingResourceMutatorWrapper) recordResponse(nodeIP string, version, streamID uint64) {
	m.locker.Lock()
	defer m.locker.Unlock()

	if m.responses == nil {
		m.responses = make(map[string]responseState)
	}
	// A same-version resend supersedes the previous delivery and its NACK, if any.
	// A delayed response from an older version must not displace it.
	if version >= m.responses[nodeIP].version {
		m.responses[nodeIP] = responseState{version: version, streamID: streamID}
	}
}

// ackVersion is the last version accepted by the client. responseVersion is
// the version of the response being ACKed or NACKed. The explicit nack flag is
// needed because subscription changes can produce a NACK without advancing the
// cache version, making ackVersion and responseVersion equal.
func (m *AckingResourceMutatorWrapper) HandleResourceVersionAck(nodeIP string, ackVersion uint64, responseVersion uint64, isNACK bool, errorDetail string, typeURL string, resourceNames []string) {
	m.handleResourceVersionAck(nodeIP, ackVersion, responseVersion, isNACK, errorDetail, typeURL, resourceNames, 0)
}

func (m *AckingResourceMutatorWrapper) handleResourceVersionAck(nodeIP string, ackVersion uint64, responseVersion uint64, isNACK bool, errorDetail string, typeURL string, resourceNames []string, streamID uint64) {
	scopedLogger := m.logger.With(
		logfields.XDSAckedVersion, ackVersion,
		logfields.XDSVersion, responseVersion,
		logfields.XDSClientNode, nodeIP,
		logfields.XDSTypeURL, typeURL,
	)

	m.locker.Lock()
	defer m.locker.Unlock()

	if len(m.responses) > 0 {
		if response, ok := m.responses[nodeIP]; ok {
			if !isNACK && ackVersion >= response.version {
				delete(m.responses, nodeIP)
			} else if isNACK && response.streamID == streamID && response.version == responseVersion {
				response.nack = &responseNACK{detail: errorDetail, names: resourceNames}
				m.responses[nodeIP] = response
			}
		}
	}

	// Settle opt-in recovery before waking callers. Unlike pendingCompletions,
	// this state remains actionable after a caller stops waiting, and only the
	// names actually sent in this response can be accepted or rejected.
	if len(m.nackRemovals) > 0 {
		for _, name := range resourceNames {
			key := cacheKey{typeURL: typeURL, resourceName: name}
			removal, exists := m.nackRemovals[key]
			if !exists || removal.version > responseVersion || !removal.nodes.Has(nodeIP) {
				continue
			}
			if isNACK {
				m.deleteResourceLocked(typeURL, name)
				scopedLogger.Warn("Removing rejected diagnostic resource", logfields.XDSResourceName, name,
					logfields.Error, errorDetail)
			} else if removal.version <= ackVersion {
				removal.nodes.Remove(nodeIP)
				if removal.nodes.Len() == 0 {
					delete(m.nackRemovals, key)
				} else {
					m.nackRemovals[key] = removal
				}
			}
		}
	}

	// Update the last seen ACKed version if it advances the previously ACKed version.
	// Version 0 is special as it indicates that we have received the first xDS
	// resource request from Envoy. Prior to that we do not have a map entry for the
	// node at all.
	if previouslyAckedVersion, exists := m.ackedVersions[nodeIP]; !exists || previouslyAckedVersion < ackVersion {
		m.ackedVersions[nodeIP] = ackVersion

		// Signal reception of an ACK (excluding the version 0, or any NACKs).
		if previouslyAckedVersion < ackVersion {
			ch, exists := m.ackedNodes[nodeIP]
			if !exists || ch != nil {
				m.logger.Info("HandleResourceVersionAck: first ACK received",
					logfields.XDSClientNode, nodeIP,
					logfields.XDSTypeURL, typeURL,
					logfields.XDSAckedVersion, ackVersion,
				)
			}
			// nil the channel (if any) to mark the reception of the ACK
			m.ackedNodes[nodeIP] = nil
			if exists && ch != nil {
				// Wake up any waiters
				close(ch)
			}
		}
	}

	remainingCompletions := make(map[*completion.Completion]*pendingCompletion, len(m.pendingCompletions))

	for comp, pending := range m.pendingCompletions {
		if comp.Err() != nil {
			// Completion was canceled or timed out.
			// Remove from pending list.
			scopedLogger.Debug(
				"completion context was canceled",
				logfields.PendingCompletions, pending,
			)
			continue
		}

		if pending.typeURL == typeURL {
			if pending.version <= responseVersion {
				// Get the set of resource names we are still waiting for the node
				// to ACK.
				remainingResourceNames, found := pending.remainingNodesResources[nodeIP]
				if found {
					for _, name := range resourceNames {
						delete(remainingResourceNames, name)
					}
					if len(remainingResourceNames) == 0 {
						// Complete as NACK without waiting for all the
						// nodes; it is a NACK if at least one node says so.
						if isNACK {
							m.metrics.IncreaseNACK(typeURL)
							scopedLogger.Warn(fmt.Sprintf("completing NACK: %v", pending))
							comp.Complete(&ProxyError{Err: ErrNackReceived, Detail: errorDetail})
							continue
						}
						delete(pending.remainingNodesResources, nodeIP)
					}
					if len(pending.remainingNodesResources) == 0 {
						// completedComparision. Notify and remove from pending list.
						if pending.version <= ackVersion {
							m.metrics.IncreaseACK(typeURL)
							scopedLogger.Debug(fmt.Sprintf("completing ACK: %v", pending))
							comp.Complete(nil)
							continue
						}
					}
				}
			}
		}

		// Completion didn't match or is still waiting for some ACKs. Keep it
		// in the pending list.
		remainingCompletions[comp] = pending
	}

	m.pendingCompletions = remainingCompletions
}

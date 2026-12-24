// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xdsnew

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"math"
	"slices"

	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	cache_types "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cache "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	sotw "github.com/envoyproxy/go-control-plane/pkg/server/sotw/v3"
	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/envoy/xdsnew/typeurl"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/revert"
)

type snapshotGenerationContextKey struct{}

// WithSnapshotGeneration carries the snapshot's generation through
// go-control-plane to OnStreamResponse. The callback can then identify the exact
// publication rather than infer it from the cache's latest state.
func WithSnapshotGeneration(ctx context.Context, generation Generation) context.Context {
	return context.WithValue(ctx, snapshotGenerationContextKey{}, generation)
}

func snapshotGenerationFromContext(ctx context.Context) Generation {
	switch published := ctx.Value(snapshotGenerationContextKey{}).(type) {
	case Generation:
		return published
	case *snapshotPublication:
		return published.generation
	default:
		return 0
	}
}

type generationResponse struct {
	cache.Response
	ctx context.Context
}

func (response *generationResponse) GetContext() context.Context {
	return response.ctx
}

// WithResponseGeneration captures the snapshot generation for an immediate
// response while the cache still serializes collection with publication.
// SetSnapshot responses already carry their exact generation; preserve it,
// including an explicit zero for the initial empty snapshot. Only immediate
// responses need a wrapper, and no resources are copied or marshaled here.
func WithResponseGeneration(response cache.Response, generation Generation) cache.Response {
	ctx := response.GetContext()
	if ctx.Value(snapshotGenerationContextKey{}) != nil {
		return response
	}
	return &generationResponse{Response: response, ctx: WithSnapshotGeneration(ctx, generation)}
}

// Rollback is the lifecycle of rollback state for one resource update.
type Rollback = revert.Revertible

type CompletionCallbacks struct {
	Log         *slog.Logger
	nackHandler NACKHandler
	metrics     xds.Metrics

	// mutex protects all fields below. go-control-plane invokes stream
	// callbacks outside the ADS server mutex, while cache updates register
	// completions from Cilium-owned paths.
	mutex lock.Mutex

	// pendingWaits indexes caller waits by their WaitGroup completion.
	// Values hold xDS requirements and also implement completion.Owner.
	pendingWaits map[*completion.Completion]*resourceWait
	// nodes groups response and rollback bookkeeping first by node ID and then
	// by TypeURL. Keeping related state together avoids parallel maps with the
	// same composite keys.
	nodes map[string]*callbackNodeState
	// streams remember the node ID and pending responses for each ADS stream.
	// Envoy may omit Node on subsequent ACK/NACK requests. Named EDS
	// subscriptions can use several streams for the same node/resource type.
	streams map[streamKey]*callbackStreamState
	// deltaRequestStreams maps a Delta stream's latest request to its stream ID
	// so the cache can associate the watch it creates without scanning streams.
	// Each open Delta stream owns at most one entry, recorded in its
	// callbackStreamState.deltaRequest: a newer request replaces it, and watch
	// creation or stream close removes it.
	deltaRequestStreams map[*discovery.DeltaDiscoveryRequest]int64
	// streamLifecycle is immutable and called without the callbacks mutex held.
	streamLifecycle StreamLifecycleHandler
}

func NewCompletionCallbacks(logger *slog.Logger, nackHandler NACKHandler, metrics xds.Metrics) *CompletionCallbacks {
	// Cache owners implement both interfaces. Owners which need only NACK
	// processing can omit stream lifecycle bookkeeping.
	streamLifecycle, _ := nackHandler.(StreamLifecycleHandler)
	return &CompletionCallbacks{
		Log:             logger,
		nackHandler:     nackHandler,
		metrics:         metrics,
		pendingWaits:    make(map[*completion.Completion]*resourceWait),
		nodes:           make(map[string]*callbackNodeState),
		streams:         make(map[streamKey]*callbackStreamState),
		streamLifecycle: streamLifecycle,

		deltaRequestStreams: make(map[*discovery.DeltaDiscoveryRequest]int64),
	}
}

type callbackNodeState struct {
	// published retains the current snapshot for acceptance bookkeeping when
	// a transport-only response has no resource coverage metadata.
	published cache.ResourceSnapshot
	typeURLs  typeurl.Slots[typeURLState]
}

type typeURLState struct {
	// pendingGenerations records resource-changing snapshot generations until
	// the response carrying them is ACKed, NACKed, or otherwise proven not to
	// need a response. Their lifetime is deliberately independent from caller
	// completions: a caller may stop waiting before Envoy consumes the response,
	// and updates without a WaitGroup must still be reverted on NACK.
	// Key by inverse identity: named responses can split one API generation
	// into independently resolved rollback lifetimes.
	pendingGenerations map[*pendingGeneration]Generation
	// acceptedResources retains this type's immutable ACKed resource group and
	// sparse overrides from subset ACKs.
	acceptedResources acceptedResourceGroup
	// response tracks the latest xDS response/ACK state for this node/type.
	response responseState
}

type acceptedResourceGroup struct {
	// generation is the ACKed response boundary, not any resource's revision.
	// Zero means acceptance is unknown. An ACKed empty group may
	// have a nil resource map, so the map alone cannot represent this distinction.
	generation Generation
	resources  map[string]cache_types.ResourceWithTTL
	// partial overrides individual names accepted by subset responses. The
	// common full-group case shares the snapshot map and needs no overlay.
	partial map[string]acceptedResource
	// A named full-positive response proves omission only for those names.
	requested []string
}

// ensureNodeState returns callback state for nodeID, creating it when needed.
// cb.mutex must be held.
func (cb *CompletionCallbacks) ensureNodeState(nodeID string) *callbackNodeState {
	state := cb.nodes[nodeID]
	if state == nil {
		state = &callbackNodeState{}
		cb.nodes[nodeID] = state
	}
	return state
}

func (state *callbackNodeState) typeURLState(index typeurl.Index) *typeURLState {
	if state == nil {
		return nil
	}
	return &state.typeURLs[index]
}

// typeURLState returns existing callback state for nodeID and index.
// cb.mutex must be held.
func (cb *CompletionCallbacks) typeURLState(nodeID string, index typeurl.Index) *typeURLState {
	return cb.nodes[nodeID].typeURLState(index)
}

// ensureTypeURLState returns callback state for nodeID and index, creating the
// node level when needed. cb.mutex must be held.
func (cb *CompletionCallbacks) ensureTypeURLState(nodeID string, index typeurl.Index) *typeURLState {
	return cb.ensureNodeState(nodeID).typeURLState(index)
}

// responseState tracks the latest xDS response/ACK state for a specific node/type.
type responseState struct {
	pendingResponse
	// pendingStreamKey identifies the owner of the node/type summary. SotW and
	// Delta number streams independently but share these callbacks.
	pendingStreamKey streamKey
	// acceptedGeneration prevents a delayed ACK on another stream from
	// replacing a newer accepted baseline with an older one.
	acceptedGeneration Generation
	// acceptedVersion belongs to the greatest generation ACKed for this type.
	// Only an ACK of a response with complete coverage sets it, which only SotW
	// responses can have. Delta responses carry just the changed names, so Delta
	// acceptance is tracked per resource in typeURLState.acceptedResources.
	acceptedVersion string
	// rejectedVersion/rejectedErr remember the latest NACKed version so a
	// no-change update for that same cache state can fail immediately.
	rejectedVersion string
	rejectedErr     error
}

// pendingResponse identifies one outstanding response and the resource names
// it communicates. Generations establish ordering; versions retain wire identity.
// SotW requests echo versions, while Delta ACKs/NACKs identify responses by nonce.
type pendingResponse struct {
	// pendingVersion is the version in the most recent response for which we have
	// not yet observed an ACK or NACK.
	pendingVersion    string
	pendingGeneration Generation
	// OnStreamRequest runs before go-control-plane rejects a stale nonce.
	// Match the exact response and stream so an old ACK/NACK cannot resolve a
	// newer generation.
	pendingNonce string
	coverage     *responseCoverage
}

func (state *responseState) clearPending() {
	state.pendingResponse = pendingResponse{}
	state.pendingStreamKey = streamKey{}
}

// takePendingResponseLocked consumes a stream's response without clearing a
// node/type summary owned by another stream. A SotW stream's latest response
// supersedes its earlier ones, so taking any of them ends the summary. A Delta
// stream can still owe an answer to a later response the summary describes.
// Caller holds CompletionCallbacks.mutex.
func (state *responseState) takePendingResponseLocked(key streamKey, response *pendingResponse) pendingResponse {
	pending := *response
	*response = pendingResponse{}
	if state.pendingStreamKey == key && (key.mode == StreamModeSotW || state.pendingNonce == pending.pendingNonce) {
		state.clearPending()
	}
	return pending
}

// resourceWait tracks one caller's wait for Envoy to accept resource state.
type resourceWait struct {
	callbacks *CompletionCallbacks
	nodeID    string
	// version is the wire version Envoy must acknowledge.
	version string
	// typeURL is the type URL of the resources to be ACKed.
	typeURL typeurl.Index
	// generation is the snapshot boundary needed by this completion. Its scope
	// records the required revisions of individual resource names.
	generation Generation
	scope      ResourceScope
	// responseGeneration is the publication boundary of the response carrying
	// this wait. It may precede generation when an unchanged update attaches
	// to a response already in flight.
	responseGeneration Generation
}

func (pc *resourceWait) ID() string {
	return fmt.Sprintf("nodeID:%s,typeURL:%s,generation:%d", pc.nodeID, pc.typeURL.URL(), pc.generation)
}

func (pc *resourceWait) CleanupAfterWait(c *completion.Completion) {
	pc.callbacks.RemoveTypeGenerationCompletion(c)
}

// pendingGeneration retains response-owned rollback which may be folded into a
// later response. Its boundary is stored in pendingGenerations. It outlives caller
// waits, including updates without a WaitGroup, so a NACK can still revert the
// communicated names whose originating API transactions remain current.
type pendingGeneration struct {
	responseGeneration Generation
	// Always non-nil: generations without a response inverse are tracked only
	// by caller completions, not by this response-owned container.
	rollback Rollback
	// nil means the cache has not collected a response for this inverse yet.
	// Capture its scope at delivery, rather than rebuilding an immutable name
	// map after every coalesced mutation. A non-nil zero scope covers the type.
	scope *ResourceScope
}

// removeEmptyPendingGenerationSet releases only the empty per-type container.
// Individual generations are response-owned and must not be pruned merely
// because their caller stopped waiting for an ACK or NACK.
func (state *typeURLState) removeEmptyPendingGenerationSet() {
	if len(state.pendingGenerations) == 0 {
		state.pendingGenerations = nil
	}
}

// RemoveTypeGenerationCompletion stops notifying one caller. Published
// generation rollback state remains live until its xDS response terminates.
func (cb *CompletionCallbacks) RemoveTypeGenerationCompletion(c *completion.Completion) {
	cb.mutex.Lock()
	delete(cb.pendingWaits, c)
	cb.mutex.Unlock()
}

// NewTypeGenerationCompletionOwner returns an owner which drops callback state
// if its WaitGroup ends before Envoy ACKs or NACKs the generation.
func (cb *CompletionCallbacks) NewTypeGenerationCompletionOwner(nodeID string, typeURL typeurl.Index, generation Generation, scope ResourceScope) *resourceWait {
	return &resourceWait{
		callbacks:  cb,
		nodeID:     nodeID,
		typeURL:    typeURL,
		generation: generation,
		scope:      scope,
	}
}

// DetachedWaiters holds caller waits removed from callback bookkeeping.
// Complete must be called after releasing the cache and callbacks locks:
// completion can wake callers that immediately access the cache.
// Response-owned generation rollback state is deliberately not included.
type DetachedWaiters struct {
	completions []*completion.Completion
	metrics     xds.Metrics
	typeURL     string
}

func (detached DetachedWaiters) Complete(err error) {
	for _, comp := range detached.completions {
		select {
		case <-comp.Completed():
			continue
		default:
		}
		if err == nil && detached.metrics != nil {
			detached.metrics.IncreaseCancel(detached.typeURL)
		}
		comp.Complete(err)
	}
}

// TakePendingWaiters detaches the current caller waits for one node and
// resource type. It is safe to call while holding the cache mutation lock: a
// subsequent policy update cannot register a new wait until the lock is
// released. Completing the returned batch is a separate, unlocked operation.
func (cb *CompletionCallbacks) TakePendingWaiters(nodeID string, typeURL typeurl.Index) DetachedWaiters {
	detached := DetachedWaiters{metrics: cb.metrics, typeURL: typeURL.URL()}
	cb.mutex.Lock()
	for comp, pending := range cb.pendingWaits {
		if pending.nodeID != nodeID || pending.typeURL != typeURL {
			continue
		}
		detached.completions = append(detached.completions, comp)
		delete(cb.pendingWaits, comp)
	}
	cb.mutex.Unlock()
	return detached
}

// PendingCompletionCount returns the number of pending completions. Intended for testing.
func (cb *CompletionCallbacks) PendingCompletionCount() int {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	return len(cb.pendingWaits)
}

// addPendingCompletion records a completion that is waiting for an xDS ACK/NACK.
// cb.mutex must be held.
func (cb *CompletionCallbacks) addPendingCompletion(c *completion.Completion, pending *resourceWait, version string) {
	if cb.Log.Enabled(context.Background(), slog.LevelDebug) {
		cb.Log.Debug("Adding pending completion for type URL and generation",
			logfields.XDSTypeURL, pending.typeURL.URL(),
			logfields.Version, version,
			logfields.XDSGeneration, pending.generation,
			logfields.NodeID, pending.nodeID)
	}
	pending.version = version
	cb.pendingWaits[c] = pending
}

// CompleteCompletionsThroughGeneration resolves pending updates whose final
// version Envoy has already accepted or rejected. These updates were created no
// later than generation, but no response was sent for them and no future response
// can complete them. Response-owned rollback state through generation is finalized.
func (cb *CompletionCallbacks) CompleteCompletionsThroughGeneration(nodeID string, typeURL typeurl.Index, generation Generation, err error) {
	var completed []*completion.Completion
	var finalizers []Rollback

	cb.mutex.Lock()
	for c, pc := range cb.pendingWaits {
		if pc.nodeID != nodeID || pc.typeURL != typeURL || pc.generation > generation {
			continue
		}
		completed = append(completed, c)
		delete(cb.pendingWaits, c)
	}
	state := cb.typeURLState(nodeID, typeURL)
	if state != nil {
		for pending, boundary := range state.pendingGenerations {
			if boundary <= generation {
				finalizers = append(finalizers, pending.rollback)
				delete(state.pendingGenerations, pending)
			}
		}
		state.removeEmptyPendingGenerationSet()
	}
	cb.mutex.Unlock()

	for _, rollback := range finalizers {
		rollback.Finalize()
	}
	for _, c := range completed {
		c.Complete(err)
	}
}

// SetPublishedSnapshot records a committed published snapshot and prunes
// obsolete sparse acceptance evidence. It does not infer acceptance from echoed
// versions. The cache calls it after confirming SetSnapshot installed the
// snapshot, before delivering buffered responses. A nil snapshot clears the
// publication and acceptance evidence, without removing pending rollback state.
func (cb *CompletionCallbacks) SetPublishedSnapshot(nodeID string, snapshot cache.ResourceSnapshot) {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	if snapshot == nil {
		state := cb.nodes[nodeID]
		if state == nil {
			return
		}
		state.published = nil
		for typeURL := range typeurl.Count {
			state.typeURLs[typeURL].acceptedResources = acceptedResourceGroup{}
		}
		return
	}
	nodeState := cb.ensureNodeState(nodeID)
	nodeState.published = snapshot
	// Subset subscribers may never ACK a full group. Their sparse acceptance
	// overrides must not become a history of names no longer in desired state.
	// The immutable baseline still has a bounded lifetime (one group per type).
	for index := range typeurl.Count {
		accepted := &nodeState.typeURLs[index].acceptedResources
		if len(accepted.partial) == 0 {
			continue
		}
		desired := snapshot.GetResourcesAndTTL(index.URL())
		for name := range accepted.partial {
			if _, exists := desired[name]; !exists {
				delete(accepted.partial, name)
			}
		}
		if len(accepted.partial) == 0 {
			accepted.partial = nil
		}
	}
}

// ResourceAccepted reports whether the latest ACK evidence for this resource
// matches its desired contents. An ACK for another name proves nothing here.
// minimumRevision requires ACK evidence covering at least that value revision;
// zero permits matching accepted contents regardless of their revision.
// Resource pointers are immutable, so the common already-ACKed case needs only
// a pointer comparison. Sparse acceptance bookkeeping is read under cb.mutex.
func (cb *CompletionCallbacks) ResourceAccepted(nodeID string, typeURL typeurl.Index, resourceName string, desired proto.Message, desiredExists bool, minimumRevision Revision) bool {
	return cb.resourceAccepted(nodeID, typeURL, resourceName, nil, false, desired, desiredExists, false, minimumRevision)
}

// HasResourceAcceptance reports whether this type has any resource-level ACK
// evidence. A false result lets bulk updates skip per-name acceptance checks;
// a true result does not prove acceptance of any particular name or contents.
func (cb *CompletionCallbacks) HasResourceAcceptance(nodeID string, typeURL typeurl.Index) bool {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	state := cb.typeURLState(nodeID, typeURL)
	return state != nil && !state.acceptedResources.empty()
}

// ChangedResourceAccepted reports whether a changed resource has the same
// contents in the most recently ACKed resource group. previous is the cache value
// which the caller already established differs semantically from desired. If
// the accepted group still owns that exact previous pointer, desired cannot
// be accepted and the expensive protobuf comparison is unnecessary.
// minimumRevision has the same revision-fence meaning as ResourceAccepted.
func (cb *CompletionCallbacks) ChangedResourceAccepted(nodeID string, typeURL typeurl.Index, resourceName string, previous proto.Message, previousExists bool, desired proto.Message, desiredExists bool, minimumRevision Revision) bool {
	return cb.resourceAccepted(nodeID, typeURL, resourceName, previous, previousExists, desired, desiredExists, true, minimumRevision)
}

func (cb *CompletionCallbacks) resourceAccepted(nodeID string, typeURL typeurl.Index, resourceName string, previous proto.Message, previousExists bool, desired proto.Message, desiredExists, desiredChanged bool, minimumRevision Revision) bool {
	cb.mutex.Lock()
	typeState := cb.typeURLState(nodeID, typeURL)
	var acceptedResources acceptedResourceGroup
	if typeState != nil {
		acceptedResources = typeState.acceptedResources
	}
	accepted, acceptedExists, acceptedGeneration := acceptedResources.resource(resourceName, typeURL)
	cb.mutex.Unlock()
	if acceptedGeneration == 0 || minimumRevision.revision > acceptedGeneration {
		return false
	}
	if acceptedExists != desiredExists {
		return false
	}
	if desiredChanged && acceptedExists == previousExists &&
		(!previousExists || accepted.Resource == previous) {
		return false
	}
	return !desiredExists || accepted.Resource == desired || xds.ResourceEqual(accepted.Resource, desired)
}

// AddTypeGenerationWithRollback records a non-nil response-owned rollback,
// independently of caller waits. A nil scope remains unclaimed until the cache
// collects a response; an explicit zero scope tracks the whole resource type.
func (cb *CompletionCallbacks) AddTypeGenerationWithRollback(generation Generation, typeURL typeurl.Index, nodeID string, rollback Rollback, scope *ResourceScope) {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	typeState := cb.ensureTypeURLState(nodeID, typeURL)
	generations := typeState.pendingGenerations
	if generations == nil {
		generations = make(map[*pendingGeneration]Generation)
		typeState.pendingGenerations = generations
	}
	generations[&pendingGeneration{rollback: rollback, scope: scope}] = generation

	if cb.Log.Enabled(context.Background(), slog.LevelDebug) {
		cb.Log.Debug("Added pending snapshot generation",
			logfields.XDSTypeURL, typeURL.URL(),
			logfields.XDSGeneration, generation,
			logfields.NodeID, nodeID)
	}
}

// CoalesceUnsentTypeGeneration advances response-owned rollback state which
// has not yet been attached to a response. The same callbacks continue to own
// the coalesced state, now representing every update through newGeneration.
// scope replaces its response requirements; nil leaves the inverse unclaimed.
// It returns false if the generation is missing or has already been attached
// to a response and therefore can no longer be changed.
func (cb *CompletionCallbacks) CoalesceUnsentTypeGeneration(nodeID string, typeURL typeurl.Index, oldGeneration, newGeneration Generation, scope *ResourceScope) bool {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	typeState := cb.typeURLState(nodeID, typeURL)
	if typeState == nil {
		return false
	}
	generations := typeState.pendingGenerations
	var selected *pendingGeneration
	for pending, boundary := range generations {
		if boundary == oldGeneration && pending.responseGeneration == 0 && pending.scope == nil {
			selected = pending
			break
		}
	}
	if selected == nil {
		return false
	}
	if oldGeneration == newGeneration {
		selected.scope = scope
		return true
	}
	for pending, boundary := range generations {
		if pending != selected && boundary == newGeneration && pending.scope == nil {
			return false
		}
	}
	selected.scope = scope
	generations[selected] = newGeneration
	return true
}

// PartitionUnsentTypeGeneration freezes the covered part of an unsent inverse
// before delivery, while leaving the other part available for coalescing.
// Names from the same API generation can have independent response lifetimes.
func (cb *CompletionCallbacks) PartitionUnsentTypeGeneration(nodeID string, typeURL typeurl.Index, oldGeneration, remainingGeneration Generation, remaining Rollback, remainingScope *ResourceScope, sentGeneration Generation, sent Rollback, sentScope *ResourceScope) {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	typeState := cb.ensureTypeURLState(nodeID, typeURL)
	for pending, boundary := range typeState.pendingGenerations {
		if boundary == oldGeneration && pending.responseGeneration == 0 && pending.scope == nil {
			delete(typeState.pendingGenerations, pending)
			break
		}
	}
	typeState.pendingGenerations[&pendingGeneration{rollback: remaining, scope: remainingScope}] = remainingGeneration
	typeState.pendingGenerations[&pendingGeneration{rollback: sent, scope: sentScope}] = sentGeneration
}

// DiscardUnsentTypeGeneration removes a generation whose coalesced resource
// changes returned to their original values before any response was produced.
// The caller owns and finalizes its rollback after this method succeeds.
func (cb *CompletionCallbacks) DiscardUnsentTypeGeneration(nodeID string, typeURL typeurl.Index, generation Generation) bool {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	typeState := cb.typeURLState(nodeID, typeURL)
	if typeState == nil {
		return false
	}
	for pending, boundary := range typeState.pendingGenerations {
		if boundary == generation && pending.responseGeneration == 0 && pending.scope == nil {
			delete(typeState.pendingGenerations, pending)
			typeState.removeEmptyPendingGenerationSet()
			return true
		}
	}
	return false
}

// FinalizeTypeGeneration supplies the xDS version for waits registered
// before publication. It also resolves cases where no new response can be
// produced because Envoy is already processing or has accepted these contents.
//
// The caller must only complete generations when complete is true after the
// snapshot has been installed successfully.
func (cb *CompletionCallbacks) FinalizeTypeGeneration(nodeID string, typeURL typeurl.Index, generation Generation, version string, versionChanged bool) (complete bool, err error) {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	for _, pending := range cb.pendingWaits {
		if pending.nodeID == nodeID && pending.typeURL == typeURL && pending.generation <= generation {
			pending.version = version
		}
	}

	typeState := cb.typeURLState(nodeID, typeURL)
	var state responseState
	if typeState != nil {
		state = typeState.response
	}
	if version != "" && state.pendingVersion == version {
		for _, pending := range cb.pendingWaits {
			if pending.nodeID == nodeID && pending.typeURL == typeURL && pending.generation <= generation && pending.scope.coveredBy(state.coverage, math.MaxUint64) {
				pending.responseGeneration = state.pendingGeneration
			}
		}
		if typeState != nil {
			for pending, boundary := range typeState.pendingGenerations {
				if boundary <= generation && pending.scope.coveredBy(state.coverage, math.MaxUint64) {
					pending.responseGeneration = state.pendingGeneration
				}
			}
		}
		return false, nil
	}

	if version != "" && state.pendingVersion == "" && state.acceptedVersion == version {
		return true, nil
	}
	if version != "" && state.pendingVersion == "" && !versionChanged && state.rejectedVersion == version {
		return true, state.rejectedErr
	}
	return false, nil
}

// AddPreparedTypeGenerationCompletion registers a completion using the object
// already allocated as its completion.Owner, avoiding a second hot-path
// allocation for callback bookkeeping. pending must have been created by this
// callback handler and supplied as the owner when c was added to its WaitGroup.
func (cb *CompletionCallbacks) AddPreparedTypeGenerationCompletion(c *completion.Completion, pending *resourceWait, version string, versionChanged bool) (bool, error) {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	nodeID, typeURL, generation := pending.nodeID, pending.typeURL, pending.generation

	if _, ok := cb.pendingWaits[c]; ok {
		cb.Log.Warn("Reusing existing completion",
			logfields.XDSTypeURL, typeURL.URL(),
			logfields.Version, version,
			logfields.XDSGeneration, generation,
			logfields.NodeID, nodeID)
		return true, nil
	}

	typeState := cb.ensureTypeURLState(nodeID, typeURL)
	state := &typeState.response

	if version != "" && state.pendingVersion == version && pending.scope.coveredBy(state.coverage, math.MaxUint64) {
		// The response was already sent, but the ACK/NACK has not arrived yet.
		// Attach an unchanged update directly to that response generation so its
		// in-flight ACK can complete it.
		// The cache can move A -> B -> A while the first A response is in
		// flight. Since Envoy is already consuming the final desired contents,
		// attach every intervening generation to that response as well.
		for _, pending := range cb.pendingWaits {
			if pending.nodeID == nodeID && pending.typeURL == typeURL &&
				pending.generation <= generation && pending.scope.coveredBy(state.coverage, math.MaxUint64) {
				pending.responseGeneration = state.pendingGeneration
			}
		}
		cb.addPendingCompletion(c, pending, version)
		pending.responseGeneration = state.pendingGeneration
		return true, nil
	}

	if version != "" && state.pendingVersion == "" && state.acceptedVersion == version {
		// Envoy is already at the final desired version. This covers both the
		// simple no-change case and A->B->A coalescing where B was never sent.
		return false, nil
	}

	if version != "" && state.pendingVersion == "" && !versionChanged && state.rejectedVersion == version {
		return false, state.rejectedErr
	}

	cb.addPendingCompletion(c, pending, version)
	return true, nil
}

// OnFetchRequest implements server.Callbacks.
func (cb *CompletionCallbacks) OnFetchRequest(context.Context, *discovery.DiscoveryRequest) error {
	return nil
}

// OnFetchResponse implements server.Callbacks.
func (cb *CompletionCallbacks) OnFetchResponse(*discovery.DiscoveryRequest, *discovery.DiscoveryResponse) {
}

var _ sotw.Callbacks = (*CompletionCallbacks)(nil)

// OnStreamRequest is called once a request is received on a stream.
// Returning an error will end processing and close the stream. OnStreamClosed will still be called.
func (cb *CompletionCallbacks) OnStreamRequest(_ context.Context, streamID int64, req *discovery.DiscoveryRequest) error {
	return cb.onStreamRequest(streamKey{streamID: streamID, mode: StreamModeSotW}, streamRequest{
		nodeID: req.GetNode().GetId(), typeURL: req.GetTypeUrl(), version: req.GetVersionInfo(),
		nonce: req.GetResponseNonce(), errorDetail: req.GetErrorDetail(), sotwRequest: req,
	})
}

// onStreamRequest shares acceptance, waiter completion, and NACK recovery across
// transports. Lifecycle notifications and caller wakeups run after unlocking.
func (cb *CompletionCallbacks) onStreamRequest(key streamKey, req streamRequest) error {
	cb.mutex.Lock()
	stream, started := cb.streamForRequest(key, req.nodeID)
	nodeID := stream.nodeID
	typeURL := req.typeURL
	typeIndex, supported := typeurl.FromURL(typeURL)
	if supported && key.mode == StreamModeDelta {
		cb.setDeltaRequestLocked(key.streamID, stream, req.deltaRequest)
		cb.forgetUnsubscribedLocked(nodeID, typeIndex, req.deltaRequest.GetResourceNamesUnsubscribe())
	}
	if req.errorDetail != nil {
		cb.mutex.Unlock()
		if started && cb.streamLifecycle != nil {
			cb.streamLifecycle.StreamStarted(key.streamID, nodeID, key.mode)
		}
		if !supported {
			return nil
		}
		return cb.handleNACK(key, nodeID, typeIndex, req)
	}
	if started && cb.streamLifecycle != nil {
		defer cb.streamLifecycle.StreamStarted(key.streamID, nodeID, key.mode)
	}
	if !supported {
		cb.mutex.Unlock()
		return nil
	}

	nodeState := cb.ensureNodeState(nodeID)
	typeState := nodeState.typeURLState(typeIndex)
	state := &typeState.response
	if req.version == "" && req.nonce == "" {
		// Preserve in-flight identity until its actual ACK/NACK arrives. SotW
		// replaces subscriptions, so acceptance is conservatively unknown.
		// Delta subscriptions are additive and retain acceptance for names that
		// stay subscribed, which need not be delivered again.
		if key.mode == StreamModeSotW {
			state.acceptedVersion = ""
			state.acceptedGeneration = 0
			typeState.acceptedResources = acceptedResourceGroup{}
		} else {
			resendUnacknowledged(req.deltaRequest, typeState.acceptedResources)
		}
		cb.mutex.Unlock()
		return nil
	}

	// go-control-plane checks nonces after invoking callbacks. Require the
	// outstanding response's nonce before resolving waits or recording acceptance.
	response := stream.outstandingResponse(typeIndex, req.nonce)
	if response == nil {
		cb.Log.Debug("Ignoring stale xDS ACK/NACK",
			logfields.XDSTypeURL, typeURL,
			logfields.Version, req.version,
			logfields.XDSNonce, req.nonce,
			logfields.NodeID, nodeID)
		cb.mutex.Unlock()
		return nil
	}

	// Delta ACKs carry no version_info. The nonce check above already matched
	// this ACK to its response, so use that response's version below.
	if key.mode == StreamModeDelta {
		req.version = response.pendingVersion
	}
	var completed []*completion.Completion

	coverage := response.coverage
	// ACK received: resolve the prefix actually covered by this stream's response.
	// Another stream may already have attached those updates to a newer response;
	// that must not prevent this ACK from resolving the older prefix. The explicit
	// responseGeneration match also covers a later no-op attached to this response.
	var acceptedGeneration Generation
	if response.pendingVersion == req.version {
		acceptedGeneration = stream.takeResponseLocked(key, typeIndex, response, state).pendingGeneration
		if cb.metrics != nil {
			cb.metrics.IncreaseACK(typeURL)
		}
	}
	// An echoed version without a matching response proves nothing about the
	// resources Envoy received. Even a wildcard request on a new stream can
	// carry a version learned from an earlier named subscription.
	if coverage != nil && acceptedGeneration != 0 {
		typeState.acceptedResources.acknowledge(coverage, acceptedGeneration)
	}
	if acceptedGeneration != 0 && acceptedGeneration >= state.acceptedGeneration && coverage.complete() &&
		(coverage == nil || typeHasDeletionSemantics(typeIndex)) {
		state.acceptedGeneration = acceptedGeneration
		state.acceptedVersion = req.version
		state.rejectedVersion = ""
		state.rejectedErr = nil
		// The ACK replaces the previous accepted baseline. If its group has already
		// been superseded by a newer publication, mark acceptance unknown rather
		// than incorrectly short-circuiting no-op updates against the older baseline.
		if coverage == nil {
			typeState.acceptedResources = acceptedResourceGroup{}
		}
		if published := nodeState.published; coverage == nil && acceptedGeneration != 0 &&
			published != nil && published.GetVersion(typeURL) == req.version {
			// Another resource type may have published a newer snapshot while this
			// response was in flight. Reuse it when this type's xDS version is
			// unchanged; its immutable resources are equivalent to those just ACKed.
			typeState.acceptedResources = acceptedResourceGroup{
				generation: acceptedGeneration,
				resources:  published.GetResourcesAndTTL(typeURL),
			}
		}
	}

	var finalizers []Rollback
	debugEnabled := cb.Log.Enabled(context.Background(), slog.LevelDebug)
	for c, pc := range cb.pendingWaits {
		if pc.nodeID != nodeID || pc.typeURL != typeIndex ||
			acceptedGeneration == 0 {
			continue
		}
		coveredGeneration := acceptedGeneration
		if pc.responseGeneration == acceptedGeneration {
			coveredGeneration = math.MaxUint64
		}
		if pc.scope.wholeType() && pc.generation > coveredGeneration {
			continue
		}
		if !pc.scope.acknowledge(coverage, coveredGeneration) {
			continue
		}
		completed = append(completed, c)
		delete(cb.pendingWaits, c)
		if debugEnabled {
			cb.Log.Debug("Completed completion for type URL and generation",
				logfields.XDSTypeURL, typeURL,
				logfields.Version, req.version,
				logfields.XDSGeneration, pc.generation)
		}
	}
	for pending, generation := range typeState.pendingGenerations {
		if acceptedGeneration != 0 && generation <= acceptedGeneration && pending.scope != nil && pending.scope.acknowledge(coverage, acceptedGeneration) {
			finalizers = append(finalizers, pending.rollback)
			delete(typeState.pendingGenerations, pending)
		}
	}
	typeState.removeEmptyPendingGenerationSet()
	cb.mutex.Unlock()

	for _, rollback := range finalizers {
		rollback.Finalize()
	}
	for _, c := range completed {
		c.Complete(nil)
	}
	return nil
}

// forgetUnsubscribedLocked drops acceptance for names Envoy unsubscribed from.
// Envoy discards an unsubscribed resource, so an earlier ACK no longer shows
// what it has: if it subscribes again, a wait must last until it ACKs the
// resource again. Caller holds cb.mutex.
func (cb *CompletionCallbacks) forgetUnsubscribedLocked(nodeID string, typeURL typeurl.Index, names []string) {
	if len(names) == 0 {
		return
	}
	typeState := cb.typeURLState(nodeID, typeURL)
	if typeState == nil {
		return
	}
	accepted := &typeState.acceptedResources
	for _, name := range names {
		delete(accepted.partial, name)
	}
	if len(accepted.partial) == 0 {
		accepted.partial = nil
	}
}

// resendUnacknowledged makes go-control-plane resend every resource the client
// reports in initial_resource_versions, unless this node ACKed exactly that
// version of it. A client reconnecting to this cache reports versions from the
// current epoch, which would suppress resources whose response was in flight
// on its previous stream, even while that stream has not closed yet. Waits on
// those resources could then never complete. Closing a node's last stream
// discards its acceptance, so every version is blanked then. Keep the names so
// resources removed while the client was disconnected are still removed.
// go-control-plane reads these versions only on a type's first request on a
// stream, after invoking callbacks.
func resendUnacknowledged(req *discovery.DeltaDiscoveryRequest, accepted acceptedResourceGroup) {
	for name, version := range req.GetInitialResourceVersions() {
		if version == "" || accepted.acceptedDeltaVersion(name) != version {
			req.InitialResourceVersions[name] = ""
		}
	}
}

// handleNACKLocked processes a NACK after node/type and nonce validation.
// The caller holds cb.mutex and req.errorDetail must be non-nil. It records the
// rejection and transfers rollback and waiter ownership to the returned work.
// It never changes lock ownership or calls the cache.
func (cb *CompletionCallbacks) handleNACKLocked(key streamKey, req streamRequest, stream *callbackStreamState, response *pendingResponse, typeIndex typeurl.Index, typeState *typeURLState) *nackRecovery {
	nodeID := stream.nodeID
	typeURL := req.typeURL
	state := &typeState.response
	taken := stream.takeResponseLocked(key, typeIndex, response, state)
	coverage := taken.coverage
	var completed []*completion.Completion
	var generationReverts []generationRevert
	// Nonce validation guarantees a recorded response with a nonempty version.
	// The request reports the last accepted version, which may be empty.
	rejectedVersion := taken.pendingVersion
	rejectedGeneration := taken.pendingGeneration
	nackErr := fmt.Errorf("%w from %s for %s version %s: %s",
		xds.ErrNackReceived, nodeID, typeURL, rejectedVersion, req.errorDetail.GetMessage())
	if rejectedGeneration != 0 && rejectedGeneration >= state.acceptedGeneration && coverage.complete() &&
		(coverage == nil || typeHasDeletionSemantics(typeIndex)) {
		// Real Delta responses never have complete coverage, so only SotW reaches
		// this block outside transport-only tests. A Delta NACK carries no
		// version_info, so never take the accepted version from it.
		if key.mode == StreamModeSotW {
			state.acceptedVersion = req.version
		}
		state.rejectedVersion = rejectedVersion
		state.rejectedErr = nackErr
	}

	// A NACK rejects the entire response. Select every update coalesced into it
	// and pass its inverses newest first to the cache, which composes one final
	// correction while preserving superseding API transactions.
	for pending, generation := range typeState.pendingGenerations {
		if rejectedGeneration == 0 || generation > rejectedGeneration || !pending.scope.intersectsChanges(coverage, rejectedGeneration) {
			continue
		}
		generationReverts = append(generationReverts, generationRevert{
			generation: generation, pending: pending,
		})
		delete(typeState.pendingGenerations, pending)
	}
	for c, pc := range cb.pendingWaits {
		coveredGeneration := rejectedGeneration
		if pc.responseGeneration == rejectedGeneration {
			coveredGeneration = math.MaxUint64
		}
		if pc.nodeID != nodeID || pc.typeURL != typeIndex || rejectedGeneration == 0 {
			continue
		}
		if (pc.scope.wholeType() && pc.generation > coveredGeneration) || !pc.scope.intersectsChanges(coverage, coveredGeneration) {
			continue
		}
		completed = append(completed, c)
		delete(cb.pendingWaits, c)
	}

	slices.SortFunc(generationReverts, func(a, b generationRevert) int {
		return cmp.Compare(b.generation, a.generation)
	})

	typeState.removeEmptyPendingGenerationSet()

	if len(completed) > 0 || len(generationReverts) > 0 {
		cb.Log.Warn(
			"NACK received, reverting resource changes",
			logfields.XDSTypeURL, typeURL,
			logfields.Version, rejectedVersion,
			logfields.XDSGeneration, rejectedGeneration,
			logfields.NodeID, nodeID,
			logfields.Error, req.errorDetail.GetMessage(),
		)
	}
	return &nackRecovery{
		nodeID: nodeID, typeURL: typeIndex, cause: nackErr,
		reverts: generationReverts, completed: completed,
	}
}

// OnStreamResponse is called immediately prior to sending a response on a stream.
func (cb *CompletionCallbacks) OnStreamResponse(ctx context.Context, streamID int64, req *discovery.DiscoveryRequest, resp *discovery.DiscoveryResponse) {
	cb.onStreamResponse(streamKey{streamID: streamID, mode: StreamModeSotW}, req.GetNode().GetId(), resp.GetTypeUrl(), pendingResponse{
		pendingVersion: resp.GetVersionInfo(), pendingGeneration: snapshotGenerationFromContext(ctx),
		pendingNonce: resp.GetNonce(), coverage: responseCoverageFromContext(ctx),
	}, nil)
}

// onStreamResponse records exact response identity and coverage for either
// transport before delivery. A delayed response retains its original generation.
// deltaResponse identifies metadata registered while encoding the Delta response.
func (cb *CompletionCallbacks) onStreamResponse(key streamKey, nodeID, typeURL string, response pendingResponse, deltaResponse *discovery.DeltaDiscoveryResponse) {
	version := response.pendingVersion

	var completed []*completion.Completion
	var finalizers []Rollback

	cb.mutex.Lock()
	stream, started := cb.streamForRequest(key, nodeID)
	nodeID = stream.nodeID
	if started && cb.streamLifecycle != nil {
		defer cb.streamLifecycle.StreamStarted(key.streamID, nodeID, key.mode)
	}

	if version == "" {
		cb.mutex.Unlock()
		return
	}
	typeIndex, supported := typeurl.FromURL(typeURL)
	if !supported {
		cb.mutex.Unlock()
		return
	}
	nodeState := cb.ensureNodeState(nodeID)
	typeState := nodeState.typeURLState(typeIndex)
	if key.mode == StreamModeDelta && stream.preparedDeltaResponse.response == deltaResponse {
		prepared := stream.preparedDeltaResponse
		stream.preparedDeltaResponse = deltaResponseMetadata{}
		response.pendingGeneration = prepared.generation
		response.coverage = prepared.coverage
	}

	// SetSnapshot responses inherit the publication context; the cache captures
	// the generation of immediate CreateWatch responses before releasing its
	// lock. Never infer it from current publications or waiters: delivery may
	// be delayed past newer updates, even when contents match an earlier state.
	responseGeneration := response.pendingGeneration
	coverage := response.coverage
	stream.recordResponse(key.mode, typeIndex, response)

	// G bounds revisions in the exact snapshot, not the request's eventual name
	// set. A partial response covers only its delivered names; other resources
	// at or below G must still wait for their own response.
	for _, pc := range cb.pendingWaits {
		if pc.nodeID == nodeID && pc.typeURL == typeIndex && pc.generation <= responseGeneration && pc.scope.intersects(coverage, responseGeneration) {
			pc.responseGeneration = responseGeneration
		}
	}
	for pending, generation := range typeState.pendingGenerations {
		if generation <= responseGeneration && pending.scope.intersects(coverage, responseGeneration) {
			pending.responseGeneration = responseGeneration
		}
	}

	state := &typeState.response
	if state.pendingVersion == "" && state.acceptedVersion == version && coverage.complete() {
		state.rejectedVersion = ""
		state.rejectedErr = nil

		for c, pc := range cb.pendingWaits {
			if responseGeneration != 0 && pc.typeURL == typeIndex && pc.nodeID == nodeID &&
				pc.responseGeneration == responseGeneration {
				completed = append(completed, c)
				delete(cb.pendingWaits, c)
			}
		}
		for pending := range typeState.pendingGenerations {
			if responseGeneration != 0 && pending.responseGeneration == responseGeneration {
				finalizers = append(finalizers, pending.rollback)
				delete(typeState.pendingGenerations, pending)
			}
		}
		typeState.removeEmptyPendingGenerationSet()
		cb.mutex.Unlock()

		for _, rollback := range finalizers {
			rollback.Finalize()
		}
		for _, c := range completed {
			c.Complete(nil)
		}
		return
	}

	// A delayed response on another stream must not replace the newer response
	// or accepted version used by no-op completion registration. Its exact
	// identity remains available in the stream-local slot above.
	if responseGeneration >= state.pendingGeneration && responseGeneration >= state.acceptedGeneration {
		state.pendingVersion = version
		state.pendingGeneration = responseGeneration
		state.pendingNonce = response.pendingNonce
		state.coverage = coverage
		state.pendingStreamKey = key
		if state.rejectedVersion == version {
			state.rejectedVersion = ""
			state.rejectedErr = nil
		}
	}
	cb.mutex.Unlock()
}

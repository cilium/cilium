// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission

package policymap

import (
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/policy/trafficdirection"
	policyTypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/u8proto"
)

// ErrSharedPolicyMapFull is returned when an endpoint's policy does not fit in the shared
// policy map.
var ErrSharedPolicyMapFull = errors.New("shared policy map is full")

// ErrEndpointOverlaySuperseded is returned by SyncEndpointOverlays for an endpoint policy
// that a later sync, lockdown or removal of the endpoint superseded since it was prepared.
var ErrEndpointOverlaySuperseded = errors.New("superseded by a later update of the endpoint")

// EndpointOverlay is an endpoint's policy prepared to be synced to the shared policy map, see
// PrepareEndpointOverlay.
type EndpointOverlay struct {
	epID uint16
	// gen orders the syncs of the endpoint, see RuleSetAllocator.epGen.
	gen   uint64
	rules []ruleWithEntry
	hash  ruleSetKey
}

func (f *factory) SharedPolicyEnabled() bool {
	return f != nil && f.allocator != nil
}

// SyncEndpointOverlay syncs the policy rules for the given endpoint into the shared LPM trie
// and updates the overlay map. On failure, e.g. when the shared policy map is full, the
// endpoint keeps its current rule set.
func (f *factory) SyncEndpointOverlay(epID uint16, entries iter.Seq2[policyTypes.Key, policyTypes.MapStateEntry]) error {
	if f.allocator == nil {
		return nil
	}
	if entries == nil {
		return f.removeEndpointOverlay(epID)
	}
	return f.SyncEndpointOverlays([]*EndpointOverlay{f.PrepareEndpointOverlay(epID, entries)})[0]
}

// SnapshotEndpointOverlay returns the restored entries from the allocator for endpoints
// that have yet to realize a policy since agent startup.
func (f *factory) SnapshotEndpointOverlay(epID uint16) policyTypes.MapStateMap {
	a := f.allocator
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	entry := a.byID[a.epToRuleSetID[epID]]
	if entry == nil {
		return nil
	}
	entries := make(policyTypes.MapStateMap, len(entry.rules))
	for _, rule := range entry.rules {
		key := policyTypes.KeyForDirection(trafficdirection.TrafficDirection(rule.Key.TrafficDirection)).
			WithIdentity(identity.NumericIdentity(rule.Key.Identity)).
			WithPortProtoPrefix(u8proto.U8proto(rule.Key.Nexthdr), rule.Key.GetDestPort(), rule.Key.GetPortPrefixLen())
		entries[key] = (policyTypes.MapStateEntry{
			Precedence: rule.Entry.Precedence,
			ProxyPort:  rule.Entry.GetProxyPort(),
			Cookie:     rule.Entry.Cookie,
		}).WithDeny(rule.Entry.IsDeny())
	}
	return entries
}

// PrepareEndpointOverlay copies the endpoint's policy entries and computes their hash, so
// that SyncEndpointOverlays can sync them later. Each sync of an endpoint supersedes the
// ones prepared before it, so this must be called with the endpoint locked.
func (f *factory) PrepareEndpointOverlay(epID uint16, entries iter.Seq2[policyTypes.Key, policyTypes.MapStateEntry]) *EndpointOverlay {
	var rules []ruleWithEntry
	for key, entry := range entries {
		rules = append(rules, ruleWithEntry{Key: key, Entry: entry})
	}
	return &EndpointOverlay{
		epID:  epID,
		gen:   f.overlayGen.Add(1),
		rules: rules,
		hash:  computeRuleSetHashFromEntries(rules),
	}
}

// SyncEndpointOverlays syncs prepared endpoint policies to the shared policy map, and returns
// an error for each of them. If all endpoints that use a rule set get the same new rules, the
// rule set is updated in place, so that only the changed entries are written and the
// endpoints keep using it, instead of each endpoint switching to a copy of it. Endpoint
// policies superseded since they were prepared are skipped with ErrEndpointOverlaySuperseded.
// On failure, e.g. when the shared policy map is full, an endpoint keeps its current rule set.
func (f *factory) SyncEndpointOverlays(overlays []*EndpointOverlay) []error {
	errs := make([]error, len(overlays))
	if f.allocator == nil {
		return errs
	}

	a := f.allocator
	a.mu.Lock()
	defer a.mu.Unlock()

	f.deletePendingRuleSetsLocked()

	// Only the latest sync of each endpoint is applied. Callers pass each endpoint once, but
	// updateRuleSetsInPlaceLocked compares the number of syncs for a rule set with the number
	// of endpoints using it, so an endpoint passed twice must not count twice.
	latest := make(map[uint16]int, len(overlays))
	for i, o := range overlays {
		if o.gen <= a.epGen[o.epID] {
			errs[i] = ErrEndpointOverlaySuperseded
			continue
		}
		if j, ok := latest[o.epID]; ok {
			if overlays[j].gen > o.gen {
				errs[i] = ErrEndpointOverlaySuperseded
				continue
			}
			errs[j] = ErrEndpointOverlaySuperseded
		}
		latest[o.epID] = i
	}
	pending := slices.Sorted(maps.Values(latest))
	for _, i := range pending {
		a.epGen[overlays[i].epID] = overlays[i].gen
	}

	synced := f.updateRuleSetsInPlaceLocked(overlays, pending)
	for _, i := range pending {
		if synced[i] {
			continue
		}
		o := overlays[i]
		_, _, err := f.updateEndpointRulesLocked(o.epID, o.rules, o.hash)
		errs[i] = ruleSetError(err)
	}
	return errs
}

// ruleSetError adds context to an error from updating an endpoint's rule set.
func ruleSetError(err error) error {
	if errors.Is(err, unix.ENOSPC) {
		return fmt.Errorf("failed to update rule set: %w (see --%s): %w", ErrSharedPolicyMapFull, PolicySharedMapMaxName, err)
	}
	if err != nil {
		return fmt.Errorf("failed to update rule set: %w", err)
	}
	return nil
}

// LockdownEndpoint makes the datapath deny all traffic of the endpoint, by pointing its
// overlay entry to lockdownRuleSetID, and releases its rule set. The endpoint gets a rule set
// again on its next successful SyncEndpointOverlay.
func (f *factory) LockdownEndpoint(epID uint16) error {
	if f.allocator == nil {
		return nil
	}

	a := f.allocator
	a.mu.Lock()
	defer a.mu.Unlock()

	// Syncs prepared before the lockdown must not end it.
	a.epGen[epID] = f.overlayGen.Add(1)

	// Update the overlay entry first, so that the datapath never uses a rule set that is
	// being deleted.
	if err := f.updateOverlayPolicyEntryLocked(epID, lockdownRuleSetID); err != nil {
		return fmt.Errorf("failed to update policy overlay entry: %w", err)
	}
	if ruleSetID, ok := a.epToRuleSetID[epID]; ok {
		delete(a.epToRuleSetID, epID)
		f.releaseRuleSetLocked(ruleSetID)
	}
	return nil
}

// removeEndpointOverlay removes the endpoint's overlay entry and its reference to its rule
// set. The overlay entry is deleted first, so that the datapath never uses a rule set that is
// being deleted, and an agent restart in between only leaves behind an unused rule set, which
// is deleted on restore.
func (f *factory) removeEndpointOverlay(epID uint16) error {
	if f.allocator == nil {
		return nil
	}

	a := f.allocator
	a.mu.Lock()
	defer a.mu.Unlock()

	// Syncs prepared before the removal must not add the endpoint back.
	a.epGen[epID] = f.overlayGen.Add(1)

	f.deletePendingRuleSetsLocked()

	err := f.overlayMap.Delete(&OverlayKey{EndpointID: uint32(epID)})
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("failed to delete policy overlay entry: %w", err)
	}
	if ruleSetID, ok := a.epToRuleSetID[epID]; ok {
		delete(a.epToRuleSetID, epID)
		f.releaseRuleSetLocked(ruleSetID)
	}
	return nil
}

// restoreSharedPolicyState restores the shared policy state from the pinned maps on agent
// start, so that the datapath keeps enforcing each endpoint's policy until the endpoint is
// regenerated. Its current policy is then synced against the restored entries of its rule set
// (see SyncEndpointOverlay). Rule sets that no endpoint uses are left over from an agent
// restart while switching an endpoint to another rule set, and are deleted. This includes
// any entries of lockdownRuleSetID, which must have none, as they would apply to the
// endpoints in lockdown. Overlay entries of endpoints that no longer exist are removed once
// the endpoints have been restored (see RemoveStaleEndpointOverlays).
func (f *factory) restoreSharedPolicyState() error {
	if f.allocator == nil {
		return nil
	}

	var errs error

	// The rule set of each endpoint.
	endpoints := make(map[uint16]uint32)
	err := f.overlayMap.DumpWithCallback(func(k bpf.MapKey, v bpf.MapValue) {
		key, okK := k.(*OverlayKey)
		val, okV := v.(*OverlayValue)
		if !okK || !okV {
			errs = errors.Join(errs, fmt.Errorf("unexpected policy overlay map entry %T: %T", k, v))
			return
		}
		// Endpoints in lockdown point to lockdownRuleSetID, which has no rule set.
		if val.RuleSetID != lockdownRuleSetID {
			endpoints[uint16(key.EndpointID)] = val.RuleSetID
		}
	})
	if err != nil {
		return fmt.Errorf("failed to dump policy overlay map during recovery: %w", err)
	}
	if errs != nil {
		return errs
	}

	// The entries of each rule set. Endpoints in lockdown don't count as using
	// lockdownRuleSetID, so its entries are deleted below with the other unused rule sets.
	ruleSets := make(map[uint32][]sharedRule)
	err = f.sharedMap.DumpWithCallback(func(k bpf.MapKey, v bpf.MapValue) {
		key, okK := k.(*SharedPolicyKey)
		val, okV := v.(*PolicyEntry)
		if !okK || !okV {
			errs = errors.Join(errs, fmt.Errorf("unexpected shared policy map entry %T: %T", k, v))
			return
		}
		ruleSets[key.RuleSetID] = append(ruleSets[key.RuleSetID], sharedRule{Key: *key, Entry: *val})
	})
	if err != nil {
		return fmt.Errorf("failed to dump shared policy map during recovery: %w", err)
	}
	if errs != nil {
		return errs
	}
	if n := len(ruleSets[lockdownRuleSetID]); n > 0 {
		f.logger.Warn("Deleting shared policy map entries of the lockdown rule set, which must have none",
			logfields.Count, n,
		)
	}

	a := f.allocator
	a.mu.Lock()
	defer a.mu.Unlock()

	// The allocator is new, so its rule sets and endpoints are only the restored ones.
	a.byID = make(map[uint32]*ruleSetEntry, len(ruleSets))
	a.epToRuleSetID = make(map[uint16]uint32, len(endpoints))
	for id, rules := range ruleSets {
		a.byID[id] = &ruleSetEntry{rules: rules}
	}
	for epID, id := range endpoints {
		entry := a.byID[id]
		if entry == nil {
			// A rule set without entries, i.e. an empty policy.
			entry = &ruleSetEntry{}
			a.byID[id] = entry
		}
		entry.refcount++
		a.epToRuleSetID[epID] = id
	}
	for id, entry := range a.byID {
		if entry.refcount == 0 {
			f.deleteRuleSetLocked(id, entry)
			continue
		}
		a.setRulesLocked(id, entry, entry.rules, computeRuleSetHashFromSharedRules(entry.rules))
	}

	// New IDs follow the highest ID in use, and the lower IDs that are not in use are free,
	// so that a high ID, e.g. from a corrupted map, does not use up the IDs below it. IDs out
	// of range are not counted.
	a.nextRuleSetID = lockdownRuleSetID + 1
	for id := range a.byID {
		if id < a.maxRuleSets {
			a.nextRuleSetID = max(a.nextRuleSetID, id+1)
		}
	}
	// Free IDs are reused from the end, so the lowest first.
	a.freeIDs = nil
	for id := a.nextRuleSetID - 1; id > lockdownRuleSetID; id-- {
		if _, ok := a.byID[id]; !ok {
			a.freeIDs = append(a.freeIDs, id)
		}
	}

	return nil
}

// DumpEndpointSharedEntries returns the realized shared policy map entries of the rule set
// currently assigned to the given endpoint in the overlay map, converted to the per-endpoint
// PolicyEntriesDump format. Returns nil if the endpoint has no overlay entry.
func (f *factory) DumpEndpointSharedEntries(epID uint16) (PolicyEntriesDump, error) {
	if f.allocator == nil {
		return nil, nil
	}

	v, err := f.overlayMap.Lookup(&OverlayKey{EndpointID: uint32(epID)})
	if err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to look up overlay entry for endpoint %d: %w", epID, err)
	}
	overlay, ok := v.(*OverlayValue)
	if !ok {
		return nil, fmt.Errorf("unexpected overlay value type %T", v)
	}

	return dumpSharedRuleSetEntries(f.sharedMap, overlay.RuleSetID)
}

// HasEndpointOverlay reports whether the endpoint has an overlay entry, i.e. whether the
// datapath enforces the endpoint's policy from the shared policy map. Without an overlay
// entry the datapath drops the endpoint's traffic. If the lookup fails for another reason
// than a missing entry, the error is logged and the endpoint is reported to have no overlay
// entry, so that its policy is synced and the entry written again.
func (f *factory) HasEndpointOverlay(epID uint16) bool {
	if f.allocator == nil {
		return false
	}
	_, err := f.overlayMap.Lookup(&OverlayKey{EndpointID: uint32(epID)})
	if err == nil {
		return true
	}
	if !errors.Is(err, ebpf.ErrKeyNotExist) {
		f.logger.Warn("Failed to look up the policy overlay entry of the endpoint",
			logfields.EndpointID, epID,
			logfields.Error, err,
		)
	}
	return false
}

// RemoveStaleEndpointOverlays removes the overlay entries and rule set references of
// endpoints for which 'exists' returns false, e.g. endpoints that were deleted while the
// agent was down. This is the shared policy map equivalent of removing the per-endpoint
// policy maps of such endpoints, so that an endpoint reusing the ID never sees the policy
// of the old endpoint.
func (f *factory) RemoveStaleEndpointOverlays(exists func(epID uint16) bool) error {
	if f.allocator == nil {
		return nil
	}

	var stale []uint16
	err := f.overlayMap.DumpWithCallback(func(k bpf.MapKey, _ bpf.MapValue) {
		if key, ok := k.(*OverlayKey); ok && !exists(uint16(key.EndpointID)) {
			stale = append(stale, uint16(key.EndpointID))
		}
	})
	if err != nil {
		return fmt.Errorf("failed to dump policy overlay map: %w", err)
	}
	var errs error
	for _, epID := range stale {
		errs = errors.Join(errs, f.removeEndpointOverlay(epID))
	}
	return errs
}

// registerSharedPolicy opens the shared policy maps and restores their state on start. If jobs
// is set and interval is positive, it also reconciles the maps with the recorded state at
// that interval, see reconcileSharedPolicy. The job is added after the start hook, so that
// it starts after the maps are restored and stops before they are closed.
func (f *factory) registerSharedPolicy(lifecycle cell.Lifecycle, reg *registry.MapRegistry, jobs job.Group, interval time.Duration, metricsRegistry *metrics.Registry) {
	f.allocator = NewRuleSetAllocator()
	if metricsRegistry != nil && metrics.BPFMapPressure {
		f.sharedMapPressure = metricsRegistry.NewBPFMapPressureGauge(SharedPolicyMapName, 0)
	}
	var shared, overlay *bpf.Map
	lifecycle.Append(cell.Hook{
		OnStart: func(cell.HookContext) error {
			var err error
			shared, err = bpf.NewMapFromRegistry(reg, SharedPolicyMapName, &SharedPolicyKey{}, &PolicyEntry{})
			if err != nil {
				return fmt.Errorf("create shared policy map: %w", err)
			}
			overlay, err = bpf.NewMapFromRegistry(reg, PolicyOverlayMapName, &OverlayKey{}, &OverlayValue{})
			if err != nil {
				return fmt.Errorf("create policy overlay map: %w", err)
			}
			if err := shared.OpenOrCreate(); err != nil {
				return fmt.Errorf("open shared policy map: %w", err)
			}
			if err := overlay.OpenOrCreate(); err != nil {
				return errors.Join(fmt.Errorf("open policy overlay map: %w", err), shared.Close())
			}
			f.sharedMap, f.overlayMap = shared, overlay
			f.sharedMapMaxEntries = shared.MaxEntries()
			f.allocator = NewRuleSetAllocator()

			f.logger.Info("Recovering shared policy state")
			if err := f.restoreSharedPolicyState(); err != nil {
				return errors.Join(err, overlay.Close(), shared.Close())
			}
			return nil
		},
		OnStop: func(cell.HookContext) error {
			return errors.Join(overlay.Close(), shared.Close())
		},
	})
	if jobs != nil && interval > 0 {
		jobs.Add(job.Timer("shared-policy-map-reconciliation", f.reconcileSharedPolicyJob, interval))
	}
	if jobs != nil && f.sharedMapPressure != nil {
		jobs.Add(job.Timer("shared-policy-map-pressure", f.updateSharedPolicyMapPressure, sharedPolicyMapPressureInterval))
	}
}

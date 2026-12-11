// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission

package endpoint

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/google/renameio/v2"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/common"
	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/controller"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	endpointtypes "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/loadinfo"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/maps/policymap"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	policyapi "github.com/cilium/cilium/pkg/policy/api"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/revert"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/u8proto"
)

const (
	// EndpointGenerationTimeout specifies timeout for proxy completion context
	EndpointGenerationTimeout = 330 * time.Second
)

var (
	// ErrPolicyEntryMaxExceeded indicates that the BPF map backing the
	// endpoint policy is too full to accommodate a given set of changes.
	ErrPolicyEntryMaxExceeded = errors.New("policy map max entries limit exceeded")

	// ErrComingOutOfLockdown indicates that the BPF map backing the
	// endpoint policy is too full to accommodate a given set of changes.
	ErrComingOutOfLockdown = errors.New("lockdown is no longer needed, but a full policy recomputation is needed")

	handleNoHostInterfaceOnce sync.Once

	syncPolicymapControllerGroup = controller.NewGroup("sync-policymap")

	// allTrafficKeys specifies all of the policy Keys necessary to cover
	// all (ingress and egress) network traffic.
	allTrafficKeys []policy.Key
)

func init() {
	for _, proto := range policyapi.SupportedProtocols() {
		p := u8proto.ProtoIDs[strings.ToLower(string(proto))]
		allTrafficKeys = append(allTrafficKeys,
			policy.IngressKey().WithPortProtoPrefix(p, 0, 0),
			policy.EgressKey().WithPortProtoPrefix(p, 0, 0),
		)
	}
}

// callsMapPath returns the path to cilium tail calls map of an endpoint.
func (e *Endpoint) callsMapPath() string {
	return e.loader.CallsMapPath(e.ID)
}

// writeInformationalComments writes annotations to the specified writer,
// including information about the endpoint, and human-readable
// strings describing the configuration of the datapath.
//
// For configuration of actual datapath behavior, see WriteEndpointConfig().
//
// e.mutex must be RLock()ed
func (e *Endpoint) writeInformationalComments(w io.Writer) error {
	fw := bufio.NewWriter(w)

	fmt.Fprint(fw, "/*\n")
	fmt.Fprintln(fw, " * This file is not using during compilation of endpoint programs.")

	if cid := e.GetContainerID(); cid != "" {
		fmt.Fprintf(fw, " * Container ID: %s\n", cid)
		fmt.Fprintf(fw, " * Container Interface: %s\n", e.containerIfName)
	}

	if e.parentIfIndex != 0 {
		fmt.Fprintf(fw, " * Parent Interface IfIndex: %d\n", e.parentIfIndex)
	}

	if option.Config.EnableIPv6 {
		fmt.Fprintf(fw, " * IPv6 address: %s\n", e.IPv6.String())
	}
	fmt.Fprintf(fw, ""+
		" * IPv4 address: %s\n"+
		" * Identity: %d\n"+
		" * PolicyMap: %s\n"+
		" * NodeMAC: %s\n"+
		" */\n\n",
		e.IPv4.String(),
		e.getIdentity(), bpf.LocalMapName(policymap.MapName, e.ID),
		e.nodeMAC)

	fw.WriteString("/*\n")
	fw.WriteString(" * Labels:\n")
	if e.SecurityIdentity != nil {
		if len(e.SecurityIdentity.Labels) == 0 {
			fmt.Fprintf(fw, " * - %s\n", "(no labels)")
		} else {
			for _, v := range e.SecurityIdentity.Labels {
				fmt.Fprintf(fw, " * - %s\n", v.String())
			}
		}
	}
	fw.WriteString(" */\n\n")

	return fw.Flush()
}

// writeHeaderfile writes the lxc_config.h header file of an endpoint.
//
// e.mutex must be write-locked.
func (e *Endpoint) writeHeaderfile(prefix string) error {
	headerPath := filepath.Join(prefix, common.CHeaderFileName)
	e.getLogger().Debug(
		"writing header file",
		logfields.Path, headerPath,
	)

	// Write state as a plain JSON.
	jsonState, err := e.MarshalJSON()
	if err != nil {
		return fmt.Errorf("failed to serialize state: %w", err)
	}

	state, err := renameio.TempFile(prefix, filepath.Join(prefix, common.EndpointStateFileName))
	if err != nil {
		return fmt.Errorf("failed to open temporary file: %w", err)
	}
	defer state.Cleanup()

	if _, err := state.Write(jsonState); err != nil {
		return err
	}

	if err := state.CloseAtomicallyReplace(); err != nil {
		return err
	}

	f, err := renameio.TempFile(prefix, headerPath)
	if err != nil {
		return fmt.Errorf("failed to open temporary file: %w", err)
	}
	defer f.Cleanup()

	if e.DNSRules != nil {
		// Note: e.DNSRules is updated by syncEndpointHeaderFile and regenerateBPF
		// before they call into writeHeaderfile, because GetDNSRules must not be
		// called with endpoint.mutex held.
		e.getLogger().Debug(
			"writing header file with DNSRules",
			logfields.Path, headerPath,
			logfields.DNSRules, e.DNSRules,
		)
	}

	if err = e.writeInformationalComments(f); err != nil {
		return err
	}

	if err = e.orchestrator.WriteEndpointConfig(f, e); err != nil {
		return err
	}

	return f.CloseAtomicallyReplace()
}

// proxyPolicy implements policy.ProxyPolicy interface, and passes most of the calls
// to policy.L4Filter, but re-implements GetPort() to return the resolved named port,
// instead of returning a 0 port number.
type proxyPolicy struct {
	*policy.L4Filter
	l7Parser policy.L7ParserType
	listener string
	port     uint16
	protocol u8proto.U8proto
}

// newProxyPolicy returns a new instance of proxyPolicy by value
func newProxyPolicy(l4 *policy.L4Filter, l7Parser policy.L7ParserType, listener string, port uint16, proto u8proto.U8proto) proxyPolicy {
	return proxyPolicy{L4Filter: l4, l7Parser: l7Parser, listener: listener, port: port, protocol: proto}
}

func (p *proxyPolicy) GetL7Parser() policy.L7ParserType {
	return p.l7Parser
}

// GetPort returns the destination port number on which the proxy policy applies
// This version properly returns the port resolved from a named port, if any.
func (p *proxyPolicy) GetPort() uint16 {
	return p.port
}

// GetProtocol returns the destination protocol number on which the proxy policy applies
func (p *proxyPolicy) GetProtocol() u8proto.U8proto {
	return p.protocol
}

// GetListener returns the listener name referenced by the policy, if any
func (p *proxyPolicy) GetListener() string {
	return p.listener
}

// addNewRedirects must be called while holding the endpoint lock for reading.
// The returned map contains the exact set of IDs of proxy redirects that is
// required to implement the given L4 policy.
// Only called after a new selector policy has been computed.
func (e *Endpoint) addNewRedirects(selectorPolicy policy.SelectorPolicy, proxyWaitGroup *completion.WaitGroup) (desiredRedirects map[string]uint16, skipped uint, rf revert.RevertFunc) {
	if e.isPropertyLocked(endpointtypes.PropertyFakeEndpoint) || e.IsProxyDisabled() {
		return nil, 0, nil
	}

	selectors := selectorPolicy.GetSelectorSnapshot()
	desiredRedirects = make(map[string]uint16)

	var (
		revertStack  revert.RevertStack
		updatedStats []*models.ProxyStatistics
	)

	// create or update proxy redirects
	for l4, policySelectorTuple := range selectorPolicy.RedirectFilters() {
		// Possible listener name for both the proxy ID and the proxyPolicy below.
		listener := policySelectorTuple.Policy.GetListener()
		parser := policySelectorTuple.Policy.GetL7Parser()

		n := 0
		for proxyID, dstPort := range e.proxyIDs(selectorPolicy, l4, parser, listener, selectors) {
			n++
			// desiredRedirects starts out empty, so we can use it to check if this
			// redirect has already been updated on this round.
			if desiredRedirects[proxyID] != 0 {
				continue
			}
			pp := newProxyPolicy(l4, parser, listener, dstPort, l4.U8Proto)
			proxyPort, err, revertFunc := e.proxy.CreateOrUpdateRedirect(&pp, proxyID, e.ID, proxyWaitGroup)
			if err != nil {
				// Skip redirects that can not be created or updated.  This
				// can happen when a listener is missing, for example when
				// restarting and k8s delivers the CNP before the related
				// CEC.
				// Policy is regenerated when listeners are added or removed
				// to fix this condition when the listener is available.
				if listener != "" {
					e.getLogger().Debug(
						"Redirect rule with missing listener skipped, will be applied once the listener is available",
						logfields.Error, err,
						logfields.Listener, listener,
					)
				} else {
					e.getLogger().Error(
						"Redirect rule with missing listener skipped, policy will drop",
						logfields.Error, err,
					)

				}
				skipped++
				continue
			}
			revertStack.Push(revertFunc)
			desiredRedirects[proxyID] = proxyPort

			// Update the endpoint API model to report that Cilium manages a
			// redirect for that port.
			statsKey := policy.ProxyStatsKey(l4.Ingress, string(l4.Protocol), dstPort, proxyPort)
			proxyStats := e.getProxyStatistics(statsKey, string(parser), dstPort, l4.Ingress, proxyPort)
			updatedStats = append(updatedStats, proxyStats)
		}
		// count missing proxy port mapping as skipped
		if n == 0 {
			skipped++
		}
	}

	// revert function is called with endpoint mutex held
	revertStack.Push(func() error {
		// Restore the proxy stats.
		e.proxyStatisticsMutex.Lock()
		for _, stats := range updatedStats {
			stats.AllocatedProxyPort = 0
		}
		e.proxyStatisticsMutex.Unlock()

		return nil
	})

	return desiredRedirects, skipped, revertStack.Revert
}

// applyDNSRedirectUpdatesLocked refreshes DNS proxy rules for the endpoint after an incremental
// identity update. The DNS proxy rules include the identities selected by each policy selector, so
// they must be refreshed alongside the policy map when those selections change.
//
// Must be called with the endpoint lock held.
func (e *Endpoint) applyDNSRedirectUpdatesLocked() {
	if e.isPropertyLocked(endpointtypes.PropertyFakeEndpoint) || e.IsProxyDisabled() {
		return
	}

	selectorPolicy := e.desiredPolicy.SelectorPolicy
	selectors := selectorPolicy.GetSelectorSnapshot()
	updated := make(map[string]struct{})
	for l4, policySelectorTuple := range selectorPolicy.RedirectFilters() {
		parser := policySelectorTuple.Policy.GetL7Parser()
		if parser != policy.ParserTypeDNS {
			continue
		}

		listener := policySelectorTuple.Policy.GetListener()
		for proxyID, dstPort := range e.proxyIDs(selectorPolicy, l4, parser, listener, selectors) {
			if e.desiredPolicy.Redirects[proxyID] == 0 {
				continue
			}
			if _, ok := updated[proxyID]; ok {
				continue
			}
			updated[proxyID] = struct{}{}

			pp := newProxyPolicy(l4, parser, listener, dstPort, l4.U8Proto)
			if _, err, _ := e.proxy.CreateOrUpdateRedirect(&pp, proxyID, e.ID, nil); err != nil {
				e.getLogger().Warn("Failed to refresh DNS proxy rules after identity change",
					logfields.Error, err,
					logfields.Listener, listener,
				)
			}
		}
	}
}

// Must be called with endpoint.mutex locked for writing, as this calls back to
// 'e.OnDNSPolicyUpdateLocked()'.
func (e *Endpoint) removeOldRedirects(desiredRedirects, realizedRedirects map[string]uint16) {
	if e.isPropertyLocked(endpointtypes.PropertyFakeEndpoint) || e.IsProxyDisabled() {
		return
	}

	for id, redirectPort := range realizedRedirects {
		// Remove only the redirects that are not required.
		if desiredRedirects[id] != 0 {
			continue
		}

		if redirectPort != 0 {
			e.proxy.RemoveRedirect(id)
		}

		// Update the endpoint API model to report that no redirect is
		// active or known for that port anymore. We never delete stats
		// until an endpoint is deleted, so we only set the redirect port
		// to 0.
		_, ingress, protocol, port, _, _, _ := policy.ParseProxyID(id)
		key := policy.ProxyStatsKey(ingress, protocol, port, redirectPort)
		e.proxyStatisticsMutex.Lock()
		if proxyStats, ok := e.proxyStatistics[key]; ok {
			proxyStats.AllocatedProxyPort = 0
		} else {
			e.getLogger().Warn(
				"Proxy stats not found",
				logfields.L4PolicyID, id,
			)
		}
		e.proxyStatisticsMutex.Unlock()
	}
}

// regenerateBPF rewrites all headers and updates all BPF maps to reflect the
// specified endpoint.
// ReloadDatapath forces the datapath programs to be reloaded. It does
// not guarantee recompilation of the programs.
// Must be called with endpoint.mutex not held and endpoint.buildMutex held.
//
// Returns the policy revision number when the regeneration has called,
// Whether the new state dir is populated with all new BPF state files,
// and an error if something failed.
func (e *Endpoint) regenerateBPF(regenContext *regenerationContext) (revnum uint64, reterr error) {
	var err error

	stats := &regenContext.Stats
	stats.waitingForLock.Start()

	datapathRegenCtxt := regenContext.datapathRegenerationContext
	var fullPolicySynced bool
	defer func() { e.applyDeferredPolicyMapChanges(regenContext, fullPolicySynced) }()

	// Wait for the datapath to be initialized before we take the compilation read lock.
	// If we take the read lock before the datapath is initialized, we end up blocking
	// the datapath initialization which needs the write lock on `e.compilationLock`.
	// Yet, we will be blocked while waiting for the initialization to finish, thus causing
	// a deadlock.
	<-e.orchestrator.DatapathInitialized()

	// Make sure that owner is not compiling base programs while we are
	// regenerating an endpoint.
	e.compilationLock.RLock()
	stats.waitingForLock.End(true)
	defer e.compilationLock.RUnlock()

	if err := e.aliveCtx.Err(); err != nil {
		return 0, fmt.Errorf("endpoint was closed while waiting for datapath lock: %w", err)
	}

	datapathRegenCtxt.prepareForProxyUpdates(regenContext.parentContext)
	defer func() {
		datapathRegenCtxt.completionCancel()
		// Canceling the parent context alone does not finish callbacks or owner
		// cleanup. Cancel the WaitGroup for early error returns and on a fake Endpoints
		// for which we do not Wait.
		datapathRegenCtxt.proxyWaitGroup.Cancel()

		e.finalizeEndpointRegeneration(regenContext, reterr)
	}()

	err = e.runPreCompilationSteps(regenContext)
	if err != nil {
		return 0, err
	}
	policyMapSyncedEarly := datapathRegenCtxt.policyMapSyncAction != policyMapSyncNotStarted

	// Avoid BPF program compilation and installation if the endpoint or node
	// configuration hasn't changed. Hashing the endpoint configuration requires
	// getting the security identity, which takes out a read lock on the Endpoint.
	// Make sure to calculate the endpoint hash outside of a locked context.
	datapathRegenCtxt.bpfHeaderfilesHash, err = e.orchestrator.EndpointHash(e)
	if err != nil {
		return 0, newRegenerationErrorf(regenerationFailureReasonDatapathOrchestrationError, "hash endpoint configuration: %w", err)
	}

	if datapathRegenCtxt.bpfHeaderfilesHash != e.bpfHeaderfileHash {
		e.getLogger().Debug(
			"BPF endpoint configuration hashed",
			logfields.BPFHeaderfileHashOld, e.bpfHeaderfileHash,
			logfields.BPFHeaderfileHash, datapathRegenCtxt.bpfHeaderfilesHash,
		)

		datapathRegenCtxt.regenerationLevel = regeneration.RegenerateWithDatapath
	}

	if err := e.lockAlive(); err != nil {
		return 0, err
	}
	dir := datapathRegenCtxt.currentDir
	if datapathRegenCtxt.regenerationLevel >= regeneration.RegenerateWithDatapath {
		if err := e.writeHeaderfile(datapathRegenCtxt.nextDir); err != nil {
			e.unlock()
			return 0, newRegenerationErrorf(regenerationFailureReasonDatapathOrchestrationError, "write endpoint header file: %w", err)
		}
		dir = datapathRegenCtxt.nextDir
	}
	datapathRegenCtxt.epInfoCache = e.createEpInfoCache(dir)
	// The build mutex preserves these redirects through the post-Wait ACK,
	// including restored redirects when this build did not recompute policy.
	proxyRedirects := e.desiredPolicy.Redirects
	e.unlock()

	// No need to compile BPF in dry mode. Also, in lb-only mode we do not
	// support local Pods on the worker node, hence endpoint BPF regeneration
	// is skipped everywhere.
	if e.IsProperty(endpointtypes.PropertyFakeEndpoint) {
		return e.desiredPolicyRevision, nil
	}

	proxyWait := func() error {
		stats.proxyWaitForAck.Start()
		err := e.waitForProxyCompletions(datapathRegenCtxt.completionCtx, datapathRegenCtxt.proxyWaitGroup, proxyRedirects, datapathRegenCtxt.proxyPolicyRevision)
		stats.proxyWaitForAck.End(err == nil)
		if err != nil {
			return newRegenerationErrorf(regenerationFailureReasonProxyPolicyError, "error waiting for proxy network policy update: %w", err)
		}
		return nil
	}

	// Skip BPF if the endpoint has no policy map
	if e.IsProperty(endpointtypes.PropertySkipBPFPolicy) {
		// Allow another builder to start while we wait for the proxy
		if regenContext.DoneFunc != nil {
			regenContext.DoneFunc()
		}
		// Wait for proxy ACK before exposing endpoint
		if err := proxyWait(); err != nil {
			return 0, err
		}
		// Ingress endpoint needs entries in the endpoints map so that the return traffic,
		// ARP, and IPv6 ND are delivered to the host stack in all datapath configurations.
		if e.IsProperty(endpointtypes.PropertyAtHostNS) {
			stats.mapSync.Start()
			err = e.lxcMap.WriteEndpoint(datapathRegenCtxt.epInfoCache)
			stats.mapSync.End(err == nil)
			if err != nil {
				return 0, newRegenerationErrorf(regenerationFailureReasonBPFError, "exposing endpoint in endpoints BPF map failed: %w", err)
			}
		}
		return e.desiredPolicyRevision, nil
	}

	// Wait for connection tracking cleaning to complete
	stats.waitingForCTClean.Start()
	<-datapathRegenCtxt.ctCleaned
	stats.waitingForCTClean.End(true)

	proxyWaitDone := false
	if datapathRegenCtxt.regenerationLevel >= regeneration.RegenerateWithDatapath {
		// Must wait for proxy updates before exposing new bpf programs if
		// the policy map has already been synced.
		// We still hold the build mutex for the possible recompile below.
		// An early no-op sync still checks for cancellation before BPF reload.
		if policyMapSyncedEarly {
			if err := proxyWait(); err != nil {
				return 0, err
			}
			proxyWaitDone = true
		}
		err = e.realizeBPFState(regenContext)
		if err != nil {
			return datapathRegenCtxt.epInfoCache.revision, newRegenerationError(regenerationFailureReasonDatapathOrchestrationError, err)
		}
	} else {
		e.getLogger().Debug(
			"Skipping BPF datapath regeneration",
			fieldRegenLevel, datapathRegenCtxt.regenerationLevel,
			logfields.BPFHeaderfileHash, datapathRegenCtxt.bpfHeaderfilesHash,
		)
	}

	if !datapathRegenCtxt.epInfoCache.IsHost() || option.Config.EnableHostFirewall {
		// Hook the endpoint into the endpoint and endpoint to policy tables then expose it
		stats.mapSync.Start()
		err = e.lxcMap.WriteEndpoint(datapathRegenCtxt.epInfoCache)
		stats.mapSync.End(err == nil)
		if err != nil {
			return 0, newRegenerationErrorf(regenerationFailureReasonBPFError, "exposing endpoint in endpoints BPF map failed: %w", err)
		}
	}

	// Allow another builder to start while we wait for the proxy
	if regenContext.DoneFunc != nil {
		regenContext.DoneFunc()
	}

	// Wait for proxy completions before syncing the policymap below
	if !proxyWaitDone {
		if err := proxyWait(); err != nil {
			return 0, err
		}
	}

	stats.waitingForLock.Start()
	err = e.lockAlive()
	stats.waitingForLock.End(err == nil)
	if err != nil {
		return 0, err
	}
	defer e.unlock()

	e.ctCleaned = true

	if !policyMapSyncedEarly {
		err = e.policyMapSync(regenContext, datapathRegenCtxt.policyMapDump)
		if err != nil {
			return 0, newRegenerationErrorf(regenerationFailureReasonPolicyBPFError, "policymap synchronization failed: %w", err)
		}
	}

	// Initialize (if not done yet) the DNS history trigger to allow DNS proxy to trigger
	// updates to endpoint headers. The initialization happens here as at this point
	// datapath is ready to process the trigger.
	e.initDNSHistoryTrigger()

	action := datapathRegenCtxt.policyMapSyncAction
	fullPolicySynced = action == policyMapSyncWrite || action == policyMapSyncCreateOverlay
	return datapathRegenCtxt.epInfoCache.revision, err
}

// Synchronously try to update PolicyMap for this endpoint. If any
// part of updating the PolicyMap fails, bail out.
// Unfortunately, this means that the map will be in an inconsistent
// state with the current program (if it exists) for this endpoint.
// GH-3897 would fix this by creating a new map to do an atomic swap
// with the old one.
//
// This must be done after allocating the new redirects, to update the
// policy map with the new proxy ports.
//
// Sync is done against 'policyMapDump' if non-empty, otherwise it is done against e.realizedPolicy.
// The sync action records a no-op or a write attempt, including a failed attempt.
// The endpoint sync state keeps concurrent identity updates deferred through a failed sync's rollback.
// e.mutex must be held!
func (e *Endpoint) policyMapSync(regenContext *regenerationContext, policyMapDump policy.MapStateMap) (err error) {
	stats := &regenContext.Stats
	datapathRegenCtxt := regenContext.datapathRegenerationContext
	stats.mapSync.Start()
	datapathRegenCtxt.policyMapSyncAction = policyMapSyncUnchanged
	// Nothing to do if the desired policy is already fully realized.
	if e.realizedPolicy != e.desiredPolicy {
		datapathRegenCtxt.policyMapSyncAction = policyMapSyncWrite
		if len(policyMapDump) > 0 {
			_, _, err = e.syncPolicyMapWith(policyMapDump, false)
		} else {
			err = e.syncPolicyMap()
		}
	}
	stats.mapSync.End(err == nil)
	if err != nil {
		e.policyMapSyncState = mapSyncPendingRollback
		return err
	}
	e.policyMapSyncState = mapSyncIdle
	return nil
}

// mapSyncState tracks whether concurrent identity updates must wait for
// regeneration's full map sync or rollback.
type mapSyncState uint8

const (
	mapSyncIdle            mapSyncState = iota // No full sync or rollback is pending.
	mapSyncPending                             // New desired policy not synced yet.
	mapSyncPendingRollback                     // Full sync failed, must roll back.
)

func (e *Endpoint) realizeBPFState(regenContext *regenerationContext) (err error) {
	stats := &regenContext.Stats
	datapathRegenCtxt := regenContext.datapathRegenerationContext

	e.getLogger().Debug(
		"Preparing to compile and reload BPF datapath",
		fieldRegenLevel, datapathRegenCtxt.regenerationLevel,
	)

	if e.Options.IsEnabled(option.Debug) {
		debugFunc := func(format string, args ...any) {
			e.getLogger().Debug(fmt.Sprintf(format, args...))
		}
		ctx, cancel := context.WithCancel(regenContext.parentContext)
		defer cancel()
		loadinfo.LogPeriodicSystemLoad(ctx, debugFunc, time.Second)
	}

	// Compile and install BPF programs for this endpoint
	templateHash, err := e.orchestrator.ReloadDatapath(datapathRegenCtxt.completionCtx, datapathRegenCtxt.epInfoCache, &stats.datapathRealization)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			e.getLogger().Error(
				"Error while reloading endpoint BPF program",
				logfields.Error, err,
			)
		}
		return err
	}

	if err := os.WriteFile(filepath.Join(datapathRegenCtxt.nextDir, defaults.TemplateIDPath), []byte(templateHash+"\n"), 0o644); err != nil {
		return fmt.Errorf("unable to write template id: %w", err)
	}

	e.getLogger().Info("Reloaded endpoint BPF program")
	e.bpfHeaderfileHash = datapathRegenCtxt.bpfHeaderfilesHash

	return nil
}

// runPreCompilationSteps runs all of the regeneration steps that are necessary
// right before compiling the BPF for the given endpoint.
// The endpoint mutex must not be held.
//
// Returns whether the headerfile changed and/or an error.
func (e *Endpoint) runPreCompilationSteps(regenContext *regenerationContext) (preCompilationError error) {
	stats := &regenContext.Stats
	datapathRegenCtxt := regenContext.datapathRegenerationContext

	// Signal computation of the initial Envoy policy even if we fail out so
	// that Envoy xDS server can start serving even if some endpoint
	// computations fail.
	defer func() {
		e.unconditionalLock()
		e.initialPolicyComputedLocked()
		e.unlock()
	}()

	// lock the endpoint, read our values, then unlock
	err := e.lockAlive()
	if err != nil {
		return err
	}
	secID := e.getIdentity()
	identityRevision := e.identityRevision
	reusePolicy := datapathRegenCtxt.isPolicyResultCurrent(secID, identityRevision, datapathRegenCtxt.policyRevision)
	if !reusePolicy {
		e.discardInitialPolicyLocked(datapathRegenCtxt)
	}
	e.unlock()

	// regenerate policy without holding the lock.
	// This is because policy generation needs the ipcache to make progress, and the ipcache
	// needs to call endpoint.ApplyPolicyMapChanges()
	if !reusePolicy {
		stats.policyCalculation.Start()
		err := e.regeneratePolicy(stats, datapathRegenCtxt)
		stats.policyCalculation.End(err == nil)
		if err != nil {
			return newRegenerationError(regenerationFailureReasonPolicyRegenerationError, err)
		}
	}

	// Once the policy has been calculated, we can update the standalone dns proxy as well.
	// We need to send the snapshot of the policyRules to SDP.
	if !e.IsProperty(endpointtypes.PropertyFakeEndpoint) && !e.IsProxyDisabled() && e.proxy.IsSDPEnabled() {
		e.getLogger().Debug("Updating standalone DNS proxy with policy rules")
		policyRules := e.policyFetcher.GetPolicySnapshot()
		e.proxy.UpdateSDP(policyRules)
	}

	// Any possible DNS redirects had their rules updated by 'e.regeneratePolicy' above, so we
	// can get the new DNS rules for restoration now, before we take the endpoint lock below.
	// NOTE: Endpoint lock must not be held during 'GetDNSRules' as it locks IPCache, which
	// leads to a deadlock if endpoint lock is held.
	rules := e.dnsRulesAPI.GetDNSRules(e.ID)

	stats.waitingForLock.Start()
	err = e.lockAlive()
	stats.waitingForLock.End(err == nil)
	if err != nil {
		return err
	}

	defer e.unlock()

	// In the first ever regeneration of the endpoint, the conntrack table
	// is cleaned from the new endpoint IPs as it is guaranteed that any
	// pre-existing connections using that IP are now invalid.
	if !e.ctCleaned {
		go func() {
			e.scrubIPsInConntrackTable()
			close(datapathRegenCtxt.ctCleaned)
		}()
	} else {
		close(datapathRegenCtxt.ctCleaned)
	}

	// Set the computed policy as the "incoming" policy. This can fail if
	// the endpoint's security identity changed during or after policy calculation.
	// Note that the incoming policy can be the same as the previous policy in cases
	// where an unnecessary policy computation was skipped. In that case
	// e.desiredPolicy == e.realizedPolicy also after this call.
	if err := e.setDesiredPolicy(datapathRegenCtxt); err != nil {
		return newRegenerationError(regenerationFailureReasonEndpointPolicyUpdateError, err)
	}
	// Mark the new desired policy as ready when done before the lock is released
	if e.desiredPolicy != e.realizedPolicy {
		defer e.desiredPolicy.Ready()
		if !e.isPropertyLocked(endpointtypes.PropertySkipBPFPolicy) {
			e.policyMapSyncState = mapSyncPending
		}
	}

	// Apply pending policy map changes so that desired map is up-to-date before
	// syncing the maps below.
	if e.SecurityIdentity != nil {
		_ = e.updateAndOverrideEndpointOptions(nil)

		// Apply incremental changes to desiredPolicy and Configure the new network policy
		// with the proxies.
		//
		// If we have a new policy, it is likely that incremental updates were applied to
		// the old policy while we were waiting for the endpoint lock. If we were to sync
		// policy maps without applying incremental updates first we could be flapping
		// network policy backwards just to be updating it again after applying incremental
		// updates later.
		//
		// This must be done after adding new redirects, as waiting for policy update
		// ACKs is disabled when there are no listeners, which is the case before the first
		// redirect is added.
		//
		// Do this before updating the bpf policy maps (later), so that the proxy listeners
		// have a chance to be ready when new traffic is redirected to them.
		err = e.applyPolicyMapChangesLocked(regenContext)
		if err != nil && !errors.Is(err, ErrPolicyEntryMaxExceeded) {
			return newRegenerationError(regenerationFailureReasonPolicyBPFError, err)
		}

		// Signal computation of the initial Envoy policy if not done yet
		e.initialPolicyComputedLocked()
	}

	currentDir := datapathRegenCtxt.currentDir
	nextDir := datapathRegenCtxt.nextDir

	// We cannot obtain the rules while e.mutex is held, because obtaining
	// fresh DNSRules requires the IPCache lock (which must not be taken while
	// holding e.mutex to avoid deadlocks). Therefore, rules are obtained
	// before the call to runPreCompilationSteps.
	e.setDNSRulesLocked(rules)

	// If dry mode is enabled, no further changes to BPF maps are performed
	if e.isPropertyLocked(endpointtypes.PropertySkipBPFPolicy) {
		// Ingress endpoint needs epInfoCache for endpointmap population
		if e.isPropertyLocked(endpointtypes.PropertyAtHostNS) {
			datapathRegenCtxt.epInfoCache = e.createEpInfoCache(currentDir)
		}

		if e.isPropertyLocked(endpointtypes.PropertyFakeEndpoint) {
			if err = e.writeHeaderfile(nextDir); err != nil {
				return newRegenerationErrorf(regenerationFailureReasonDatapathOrchestrationError, "unable to write header file: %w", err)
			}
		}
		return nil
	}

	// Open per-endpoint policy map only when not already open and shared maps are not
	// configured.
	if e.policyMap == nil && !e.sharedPolicyEnabled() {
		if e.policyMapFactory == nil {
			return newRegenerationError(regenerationFailureReasonPolicyBPFError, errors.New("endpoint has nil policyMapFactory"))
		}
		e.policyMap, err = e.policyMapFactory.OpenEndpoint(e.ID)
		if err != nil {
			return newRegenerationErrorf(regenerationFailureReasonPolicyBPFError, "failed to open endpoint BPF policymap: %w", err)
		}
	}

	// Collect a dump of the bpf policymap if needed for the sync.
	if !e.sharedPolicyEnabled() && e.realizedPolicy != e.desiredPolicy && e.realizedPolicy.Empty() {
		datapathRegenCtxt.policyMapDump, err = e.policyMap.DumpToMapStateMap()
		if err != nil {
			return newRegenerationErrorf(regenerationFailureReasonPolicyBPFError, "policymap dump failed: %w", err)
		}

		// Sync policy map before bpf compilation if the bpf policymap is empty.
		// This allows for upgrades and downgrades from versions using a different policy map
		if len(datapathRegenCtxt.policyMapDump) == 0 {
			err = e.policyMapSync(regenContext, nil)
			if err != nil {
				return newRegenerationErrorf(regenerationFailureReasonPolicyBPFError, "policymap synchronization failed: %w", err)
			}
		} else {
			// There is an edge case where on startup, the policy map for an endpoint
			// is not empty (policyMapDump > 0) but no policy has been realized yet (realizedPolicy is empty).
			// Default policy may exist in map to allow all ingress/egress traffic, something like this:
			// --------------------------------------------------------------------------------------------------------------------------
			// POLICY   DIRECTION   LABELS (source:key[=value])   PORT/PROTO   PROXY PORT   AUTH TYPE   BYTES   PACKETS   PREFIX
			// Allow    Ingress     ANY                           ANY          NONE         disabled    2426    29        0
			// Allow    Ingress     reserved:host                 ANY          NONE         disabled    0       0         0
			// Allow    Egress      ANY                           ANY          NONE         disabled    30639   165       0
			// ----------------------------------------------------------------------------------------------------------------------------
			// If the code has reached here, it means:
			// 1. The endpoint has a policy map that is not empty (default policy exists)
			// 2. No policies has been realized (realized policy is empty)
			// 3. New policies need to be applied for this endpoint (hence desiredPolicy != realizedPolicy)
			// GH-37724: https://github.com/cilium/cilium/issues/37724
			e.getLogger().Debug(
				"Deferring sync of restored policy map until proxy wait completes",
			)
			// Ensure that e.realizedPolicy actually represents the
			// current policy map state in case rollback is
			// necessary, so we don't try to "roll back" to an empty
			// map and delete all the entries, even momentarily.
			// This may be the case if the agent just restarted,
			// for example. See GH-38998.
			e.realizedPolicy.CopyMapStateFrom(datapathRegenCtxt.policyMapDump)
		}
	}

	// With the shared policy map enabled, the endpoint's policy is realized in the shared
	// policy map and per-endpoint policy map is not created. As for the per-endpoint map above,
	// sync the policy before bpf compilation if the policy the datapath would use is empty,
	// i.e. the endpoint has no overlay entry.
	if e.sharedPolicyEnabled() {
		if !e.policyMapFactory.HasEndpointOverlay(e.ID) {
			err = e.policyMapSync(regenContext, nil)
			if datapathRegenCtxt.policyMapSyncAction == policyMapSyncWrite {
				datapathRegenCtxt.policyMapSyncAction = policyMapSyncCreateOverlay
			}
			if err != nil {
				return newRegenerationErrorf(regenerationFailureReasonPolicyBPFError, "policymap synchronization failed: %w", err)
			}
		} else if !e.realizedPolicy.IsValid() {
			e.realizedPolicy.CopyMapStateFrom(e.policyMapFactory.SnapshotEndpointOverlay(e.ID))
		}
	}

	// sync policy map for fake endpoints, bpf compilation will be skipped for them.
	if e.isPropertyLocked(endpointtypes.PropertyFakeEndpoint) && datapathRegenCtxt.policyMapSyncAction == policyMapSyncNotStarted {
		err = e.policyMapSync(regenContext, nil)
		if err != nil {
			return newRegenerationErrorf(regenerationFailureReasonPolicyBPFError, "fake ep policymap synchronization failed: %w", err)
		}
	}

	if e.isPropertyLocked(endpointtypes.PropertySkipBPFRegeneration) {
		return nil
	}

	stats.prepareBuild.Start()
	defer func() {
		stats.prepareBuild.End(preCompilationError == nil)
	}()

	return nil
}

func (e *Endpoint) finalizeEndpointRegeneration(regenContext *regenerationContext, err error) {
	datapathRegenCtx := regenContext.datapathRegenerationContext
	if err == nil {
		// Always execute the finalization code, even if the endpoint is
		// terminating, in order to properly release resources.
		e.unconditionalLock()
		defer e.unlock() // In case finalization panics
		e.getLogger().Debug("Finalizing successful endpoint regeneration")
		datapathRegenCtx.revertibles.Finalize()
	} else {
		if err := e.lockAlive(); err != nil {
			e.getLogger().Debug(
				"Skipping unnecessary reverting of endpoint regeneration changes",
				logfields.Error, err,
			)
			return
		}
		defer e.unlock() // In case a revertible panics
		e.policyMapSyncState = mapSyncIdle
		e.getLogger().Debug("Reverting endpoint changes after BPF regeneration failed")
		if err := datapathRegenCtx.revertibles.Revert(); err != nil {
			e.getLogger().Error(
				"Reverting endpoint regeneration changes failed",
				logfields.Error, err,
			)
		}
		datapathRegenCtx.revertibles = revert.Revertibles{}
		e.getLogger().Debug("Finished reverting endpoint changes after BPF regeneration failed")
	}
}

// deleteMaps deletes the endpoint's entry from the global
// cilium_(egress)call_policy maps and removes endpoint-specific cilium_calls_,
// cilium_policy_ and cilium_ct{4,6}_ map pins.
//
// Call this after the endpoint's tc hook has been detached.
func (e *Endpoint) deleteMaps() []error {
	var errors []error

	// Remove the endpoint from cilium_lxc. After this point, ip->epID lookups
	// will fail, causing packets to/from the Pod to be dropped in many cases,
	// stopping packet evaluation.
	if err := e.lxcMap.DeleteElement(e.getLogger(), e); err != nil {
		errors = append(errors, err...)
	}

	// Remove the policy tail call entry for the endpoint. This will disable
	// policy evaluation for the endpoint and will result in missing tail calls if
	// e.g. bpf_host or bpf_overlay call into the endpoint's policy program.
	// This also removes the endpoint's policy map pin, or with the shared policy
	// map, the endpoint's overlay entry and its reference to its rule set.
	if e.policyMapFactory != nil {
		if err := e.policyMapFactory.RemoveEndpoint(e.ID); err != nil {
			errors = append(errors, fmt.Errorf("removing policy maps for endpoint %s: %w", e.StringID(), err))
		}
	}

	// Remove rate limit from bandwidth manager map.
	if e.bps != 0 {
		e.bandwidthManager.DeleteBandwidthLimit(e.ID)
	}
	if e.ingressBps != 0 {
		e.bandwidthManager.DeleteIngressBandwidthLimit(e.ID)
	}

	// Remove program array pins as the last step. This permanently invalidates
	// the endpoint programs' state, because removing a program array map pin
	// removes the map's entries even if the map is still referenced by any live
	// bpf programs, potentially resulting in missed tail calls if any packets are
	// still in flight.
	if err := os.RemoveAll(e.callsMapPath()); err != nil {
		errors = append(errors, fmt.Errorf("removing calls map pin for endpoint %s: %w", e.StringID(), err))
	}

	return errors
}

// scrubIPsInConntrackTableLocked will run the CTMap garbagecollector with the endpoint IPs.
func (e *Endpoint) scrubIPsInConntrackTableLocked() {
	if e.isPropertyLocked(endpointtypes.PropertyFakeEndpoint) {
		return
	}

	e.ctMapGC.Run(ctmap.GCFilter{
		MatchIPs: map[ctmap.NetAddr]struct{}{
			{Addr: e.IPv4}: {},
			{Addr: e.IPv6}: {},
		},
	})
}

func (e *Endpoint) scrubIPsInConntrackTable() {
	e.unconditionalLock()
	e.scrubIPsInConntrackTableLocked()
	e.unlock()
}

// SkipStateClean can be called on a endpoint before its first build to skip
// the cleaning of state such as the conntrack table. This is useful when an
// endpoint is being restored from state and the datapath state should not be
// cleaned.
//
// The endpoint lock must NOT be held.
func (e *Endpoint) SkipStateClean() {
	// Mark conntrack as already cleaned
	e.unconditionalLock()
	e.ctCleaned = true
	e.unlock()
}

// PolicyMapPressureEvent represents an event for a policymap pressure metric
// update that is sent via the policyMapPressureUpdater interface.
type PolicyMapPressureEvent struct {
	Value      float64
	EndpointID uint16
}

type policyMapPressureUpdater interface {
	Update(PolicyMapPressureEvent)
	Remove(uint16)
}

func (e *Endpoint) updatePolicyMapPressureMetric(len int) {
	if e.policyMap == nil {
		return
	}
	value := float64(len) / float64(e.policyMap.MaxEntries())
	e.PolicyMapPressureUpdater.Update(PolicyMapPressureEvent{
		Value:      value,
		EndpointID: e.ID,
	})
}

func (e *Endpoint) deletePolicyKeys(deletes, adds policy.Keys) int {
	var errors int
	for k := range deletes {
		if _, ok := adds[k]; !ok {
			if !e.deletePolicyKey(k) {
				errors++
			}
		}
	}
	return errors
}

func (e *Endpoint) deletePolicyKey(keyToDelete policy.Key) bool {
	policymapKey := policymap.NewKeyFromPolicyKey(keyToDelete)

	// Do not error out if the map entry was already deleted from the bpf map.
	// Incremental updates depend on this being OK in cases where identity change
	// events overlap with full policy computation.
	// In other cases we only delete entries that exist, but even in that case it
	// is better to not error out if somebody else has deleted the map entry in the
	// meanwhile.
	err := e.policyMap.DeleteKey(policymapKey)
	var errno unix.Errno
	errors.As(err, &errno)
	if err != nil && errno != unix.ENOENT {
		e.getLogger().Error(
			"Failed to delete PolicyMap key",
			logfields.Error, err,
			logfields.BPFMapKey, policymapKey,
		)
		return false
	}

	e.PolicyDebug(
		"deletePolicyKey",
		logfields.BPFMapKey, keyToDelete,
	)

	return true
}

func (e *Endpoint) addPolicyKeys(adds policy.Keys) int {
	var errors int
	for keyToAdd := range adds {
		entry, exists := e.desiredPolicy.Get(keyToAdd)
		if !exists {
			e.getLogger().Warn(
				"Tried adding policy map key not in policy",
				logfields.AddedPolicyID, keyToAdd,
			)
			continue
		}

		if !e.addPolicyKey(keyToAdd, entry) {
			errors++
		}

	}
	return errors
}

func (e *Endpoint) addPolicyKey(keyToAdd policy.Key, entry policy.MapStateEntry) bool {
	// Convert from policy.Key to policymap.PolicyKey and Entry, respectively
	policymapKey := policymap.NewKeyFromPolicyKey(keyToAdd)
	policymapEntry := policymap.NewEntryFromPolicyEntry(policymapKey, entry)

	err := e.policyMap.Update(&policymapKey, &policymapEntry)
	if err != nil {
		e.getLogger().Error(
			"Failed to add PolicyMap key",
			logfields.Error, err,
			logfields.BPFMapKey, policymapKey,
			logfields.Port, entry.ProxyPort,
		)
		return false
	}

	e.PolicyDebug(
		"addPolicyKey",
		logfields.BPFMapKey, keyToAdd,
		logfields.BPFMapValue, entry,
	)
	return true
}

// ApplyPolicyMapChanges updates the Endpoint's PolicyMap with the changes
// that have accumulated for the PolicyMap via various outside events (e.g.,
// identities added / deleted).
// Regeneration owns deferred updates and reports their completion to proxyWaitGroup.
// 'proxyWaitGroup' may not be nil. The caller must revert or finalize the returned
// revertible, if non-nil, and notify OnProxyPolicyUpdate with the returned revision
// after a successful wait. Zero means no policy was submitted with a proxy wait.
func (e *Endpoint) ApplyPolicyMapChanges(proxyWaitGroup *completion.WaitGroup) (err error, revertible revert.Revertible, proxyPolicyRevision uint64) {
	return e.applyPolicyMapChanges(proxyWaitGroup, nil)
}

// ApplyPolicyMapChangesBatched is ApplyPolicyMapChanges, except that with the shared policy
// map, the endpoint's policy is only synced to it by batch.Sync, together with the policies
// of the other endpoints in the batch. batch.Sync then reports the result for the endpoint
// instead.
func (e *Endpoint) ApplyPolicyMapChangesBatched(proxyWaitGroup *completion.WaitGroup, batch *SharedPolicyBatch) (err error, revertible revert.Revertible, proxyPolicyRevision uint64) {
	return e.applyPolicyMapChanges(proxyWaitGroup, batch)
}

func (e *Endpoint) applyPolicyMapChanges(proxyWaitGroup *completion.WaitGroup, batch *SharedPolicyBatch) (err error, revertible revert.Revertible, proxyPolicyRevision uint64) {
	if err = e.lockAlive(); err != nil {
		return err, nil, 0
	}
	defer e.unlock()

	// Defer the apply if regeneration is ongoing at the same time.
	// The sync state can go idle before regeneration takes the deferred group,
	// keep new callers in that group until the handoff.
	if e.policyMapSyncState != mapSyncIdle || e.deferredPolicyMapSync != nil {
		if e.deferredPolicyMapSync == nil {
			timeout := EndpointGenerationTimeout
			// Honor endpoint manager's timeout if it has not passed yet.
			if deadline, ok := proxyWaitGroup.Deadline(); ok {
				if remaining := time.Until(deadline); remaining > 0 {
					timeout = remaining
				}
			}
			e.deferredPolicyMapSync = &deferredPolicyMapSync{proxyTimeout: timeout}
		}
		// Register a completion so the manager can enforce its proxy deadline
		// after all endpoint apply calls return.
		// The identity updater waits for selector notifications before requesting an apply.
		e.deferredPolicyMapSync.waiters = append(e.deferredPolicyMapSync.waiters, deferredPolicyMapWaiter{
			selectorRevision: e.desiredPolicy.LastSelectorRevision(),
			completion:       proxyWaitGroup.AddCompletion(nil),
		})
		return nil, nil, 0
	}

	return e.applyIncrementalPolicyMapChangesLocked(proxyWaitGroup, batch)
}

// deferredPolicyMapSync holds the waiters and timeout for deferred application.
// The endpoint policies continue to accumulate changes.
type deferredPolicyMapSync struct {
	proxyTimeout time.Duration
	waiters      []deferredPolicyMapWaiter
}

type deferredPolicyMapWaiter struct {
	selectorRevision policytypes.SelectorRevision
	completion       *completion.Completion
}

// applyDeferredPolicyMapChanges applies the accumulated changes after regeneration's
// full map sync or rollback and proxy finalization. The build mutex is still held.
func (e *Endpoint) applyDeferredPolicyMapChanges(regenContext *regenerationContext, fullPolicySynced bool) {
	e.unconditionalLock()
	deferred := e.deferredPolicyMapSync
	if deferred == nil {
		e.unlock()
		return
	}
	e.deferredPolicyMapSync = nil

	// Complete all waiters on every return path
	var err error
	defer func() {
		for _, waiter := range deferred.waiters {
			waiter.completion.Complete(err)
		}
	}()

	if e.IsDisconnecting() {
		e.unlock()
		return
	}

	// Complete waiters whose selector revision has already been applied
	datapathRegenCtxt := regenContext.datapathRegenerationContext
	if fullPolicySynced && datapathRegenCtxt.proxyPolicyRevision != 0 {
		deferred.waiters = slices.DeleteFunc(deferred.waiters, func(waiter deferredPolicyMapWaiter) bool {
			if waiter.selectorRevision > datapathRegenCtxt.fullSyncSelectorRevision {
				return false
			}
			waiter.completion.Complete(nil)
			return true
		})
		if len(deferred.waiters) == 0 {
			// Newer selector updates stay queued for the next manager pass
			// scheduled by the identity updater.
			e.unlock()
			return
		}
	}

	// Use the endpoint lifetime so applying the deferred identity updates can continue after
	// the caller or build cancels.
	ctx, cancel := context.WithTimeout(e.aliveCtx, deferred.proxyTimeout)
	defer cancel()
	proxyWaitGroup := completion.NewWaitGroup(ctx)
	defer proxyWaitGroup.Cancel()
	err, revertible, revision := e.applyIncrementalPolicyMapChangesLocked(proxyWaitGroup, nil)
	e.unlock()

	// Wait for Proxy ACK before completing the remaining waiters
	if regenContext.DoneFunc != nil {
		regenContext.DoneFunc()
	}
	if err == nil {
		err = proxyWaitGroup.Wait()
		if revertible != nil {
			if err == nil || errors.Is(err, context.DeadlineExceeded) {
				revertible.Finalize()
			} else {
				err = errors.Join(err, revertible.Revert())
			}
		}
		if err == nil && revision != 0 {
			e.OnProxyPolicyUpdate(revision)
		}
	}
	if err != nil {
		e.getLogger().Warn("Failed to apply deferred policy map changes", logfields.Error, err)
	}
}

// applyIncrementalPolicyMapChangesLocked applies identity changes with the endpoint mutex held.
func (e *Endpoint) applyIncrementalPolicyMapChangesLocked(proxyWaitGroup *completion.WaitGroup, batch *SharedPolicyBatch) (err error, revertible revert.Revertible, proxyPolicyRevision uint64) {
	e.PolicyDebug("ApplyPolicyMapChanges")

	if isDetached, t := e.desiredPolicy.SelectorPolicy.IsDetached(); isDetached {
		metrics.EndpointDetachedSelectorPolicyTimeStats.WithLabelValues("incremental-update").Observe(time.Since(t).Seconds())
	}

	if !e.desiredPolicy.IsValid() {
		// The endpoint has no computed policy yet, so it is pointless to try apply
		// incremental changes on it.
		return nil, nil, 0
	}

	regenCtx := regenerationContext{
		datapathRegenerationContext: &datapathRegenerationContext{
			proxyWaitGroup:    proxyWaitGroup,
			sharedPolicyBatch: batch,
		},
	}
	err = e.applyPolicyMapChangesLocked(&regenCtx)

	if err != nil {
		e.logStatusLocked(Policy, Failure, err.Error())

		// revert any changes on synchronous error for an endpoint
		_ = regenCtx.datapathRegenerationContext.revertibles.Revert()

		return err, nil, 0
	}

	// Otherwise the revert/finalize decision is postponed until after
	// eventual proxyWaitGroup.Wait by the caller
	if !regenCtx.datapathRegenerationContext.revertibles.Empty() {
		revertible = &regenCtx.datapathRegenerationContext.revertibles
	}

	proxyPolicyRevision = regenCtx.datapathRegenerationContext.proxyPolicyRevision

	if s := regenCtx.datapathRegenerationContext.sharedPolicySync; s != nil {
		// The batch reports the result once it synced the endpoint's policy.
		s.revertible = revertible
		s.proxyPolicyRevision = proxyPolicyRevision
		batch.add(s)
		return nil, nil, 0
	}

	e.LogStatusOKLocked(Policy, "Policy Map changes applied")

	return nil, revertible, proxyPolicyRevision
}

// applyPolicyMapChangesLocked applies any incremental policy map changes
// collected on the desired policy. Endpoint's Envoy NetworkPolicy is also
// updated if needed. Endpoint must be locked. It returns one special error
// that must be considered, "ErrPolicyEntryMaxExceeded".
func (e *Endpoint) applyPolicyMapChangesLocked(regenContext *regenerationContext) error {
	e.PolicyDebug("applyPolicyMapChanges")

	// Note that after successful endpoint regeneration the desired and realized policies are
	// the same pointer. During the bpf regeneration possible incremental updates are collected
	// on the newly computed desired policy, which is not fully realized yet. This is why we get
	// the map changes from the desired policy here.

	// ConsumeMapChanges() applies the incremental updates to the desired policy and only
	// returns changes that need to be applied to the Endpoint's bpf policy map.
	closer, changes := e.desiredPolicy.ConsumeMapChanges()
	defer closer()

	if len(changes.Adds) > 0 || len(changes.Deletes) > 0 {
		// The shared policy map no longer has the endpoint's desired policy.
		e.sharedPolicySynced = nil
		e.sharedPolicyChanges++
	}

	e.updatePolicyMapPressureMetric(e.desiredPolicy.Len())

	if e.shouldLockdownLocked() {
		return e.startLockdownLocked()
	}
	if e.stopLockdownLocked() {
		return ErrComingOutOfLockdown
	}

	stats := &regenContext.Stats
	datapathRegenCtxt := regenContext.datapathRegenerationContext
	proxyWaitGroup := datapathRegenCtxt.proxyWaitGroup
	fullSyncPending := e.policyMapSyncState == mapSyncPending

	// Ingress endpoint does not need to wait.
	// This also lets daemon/cmd integration tests to proceed
	if e.isPropertyLocked(endpointtypes.PropertySkipBPFPolicy) {
		e.getLogger().Debug(
			"Ingress Endpoint updating Network policy",
		)
		proxyWaitGroup = nil
	}

	// Configure the new network policy with the proxies.
	//
	// This must be done after adding new redirects, as waiting for policy update ACKs is
	// disabled when there are no listeners, which is the case before the first redirect is
	// added.
	//
	// Do this before updating the bpf policy maps below, so that the proxy listeners have a
	// chance to be ready when new traffic is redirected to them.
	// NOTE: unlike regeneratePolicy, UpdateNetworkPolicy requires the endpoint read lock for
	// 'e.desiredPolicy' access.
	if !e.IsProxyDisabled() {
		hasEnvoyRedirect := e.desiredPolicy.SelectorPolicy.L4Policy.HasEnvoyRedirect()

		// updateEnvoy when policy has changed (due to the possible removed redirects), if
		// the endpoint has Envoy redirects, or is an Ingress endpoint, which needs to
		// enforce also the full L3/4 policy.
		//
		// When EnvoyConfig is enabled, policy filters will be applied on listeners that might
		// not be referenced in policy rules(eg. L7 load balancing). Always update proxy policy
		// in such cases to propagate incremental updates.
		if option.Config.EnableEnvoyConfig || fullSyncPending || hasEnvoyRedirect || e.isIngress {
			e.getLogger().Debug("applyPolicyMapChanges: Updating Envoy NetworkPolicy")
			stats.proxyPolicyCalculation.Start()
			proxyErr, revertible := e.proxy.UpdateNetworkPolicy(context.Background(), e, e.desiredPolicy, proxyWaitGroup)
			stats.proxyPolicyCalculation.End(proxyErr == nil)

			// UpdateNetworkPolicy only returns a revertible if there is no
			// synchronous error
			if proxyErr == nil {
				datapathRegenCtxt.revertibles.Add(revertible)
				if proxyWaitGroup != nil && len(e.GetPolicyNames()) > 0 {
					// Desired policy may advance before the wait finishes. Report
					// the revision submitted here, not the later desired revision.
					datapathRegenCtxt.proxyPolicyRevision = e.desiredPolicy.SelectorPolicy.L4Policy.Revision
					if fullSyncPending {
						// Either revision can be ahead. Deferred waiters need both the
						// BPF map sync and the Envoy ACK to cover their revision.
						datapathRegenCtxt.fullSyncSelectorRevision = min(
							e.desiredPolicy.MapStateSelectorRevision(),
							e.desiredPolicy.GetPolicySelectors().Revision,
						)
					}
				}
			} else {
				e.getLogger().Debug("applyPolicyMapChanges: UpdateNetworkPolicy failed",
					logfields.Error, proxyErr)
				return proxyErr
			}
		}
	}

	// Ingress endpoint has no bpf policy maps, so return before applying changes to bpf.
	if e.isPropertyLocked(endpointtypes.PropertySkipBPFPolicy) {
		e.getLogger().Debug(
			"Skipping bpf updates due to dry mode",
		)
		return nil
	}

	if len(changes.Adds) > 0 || len(changes.Deletes) > 0 {
		// DNS proxy rules contain a snapshot of the identities selected by each policy
		// selector. Refresh them before changing the BPF policy map, so the proxy is ready
		// when the datapath starts allowing the new entries.
		//
		// This must happen even if a full sync is pending: the selector policy may have
		// received incremental identity updates between the DNS redirects being populated
		// during full policy regeneration (addNewRedirects) and the consumption of those
		// changes here. ConsumeMapChanges above already drained them from the pending
		// queue.
		e.applyDNSRedirectUpdatesLocked()
	}

	if fullSyncPending {
		return nil
	}

	if e.sharedPolicyEnabled() {
		return e.syncSharedPolicyChangesLocked(datapathRegenCtxt)
	}

	if e.policyMap == nil {
		e.getLogger().Debug("Skipping bpf updates due to endpoint not having policy map yet")
		return nil
	}

	// Add policy map entries before deleting to avoid transient drops. If there
	// isn't enough space to add all the entries before deleting some, then delete
	// first. If e.realizedPolicy or e.policyMap is nil then the map has not been
	// populated yet.
	errors := 0
	if e.realizedPolicy == nil ||
		e.realizedPolicy.Len()+len(changes.Adds) <= int(e.policyMap.MaxEntries()) {
		errors += e.addPolicyKeys(changes.Adds)
		errors += e.deletePolicyKeys(changes.Deletes, changes.Adds)
	} else {
		errors += e.deletePolicyKeys(changes.Deletes, changes.Adds)
		errors += e.addPolicyKeys(changes.Adds)
		e.getLogger().Warn(
			"A policy map update had to delete changes before it added them in order to prevent a map overflow, a transient drop may have occurred.",
		)
	}

	if errors > 0 {
		return fmt.Errorf("updating bpf policy maps failed")
	}

	if len(changes.Adds) > 0 || len(changes.Deletes) > 0 {
		e.getLogger().Debug(
			"Applied policy map updates due to identity changes",
			logfields.AddedPolicyID, changes.Adds,
			logfields.DeletedPolicyID, changes.Deletes,
		)
	}

	return nil
}

// shouldLockdownLockdown returns true if the desiredPolicy, after changes,
// will be larger than policymap.MaxEntries. The Endpoint must be locked.
func (e *Endpoint) shouldLockdownLocked() bool {
	// With the shared policy map, the endpoint is locked down when its policy does not fit
	// in the shared policy map, see syncSharedPolicyLocked.
	if !option.Config.EnableEndpointLockdownOnPolicyOverflow || e.sharedPolicyEnabled() {
		return false
	}
	// The desiredPolicy will be larger than the BPF maximum after
	// the changes.
	return e.policyMap != nil && e.desiredPolicy.Len() > int(e.policyMap.MaxEntries())
}

// startLockdownLocked initiates an endpoint lockdown, and returns an
// error if it fails. The Endpoint must be locked.
func (e *Endpoint) startLockdownLocked() error {
	// We only need to go through the mechanics of
	// lockdown once.
	if !e.lockdown {
		// Do nothing if lockdown mode is not enabled.
		if !option.Config.EnableEndpointLockdownOnPolicyOverflow {
			return nil
		}

		e.getLogger().Warn(
			fmt.Sprintf("The policy map exceeds the max entries limit, %s is enabled, locking the endpoint down.",
				option.EnableEndpointLockdownOnPolicyOverflow),
		)

		if err := e.endpointPolicyLockdown(); err != nil {
			e.getLogger().Error(
				"Failed to lockdown endpoint:"+
					"Consider quarantining or shutting down this node.",
				logfields.Error, err,
			)
			return err
		}
		e.lockdown = true
	}
	return ErrPolicyEntryMaxExceeded
}

// stopLockdownLocked stops an endpoint lockdown if the endpoint
// is in lockdown. It returns true if it did stop a lockdown and
// false if it did not. With the shared policy map, the lockdown
// stops when the policy is synced again, see syncSharedPolicyLocked.
func (e *Endpoint) stopLockdownLocked() bool {
	if e.lockdown && !e.sharedPolicyEnabled() {
		e.forcePolicyCompute = true
		e.lockdown = false
		return true
	}
	return false
}

// syncSharedPolicyChangesLocked syncs the endpoint's desired policy to the shared policy map
// after incremental changes. It does nothing if the shared policy map already has the
// desired policy, e.g. because the changes did not affect the endpoint. With a
// SharedPolicyBatch, it only prepares the sync for the batch. The Endpoint must be locked.
func (e *Endpoint) syncSharedPolicyChangesLocked(ctx *datapathRegenerationContext) error {
	// Regeneration retries the policy that caused lockdown. The deferred apply
	// can be operating on the policy restored after that attempt failed.
	if e.lockdown || e.sharedPolicySynced == e.desiredPolicy {
		return nil
	}
	if ctx.sharedPolicyBatch != nil {
		overlay := e.policyMapFactory.PrepareEndpointOverlay(e.ID, e.desiredPolicy.Entries())
		e.sharedPolicyPending = overlay
		ctx.sharedPolicySync = &sharedPolicySync{
			endpoint: e,
			overlay:  overlay,
			policy:   e.desiredPolicy,
			changes:  e.sharedPolicyChanges,
		}
		return nil
	}
	return e.syncSharedPolicyLocked()
}

// syncSharedPolicyLocked syncs the endpoint's desired policy to the shared policy map, see
// sharedPolicySyncedLocked. The Endpoint must be locked.
func (e *Endpoint) syncSharedPolicyLocked() error {
	// This sync supersedes any sync prepared for a batch before.
	e.sharedPolicyPending = nil
	err := e.policyMapFactory.SyncEndpointOverlay(e.ID, e.desiredPolicy.Entries())
	return e.sharedPolicySyncedLocked(err, e.desiredPolicy)
}

// sharedPolicySyncedLocked handles the result of a sync of the endpoint's policy to the
// shared policy map. 'synced' is the desired policy that the shared policy map has after a
// successful sync, or nil if the desired policy changed after the sync was prepared. If the
// shared policy map is full, the endpoint keeps its current rule set and its regeneration is
// retried until the policy fits. If lockdown on policy overflow is enabled, the endpoint is
// locked down until then, so that the datapath denies all of its traffic.
// The Endpoint must be locked.
func (e *Endpoint) sharedPolicySyncedLocked(err error, synced *policy.EndpointPolicy) error {
	if err == nil {
		e.sharedPolicySynced = synced
		if e.lockdown {
			e.getLogger().Info("The policy fits in the shared policy map again, ending the endpoint lockdown.")
			e.lockdown = false
		}
		return nil
	}
	e.sharedPolicySynced = nil
	e.getLogger().Debug("failed to sync shared policy overlay", logfields.Error, err)
	if !errors.Is(err, policymap.ErrSharedPolicyMapFull) {
		return err
	}

	// Other endpoints free space in the shared policy map, so retry the regeneration
	// until the policy fits.
	select {
	case e.regenFailedChan <- struct{}{}:
	default:
	}

	if !option.Config.EnableEndpointLockdownOnPolicyOverflow {
		return err
	}
	if !e.lockdown {
		e.getLogger().Warn(
			fmt.Sprintf("The shared policy map is full, %s is enabled, locking the endpoint down.",
				option.EnableEndpointLockdownOnPolicyOverflow),
			logfields.Error, err,
		)
		if err := e.policyMapFactory.LockdownEndpoint(e.ID); err != nil {
			e.getLogger().Error(
				"Failed to lockdown endpoint:"+
					"Consider quarantining or shutting down this node.",
				logfields.Error, err,
			)
			return err
		}
		e.lockdown = true
	}
	return fmt.Errorf("%w: %w", ErrPolicyEntryMaxExceeded, err)
}

// endpointPolicyLockdown puts the endpoint policy map into a lockdown
// mode. The bpf policy map is populated with deny all traffic entries,
// and all other entries are deleted.
func (e *Endpoint) endpointPolicyLockdown() error {
	denyMap := make(map[policymap.PolicyKey]policymap.PolicyEntry, len(allTrafficKeys))
	for _, k := range allTrafficKeys {
		mk := policymap.NewKeyFromPolicyKey(k)
		denyMap[mk] = policymap.NewEntryFromPolicyEntry(mk, policytypes.DenyEntry())
	}
	// realizedPolicy is not accurrate at this point, we need a dump
	currentMap, err := e.policyMap.DumpToMapStateMap()
	if err != nil {
		return fmt.Errorf("could not dump current map state: %w", err)
	}

	defer func() {
		e.realizedPolicy = policy.NewEndpointPolicy(e.getLogger(), e.policyRepo)
	}()

	i := 0
	addedDenyEntries := false
	for k := range currentMap {
		pmKey := policymap.NewKeyFromPolicyKey(k)
		if _, ok := denyMap[pmKey]; !ok {
			err := e.policyMap.DeleteKey(pmKey)
			var errno unix.Errno
			errors.As(err, &errno)
			if err != nil && errno != unix.ENOENT {
				return fmt.Errorf("failed to delete policy key (%v) during lockdown: %w", pmKey, err)
			}
		}
		// We can increment this, even if we did not delete a key,
		// because non-deleted keys match what is already in the
		// deny map, they will be replaced.
		i++
		// Once the length of the deny keys to be added has been deleted we can safely add them.
		if i == len(denyMap) {
			for mk, mv := range denyMap {
				if err := e.policyMap.Update(&mk, &mv); err != nil {
					return fmt.Errorf("failed to add deny all policy (%v): %w", mv, err)
				}
			}
			addedDenyEntries = true
		}
	}
	// This is not really possible, unless the max policy limit
	// is set to a really low value in a custom build of Cilium,
	// but it is worth having for testing purposes.
	if !addedDenyEntries {
		for mk, mv := range denyMap {
			if err := e.policyMap.Update(&mk, &mv); err != nil {
				return fmt.Errorf("failed to add deny all policy (%v): %w", mk, err)
			}
		}
	}
	return nil
}

// syncPolicyMap updates the bpf policy map state based on the
// difference between the realized and desired policy state without
// dumping the bpf policy map.
// Only called when desired and realized policies are not the same.
func (e *Endpoint) syncPolicyMap() error {
	addErrors, deleteErrors := 0, 0

	e.updatePolicyMapPressureMetric(e.desiredPolicy.Len())

	if e.shouldLockdownLocked() {
		return e.startLockdownLocked()
	}
	if e.stopLockdownLocked() {
		return ErrComingOutOfLockdown
	}

	if e.sharedPolicyEnabled() {
		return e.syncSharedPolicyLocked()
	}

	// Add policy map entries before deleting to avoid transient drops
	for k, v := range e.desiredPolicy.Updated(e.realizedPolicy) {
		if !e.addPolicyKey(k, v) {
			addErrors++
		}
	}

	// Delete policy keys present in the realized state, but not present in the desired state
	for k := range e.desiredPolicy.Missing(e.realizedPolicy) {
		if !e.deletePolicyKey(k) {
			deleteErrors++
		}
	}

	// Retry adds after deletes. If policy map became full, there might be some space if any
	// keys were deleted
	if addErrors > 0 {
		addErrors = 0
		// Add policy map entries before deleting to avoid transient drops
		for k, v := range e.desiredPolicy.Updated(e.realizedPolicy) {
			if !e.addPolicyKey(k, v) {
				addErrors++
			}
		}
	}

	if addErrors > 0 || deleteErrors > 0 {
		return fmt.Errorf("syncRealizedPolicyMap failed")
	}
	return nil
}

// syncPolicyMapWith updates the bpf policy map state based on the
// difference between a realized MapStateMap from a recent policy map dump
// and desired policy state.
func (e *Endpoint) syncPolicyMapWith(realized policy.MapStateMap, withDiffs bool) (diffCount int, diffs []policy.MapChange, err error) {
	addErrors, deleteErrors := 0, 0

	e.updatePolicyMapPressureMetric(e.desiredPolicy.Len())

	if e.shouldLockdownLocked() {
		err = e.startLockdownLocked()
		return
	}
	if e.stopLockdownLocked() {
		err = ErrComingOutOfLockdown
		return
	}

	if e.sharedPolicyEnabled() {
		return 0, nil, e.syncSharedPolicyLocked()
	}

	// Add policy map entries before deleting to avoid transient drops
	for k, v := range e.desiredPolicy.UpdatedMap(realized) {
		if !e.addPolicyKey(k, v) {
			addErrors++
			continue
		}
		diffCount++
		if withDiffs {
			diffs = append(diffs, policy.MapChange{
				Add:   true,
				Key:   k,
				Value: v,
			})
		}
	}
	if addErrors > 0 {
		// Retrying adds below, so clear collected state
		diffCount = 0
		if withDiffs {
			diffs = diffs[:0]
		}
	}

	// Delete policy keys present in the realized state, but not present in the desired state
	for k, v := range e.desiredPolicy.MissingMap(realized) {
		if !e.deletePolicyKey(k) {
			deleteErrors++
			continue
		}
		diffCount++
		if withDiffs {
			diffs = append(diffs, policy.MapChange{
				Key:   k,
				Value: v,
			})
		}
	}

	// Retry adds after deletes. If policy map became full, there might be some space if any
	// keys were deleted
	if addErrors > 0 {
		addErrors = 0
		for k, v := range e.desiredPolicy.UpdatedMap(realized) {
			if !e.addPolicyKey(k, v) {
				addErrors++
				continue
			}
			diffCount++
			if withDiffs {
				diffs = append(diffs, policy.MapChange{
					Add:   true,
					Key:   k,
					Value: v,
				})
			}
		}
	}

	if addErrors > 0 || deleteErrors > 0 {
		err = fmt.Errorf("syncPolicyMapWith failed")
	}
	return diffCount, diffs, err
}

// syncPolicyMapWithDump is invoked periodically to perform a full reconciliation
// of the endpoint's PolicyMap against the BPF maps to catch cases where either
// due to kernel issue or user intervention the agent's view of the PolicyMap
// state has diverged from the kernel. A warning is logged if this method finds
// such an discrepancy.
//
// Returns an error if the endpoint's BPF PolicyMap is unable to be dumped,
// or any update operation to the map fails.
// Must be called with e.mutex Lock()ed.
func (e *Endpoint) syncPolicyMapWithDump() error {
	if e.policyMap == nil {
		return fmt.Errorf("not syncing PolicyMap state for endpoint because PolicyMap is nil")
	}

	// Endpoint not yet fully initialized or currently regenerating. Skip the check
	// this round.
	if e.getState() != StateReady {
		return nil
	}

	currentMap, err := e.policyMap.DumpToMapStateMap()
	// If map is unable to be dumped, attempt to close map and open it again.
	// See GH-4229.
	if err != nil {
		e.getLogger().Error("unable to dump PolicyMap when trying to sync desired and realized PolicyMap state", logfields.Error, err)

		// Close to avoid leaking of file descriptors, but still continue in case
		// Close() does not succeed, because otherwise the map will never be
		// opened again unless the agent is restarted.
		err := e.policyMap.Close()
		if err != nil {
			e.getLogger().Error("unable to close PolicyMap which was not able to be dumped", logfields.Error, err)
		}

		e.policyMap, err = e.policyMapFactory.OpenEndpoint(e.ID)
		if err != nil {
			return fmt.Errorf("unable to open PolicyMap for endpoint: %w", err)
		}

		// Try to dump again, fail if error occurs.
		currentMap, err = e.policyMap.DumpToMapStateMap()
		if err != nil {
			return err
		}
	}

	// Log full policy map for every dump
	e.PolicyDebug("syncPolicyMapWithDump", logfields.DumpedPolicyMap, currentMap)
	// Diffs between the maps indicate an error in the policy map update logic.
	// Collect and log diffs if policy logging is enabled.
	diffCount, diffs, err := e.syncPolicyMapWith(currentMap, e.getLogger() != nil)

	if diffCount > 0 {
		e.getLogger().Warn("Policy map sync fixed errors, consider running with debug verbose = policy to get detailed dumps", logfields.Count, diffCount)
		e.PolicyDebug("syncPolicyMapWithDump", logfields.DumpedDiffs, diffs)
	}

	return err
}

// DumpPolicyMap returns the current entries in the endpoint's BPF policymap.
// Returns nil if the policymap has not been initialized.
func (e *Endpoint) DumpPolicyMap() (policymap.PolicyEntriesDump, error) {
	// The policymap is opened, reassigned and closed under the endpoint
	// mutex, so hold the read lock for the duration of the dump to avoid a
	// data race on the field and a dump of a closed map.
	if err := e.rlockAlive(); err != nil {
		return nil, err
	}
	defer e.runlock()

	// With the shared policy map enabled the endpoint's entries are realized in the
	// node-scoped shared map under the endpoint's rule set, not in the per-endpoint map.
	if e.sharedPolicyEnabled() {
		return e.policyMapFactory.DumpEndpointSharedEntries(e.ID)
	}

	if e.policyMap == nil {
		return nil, nil
	}
	return e.policyMap.DumpToSlice()
}

func (e *Endpoint) sharedPolicyEnabled() bool {
	return e.policyMapFactory != nil && e.policyMapFactory.SharedPolicyEnabled()
}

// startSyncPolicyMapController starts the policymap sync controller. Must be called with the endpoint mutex held.
func (e *Endpoint) startSyncPolicyMapController() {
	// Skip the controller if the endpoint has no per-endpoint policy map. The policymap cell
	// reconciles the shared policy map at the same interval instead.
	if e.isPropertyLocked(endpointtypes.PropertySkipBPFPolicy) || e.sharedPolicyEnabled() {
		return
	}

	ctrlName := fmt.Sprintf("sync-policymap-%d", e.ID)
	e.controllers.CreateController(ctrlName,
		controller.ControllerParams{
			Group:  syncPolicymapControllerGroup,
			Health: e.GetReporter("policymap-sync"),
			DoFunc: func(ctx context.Context) error {
				// Failure to lock is not an error, it means
				// that the endpoint was disconnected and we
				// should exit gracefully.
				if err := e.lockAlive(); err != nil {
					return controller.NewExitReason("Endpoint disappeared")
				}
				defer e.unlock()
				if e.desiredPolicy != e.realizedPolicy {
					// Currently in the middle of a regeneration; do not execute
					// at this time.
					return nil
				}
				return e.syncPolicyMapWithDump()
			},
			RunInterval: option.Config.PolicyMapFullReconciliationInterval,
			Context:     e.aliveCtx,
		},
	)
}

// RequireARPPassthrough returns true if the datapath must implement ARP
// passthrough for this endpoint
func (e *Endpoint) RequireARPPassthrough() bool {
	return e.DatapathConfiguration.RequireArpPassthrough
}

// RequireEgressProg returns true if the endpoint requires bpf_lxc with section
// "to-container" to be attached at egress on the host facing veth pair
func (e *Endpoint) RequireEgressProg() bool {
	return e.DatapathConfiguration.RequireEgressProg
}

// RequireBPFRouting returns true if the endpoint requires BPF routing to be
// enabled, when disabled, routing is delegated to Linux routing
func (e *Endpoint) RequireBPFRouting() (required bool) {
	required = true
	if e.DatapathConfiguration.RequireBPFRouting != nil {
		required = *e.DatapathConfiguration.RequireBPFRouting
	}
	return
}

// RequireEndpointRoute returns if the endpoint wants a per endpoint route
func (e *Endpoint) RequireEndpointRoute() bool {
	return e.DatapathConfiguration.InstallEndpointRoute
}

// GetPolicyVerdictLogFilter returns the PolicyVerdictLogFilter that would control
// the creation of policy verdict logs. Value of VerdictLogFilter needs to be
// consistent with how it is used in policy_verdict_filter_allow() in bpf/lib/policy_log.h
func (e *Endpoint) GetPolicyVerdictLogFilter() uint32 {
	var filter uint32 = 0
	if e.desiredPolicy.SelectorPolicy.IngressPolicyEnabled {
		filter = (filter | 0x1)
	}
	if e.desiredPolicy.SelectorPolicy.EgressPolicyEnabled {
		filter = (filter | 0x2)
	}
	return filter
}

type linkCheckerFunc func(string) error

// ValidateConnectorPlumbing checks whether the endpoint is correctly plumbed.
func (e *Endpoint) ValidateConnectorPlumbing(linkChecker linkCheckerFunc) error {
	if linkChecker == nil {
		return fmt.Errorf("cannot check state of datapath; link checker is nil")
	}
	err := linkChecker(e.ifName)
	if err != nil {
		return fmt.Errorf("interface %s could not be found", e.ifName)
	}
	return nil
}

// CheckHealth verifies that the endpoint is alive and healthy by checking the
// link status. This satisfies endpointmanager.EndpointCheckerFunc.
func CheckHealth(ep *Endpoint) error {
	// Be extra careful, we're only looking for one specific type of error
	// currently: That the link has gone missing. Ignore other error to
	// ensure that the caller doesn't unintentionally tear down the
	// Endpoint thinking that it no longer exists.
	iface := ep.HostInterface()
	if iface == "" {
		handleNoHostInterfaceOnce.Do(func() {
			ep.getLogger().Info(
				"Endpoint garbage collection is ineffective, ignoring endpoint",
				logfields.URL, "https://github.com/cilium/cilium/pull/14541",
				logfields.HelpMessage, "For more information, see the linked URL. Pass endpoint-gc-interval=\"0\" to disable",
			)
		})
		return nil
	}
	_, err := safenetlink.LinkByName(iface)
	if _, ok := errors.AsType[netlink.LinkNotFoundError](err); ok {
		return fmt.Errorf("Endpoint is invalid: %w", err)
	}
	if err != nil {
		ep.getLogger().Warn(
			"An error occurred while checking endpoint health",
			logfields.Error, err,
		)
	}
	return nil
}

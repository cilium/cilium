// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package iptables

import (
	"context"
	"log/slog"
	"net/netip"

	"github.com/cilium/hive/cell"
	"github.com/cilium/stream"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
)

type desiredState struct {
	installRules bool

	devices          sets.Set[string]
	localNodeInfo    localNodeInfo
	proxies          map[string]proxyInfo // Acknowledged ports.
	noTrackPods      sets.Set[noTrackPodInfo]
	noTrackHostPorts noTrackHostPortsByPod

	// Replay the immutable startup snapshot during the grace period so a
	// failed rebuild cannot lose the only copy of a restored rule.
	restoredProxyPorts map[string]uint16
}

// proxyRules yields the rules for a full rebuild. During the startup grace
// period, it also replays rules from the previous agent. An acknowledged port
// takes precedence over a restored port for the same proxy name.
func (s *desiredState) proxyRules(yield func(proxyInfo) bool) {
	for name, port := range s.restoredProxyPorts {
		_, acknowledged := s.proxies[name]
		if acknowledged || port == 0 {
			continue
		}
		if !yield(proxyInfo{name: name, port: port}) {
			return
		}
	}
	for _, proxy := range s.proxies {
		if !yield(proxy) {
			return
		}
	}
}

type localNodeInfo struct {
	internalIPv4          netip.Addr
	internalIPv6          netip.Addr
	ipv4AllocCIDR         netip.Prefix
	ipv6AllocCIDR         netip.Prefix
	ipv4NativeRoutingCIDR netip.Prefix
	ipv6NativeRoutingCIDR netip.Prefix
}

func (lni localNodeInfo) isValid() bool {
	switch {
	case option.Config.EnableIPv4 && (lni.internalIPv4.IsUnspecified() || !lni.ipv4AllocCIDR.IsValid()):
		return false
	case option.Config.EnableIPv6 && (lni.internalIPv6.IsUnspecified() || !lni.ipv6AllocCIDR.IsValid()):
		return false
	default:
		return true
	}
}

func toLocalNodeInfo(n node.LocalNode) localNodeInfo {
	return localNodeInfo{
		internalIPv4:          n.GetCiliumInternalIPv4(),
		internalIPv6:          n.GetCiliumInternalIPv6(),
		ipv4AllocCIDR:         n.IPv4AllocCIDR.Prefix.Prefix,
		ipv6AllocCIDR:         n.IPv6AllocCIDR.Prefix.Prefix,
		ipv4NativeRoutingCIDR: n.Local.IPv4NativeRoutingCIDR,
		ipv6NativeRoutingCIDR: n.Local.IPv6NativeRoutingCIDR,
	}
}

// reconciliationRequest is a request to the reconciler to update the
// state with the new info.
// updated is a notification channel that is closed when reconciliation has
// been completed successfully.
type reconciliationRequest[T any] struct {
	info T

	// closed when the state is reconciled successfully
	updated chan struct{}
}

type proxyInfo struct {
	name string
	port uint16
}

type noTrackPodInfo struct {
	ip   netip.Addr
	port uint16
}

type noTrackHostPortsPodInfo struct {
	podKey podAndNameSpace
	ports  []string
}

func reconciliationLoop(
	ctx context.Context,
	log *slog.Logger,
	health cell.Health,
	installIptRules bool,
	params *reconcilerParams,
	restoredProxyPorts map[string]uint16,
	updateRules func(state desiredState, firstInit bool) error,
	updateProxyRules func(proxyPort uint16, name string) error,
	installNoTrackRules func(addr netip.Addr, port uint16) error,
	removeNoTrackRules func(addr netip.Addr, port uint16) error,
	addNoTrackHostPorts func(currentState noTrackHostPortsByPod, podName podAndNameSpace, ports []string) error,
	removeNoTrackHostPorts func(currentState noTrackHostPortsByPod, podName podAndNameSpace) error,
) error {
	// The minimum interval between reconciliation attempts
	const minReconciliationInterval = 200 * time.Millisecond
	// The interval between consecutive reconciliations, in case no other
	// changes occurred at the same time, to ensure eventual consistency
	// and correct possible divergences.
	const fullReconciliationInterval = 30 * time.Minute

	// log limiter for partial (proxy and no track rules) reconciliation errors
	partialLogLimiter := logging.NewLimiter(10*time.Second, 3)
	// log limiter for full reconciliation errors
	fullLogLimiter := logging.NewLimiter(10*time.Second, 3)

	state := desiredState{
		installRules:     installIptRules,
		proxies:          make(map[string]proxyInfo),
		noTrackPods:      sets.New[noTrackPodInfo](),
		noTrackHostPorts: make(noTrackHostPortsByPod),

		restoredProxyPorts: restoredProxyPorts,
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Pull the local node until it has been initialized far enough for
	// the reconciliation to proceed.
	localNodeEvents := stream.ToChannel(ctx, params.localNodeStore)
	for localNode := range localNodeEvents {
		state.localNodeInfo = toLocalNodeInfo(localNode)
		if state.localNodeInfo.isValid() {
			break
		}
	}

	devices, devicesWatch := tables.SelectedDevices(params.devices, params.db.ReadTxn())
	state.devices = sets.New(tables.DeviceNames(devices)...)

	// Use a ticker to limit how often the desired state is reconciled to avoid doing
	// lots of operations when e.g. ipset updates.
	ticker := params.clock.NewTicker(minReconciliationInterval)
	defer ticker.Stop()

	// Refresher is a timer that allows to schedule periodic reconciliations
	// to ensure eventual consistency and correct possible divergences.
	refresher := params.clock.NewTimer(fullReconciliationInterval)
	defer refresher.Stop()

	// stateChanged is true when the desired state has changed or when reconciling it
	// has failed. It's set to false when reconciling succeeds.
	stateChanged := true

	firstInit := true

	// reconcileRules wraps the given updateRules to manage restored proxy ports.
	var restoredPortsExpireAt time.Time
	reconcileRules := func() error {
		// Clear out restored proxy ports once the grace period has passed.
		if !restoredPortsExpireAt.IsZero() && !params.clock.Now().Before(restoredPortsExpireAt) {
			state.restoredProxyPorts = nil
			restoredPortsExpireAt = time.Time{}
		}
		if err := updateRules(state, firstInit); err != nil {
			return err
		}
		// Set up the restored ports grace pediod after the first successful update.
		if firstInit && len(state.restoredProxyPorts) != 0 {
			restoredPortsExpireAt = params.clock.Now().Add(fullReconciliationInterval)
		}
		return nil
	}

	// Run an initial full reconciliation before listening on partial reconciliation
	// request channels (like proxies and no track rules).
	if err := reconcileRules(); err != nil {
		health.Degraded("iptables rules update failed", err)
		// Keep stateChanged=true and firstInit=true to try again on the next tick.
	} else {
		health.OK("iptables rules update completed")
		firstInit = false
		stateChanged = false
	}

	// list of pending channels waiting for reconciliation
	var updatedChs []chan<- struct{}

stop:
	for {
		select {
		case <-ctx.Done():
			break stop
		case <-devicesWatch:
			devices, devicesWatch = tables.SelectedDevices(params.devices, params.db.ReadTxn())
			newDevices := sets.New(tables.DeviceNames(devices)...)
			if newDevices.Equal(state.devices) {
				continue
			}
			state.devices = newDevices
			stateChanged = true
		case localNode, ok := <-localNodeEvents:
			if !ok {
				break stop
			}
			localNodeInfo := toLocalNodeInfo(localNode)
			if localNodeInfo == state.localNodeInfo {
				continue
			}
			state.localNodeInfo = localNodeInfo
			stateChanged = true
		case req, ok := <-params.proxies:
			if !ok {
				break stop
			}
			if info, ok := state.proxies[req.info.name]; ok && info == req.info {
				// Dropping a duplicate leaves its InstallProxyRules caller
				// blocked on req.updated. Let a pending rebuild close it,
				// or close it here if the rule is already current.
				if stateChanged {
					updatedChs = append(updatedChs, req.updated)
				} else {
					close(req.updated)
				}
				continue
			}

			// if existing, previous rules related to the previous entry for the same proxy name
			// will be deleted by the manager (see Manager.addProxyRules)
			state.proxies[req.info.name] = req.info

			if firstInit {
				// first init not yet completed, proxy rules will be updated as part of that
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
				continue
			}

			if err := updateProxyRules(req.info.port, req.info.name); err != nil {
				if partialLogLimiter.Allow() {
					log.Error("iptables proxy rules incremental update failed, will retry a full reconciliation", logfields.Error, err)
				}
				// incremental rules update failed, schedule a full iptables reconciliation
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
			} else {
				close(req.updated)
			}
		case req, ok := <-params.addNoTrackPod:
			if !ok {
				break stop
			}
			if state.noTrackPods.Has(req.info) {
				close(req.updated)
				continue
			}
			state.noTrackPods.Insert(req.info)

			if firstInit {
				// first init not yet completed, no track pod rules will be updated as part of that
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
				continue
			}

			if err := installNoTrackRules(req.info.ip, req.info.port); err != nil {
				if partialLogLimiter.Allow() {
					log.Error("iptables no track rules incremental install failed, will retry a full reconciliation", logfields.Error, err)
				}
				// incremental rules update failed, schedule a full iptables reconciliation
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
			} else {
				close(req.updated)
			}
		case req, ok := <-params.delNoTrackPod:
			if !ok {
				break stop
			}
			if !state.noTrackPods.Has(req.info) {
				close(req.updated)
				continue
			}
			state.noTrackPods.Delete(req.info)

			if firstInit {
				// first init not yet completed, no track pod rules will be updated as part of that
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
				continue
			}

			if err := removeNoTrackRules(req.info.ip, req.info.port); err != nil {
				if partialLogLimiter.Allow() {
					log.Error("iptables no track rules incremental removal failed, will retry a full reconciliation", logfields.Error, err)
				}
				// incremental rules update failed, schedule a full iptables reconciliation
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
			} else {
				close(req.updated)
			}

		case req, ok := <-params.addNoTrackHostPorts:
			if !ok {
				break stop
			}

			if firstInit {
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
				continue
			}

			if err := addNoTrackHostPorts(state.noTrackHostPorts, req.info.podKey, req.info.ports); err != nil {
				if partialLogLimiter.Allow() {
					log.Error("failed to set up no-track-host-ports, will retry a full reconciliation", logfields.Error, err)
				}

				// incremental rules update failed, schedule a full iptables reconciliation
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
			} else {
				close(req.updated)
			}

		case req, ok := <-params.delNoTrackHostPorts:
			if !ok {
				break stop
			}

			if firstInit {
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
				continue
			}

			if err := removeNoTrackHostPorts(state.noTrackHostPorts, req.info); err != nil {
				if partialLogLimiter.Allow() {
					log.Error("failed to remove no-track-host-ports, will retry a full reconciliation", logfields.Error, err)
				}

				// incremental rules update failed, schedule a full iptables reconciliation
				stateChanged = true
				updatedChs = append(updatedChs, req.updated)
			} else {
				close(req.updated)
			}

		case <-refresher.C():
			stateChanged = true
		case <-ticker.C():
			if !stateChanged {
				continue
			}

			if err := reconcileRules(); err != nil {
				if fullLogLimiter.Allow() {
					log.Error("iptables rules full reconciliation failed, will retry another one later", logfields.Error, err)
				}
				health.Degraded("iptables rules full reconciliation failed", err)
				// Keep stateChanged=true to try again on the next tick.
			} else {
				health.OK("iptables rules full reconciliation completed")
				firstInit = false
				stateChanged = false
			}

			// close all channels waiting for reconciliation
			// do this even in case of a failed reconciliation, to avoid
			// blocking consumer goroutines indefinitely.
			for _, ch := range updatedChs {
				close(ch)
			}
			updatedChs = updatedChs[:0]

			// Reset the timer so that it gets triggered again after fullReconciliationInterval,
			// to avoid introducing unnecessary churn in case a full reconciliation was already
			// triggered due to other reasons.
			refresher.Reset(fullReconciliationInterval)
		}
	}

	cancel()

	// close all channels waiting for reconciliation
	for _, ch := range updatedChs {
		close(ch)
	}

	// drain channels
	for range localNodeEvents {
	}
	for range params.proxies {
	}
	for range params.addNoTrackPod {
	}
	for range params.delNoTrackPod {
	}
	for range params.addNoTrackHostPorts {
	}
	for range params.delNoTrackHostPorts {
	}

	return nil
}

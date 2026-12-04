// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package iptables

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/assert"
	"k8s.io/apimachinery/pkg/util/sets"
	baseclocktest "k8s.io/utils/clock/testing"

	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/hive"
	iputil "github.com/cilium/cilium/pkg/ip"
	lb "github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/node/addressing"
	"github.com/cilium/cilium/pkg/node/types"
	proxytypes "github.com/cilium/cilium/pkg/proxy/types"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/time"
)

func TestReconciliationLoop(t *testing.T) {
	defer testutils.GoleakVerifyNone(t)

	const dnsPort, newDNSPort = uint16(5353), uint16(5354)
	unconfirmedProxy := proxyInfo{name: "unconfirmed-proxy", port: 9093}
	replacedProxy := proxyInfo{name: "proxy-test-2", port: 9092}
	var (
		clock   = baseclocktest.NewFakeClock(time.Now())
		db      *statedb.DB
		devices statedb.RWTable[*tables.Device]
		store   *node.LocalNodeStore
		health  cell.Health
		params  *reconcilerParams
		mgr     = manager{
			restoredProxyPorts: map[string]uint16{
				"proxy-test-1":          9090,
				proxytypes.DNSProxyName: dnsPort,
				unconfirmedProxy.name:   unconfirmedProxy.port,
				replacedProxy.name:      replacedProxy.port,
			},
		}
	)
	h := hive.New(
		cell.Provide(
			tables.NewDeviceTable,
			statedb.RWTable[*tables.Device].ToTable,
			func() *node.LocalNodeStore { return node.NewTestLocalNodeStore(node.LocalNode{}) },
		),
		cell.Invoke(func(
			db_ *statedb.DB,
			devices_ statedb.RWTable[*tables.Device],
			store_ *node.LocalNodeStore,
			health_ cell.Health,
		) {
			db = db_
			devices = devices_
			store = store_
			health = health_.NewScope("iptables-reconciler-test")
			params = &reconcilerParams{
				clock:               clock,
				localNodeStore:      store_,
				db:                  db_,
				devices:             devices_,
				proxies:             make(chan reconciliationRequest[proxyInfo]),
				addNoTrackPod:       make(chan reconciliationRequest[noTrackPodInfo]),
				delNoTrackPod:       make(chan reconciliationRequest[noTrackPodInfo]),
				addNoTrackHostPorts: make(chan reconciliationRequest[noTrackHostPortsPodInfo]),
				delNoTrackHostPorts: make(chan reconciliationRequest[podAndNameSpace]),
			}
		}),
	)

	var (
		state               desiredState
		failNextFullRebuild bool
		mu                  lock.Mutex
	)

	updateFunc := func(newState desiredState, firstInit bool) error {
		mu.Lock()
		defer mu.Unlock()

		if failNextFullRebuild {
			failNextFullRebuild = false
			state = desiredState{}
			return errors.New("lost rules during full reconciliation")
		}

		// copy newState to avoid a race with the reconciler mutating it
		// and the test asserting the expected values with Eventually
		state = newState.deepCopy()
		for proxy := range newState.proxyRules {
			state.proxies[proxy.name] = proxy
		}

		return nil
	}
	updateProxyFunc := func(proxyPort uint16, name string) error {
		mu.Lock()
		defer mu.Unlock()
		if name == replacedProxy.name {
			failNextFullRebuild = true
			return errors.New("force full reconciliation for replacement port")
		}
		state.proxies[name] = proxyInfo{
			name: name,
			port: proxyPort,
		}
		return nil
	}
	installNoTrackFunc := func(addr netip.Addr, port uint16) error {
		mu.Lock()
		defer mu.Unlock()
		state.noTrackPods.Insert(noTrackPodInfo{
			ip:   addr,
			port: port,
		})
		return nil
	}
	removeNoTrackFunc := func(addr netip.Addr, port uint16) error {
		mu.Lock()
		defer mu.Unlock()
		state.noTrackPods.Delete(noTrackPodInfo{
			ip:   addr,
			port: port,
		})
		return nil
	}

	setNoTrackHostPortsFunc := func(currentState noTrackHostPortsByPod, pod podAndNameSpace, ports []string) error {
		mu.Lock()
		defer mu.Unlock()

		parsedPorts := make([]lb.L4Addr, 0, len(ports))

		for _, p := range ports {
			parsed, err := lb.L4AddrFromString(p)

			if err != nil {
				return fmt.Errorf("failed to parse port/proto for %s: %w", p, err)
			}

			parsedPorts = append(parsedPorts, parsed)
		}

		state.noTrackHostPorts[pod] = set.NewSet(parsedPorts...)

		return nil
	}

	removeNoTrackHostPortsFunc := func(currentState noTrackHostPortsByPod, pod podAndNameSpace) error {
		mu.Lock()
		defer mu.Unlock()
		state.noTrackHostPorts = currentState.exclude(pod)
		assert.NotContains(t, state.noTrackHostPorts, pod)
		return nil
	}

	acknowledgeProxy := func(info proxyInfo) {
		updated := make(chan struct{})
		params.proxies <- reconciliationRequest[proxyInfo]{info: info, updated: updated}
		select {
		case <-updated:
		case <-time.After(time.Second):
			t.Errorf("confirming port %d for %s did not complete", info.port, info.name)
		}
	}

	testCases := []struct {
		name     string
		action   func()
		expected desiredState
	}{
		{
			name: "initial state",
			action: func() {
				store.Update(func(n *node.LocalNode) {
					n.IPAddresses = []types.Address{
						{
							IP:   iputil.AddrFrom(netip.MustParseAddr("1.1.1.1")),
							Type: addressing.NodeCiliumInternalIP,
						},
					}
					n.IPv4AllocCIDR = types.PrefixFrom(netip.MustParsePrefix("5.5.5.0/24"))
					n.IPv6AllocCIDR = types.PrefixFrom(netip.MustParsePrefix("2001:aaaa::/96"))
				})

				txn := db.WriteTxn(devices)
				if _, _, err := devices.Insert(txn, &tables.Device{
					Index:    1,
					Name:     "test-1",
					Selected: true,
				}); err != nil {
					t.Fatal(err)
				}
				txn.Commit()
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("1.1.1.1"),
					ipv4AllocCIDR: netip.MustParsePrefix("5.5.5.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("2001:aaaa::/96"),
				},
			},
		},
		{
			name: "devices update",
			action: func() {
				txn := db.WriteTxn(devices)
				devices.Insert(txn, &tables.Device{
					Index:    2,
					Name:     "test-2",
					Selected: true,
				})
				txn.Commit()
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1", "test-2"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("1.1.1.1"),
					ipv4AllocCIDR: netip.MustParsePrefix("5.5.5.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("2001:aaaa::/96"),
				},
			},
		},
		{
			name: "local node update",
			action: func() {
				store.Update(func(n *node.LocalNode) {
					n.IPAddresses = []types.Address{
						{
							IP:   iputil.AddrFrom(netip.MustParseAddr("2.2.2.2")),
							Type: addressing.NodeCiliumInternalIP,
						},
					}
					n.IPv4AllocCIDR = types.PrefixFrom(netip.MustParsePrefix("6.6.6.0/24"))
					n.IPv6AllocCIDR = types.PrefixFrom(netip.MustParsePrefix("3002:bbbb::/96"))
				})
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1", "test-2"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("2.2.2.2"),
					ipv4AllocCIDR: netip.MustParsePrefix("6.6.6.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("3002:bbbb::/96"),
				},
			},
		},
		{
			name: "confirm restored proxy",
			action: func() {
				acknowledgeProxy(proxyInfo{name: "proxy-test-1", port: 9090})
				acknowledgeProxy(proxyInfo{name: proxytypes.DNSProxyName, port: dnsPort})
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1", "test-2"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("2.2.2.2"),
					ipv4AllocCIDR: netip.MustParsePrefix("6.6.6.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("3002:bbbb::/96"),
				},
				proxies: map[string]proxyInfo{
					"proxy-test-1": {
						name: "proxy-test-1",
						port: 9090,
					},
				},
			},
		},
		{
			name: "replace restored proxy port",
			action: func() {
				// An early full rebuild must still replay the startup rules.
				clock.Step(29 * time.Minute)
				params.proxies <- reconciliationRequest[proxyInfo]{
					info: proxyInfo{
						name: "proxy-test-2",
						port: 9091,
					},
					updated: make(chan struct{}),
				}
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1", "test-2"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("2.2.2.2"),
					ipv4AllocCIDR: netip.MustParsePrefix("6.6.6.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("3002:bbbb::/96"),
				},
				proxies: map[string]proxyInfo{
					"proxy-test-1": {
						name: "proxy-test-1",
						port: 9090,
					},
					"proxy-test-2": {
						name: "proxy-test-2",
						port: 9091,
					},
				},
			},
		},
		{
			name: "add no track pods",
			action: func() {
				params.addNoTrackPod <- reconciliationRequest[noTrackPodInfo]{
					info: noTrackPodInfo{
						ip:   netip.MustParseAddr("1.2.3.4"),
						port: 10001,
					},
					updated: make(chan struct{}),
				}
				params.addNoTrackPod <- reconciliationRequest[noTrackPodInfo]{
					info: noTrackPodInfo{
						ip:   netip.MustParseAddr("11.22.33.44"),
						port: 10002,
					},
					updated: make(chan struct{}),
				}
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1", "test-2"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("2.2.2.2"),
					ipv4AllocCIDR: netip.MustParsePrefix("6.6.6.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("3002:bbbb::/96"),
				},
				proxies: map[string]proxyInfo{
					"proxy-test-1": {
						name: "proxy-test-1",
						port: 9090,
					},
					"proxy-test-2": {
						name: "proxy-test-2",
						port: 9091,
					},
				},
				noTrackPods: sets.New(
					noTrackPodInfo{netip.MustParseAddr("1.2.3.4"), 10001},
					noTrackPodInfo{netip.MustParseAddr("11.22.33.44"), 10002},
				),
			},
		},
		{
			name: "remove no track pod",
			action: func() {
				params.delNoTrackPod <- reconciliationRequest[noTrackPodInfo]{
					info: noTrackPodInfo{
						ip:   netip.MustParseAddr("1.2.3.4"),
						port: 10001,
					},
					updated: make(chan struct{}),
				}
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1", "test-2"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("2.2.2.2"),
					ipv4AllocCIDR: netip.MustParsePrefix("6.6.6.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("3002:bbbb::/96"),
				},
				proxies: map[string]proxyInfo{
					"proxy-test-1": {
						name: "proxy-test-1",
						port: 9090,
					},
					"proxy-test-2": {
						name: "proxy-test-2",
						port: 9091,
					},
				},
				noTrackPods: sets.New(
					noTrackPodInfo{netip.MustParseAddr("11.22.33.44"), 10002},
				),
			},
		},
		{
			name: "add no track host port",
			action: func() {
				params.addNoTrackHostPorts <- reconciliationRequest[noTrackHostPortsPodInfo]{
					info:    noTrackHostPortsPodInfo{podKey: podAndNameSpace{podName: "mytest1", namespace: "mytestns"}, ports: []string{"443/tcp"}},
					updated: make(chan struct{}),
				}
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1", "test-2"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("2.2.2.2"),
					ipv4AllocCIDR: netip.MustParsePrefix("6.6.6.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("3002:bbbb::/96"),
				},
				proxies: map[string]proxyInfo{
					"proxy-test-1": {
						name: "proxy-test-1",
						port: 9090,
					},
					"proxy-test-2": {
						name: "proxy-test-2",
						port: 9091,
					},
				},
				noTrackPods: sets.New(
					noTrackPodInfo{netip.MustParseAddr("11.22.33.44"), 10002},
				),
				noTrackHostPorts: noTrackHostPortsByPod{
					podAndNameSpace{podName: "mytest1", namespace: "mytestns"}: set.NewSet(lb.L4Addr{Protocol: "TCP", Port: 443}),
				},
			},
		},
		{
			name: "change no track host port",
			action: func() {
				params.addNoTrackHostPorts <- reconciliationRequest[noTrackHostPortsPodInfo]{
					info:    noTrackHostPortsPodInfo{podKey: podAndNameSpace{podName: "mytest1", namespace: "mytestns"}, ports: []string{"443/udp"}},
					updated: make(chan struct{}),
				}
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1", "test-2"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("2.2.2.2"),
					ipv4AllocCIDR: netip.MustParsePrefix("6.6.6.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("3002:bbbb::/96"),
				},
				proxies: map[string]proxyInfo{
					"proxy-test-1": {
						name: "proxy-test-1",
						port: 9090,
					},
					"proxy-test-2": {
						name: "proxy-test-2",
						port: 9091,
					},
				},
				noTrackPods: sets.New(
					noTrackPodInfo{netip.MustParseAddr("11.22.33.44"), 10002},
				),
				noTrackHostPorts: noTrackHostPortsByPod{
					podAndNameSpace{podName: "mytest1", namespace: "mytestns"}: set.NewSet(lb.L4Addr{Protocol: "UDP", Port: 443}),
				},
			},
		},
		{
			name: "delete no track host port",
			action: func() {
				params.delNoTrackHostPorts <- reconciliationRequest[podAndNameSpace]{
					info:    podAndNameSpace{podName: "mytest1", namespace: "mytestns"},
					updated: make(chan struct{}),
				}
			},
			expected: desiredState{
				installRules: true,
				devices:      sets.New("test-1", "test-2"),
				localNodeInfo: localNodeInfo{
					internalIPv4:  netip.MustParseAddr("2.2.2.2"),
					ipv4AllocCIDR: netip.MustParsePrefix("6.6.6.0/24"),
					ipv6AllocCIDR: netip.MustParsePrefix("3002:bbbb::/96"),
				},
				proxies: map[string]proxyInfo{
					"proxy-test-1": {
						name: "proxy-test-1",
						port: 9090,
					},
					"proxy-test-2": {
						name: "proxy-test-2",
						port: 9091,
					},
				},
				noTrackPods: sets.New(
					noTrackPodInfo{netip.MustParseAddr("11.22.33.44"), 10002},
				),
				noTrackHostPorts: noTrackHostPortsByPod{},
			},
		},
	}

	// During the grace period a startup rule fills in for each listener
	// without an acknowledged port.
	for i := range testCases {
		expected := &testCases[i].expected
		if expected.proxies == nil {
			expected.proxies = make(map[string]proxyInfo)
		}
		for name, port := range mgr.restoredProxyPorts {
			if _, acknowledged := expected.proxies[name]; !acknowledged {
				expected.proxies[name] = proxyInfo{name: name, port: port}
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tlog := hivetest.Logger(t)
	assert.NoError(t, h.Start(tlog, ctx))

	// apply initial state
	testCases[0].action()

	startupPorts := maps.Collect(mgr.RestoredProxyPorts())

	// start the reconciliation loop
	errs := make(chan error)
	go func() {
		defer close(errs)
		errs <- reconciliationLoop(
			ctx, tlog, health, true,
			params,
			mgr.restoredProxyPorts,
			updateFunc, updateProxyFunc,
			installNoTrackFunc, removeNoTrackFunc,
			setNoTrackHostPortsFunc, removeNoTrackHostPortsFunc,
		)
	}()

	// wait for reconciler to react to the initial state
	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		if err := assertIptablesState(state, testCases[0].expected); err != nil {
			t.Logf("assertIptablesState: %s", err)
			return false
		}
		return true
	}, 10*time.Second, 10*time.Millisecond, "initial state not reconciled. %v", testCases[0].expected)

	// test all the remaining steps
	for _, tc := range testCases[1:] {
		t.Run(tc.name, func(t *testing.T) {
			// apply the action to update the state
			tc.action()

			// wait for reconciler to react to the update
			assert.Eventuallyf(t, func() bool {
				// Advance the clock, to trigger the ticker responsible to perform the update.
				// This is called for every step to prevent the possibility of race conditions
				// caused by the ticker channel being selected before the actual event.
				clock.Step(200 * time.Millisecond)

				mu.Lock()
				defer mu.Unlock()
				if err := assertIptablesState(state, tc.expected); err != nil {
					t.Logf("assertIptablesState: %s", err)
					return false
				}
				return true
			}, 10*time.Second, 1*time.Second, "expected state not reached. %v", tc.expected)
		})
	}

	replacementDNS := proxyInfo{name: proxytypes.DNSProxyName, port: newDNSPort}
	acknowledgeProxy(replacementDNS)
	mu.Lock()
	assert.Equal(t, replacementDNS, state.proxies[proxytypes.DNSProxyName])
	mu.Unlock()

	// Simulate losing the current rules. The periodic rebuild should restore
	// the acknowledged ports and leave the unconfirmed startup port out.
	updateFunc(desiredState{}, false)
	clock.Step(30 * time.Minute)

	// wait for reconciler to react to the update
	expected := testCases[len(testCases)-1].expected.deepCopy()
	delete(expected.proxies, unconfirmedProxy.name)
	expected.proxies[proxytypes.DNSProxyName] = replacementDNS
	assert.Eventuallyf(t, func() bool {
		// Advance the clock, to trigger the ticker responsible to perform the update.
		clock.Step(200 * time.Millisecond)

		mu.Lock()
		defer mu.Unlock()
		if err := assertIptablesState(state, expected); err != nil {
			t.Logf("assertIptablesState: %s", err)
			return false
		}
		return true
	}, 10*time.Second, 10*time.Millisecond, "expected state not reached. %v", expected)
	assert.Equal(t, startupPorts, maps.Collect(mgr.RestoredProxyPorts()),
		"replacing or expiring a rule must leave the startup hints intact")

	t.Run("duplicate proxy requests complete", func(t *testing.T) {
		info := proxyInfo{name: "proxy-test-1", port: 9090}
		for range 2 {
			updated := make(chan struct{})
			params.proxies <- reconciliationRequest[proxyInfo]{info: info, updated: updated}
			select {
			case <-updated:
			case <-time.After(time.Second):
				t.Fatal("duplicate proxy request did not complete")
			}
		}
	})

	assert.NoError(t, h.Stop(tlog, ctx))

	close(params.proxies)
	close(params.addNoTrackPod)
	close(params.delNoTrackPod)
	close(params.addNoTrackHostPorts)
	close(params.delNoTrackHostPorts)
	cancel()
	assert.NoError(t, <-errs)
}

func assertIptablesState(current, expected desiredState) error {
	if current.installRules != expected.installRules {
		return fmt.Errorf("expected installRules to be %t, found %t",
			expected.installRules, current.installRules)
	}
	if !current.devices.Equal(expected.devices) {
		return fmt.Errorf("expected devices names to be %v, found %v",
			expected.devices.UnsortedList(), current.devices.UnsortedList())
	}
	if current.localNodeInfo != expected.localNodeInfo {
		return fmt.Errorf("expected local node info to be %v, found %v",
			expected.localNodeInfo, current.localNodeInfo)
	}
	if !maps.Equal(expected.proxies, current.proxies) {
		return fmt.Errorf("expected proxies info to be %v, found %v",
			expected.proxies, current.proxies)
	}
	if !current.noTrackPods.Equal(expected.noTrackPods) {
		return fmt.Errorf("expected no tracking pods info to be %v, found %v",
			expected.noTrackPods.UnsortedList(), current.noTrackPods.UnsortedList())
	}
	for k, v := range current.noTrackHostPorts {
		if !v.Equal(expected.noTrackHostPorts[k]) {
			return fmt.Errorf("expected no-host-track-ports info to be %v, found %v",
				expected.noTrackHostPorts[k].AsSlice(), v.AsSlice())
		}
	}
	for k, v := range expected.noTrackHostPorts {
		if !v.Equal(current.noTrackHostPorts[k]) {
			return fmt.Errorf("expected no-host-track-ports info to be %v, found %v",
				v.AsSlice(), current.noTrackHostPorts[k].AsSlice())
		}
	}

	return nil
}

func (s desiredState) deepCopy() desiredState {
	noTrackHostPorts := make(noTrackHostPortsByPod, len(s.noTrackHostPorts))
	for k, v := range s.noTrackHostPorts {
		noTrackHostPorts[k] = v.Clone()
	}

	return desiredState{
		installRules:     s.installRules,
		devices:          s.devices.Clone(),
		localNodeInfo:    s.localNodeInfo,
		proxies:          maps.Clone(s.proxies),
		noTrackPods:      s.noTrackPods.Clone(),
		noTrackHostPorts: noTrackHostPorts,
	}
}

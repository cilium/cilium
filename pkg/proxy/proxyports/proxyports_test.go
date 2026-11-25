// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package proxyports

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/hive/job"
	"github.com/stretchr/testify/require"

	iptables "github.com/cilium/cilium/pkg/datapath/iptables/fake"
	util "github.com/cilium/cilium/pkg/envoy/util"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/proxy/types"
	"github.com/cilium/cilium/pkg/time"
)

func proxyPortsForTest(t *testing.T) *ProxyPorts {
	fakeIPTablesManager := iptables.NewManager()
	config := ProxyPortsConfig{
		ProxyPortrangeMin:          10000,
		ProxyPortrangeMax:          20000,
		RestoredProxyPortsAgeLimit: 0,
	}

	p := NewProxyPorts(hivetest.Logger(t), config, fakeIPTablesManager)
	p.Trigger = job.NewTrigger(job.WithDebounce(10 * time.Second))

	return p
}

func TestProxyPortRange(t *testing.T) {
	for _, tt := range []struct {
		name    string
		minPort uint16
		maxPort uint16
		wantErr bool
	}{
		{name: "valid range", minPort: 10000, maxPort: 20000},
		{name: "single port", minPort: 1, maxPort: 1},
		{name: "zero minimum", minPort: 0, maxPort: 20000, wantErr: true},
		{name: "zero maximum", minPort: 10000, maxPort: 0, wantErr: true},
		{name: "reversed range", minPort: 20000, maxPort: 10000, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := ProxyPortsConfig{
				ProxyPortrangeMin: tt.minPort,
				ProxyPortrangeMax: tt.maxPort,
			}
			err := config.Validate()
			if tt.wantErr {
				require.ErrorContains(t, err, "1 <= min <= max")
				return
			}
			require.NoError(t, err)
			ports := NewProxyPorts(hivetest.Logger(t), config, iptables.NewManager())
			minPort, maxPort, _ := ports.GetStatusInfo()
			require.Equal(t, tt.minPort, minPort)
			require.Equal(t, tt.maxPort, maxPort)
		})
	}
}

func (p *ProxyPorts) released(pp *ProxyPort) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	return pp.proxyPort == 0 && pp.state < stateConfigured
}

func (p *ProxyPorts) zeroProxyPort(pp *ProxyPort) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	return pp.proxyPort == 0
}

func (p *ProxyPorts) releaseProxyPortWithWait(name string, portReuseWait time.Duration) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.releaseProxyPort(name, portReuseWait)
}

func TestPortAllocator(t *testing.T) {
	testRunDir := t.TempDir()
	socketDir := util.GetSocketDir(testRunDir)
	err := os.MkdirAll(socketDir, 0o700)
	require.NoError(t, err)
	if err == nil {
		defer func() {
			os.RemoveAll(socketDir)
		}()
	}
	p := proxyPortsForTest(t)

	port, err := p.AllocateCRDProxyPort("listener1")
	require.NoError(t, err)
	require.NotEqual(t, 0, port)

	_, _, err = p.GetProxyPort("listener1")
	require.ErrorIs(t, err, ErrProxyNotConfigured)

	// Another allocation for the same name gets the same port
	port1, err := p.AllocateCRDProxyPort("listener1")
	require.NoError(t, err)
	require.Equal(t, port, port1)

	// CRD proxy port is not found for redirect creation before acknowledgment
	name, pp := p.FindByTypeWithReference(types.ProxyTypeCRD, "listener1", false)
	require.Nil(t, pp)
	require.Empty(t, name)

	// Acknowledging CRD proxy port allows it to be found for redirect creation
	err = p.AckCRDProxyPort(context.Background(), "listener1", port)
	require.NoError(t, err)

	name, pp = p.FindByTypeWithReference(types.ProxyTypeCRD, "listener1", false)
	require.NotNil(t, pp)
	require.Equal(t, "listener1", name)
	require.Equal(t, types.ProxyTypeCRD, pp.ProxyType)
	require.Equal(t, port, pp.proxyPort)
	require.False(t, pp.Ingress)
	require.GreaterOrEqual(t, pp.state, stateConfigured)
	require.GreaterOrEqual(t, pp.state, stateAcknowledged)
	require.False(t, pp.isStatic)
	require.Equal(t, 1, pp.nRedirects)
	require.Equal(t, port, pp.rulesPort)

	// Generic allocation and acknowledgment must reject CRD ports.
	require.Error(t, p.SetProxyPort("listener1", types.ProxyTypeCRD, port, false))
	require.Error(t, p.AckProxyPort(t.Context(), "listener1"))
	require.Error(t, p.AckProxyPortWithReference(t.Context(), "listener1"))
	invalidPort, err := p.AllocatePort(pp, false)
	require.Error(t, err)
	require.Zero(t, invalidPort)
	current, _, err := p.GetProxyPort("listener1")
	require.NoError(t, err)
	require.Equal(t, port, current)

	// CEC withdrawal hides the port while existing redirects retain its reservation.
	require.NoError(t, p.ReleaseCRDProxyPort("listener1"))
	stillAllocated, _, err := p.GetProxyPort("listener1")
	require.Error(t, err)
	require.Equal(t, uint16(0), stillAllocated)
	// A returning user does not find the released port.
	emptyName, referenced := p.FindByTypeWithReference(types.ProxyTypeCRD, "listener1", false)
	require.Nil(t, referenced)
	require.Empty(t, emptyName)

	// An endpoint that already acquired a reference must not revive a withdrawn port.
	invalidPort, err = p.AllocatePort(pp, false)
	require.Error(t, err)
	require.Zero(t, invalidPort)

	// The redirect retains the allocated port until it goes away.
	require.Equal(t, 1, pp.nRedirects)
	require.Equal(t, port, pp.proxyPort)
	require.Nil(t, pp.releaseCancel)

	// The withdrawn port is unavailable to new redirects.
	port1b, _, err := p.GetProxyPort("listener1")
	require.ErrorIs(t, err, ErrProxyNotConfigured)
	require.Zero(t, port1b)
	require.Equal(t, port, pp.proxyPort)
	require.Less(t, pp.state, stateConfigured)
	require.Less(t, pp.state, stateAcknowledged)
	require.Equal(t, 1, pp.nRedirects)
	// the port was acked, so rulesPort is still the same as the originally allocated port.
	require.Equal(t, port, pp.rulesPort)

	// Allocates the same port as the port was acked
	port2, err := p.AllocateCRDProxyPort("listener1")
	require.NoError(t, err)
	require.Equal(t, port, port2)

	// Allocated port is not found before acknowledgment
	name2, pp2 := p.FindByTypeWithReference(types.ProxyTypeCRD, "listener1", false)
	require.Empty(t, name2)
	require.Nil(t, pp2)

	// Acknowledging CRD proxy port allows it to be found for redirect creation
	err = p.AckCRDProxyPort(context.Background(), "listener1", port2)
	require.NoError(t, err)

	// Acknowledged CRD proxy port is found
	name2, pp2 = p.FindByTypeWithReference(types.ProxyTypeCRD, "listener1", false)
	require.Equal(t, name, name2)
	require.Equal(t, pp, pp2)
	require.Equal(t, types.ProxyTypeCRD, pp.ProxyType)
	require.False(t, pp.Ingress)
	require.Equal(t, port2, pp2.proxyPort)
	require.GreaterOrEqual(t, pp2.state, stateConfigured)
	require.GreaterOrEqual(t, pp2.state, stateAcknowledged)
	require.False(t, pp2.isStatic)
	require.Equal(t, 2, pp2.nRedirects)
	require.Equal(t, port2, pp2.rulesPort)

	// 1st release decreases the count
	err = p.ReleaseProxyPort("listener1")
	require.NoError(t, err)
	require.Equal(t, 1, pp.nRedirects)
	require.GreaterOrEqual(t, pp.state, stateConfigured)
	require.GreaterOrEqual(t, pp.state, stateAcknowledged)
	require.Equal(t, port2, pp.proxyPort)

	// 2nd release decreases the count to zero
	err = p.ReleaseProxyPort("listener1")
	require.NoError(t, err)

	require.Zero(t, pp.nRedirects)
	require.GreaterOrEqual(t, pp.state, stateConfigured)
	require.GreaterOrEqual(t, pp.state, stateAcknowledged)
	require.Equal(t, port2, pp.proxyPort)
	require.Equal(t, port2, pp.rulesPort)

	// extra releases return an error
	err = p.ReleaseProxyPort("listener1")
	require.Error(t, err)

	// mimic CEC reconciler releasing the port
	err = p.ReleaseCRDProxyPort("listener1")
	require.NoError(t, err)
	require.True(t, p.released(pp))

	// mimic some other process taking the port
	p.allocatedPorts[port2] = true

	// Allocate again, this time a different port is allocated
	port3, err := p.AllocateCRDProxyPort("listener1")
	require.NoError(t, err)
	require.NotEqual(t, uint16(0), port3)
	require.NotEqual(t, port2, port3)
	require.NotEqual(t, port, port3)
	// Ack makes the port findable and configures it to the datapath
	err = p.AckCRDProxyPort(context.Background(), "listener1", port3)
	require.NoError(t, err)
	require.GreaterOrEqual(t, pp.state, stateAcknowledged)
	require.Equal(t, port3, pp.rulesPort)

	name2, pp2 = p.FindByTypeWithReference(types.ProxyTypeCRD, "listener1", false)
	require.Equal(t, name, name2)
	require.Equal(t, pp, pp2)
	require.Equal(t, types.ProxyTypeCRD, pp.ProxyType)
	require.False(t, pp.Ingress)
	require.Equal(t, port3, pp2.proxyPort)
	require.GreaterOrEqual(t, pp2.state, stateConfigured)
	require.GreaterOrEqual(t, pp2.state, stateAcknowledged)
	require.False(t, pp2.isStatic)
	require.Equal(t, 1, pp2.nRedirects)
	require.Equal(t, port3, pp2.rulesPort)

	// Withdrawal retains the numeric reservation while the redirect remains.
	err = p.ReleaseCRDProxyPort("listener1")
	require.NoError(t, err)
	require.False(t, p.released(pp))
	require.Equal(t, 1, pp.nRedirects)
	require.Less(t, pp.state, stateConfigured)
	require.Less(t, pp.state, stateAcknowledged)
	require.Equal(t, port3, pp.proxyPort)
	require.Equal(t, port3, pp.rulesPort)

	inuse, exists := p.allocatedPorts[port3]
	require.True(t, exists)
	require.True(t, inuse)

	// No-one used the port so next allocation gets the same port again
	port4, err := p.AllocateCRDProxyPort("listener1")
	require.NoError(t, err)
	require.Equal(t, port3, port4)
	require.Equal(t, types.ProxyTypeCRD, pp.ProxyType)
	require.False(t, pp.Ingress)
	require.Equal(t, port4, pp.proxyPort)
	require.GreaterOrEqual(t, pp.state, stateConfigured)
	require.Less(t, pp.state, stateAcknowledged)
	require.False(t, pp.isStatic)
	require.Equal(t, 1, pp.nRedirects)
	require.Equal(t, port3, pp.rulesPort)

	// Even an unacknowledged static allocation survives its last reference.
	require.NoError(t, p.SetProxyPort(types.DNSProxyName, types.ProxyTypeDNS, 5353, false))
	staticName, _ := p.FindByTypeWithReference(types.ProxyTypeDNS, "", false)
	err = p.ReleaseProxyPort(staticName)
	require.NoError(t, err)
	staticPort, isStatic, err := p.GetProxyPort(staticName)
	require.NoError(t, err)
	require.True(t, isStatic)
	require.Equal(t, uint16(5353), staticPort)
}

func TestCRDProxyPortRelease(t *testing.T) {
	for _, tt := range []struct {
		name      string
		redirects int
		reclaim   bool
		ack       bool
	}{
		{name: "unreferenced"},
		{name: "one redirect", redirects: 1},
		{name: "shared redirects", redirects: 2},
		{name: "reclaimed before ack", redirects: 1, reclaim: true},
		{name: "reclaimed after ack", redirects: 1, reclaim: true, ack: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Test with only one port in range.
			p := NewProxyPorts(hivetest.Logger(t), ProxyPortsConfig{
				ProxyPortrangeMin: 10000,
				ProxyPortrangeMax: 10000,
			}, iptables.NewManager())
			p.Trigger = job.NewTrigger()
			port, err := p.AllocateCRDProxyPort("listener")
			require.NoError(t, err)
			require.NoError(t, p.AckCRDProxyPort(t.Context(), "listener", port))
			for range tt.redirects {
				name, pp := p.FindByTypeWithReference(types.ProxyTypeCRD, "listener", false)
				require.Equal(t, "listener", name)
				require.NotNil(t, pp)
			}

			require.NoError(t, p.ReleaseCRDProxyPort("listener"))
			require.ErrorIs(t, p.AckCRDProxyPort(t.Context(), "listener", port), ErrProxyNotConfigured)
			// Repeated release does not hurt.
			require.NoError(t, p.ReleaseCRDProxyPort("listener"))
			require.ErrorIs(t, p.AckCRDProxyPort(t.Context(), "listener", port), ErrProxyNotConfigured)
			_, _, err = p.GetProxyPort("listener")
			require.ErrorIs(t, err, ErrProxyNotConfigured)
			name, pp := p.FindByTypeWithReference(types.ProxyTypeCRD, "listener", false)
			require.Empty(t, name)
			require.Nil(t, pp)

			if tt.redirects > 0 {
				// There are no other ports available due to the single-port range.
				_, err = p.AllocateCRDProxyPort("other")
				require.Error(t, err, "the withdrawn port is still referenced by redirects")
			}
			if tt.reclaim {
				reclaimed, err := p.AllocateCRDProxyPort("listener")
				require.NoError(t, err)
				require.Equal(t, port, reclaimed)
				if tt.ack {
					require.NoError(t, p.AckCRDProxyPort(t.Context(), "listener", reclaimed))
				}
			}

			for i := range tt.redirects {
				require.NoError(t, p.ReleaseProxyPort("listener"))
				if i+1 < tt.redirects || tt.reclaim {
					_, err = p.AllocateCRDProxyPort("other")
					require.Error(t, err, "remaining owners must retain the port reservation")
				}
			}
			if tt.reclaim {
				require.NoError(t, p.ReleaseCRDProxyPort("listener"))
			}
			reused, err := p.AllocateCRDProxyPort("other")
			require.NoError(t, err, "the port must become reusable after its owners release it")
			require.Equal(t, port, reused)
		})
	}
}

func TestRestoredPort(t *testing.T) {
	testRunDir := t.TempDir()
	socketDir := util.GetSocketDir(testRunDir)
	err := os.MkdirAll(socketDir, 0o700)
	require.NoError(t, err)
	if err == nil {
		defer func() {
			os.RemoveAll(socketDir)
		}()
	}
	p := proxyPortsForTest(t)

	// simulate proxy port restored from file
	const ppName = string("cilium-http-egress")
	const restoredPort = uint16(14321)
	pp := p.proxyPorts[ppName]
	pp.rulesPort = restoredPort
	pp.state = stateReserved
	p.allocatedPorts[restoredPort] = false
	_, referenced := p.FindByTypeWithReference(types.ProxyTypeHTTP, "", false)
	require.Same(t, pp, referenced)

	require.Less(t, pp.state, stateConfigured)
	require.Less(t, pp.state, stateAcknowledged)
	require.Equal(t, restoredPort, pp.rulesPort)

	// Test that first allocation returns the restored port and marks it as configured
	port, err := p.AllocatePort(pp, false)
	require.NoError(t, err)
	require.Equal(t, pp.proxyPort, port)
	require.Equal(t, restoredPort, pp.proxyPort)
	require.GreaterOrEqual(t, pp.state, stateConfigured, "restored proxy port not marked as configured")
	require.Less(t, pp.state, stateAcknowledged)

	// Simulate releasing the failed redirect after a NACK.
	err = p.ReleaseProxyPort(ppName)
	require.NoError(t, err)
	require.Zero(t, pp.proxyPort)
	require.Less(t, pp.state, stateConfigured)
	require.Less(t, pp.state, stateAcknowledged)

	// Retry after a failed bind without preferring the same port.
	port, err = p.AllocatePort(pp, true)
	require.NoError(t, err)
	require.Equal(t, pp.proxyPort, port)
	require.NotZero(t, pp.proxyPort)
	require.NotEqual(t, restoredPort, pp.proxyPort)
	require.GreaterOrEqual(t, pp.state, stateConfigured)
	require.Less(t, pp.state, stateAcknowledged)

	newPort := pp.proxyPort

	// Simulate ACK
	err = p.AckProxyPortWithReference(context.TODO(), ppName)
	require.NoError(t, err)
	require.Equal(t, newPort, pp.proxyPort)
	require.GreaterOrEqual(t, pp.state, stateConfigured)
	require.GreaterOrEqual(t, pp.state, stateAcknowledged)
	require.Equal(t, 1, pp.nRedirects)

	// Reuse the acknowledged allocation, then release a failed redirect attempt.
	// The port remains reserved during the reuse delay.
	port, err = p.AllocatePort(pp, false)
	require.NoError(t, err)
	require.Equal(t, newPort, port)
	require.NoError(t, p.ReleaseProxyPort(ppName))
	port, _, err = p.GetProxyPort(ppName)
	require.NoError(t, err)
	require.Equal(t, newPort, port)
	_, referenced = p.FindByTypeWithReference(types.ProxyTypeHTTP, "", false)
	require.Same(t, pp, referenced)

	// Release
	require.Nil(t, pp.releaseCancel)
	err = p.releaseProxyPortWithWait(ppName, time.Microsecond)
	require.NoError(t, err)
	require.Zero(t, pp.nRedirects)

	// wait for port reuse wait to pass
	// waiting time is set up to 1s (instead of exactly 1ms) to avoid potential flake in CI
	require.Eventually(t, func() bool {
		return p.zeroProxyPort(pp)
	}, time.Second, time.Millisecond)
	require.Less(t, pp.state, stateConfigured)
	require.Less(t, pp.state, stateAcknowledged)

	// datapath port number is left as is
	require.Equal(t, newPort, pp.rulesPort)

	// Reallocation returns the previous datapath port and marks it as configured
	port, err = p.AllocatePort(pp, false)
	require.NoError(t, err)
	require.Equal(t, pp.proxyPort, port)
	require.Equal(t, newPort, pp.proxyPort)
	require.GreaterOrEqual(t, pp.state, stateConfigured)
	require.Less(t, pp.state, stateAcknowledged)
}

func TestReallocateCRDProxyPort(t *testing.T) {
	testRunDir := t.TempDir()
	socketDir := util.GetSocketDir(testRunDir)
	err := os.MkdirAll(socketDir, 0o700)
	require.NoError(t, err)
	if err == nil {
		defer func() {
			os.RemoveAll(socketDir)
		}()
	}
	p := proxyPortsForTest(t)

	// First allocation using AllocateCRDProxyPort
	port1, err := p.AllocateCRDProxyPort("listener1")
	require.NoError(t, err)
	require.NotEqual(t, uint16(0), port1)

	// Upon a bind failure, the port would NOT be acknowledged, so it is not found
	name, pp := p.FindByTypeWithReference(types.ProxyTypeCRD, "listener1", false)
	require.Empty(t, name)
	require.Nil(t, pp)

	// Reallocation should allocate a new port
	port2, err := p.ReallocateCRDProxyPort("listener1", port1)
	require.NoError(t, err)
	require.NotEqual(t, uint16(0), port2)
	require.NotEqual(t, port1, port2, "ReallocateCRDProxyPort should allocate a new port")
	require.ErrorIs(t, p.AckCRDProxyPort(t.Context(), "listener1", port1), ErrProxyNotConfigured)
	_, err = p.ReallocateCRDProxyPort("listener1", port1)
	require.ErrorIs(t, err, ErrProxyNotConfigured)

	// Acknowledge the new port
	err = p.AckCRDProxyPort(context.Background(), "listener1", port2)
	require.NoError(t, err)

	// Verify the port was reset and new port allocated
	name2, pp2 := p.FindByTypeWithReference(types.ProxyTypeCRD, "listener1", false)
	require.Equal(t, "listener1", name2)
	require.Equal(t, port2, pp2.proxyPort)
	require.Equal(t, port2, pp2.rulesPort)
	require.GreaterOrEqual(t, pp2.state, stateConfigured)
	require.GreaterOrEqual(t, pp2.state, stateAcknowledged)

	// Verify old port is marked as available for reuse
	inuse, exists := p.allocatedPorts[port1]
	require.True(t, exists)
	require.False(t, inuse, "old port should be marked as available for reuse")

	// Verify new port is marked as in use
	inuse2, exists2 := p.allocatedPorts[port2]
	require.True(t, exists2)
	require.True(t, inuse2, "new port should be marked as in use")

	// Withdrawal retains the previous port as a candidate without activating it.
	require.NoError(t, p.ReleaseCRDProxyPort("listener1"))
	_, _, err = p.GetProxyPort("listener1")
	require.ErrorIs(t, err, ErrProxyNotConfigured)
	_, unavailable := p.FindByTypeWithReference(types.ProxyTypeCRD, "listener1", false)
	require.Nil(t, unavailable)
	restored, err := p.AllocateCRDProxyPort("listener1")
	require.NoError(t, err)
	require.Equal(t, port2, restored)
	require.NoError(t, p.AckCRDProxyPort(t.Context(), "listener1", restored))
	current, _, err := p.GetProxyPort("listener1")
	require.NoError(t, err)
	require.Equal(t, port2, current)
}

type preservedProxyRules struct {
	*iptables.Manager
	ports map[string]uint16
}

func (p *preservedProxyRules) RestoredProxyPorts() iter.Seq2[string, uint16] {
	return maps.All(p.ports)
}

func (p *preservedProxyRules) RestoredProxyPort(name string) uint16 {
	return p.ports[name]
}

func TestProxyPortsPersistence(t *testing.T) {
	for _, tt := range []struct {
		name            string
		proxyType       types.ProxyType
		preservedRule   string
		installIptRules bool
		bpfTProxy       bool
		wantRedirect    bool
		concurrent      bool
	}{
		{name: "cilium-http-egress", proxyType: types.ProxyTypeHTTP},
		{name: "cilium-dns-egress", proxyType: types.ProxyTypeDNS},
		{name: "ns/cec/listener", proxyType: types.ProxyTypeCRD, preservedRule: "match", installIptRules: true, wantRedirect: true},
		{name: "ns/cec/checkpoint-only", proxyType: types.ProxyTypeCRD, preservedRule: "missing", installIptRules: true},
		{name: "ns/cec/checkpoint-only-bpf-tproxy", proxyType: types.ProxyTypeCRD, preservedRule: "missing", installIptRules: true, bpfTProxy: true, wantRedirect: true},
		{name: "ns/cec/checkpoint-only-iptables-disabled", proxyType: types.ProxyTypeCRD, preservedRule: "missing", wantRedirect: true},
		{name: "ns/cec/stale-checkpoint", proxyType: types.ProxyTypeCRD, preservedRule: "different port", installIptRules: true},
		{name: "ns/cec/concurrent", proxyType: types.ProxyTypeCRD, preservedRule: "match", installIptRules: true, wantRedirect: true, concurrent: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := proxyPortsForTest(t)
			p.proxyPortsPath = filepath.Join(t.TempDir(), proxyPortsFile)
			var port uint16
			var err error
			switch tt.proxyType {
			case types.ProxyTypeDNS:
				// DNS binds its own socket and registers the bound port.
				port = 5353
				require.NoError(t, p.SetProxyPort(tt.name, tt.proxyType, port, false))
				require.NoError(t, p.AckProxyPortWithReference(t.Context(), tt.name))
			case types.ProxyTypeCRD:
				// CRD ports have a separate allocation sequence.
				port, err = p.AllocateCRDProxyPort(tt.name)
				require.NoError(t, err)
				require.NoError(t, p.AckCRDProxyPort(t.Context(), tt.name, port))
			default:
				// Other types drive port allocation from redirect creation.
				name, pp := p.FindByTypeWithReference(tt.proxyType, "", false)
				require.Equal(t, tt.name, name)
				require.NotNil(t, pp)
				port, err = p.AllocatePort(pp, false)
				require.NoError(t, err)
				require.NoError(t, p.AckProxyPort(t.Context(), name))
			}
			if tt.concurrent {
				var wg sync.WaitGroup
				wg.Go(func() {
					currentPort := port
					for range 100 {
						nextPort, err := p.ReallocateCRDProxyPort(tt.name, currentPort)
						require.NoError(t, err)
						currentPort = nextPort
						require.NoError(t, p.AckCRDProxyPort(t.Context(), tt.name, currentPort))
					}
				})
				for range 100 {
					require.NoError(t, p.StoreProxyPorts(t.Context()))
					current, _, err := p.GetProxyPort(tt.name)
					if err == nil {
						require.NotZero(t, current)
					} else {
						require.ErrorIs(t, err, ErrProxyNotConfigured)
					}
				}
				wg.Wait()
				port, _, err = p.GetProxyPort(tt.name)
				require.NoError(t, err)
			}
			require.NoError(t, p.StoreProxyPorts(t.Context()))
			data, err := os.ReadFile(p.proxyPortsPath)
			require.NoError(t, err)
			require.JSONEq(t, fmt.Sprintf("{%q:{\"type\":%q,\"ingress\":false,\"port\":%d}}", tt.name, tt.proxyType, port), string(data))

			installIptRules, bpfTProxy := option.Config.InstallIptRules, option.Config.EnableBPFTProxy
			t.Cleanup(func() {
				option.Config.InstallIptRules, option.Config.EnableBPFTProxy = installIptRules, bpfTProxy
			})
			option.Config.InstallIptRules, option.Config.EnableBPFTProxy = tt.installIptRules, tt.bpfTProxy

			restored := proxyPortsForTest(t)
			restored.proxyPortsPath = p.proxyPortsPath
			restored.restoredProxyPortsStaleLimit = 15
			if tt.preservedRule != "" {
				dp := &preservedProxyRules{Manager: iptables.NewManager()}
				switch tt.preservedRule {
				case "match":
					dp.ports = map[string]uint16{tt.name: port}
				case "different port":
					dp.ports = map[string]uint16{tt.name: port ^ 1}
				}
				restored.datapathUpdater = dp
			}
			health, _ := cell.NewSimpleHealth()
			require.NoError(t, restored.RestoreProxyPorts(t.Context(), health))
			if tt.proxyType == types.ProxyTypeCRD {
				// Bulk seeding may activate only ports already reserved by the controller.
				restored.RestoreCRDProxyPort(tt.name, port)
				unclaimed, acknowledged := restored.AllocatedCRDProxyPort(tt.name)
				require.Zero(t, unclaimed)
				require.False(t, acknowledged)
				_, pp := restored.FindByTypeWithReference(tt.proxyType, tt.name, false)
				require.Nil(t, pp, "initial CEC selection is required for restored redirects")
				actual, err := restored.AllocateCRDProxyPort(tt.name)
				require.NoError(t, err)
				require.Equal(t, port, actual)
				reserved, acknowledged := restored.AllocatedCRDProxyPort(tt.name)
				require.Equal(t, actual, reserved)
				require.False(t, acknowledged)

				restored.RestoreCRDProxyPort(tt.name, actual^1)
				_, err = restored.GetRedirectPort(tt.name)
				require.ErrorIs(t, err, ErrProxyNotConfigured)
				restored.RestoreCRDProxyPort(tt.name, actual)
				redirectPort, err := restored.GetRedirectPort(tt.name)
				wantCheckpoint := string(data)
				if tt.wantRedirect {
					require.NoError(t, err)
					require.Equal(t, port, redirectPort)
				} else {
					require.ErrorIs(t, err, ErrProxyNotConfigured)
					wantCheckpoint = "{}"
				}
				_, _, err = restored.GetProxyPort(tt.name)
				require.ErrorIs(t, err, ErrProxyNotConfigured, "port confirmation still requires an ACK")

				require.NoError(t, restored.StoreProxyPorts(t.Context()))
				afterRestart, err := os.ReadFile(restored.proxyPortsPath)
				require.NoError(t, err)
				require.JSONEq(t, wantCheckpoint, string(afterRestart))

				require.NoError(t, restored.AckCRDProxyPort(t.Context(), tt.name, actual))
			} else if tt.proxyType == types.ProxyTypeDNS {
				actual, isStatic, err := restored.GetProxyPort(tt.name)
				require.NoError(t, err)
				require.False(t, isStatic)
				require.Equal(t, port, actual)
				require.NoError(t, restored.SetProxyPort(tt.name, tt.proxyType, actual, false))
				require.NoError(t, restored.AckProxyPortWithReference(t.Context(), tt.name))
			} else {
				_, pp := restored.FindByTypeWithReference(tt.proxyType, "", false)
				require.NotNil(t, pp)
				actual, err := restored.AllocatePort(pp, false)
				require.NoError(t, err)
				require.Equal(t, port, actual)
			}
			actual, isStatic, err := restored.GetProxyPort(tt.name)
			require.NoError(t, err)
			require.Equal(t, tt.proxyType == types.ProxyTypeDNS, isStatic)
			require.Equal(t, port, actual, "restoration must preserve the persisted port")
		})
	}
}

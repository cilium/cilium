// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/linux/probes"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/fqdn/bootstrap"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/metrics/metric"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
)

type restorePublisher struct {
	endpointmanager.EndpointManager
	published []*endpoint.Endpoint
}

func (p *restorePublisher) RestoreEndpoint(ep *endpoint.Endpoint) error {
	p.published = append(p.published, ep)
	// Stop at publication so no endpoint regeneration setup is needed.
	return errors.New("endpoint removed")
}

func TestEndpointRestoreInitialization(t *testing.T) {
	original := option.Config.RestoreState
	t.Cleanup(func() { option.Config.RestoreState = original })
	startupErr := errors.New("DNS proxy startup failed")
	for _, tt := range []struct {
		name         string
		restoreState bool
		wantErr      error
		wantHealth   string
	}{
		{name: "restoration enabled", restoreState: true, wantHealth: "Regenerating restored endpoints"},
		{name: "restoration disabled", wantHealth: "Skipped - state restore is disabled"},
		{name: "restoration enabled canceled", restoreState: true, wantErr: context.Canceled, wantHealth: "Waiting for K8s initialization"},
		{name: "restoration disabled canceled", wantErr: context.Canceled, wantHealth: "Waiting for K8s initialization"},
		{name: "restoration enabled DNS failed", restoreState: true, wantErr: startupErr, wantHealth: "Waiting for DNS proxy initialization"},
		{name: "restoration disabled DNS failed", wantErr: startupErr, wantHealth: "Waiting for DNS proxy initialization"},
		{name: "restoration enabled DNS canceled", restoreState: true, wantErr: context.Canceled, wantHealth: "Waiting for DNS proxy initialization"},
		{name: "restoration disabled DNS canceled", wantErr: context.Canceled, wantHealth: "Waiting for DNS proxy initialization"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			option.Config.RestoreState = tt.restoreState
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			log := hivetest.Logger(t)
			ipc := ipcache.NewIPCache(&ipcache.Configuration{Context: ctx, Logger: log})
			t.Cleanup(func() { require.NoError(t, ipc.Shutdown()) })
			cacheReady := make(chan struct{})
			dirReady := &sync.WaitGroup{}
			dirReady.Add(1)
			releaseDir := sync.OnceFunc(dirReady.Done)
			lc := &cell.DefaultLifecycle{}
			apiFence := hive.NewFence(lc, log)
			require.NoError(t, lc.Start(log, ctx))
			t.Cleanup(func() { require.NoError(t, lc.Stop(log, context.Background())) })
			resolver, dnsProxyPromise := promise.New[bootstrap.DNSProxyInitialized]()
			publisher := &restorePublisher{}
			ep := &endpoint.Endpoint{ID: 123}
			r := &endpointRestorer{
				logger:                        log,
				endpointManager:               publisher,
				endpointAPIFence:              apiFence,
				cacheStatus:                   cacheReady,
				dirReadStatus:                 dirReady,
				ipCache:                       ipc,
				dnsProxyPromise:               dnsProxyPromise,
				restoreState:                  &endpointRestoreState{},
				metrics:                       newEndpointRestoreMetrics(),
				endpointRestoreComplete:       make(chan struct{}),
				endpointRegenerateComplete:    make(chan struct{}),
				endpointInitialPolicyComplete: make(chan struct{}),
			}
			if tt.restoreState {
				r.restoreState.restored = []*endpoint.Endpoint{ep}
			}
			waiters := []func(context.Context) error{
				r.WaitForEndpointRestoreWithoutRegeneration,
				r.WaitForEndpointRestore,
				r.WaitForInitialPolicy,
			}
			health, healthState := cell.NewSimpleHealth()
			done := make(chan error, 1)
			go func() {
				defer close(done)
				done <- r.InitRestore(ctx, health)
			}()
			t.Cleanup(func() { cancel(); releaseDir(); <-done })
			for _, step := range []struct {
				status  string
				unblock func()
			}{
				{"Waiting for K8s initialization", func() { close(cacheReady) }},
				{"Waiting for directory watcher to ingest policies from files", releaseDir},
				{"Waiting for initial IPCache revision", ipc.TriggerLabelInjection},
				{"Waiting for DNS proxy initialization", func() {
					if errors.Is(tt.wantErr, startupErr) {
						resolver.Reject(startupErr)
					} else {
						resolver.Resolve(bootstrap.DNSProxyInitialized{})
					}
				}},
			} {
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					healthState.Lock()
					defer healthState.Unlock()
					assert.Equal(c, cell.StatusOK, healthState.Level)
					assert.Equal(c, step.status, healthState.Status)
					assert.NoError(c, healthState.Error)
				}, time.Second, time.Millisecond)
				for _, wait := range waiters {
					waitCtx, stop := context.WithTimeout(ctx, time.Millisecond)
					err := wait(waitCtx)
					stop()
					require.ErrorIs(t, err, context.DeadlineExceeded, "endpoint startup barriers must wait for initialization")
				}
				require.Empty(t, publisher.published, "restored endpoints must not be exposed before initialization")
				if errors.Is(tt.wantErr, context.Canceled) && step.status == tt.wantHealth {
					cancel()
					break
				}
				step.unblock()
			}
			require.ErrorIs(t, <-done, tt.wantErr)
			require.Equal(t, cell.StatusOK, healthState.Level)
			require.Equal(t, tt.wantHealth, healthState.Status)
			require.NoError(t, healthState.Error)
			if tt.wantErr == nil && tt.restoreState {
				require.Equal(t, []*endpoint.Endpoint{ep}, publisher.published)
			} else {
				require.Empty(t, publisher.published)
			}
			if tt.wantErr != nil {
				cancel()
			}
			wantWaitErr := ctx.Err()
			for _, wait := range waiters {
				require.ErrorIs(t, wait(ctx), wantWaitErr)
			}
		})
	}
}

func TestSkipReservedEndpointRestoration(t *testing.T) {
	logger := hivetest.Logger(t)
	r := &endpointRestorer{logger: logger}
	params := endpoint.EndpointParams{
		Logger:     logger,
		PolicyRepo: policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop()),
	}

	for name, lbls := range map[string]labels.Labels{
		"health":  labels.LabelHealth,
		"ingress": labels.LabelIngress,
	} {
		t.Run(name, func(t *testing.T) {
			oldDir, oldGauge := option.Config.StateDir, metrics.EndpointStateCount
			t.Cleanup(func() {
				option.Config.StateDir, metrics.EndpointStateCount = oldDir, oldGauge
			})
			option.Config.StateDir = t.TempDir()
			metrics.EndpointStateCount = metric.NewGaugeVec(metric.GaugeOpts{Name: "endpoint_state"}, []string{"endpoint_state"})

			raw, err := json.Marshal(map[string]any{
				"ID":       42,
				"OpLabels": labels.OpLabels{OrchestrationIdentity: lbls},
			})
			require.NoError(t, err)
			ep, err := endpoint.ParseEndpoint(params, nil, nil, raw, nil)
			require.NoError(t, err)
			require.Equal(t, endpoint.StateRestoring, ep.GetState())
			require.Equal(t, int64(1), getMetricValue(string(endpoint.StateRestoring)))
			require.NoError(t, os.Mkdir(ep.StateDirectoryPath(), 0o700))

			valid, cleanup, err := r.validateEndpoint(ep)
			require.NoError(t, err)
			assert.False(t, valid)
			assert.False(t, cleanup)
			assert.NoDirExists(t, ep.StateDirectoryPath())
			assert.Zero(t, getMetricValue(string(endpoint.StateRestoring)))
			assert.Zero(t, getMetricValue(string(endpoint.StateDisconnecting)))
			assert.Zero(t, getMetricValue(string(endpoint.StateDisconnected)))
			assert.Equal(t, endpoint.StateDisconnected, ep.GetState())
		})
	}
}

func TestPrivilegedRemoveStaleEPIfaces(t *testing.T) {
	testutils.PrivilegedTest(t)

	for _, tt := range []struct {
		name       string
		shouldSkip bool
		pair       func(linkAttrs netlink.LinkAttrs) netlink.Link
	}{
		{
			name: "veth",
			pair: func(linkAttrs netlink.LinkAttrs) netlink.Link {
				return &netlink.Veth{
					LinkAttrs: linkAttrs,
					PeerName:  "tmp54321",
				}
			},
		},
		{
			name:       "netkit",
			shouldSkip: probes.HaveNetkit() != nil,
			pair: func(linkAttrs netlink.LinkAttrs) netlink.Link {
				netkit := &netlink.Netkit{
					LinkAttrs: linkAttrs,
					Mode:      netlink.NETKIT_MODE_L3,
				}
				netkit.SetPeerAttrs(&netlink.LinkAttrs{Name: "tmp54321"})
				return netkit
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.shouldSkip {
				t.Skip()
			}

			ns := netns.NewNetNS(t)

			ns.Do(func() error {
				linkAttrs := netlink.NewLinkAttrs()
				linkAttrs.Name = "lxc12345"

				err := netlink.LinkAdd(tt.pair(linkAttrs))
				assert.NoError(t, err)

				_, err = safenetlink.LinkByName(linkAttrs.Name)
				assert.NoError(t, err)

				restorer := &endpointRestorer{logger: hivetest.Logger(t)}
				err = restorer.clearStaleCiliumEndpointVeths()
				assert.NoError(t, err)

				// Check that stale iface is removed
				_, err = safenetlink.LinkByName(linkAttrs.Name)
				assert.Error(t, err)

				return nil
			})
		})
	}
}

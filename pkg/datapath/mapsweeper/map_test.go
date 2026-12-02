// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package mapsweeper

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/maps/ipbypass"
	"github.com/cilium/cilium/pkg/option"
)

type testEPManager struct {
	endpoints       map[uint16]struct{}
	paths           []string
	removedPaths    []string
	removedMappings []int
}

func (tm *testEPManager) EndpointExists(id uint16) bool {
	_, exists := tm.endpoints[id]
	return exists
}

func (tm *testEPManager) RemoveDatapathMapping(id uint16) error {
	tm.removedMappings = append(tm.removedMappings, int(id))
	return nil
}

func (tm *testEPManager) RemoveMapPath(path string) {
	tm.removedPaths = append(tm.removedPaths, filepath.Base(path))
}

func (tm *testEPManager) ListMapsDir(path string) []string {
	return tm.paths
}

func (tm *testEPManager) addEndpoint(id uint16) {
	tm.endpoints[id] = struct{}{}
}

func newTestEPManager(paths []string) *testEPManager {
	return &testEPManager{
		endpoints:       make(map[uint16]struct{}),
		paths:           paths,
		removedPaths:    make([]string, 0),
		removedMappings: make([]int, 0),
	}
}

func TestCollectStaleMapGarbage(t *testing.T) {
	testCases := []struct {
		name            string
		endpoints       []uint16
		paths           []string
		removedPaths    []string
		removedMappings []int
	}{
		{
			name: "No deletes",
			endpoints: []uint16{
				1,
				42,
			},
			paths: []string{
				"cilium_policy_v3_00001",
				"cilium_policy_v3_00001",
				"cilium_policy_v3_00042",
			},
			removedPaths:    []string{},
			removedMappings: []int{},
		},
		{
			name: "Delete some endpoints",
			endpoints: []uint16{
				42,
			},
			paths: []string{
				"cilium_policy_v3_00001",
				"cilium_policy_v3_00042",
			},
			removedPaths: []string{
				"cilium_policy_v3_00001",
			},
			removedMappings: []int{
				1,
			},
		},
		{
			name: "Delete some endpoints",
			endpoints: []uint16{
				1,
			},
			paths: []string{
				"cilium_policy_v3_00001",
				"cilium_policy_v3_00042",
			},
			removedPaths: []string{
				"cilium_policy_v3_00042",
			},
			removedMappings: []int{
				42,
			},
		},
		{
			name:      "Delete every map",
			endpoints: []uint16{},
			paths: []string{
				"cilium_policy_v3_00001",
				"cilium_policy_v3_00042",
			},
			removedPaths: []string{
				"cilium_policy_v3_00001",
				"cilium_policy_v3_00042",
			},
			removedMappings: []int{
				1,
				42,
			},
		},
		{
			name: "Delete maps with old path format",
			endpoints: []uint16{
				1,
				42,
			},
			paths: []string{
				"cilium_policy_v3_1",
				"cilium_policy_v3_42",
				"cilium_policy_v3_00001",
				"cilium_policy_v3_00042",
			},
			removedPaths: []string{
				"cilium_policy_v3_1",
				"cilium_policy_v3_42",
			},
			removedMappings: []int{},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			testEPManager := newTestEPManager(tt.paths)
			sweeper := newMapSweeper(hivetest.Logger(t), testEPManager, loadbalancer.DefaultConfig, kpr.KPRConfig{}, ipbypass.Config{})

			for _, ep := range tt.endpoints {
				testEPManager.addEndpoint(ep)
			}
			for _, path := range testEPManager.paths {
				err := sweeper.walk(path, nil, nil)
				require.NoError(t, err)
			}
			slices.Sort(tt.removedPaths)
			slices.Sort(testEPManager.removedPaths)
			slices.Sort(tt.removedMappings)
			slices.Sort(testEPManager.removedMappings)
			require.Equal(t, tt.removedPaths, testEPManager.removedPaths)
		})
	}
}

func TestRemoveDisabledMaps(t *testing.T) {
	t.Run("Deprecated maps removed", func(t *testing.T) {
		testEPManager := newTestEPManager(
			[]string{
				"cilium_proxy4",
				"cilium_proxy6",
				"cilium_policy_01234",
				"cilium_policy_v3_01234",
				"cilium_policy_v3_reserved_1",
				"cilium_auth_map",
			},
		)
		depricatedMaps := []string{
			"cilium_proxy4",
			"cilium_proxy6",
			"cilium_policy_01234",
			"cilium_auth_map",
		}

		sweeper := newMapSweeper(hivetest.Logger(t), testEPManager, loadbalancer.DefaultConfig, kpr.KPRConfig{}, ipbypass.Config{})

		sweeper.RemoveDisabledMaps()
		require.Equal(t, depricatedMaps, testEPManager.removedPaths)
	})

	t.Run("SRv6 maps kept with SRv6 disabled", func(t *testing.T) {
		testEPManager := newTestEPManager(
			[]string{
				"cilium_srv6_sid",
				"cilium_srv6_policy_v4",
				"cilium_srv6_policy_v6",
				"cilium_srv6_vrf_v4",
				"cilium_srv6_vrf_v6",
			},
		)

		sweeper := newMapSweeper(hivetest.Logger(t), testEPManager, loadbalancer.DefaultConfig, kpr.KPRConfig{}, ipbypass.Config{})

		sweeper.RemoveDisabledMaps()
		require.Empty(t, testEPManager.removedPaths)
	})

	t.Run("IP bypass maps removed when disabled", func(t *testing.T) {
		origIPv4, origIPv6 := option.Config.EnableIPv4, option.Config.EnableIPv6
		t.Cleanup(func() {
			option.Config.EnableIPv4 = origIPv4
			option.Config.EnableIPv6 = origIPv6
		})

		tests := []struct {
			name         string
			enabled      bool
			enableIPv4   bool
			enableIPv6   bool
			removedPaths []string
		}{
			{"enabled", true, true, true, []string{}},
			{"disabled", false, true, true, []string{ipbypass.MapNameV4, ipbypass.MapNameV6}},
			{"ipv4-disabled", true, false, true, []string{ipbypass.MapNameV4}},
			{"ipv6-disabled", true, true, false, []string{ipbypass.MapNameV6}},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				option.Config.EnableIPv4 = tt.enableIPv4
				option.Config.EnableIPv6 = tt.enableIPv6
				testEPManager := newTestEPManager([]string{ipbypass.MapNameV4, ipbypass.MapNameV6})

				sweeper := newMapSweeper(hivetest.Logger(t), testEPManager, loadbalancer.DefaultConfig, kpr.KPRConfig{},
					ipbypass.Config{EnableIPBypass: tt.enabled})

				sweeper.RemoveDisabledMaps()
				require.Equal(t, tt.removedPaths, testEPManager.removedPaths)
			})
		}
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
)

func TestEndpointHash(t *testing.T) {
	getEndpointName := func(ep testutils.TestEndpoint) string {
		if ep.IsHost() {
			return "host"
		}
		return "workload"
	}

	for _, ep := range []testutils.TestEndpoint{
		testutils.NewTestEndpoint(t),
		testutils.NewTestHostEndpoint(t),
	} {
		for _, tc := range []struct {
			name   string
			change func(*testutils.TestEndpoint, *config.Config)
		}{
			{
				name: "unchanged",
			},
			{
				name: "interface_index",
				change: func(ep *testutils.TestEndpoint, _ *config.Config) {
					ep.IfIndex++
				},
			},
			{
				name: "device_mtu",
				change: func(_ *testutils.TestEndpoint, nodeConfig *config.Config) {
					nodeConfig.DeviceMTU++
				},
			},
			{
				name: "debug",
				change: func(ep *testutils.TestEndpoint, _ *config.Config) {
					ep.Opts.SetBool(option.Debug, !ep.Opts.IsEnabled(option.Debug))
				},
			},
		} {
			t.Run(fmt.Sprintf("%s_%s", getEndpointName(ep), tc.name), func(t *testing.T) {
				ep := ep
				nodeConfig := localNodeConfig
				l := &loader{}

				first, err := l.EndpointHash(&ep, &nodeConfig)
				require.NoError(t, err)

				if tc.change != nil {
					tc.change(&ep, &nodeConfig)
				}
				got, err := l.EndpointHash(&ep, &nodeConfig)
				require.NoError(t, err)

				if tc.change == nil {
					// Identical configurations must produce the same hash.
					require.Equal(t, first, got)
				} else {
					// Changing a runtime constant must change the hash.
					require.NotEqual(t, first, got)
				}
			})
		}
	}
}

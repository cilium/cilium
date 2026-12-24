// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package cell

import (
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/hubble/resolver"
	resolverTypes "github.com/cilium/cilium/pkg/hubble/resolver/types"
	"github.com/cilium/cilium/pkg/hubble/testutils"
	"github.com/cilium/cilium/pkg/node"
)

func TestFlowLookupsConfig(t *testing.T) {
	tests := []struct {
		name               string
		cliArgs            []string
		viperSettings      map[string]any
		wantErrContains    string
		wantPolicyCorr     bool
		wantNodeLabels     bool
		wantWatcherCreated bool
	}{
		{
			name:               "defaults enable both lookups and start watcher",
			wantPolicyCorr:     true,
			wantNodeLabels:     true,
			wantWatcherCreated: true,
		},
		{
			name:               "CLI only policy-correlation disables node labels and skips watcher",
			cliArgs:            []string{"--hubble-flow-lookups=policy-correlation"},
			wantPolicyCorr:     true,
			wantNodeLabels:     false,
			wantWatcherCreated: false,
		},
		{
			name:               "CLI only endpoint-node-labels disables policy correlation despite deprecated default",
			cliArgs:            []string{"--hubble-flow-lookups=endpoint-node-labels"},
			wantPolicyCorr:     false,
			wantNodeLabels:     true,
			wantWatcherCreated: true,
		},
		{
			name:               "CLI empty value disables all lookups and skips watcher",
			cliArgs:            []string{"--hubble-flow-lookups="},
			wantPolicyCorr:     false,
			wantNodeLabels:     false,
			wantWatcherCreated: false,
		},
		{
			name:               "ConfigMap empty string disables all lookups and skips watcher",
			viperSettings:      map[string]any{"hubble-flow-lookups": ""},
			wantPolicyCorr:     false,
			wantNodeLabels:     false,
			wantWatcherCreated: false,
		},
		{
			name:               "ConfigMap comma with spaces enables both lookups",
			viperSettings:      map[string]any{"hubble-flow-lookups": "policy-correlation, endpoint-node-labels"},
			wantPolicyCorr:     true,
			wantNodeLabels:     true,
			wantWatcherCreated: true,
		},
		{
			name:               "ConfigMap space-separated enables both lookups",
			viperSettings:      map[string]any{"hubble-flow-lookups": "policy-correlation endpoint-node-labels"},
			wantPolicyCorr:     true,
			wantNodeLabels:     true,
			wantWatcherCreated: true,
		},
		{
			name:               "deprecated CLI flag false disables policy correlation while keeping node labels",
			cliArgs:            []string{"--hubble-network-policy-correlation-enabled=false"},
			wantPolicyCorr:     false,
			wantNodeLabels:     true,
			wantWatcherCreated: true,
		},
		{
			name:               "deprecated ConfigMap flag false disables policy correlation while keeping node labels",
			viperSettings:      map[string]any{"hubble-network-policy-correlation-enabled": false},
			wantPolicyCorr:     false,
			wantNodeLabels:     true,
			wantWatcherCreated: true,
		},
		{
			name: "Helm upgrade with default flow-lookups and deprecated flag false disables policy correlation",
			viperSettings: map[string]any{
				"hubble-flow-lookups":                       "policy-correlation,endpoint-node-labels",
				"hubble-network-policy-correlation-enabled": false,
			},
			wantPolicyCorr:     false,
			wantNodeLabels:     true,
			wantWatcherCreated: true,
		},
		{
			name:            "unknown lookup fails validation",
			cliArgs:         []string{"--hubble-flow-lookups=policy-correlation,unknown-lookup"},
			wantErrContains: `unknown hubble flow lookup "unknown-lookup"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				gotCfg    config
				gotGetter resolverTypes.NodeLabelsGetter
			)

			logger := hivetest.Logger(t)
			h := hive.New(
				cell.Config(defaultConfig),
				cell.Provide(
					newNodeLabelsConfig,
					func(db *statedb.DB) (statedb.Table[*node.Node], error) {
						return node.NewNodeTable(db)
					},
					func() resolverTypes.IPGetter {
						return &testutils.NoopIPGetter
					},
					resolver.NewNodeLabelsGetter,
				),
				cell.Invoke(func(cfg config, getter resolverTypes.NodeLabelsGetter) error {
					if err := cfg.validate(); err != nil {
						return err
					}
					cfg.applyDeprecatedNetworkPolicyCorrelation(logger)
					gotCfg = cfg
					gotGetter = getter
					return nil
				}),
			)

			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			h.RegisterFlags(flags)
			if len(tt.cliArgs) > 0 {
				require.NoError(t, flags.Parse(tt.cliArgs))
			}
			for k, v := range tt.viperSettings {
				h.Viper().Set(k, v)
			}

			err := h.Populate(logger)
			if tt.wantErrContains != "" {
				require.ErrorContains(t, err, tt.wantErrContains)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantPolicyCorr, gotCfg.networkPolicyCorrelationEnabled())
			assert.Equal(t, tt.wantNodeLabels, gotCfg.endpointNodeLabelsEnabled())
			if tt.wantWatcherCreated {
				assert.NotNil(t, gotGetter)
			} else {
				assert.Nil(t, gotGetter)
			}
		})
	}
}

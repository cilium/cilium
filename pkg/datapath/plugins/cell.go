// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package plugins

import (
	"fmt"

	api_v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	ciliumscheme "github.com/cilium/cilium/pkg/k8s/client/clientset/versioned/scheme"
	"k8s.io/apimachinery/pkg/runtime"

	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	"github.com/cilium/hive/cell"
	"github.com/cilium/statedb"
	"github.com/spf13/pflag"
)

type datapathPluginsConfig struct {
	DatapathPluginsStateDir string
	DatapathPluginEvents    bool
}

func (c datapathPluginsConfig) Flags(flags *pflag.FlagSet) {
	flags.String("datapath-plugins-state-dir", c.DatapathPluginsStateDir, "Parent directory for per-plugin subdirectories containing UNIX sockets for talking to a Cilium datapath plugin.")
	flags.Bool("datapath-plugin-events", c.DatapathPluginEvents, "Emit Events related to datapath plugin errors")
}

var defaultDatapathPluginsConfig = datapathPluginsConfig{
	DatapathPluginsStateDir: "/var/run/cilium/plugins",
	DatapathPluginEvents:    false,
}

var Cell = cell.Module(
	"datapath-plugins",
	"Controller for Cilium Datapath Plugins",

	cell.Config(defaultDatapathPluginsConfig),
	cell.Provide(
		statedb.RWTable[*api_v2alpha1.CiliumDatapathPlugin].ToTable,
		newRegistry,
	),
	cell.ProvidePrivate(
		newDPPListerWatcher,
		NewDPPTable,
		newSyncChan,
		newScheme,
	),
	cell.Invoke(
		registerDPPReflector,
		registerDPPWatcher,
	),
)

func newScheme() (*runtime.Scheme, error) {
	scheme := clientgoscheme.Scheme

	if err := ciliumscheme.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("failed to add scheme: %w", err)
	}

	return scheme, nil
}

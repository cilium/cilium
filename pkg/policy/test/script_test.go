// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package test

import (
	"context"
	"flag"
	"log/slog"
	"maps"
	"slices"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/hive/script"
	"github.com/cilium/hive/script/scripttest"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/identity/cache"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	testk8s "github.com/cilium/cilium/pkg/k8s/testutils"
	"github.com/cilium/cilium/pkg/k8s/version"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/policy"
	policycell "github.com/cilium/cilium/pkg/policy/cell"
	"github.com/cilium/cilium/pkg/policy/commands"
	"github.com/cilium/cilium/pkg/policy/compute"
	"github.com/cilium/cilium/pkg/proxy/proxyports"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/time"
)

var debug = flag.Bool("debug", false, "Enable debug logging")

func TestScript(t *testing.T) {
	// trigger.waiter and SelectorCache.handleUserNotifications do not shut
	// down on hive.Stop in production either.
	defer testutils.GoleakVerifyNone(t,
		testutils.GoleakIgnoreAnyFunction("github.com/cilium/cilium/pkg/trigger.(*Trigger).waiter"),
		testutils.GoleakIgnoreAnyFunction("github.com/cilium/cilium/pkg/policy.(*SelectorCache).handleUserNotifications"),
	)

	version.Force(testk8s.DefaultVersion)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	var opts []hivetest.LogOption
	if *debug {
		opts = append(opts, hivetest.LogLevel(slog.LevelDebug))
		logging.SetLogLevel(slog.LevelDebug)
	}

	log := hivetest.Logger(t, opts...)
	scripttest.Test(t,
		ctx,
		func(t testing.TB, args []string) *script.Engine {
			f := newTestFixture(t, log, nil)
			if slices.Contains(args, "--restored-cec-port") {
				// Model the listener kept by the old Envoy across an agent restart.
				const listener = "default/cec/listener"
				const port = uint16(18732)
				f.proxy.rules.restored = map[string]uint16{listener: port}
				health, _ := cell.NewSimpleHealth()
				require.Error(t, f.proxy.ports.RestoreProxyPorts(t.Context(), health), "the fixture restores from datapath rules")
				allocated, err := f.proxy.ports.AllocateCRDProxyPort(listener)
				require.NoError(t, err)
				require.Equal(t, port, allocated)
				f.proxy.ports.RestoreCRDProxyPort(listener, port)
				_, _, err = f.proxy.ports.GetProxyPort(listener)
				require.ErrorIs(t, err, proxyports.ErrProxyNotConfigured, "Envoy has not ACKed the port")
			}

			flags := pflag.NewFlagSet("", pflag.ContinueOnError)
			f.hive.RegisterFlags(flags)

			cmds, err := f.hive.ScriptCommands(log)
			require.NoError(t, err)
			maps.Insert(cmds, maps.All(script.DefaultCmds()))
			maps.Insert(cmds, maps.All(compute.PolicyComputerScriptCmds(f.computer.(*compute.IdentityPolicyComputer))))
			maps.Insert(cmds, maps.All(policy.RepositoryScriptCmds(f.repo)))
			maps.Insert(cmds, maps.All(identitymanager.ScriptCmds(f.idmgr.(*identitymanager.IdentityManager))))
			maps.Insert(cmds, maps.All(cache.ScriptCmds(f.allocator.(*cache.CachingIdentityAllocator))))
			maps.Insert(cmds, maps.All(policycell.PolicyImporterScriptCmds(f.importer.(*policycell.Importer))))
			maps.Insert(cmds, maps.All(endpointmanager.ScriptCmds(f.epm, f.templateEP)))
			maps.Insert(cmds, maps.All(policy.LookupFlowScriptCmds(log, f.repo, f.idmgr, f.allocator)))
			cmds["policy/policymap"] = commands.PolicyMapCmd(f.epm)
			return &script.Engine{
				Cmds:          cmds,
				RetryInterval: 10 * time.Millisecond,
			}
		}, []string{}, "testdata/*.txtar")
}

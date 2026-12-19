// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/cilium/cilium/pkg/cniconf"
	"github.com/cilium/cilium/pkg/common"
)

// Environment variables honored by the cni-uninstall.sh script that this
// command replaces. An explicitly provided flag always takes precedence.
const (
	cniUninstallEnvHostPrefix     = "HOST_PREFIX"
	cniUninstallDefaultHostPrefix = "/host"
	cniUninstallEnvCNIConfDir     = "CNI_CONF_DIR"
	cniUninstallEnvCustomCNIConf  = "CILIUM_CUSTOM_CNI_CONF"
)

const cniUninstallLongHelp = `Remove the active Cilium CNI configuration files from the CNI
configuration directory on the host, so that no Pods are scheduled on the
node while the Cilium agent is down.

The agent removes the configurations itself when it shuts down and the
` + "`cni-uninstall`" + ` option is set. Run this command to clean up a node by
hand, for example after an agent that was killed before it could clean up
after itself.

The removal is skipped entirely when the CNI configuration is managed
externally (` + "`custom-cni-conf`" + `). Configs belonging to other CNI
implementations have already been renamed to ` + "`*.cilium_bak`" + ` during agent
startup; restoring them is left to ` + "`cilium-dbg post-uninstall-cleanup`" + `.`

var cniUninstallCmd = newCniUninstallCmd()

func newCniUninstallCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cni-uninstall",
		Short: "Remove the active Cilium CNI configurations from the host",
		Long:  cniUninstallLongHelp,
		Run: func(cmd *cobra.Command, args []string) {
			common.RequireRootPrivilege("cni-uninstall")
			if err := runCniUninstall(cmd); err != nil {
				Fatalf("uninstalling CNI configuration: %s", err)
			}
		},
	}

	cmd.Flags().StringVar(&cniUninstallConfDir, "cni-conf-dir", "",
		"CNI configuration directory on the host (default: $CNI_CONF_DIR or $HOST_PREFIX/etc/cni/net.d, where HOST_PREFIX defaults to /host)")
	cmd.Flags().BoolVar(&cniUninstallCustomConf, "custom-cni-conf", false,
		"Skip removal when the CNI configuration is managed externally (default: $CILIUM_CUSTOM_CNI_CONF or false)")

	return cmd
}

var (
	cniUninstallConfDir    string
	cniUninstallCustomConf bool
)

func init() {
	RootCmd.AddCommand(cniUninstallCmd)
}

func runCniUninstall(cmd *cobra.Command) error {
	confDir := cniUninstallConfDir
	if !cmd.Flags().Changed("cni-conf-dir") {
		confDir = cniUninstallConfDirFromEnv()
	}

	customConf := cniUninstallCustomConf
	if !cmd.Flags().Changed("custom-cni-conf") {
		if val := os.Getenv(cniUninstallEnvCustomCNIConf); val != "" {
			customConf = val == "true"
		}
	}

	// Do not interact with the host's CNI directory when the user
	// specified they are managing CNI configs externally.
	if customConf {
		log.Info("CNI configuration is managed externally, not removing CNI configuration")
		return nil
	}

	return cniconf.RemoveCiliumConfigs(log, confDir)
}

// cniUninstallConfDirFromEnv resolves the CNI configuration directory from
// the CNI_CONF_DIR and HOST_PREFIX environment variables, mirroring
// cni-uninstall.sh.
func cniUninstallConfDirFromEnv() string {
	if dir := os.Getenv(cniUninstallEnvCNIConfDir); dir != "" {
		return dir
	}
	hostPrefix := os.Getenv(cniUninstallEnvHostPrefix)
	if hostPrefix == "" {
		hostPrefix = cniUninstallDefaultHostPrefix
	}
	return filepath.Join(hostPrefix, "etc", "cni", "net.d")
}

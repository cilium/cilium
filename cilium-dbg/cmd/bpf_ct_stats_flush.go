// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/cilium/cilium/pkg/common"
	"github.com/cilium/cilium/pkg/maps/ctmap"
)

// bpfCtStatsFlushCmd represents the bpf_ct_stats_flush command
var bpfCtStatsFlushCmd = &cobra.Command{
	Use:   "flush",
	Short: "Flush all connection tracking per-direction statistics",
	RunE: func(cmd *cobra.Command, args []string) error {
		common.RequireRootPrivilege("cilium bpf ct stats flush")
		ipv4, ipv6 := getIpEnableStatuses()
		var maps []ctmap.CtMap
		for _, m := range ctmap.Maps(ipv4, ipv6) {
			maps = append(maps, m)
		}
		cmd.SilenceUsage = true
		return flushCtStats(maps)
	},
}

func init() {
	bpfCtStatsCmd.AddCommand(bpfCtStatsFlushCmd)
}

func flushCtStats(maps []ctmap.CtMap) (errs error) {
	for _, m := range maps {
		path, err := ctmap.OpenCTMap(m)
		if err != nil {
			if !os.IsNotExist(err) {
				errs = errors.Join(errs, fmt.Errorf("open %s: %w", path, err))
			}
			continue
		}
		defer m.Close()

		sm := m.StatsMap()
		if sm == nil {
			continue
		}
		if err := sm.DeleteAll(); err != nil {
			errs = errors.Join(errs, fmt.Errorf("flush CT stats map %s: %w", sm.Name(), err))
			continue
		}
		fmt.Printf("Flushed CT stats from %s\n", sm.Name())
	}
	return
}

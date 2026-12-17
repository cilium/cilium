// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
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
	Run: func(cmd *cobra.Command, args []string) {
		common.RequireRootPrivilege("cilium bpf ct stats flush")
		ipv4, ipv6 := getIpEnableStatuses()
		var maps []ctmap.CtMap
		for _, m := range ctmap.Maps(ipv4, ipv6) {
			maps = append(maps, m)
		}
		flushCtStats(maps)
	},
}

func init() {
	bpfCtStatsCmd.AddCommand(bpfCtStatsFlushCmd)
}

func flushCtStats(maps []ctmap.CtMap) {
	for _, m := range maps {
		path, err := ctmap.OpenCTMap(m)
		if err != nil {
			if !os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "Unable to open %s: %s. Skipping.\n", path, err)
			}
			continue
		}
		defer m.Close()

		sm := m.StatsMap()
		if sm == nil {
			return
		}
		if err := sm.DeleteAll(); err != nil {
			fmt.Fprintf(os.Stderr, "Unable to flush CT stats BPF map %s: %s\n", sm.Name(), err)
			return
		}
		fmt.Printf("Flushed CT stats from %s\n", sm.Name())
	}
}

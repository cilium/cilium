// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/command"
	"github.com/cilium/cilium/pkg/common"
	"github.com/cilium/cilium/pkg/maps/ctmap"
)

// bpfCtStatsListCmd represents the bpf_ct_stats_list command
var bpfCtStatsListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List connection tracking per-direction statistics",
	Run: func(cmd *cobra.Command, args []string) {
		t, id, err := parseArgs(args)
		if err != nil {
			cmd.PrintErrf("Invalid argument: %s", err.Error())
			return
		}
		common.RequireRootPrivilege("cilium bpf ct stats list")
		dumpCtStats(getMaps(t, id))
	},
}

func init() {
	bpfCtStatsCmd.AddCommand(bpfCtStatsListCmd)
	command.AddOutputOption(bpfCtStatsListCmd)
}

func dumpCtStats(maps []ctmap.CtMap) {
	entries := make([]ctmap.StatsRecord, 0)

	for _, m := range maps {
		path, err := ctmap.OpenCTMap(m)
		if err != nil {
			if !os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "Unable to open %s: %s. Skipping.\n", path, err)
			}
			continue
		}
		defer m.Close()

		if sm := m.StatsMap(); sm != nil {
			callback := func(k bpf.MapKey, v bpf.MapValue) {
				key := k.(ctmap.StatsKey)
				value := v.(*ctmap.CtStats)
				record := ctmap.StatsRecord{Key: key, Value: value}
				if command.OutputOption() {
					entries = append(entries, record)
					return
				}
				var sb strings.Builder
				if record.Dump(&sb) {
					fmt.Println(sb.String())
				}
			}
			if err := sm.DumpWithCallback(callback); err != nil {
				fmt.Fprintf(os.Stderr, "Error while collecting CT stats BPF map %s entries: %s\n", sm.Name(), err)
			}
		}
	}

	if command.OutputOption() {
		if err := command.PrintOutput(entries); err != nil {
			os.Exit(1)
		}
	}
}

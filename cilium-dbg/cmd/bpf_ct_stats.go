// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import "github.com/spf13/cobra"

// bpfCtStatsCmd represents the bpf_ct_stats command
var bpfCtStatsCmd = &cobra.Command{
	Use:   "stats",
	Short: "Connection tracking per-direction statistics",
}

func init() {
	BPFCtCmd.AddCommand(bpfCtStatsCmd)
}

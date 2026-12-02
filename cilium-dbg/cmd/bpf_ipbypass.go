// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"github.com/spf13/cobra"
)

// BPFIPBypassCmd represents the bpf ipbypass command
var BPFIPBypassCmd = &cobra.Command{
	Use:   "ipbypass",
	Short: "Host addresses in the IP bypass maps",
}

func init() {
	BPFCmd.AddCommand(BPFIPBypassCmd)
}

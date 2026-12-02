// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/command"
	"github.com/cilium/cilium/pkg/common"
	"github.com/cilium/cilium/pkg/maps/ipbypass"
)

var bpfIPBypassListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List host addresses in the IP bypass maps",
	Run: func(cmd *cobra.Command, args []string) {
		common.RequireRootPrivilege("cilium bpf ipbypass list")

		addrs := []string{}
		found := false
		for _, open := range []func(*slog.Logger) (*bpf.Map, error){ipbypass.OpenMap4, ipbypass.OpenMap6} {
			m, err := open(log)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				Fatalf("error opening IP bypass map: %s", err)
			}
			defer m.Close()
			found = true

			if err := m.DumpWithCallback(func(k bpf.MapKey, _ bpf.MapValue) {
				addrs = append(addrs, k.String())
			}); err != nil {
				Fatalf("error dumping contents of map: %s", err)
			}
		}
		if !found {
			Fatalf("IP bypass maps not found, is IP bypass enabled?")
		}

		if command.OutputOption() {
			if err := command.PrintOutput(addrs); err != nil {
				Fatalf("error getting output of map in %s: %s", command.OutputOptionString(), err)
			}
			return
		}

		if len(addrs) == 0 {
			fmt.Fprintf(os.Stderr, "No entries found.\n")
			return
		}

		fmt.Println("IP ADDRESS")
		for _, addr := range addrs {
			fmt.Println(addr)
		}
	},
}

func init() {
	BPFIPBypassCmd.AddCommand(bpfIPBypassListCmd)
	command.AddOutputOption(bpfIPBypassListCmd)
}

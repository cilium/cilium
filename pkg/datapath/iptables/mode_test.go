// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package iptables

import (
	"context"
	"errors"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	utilexec "k8s.io/utils/exec"
	fakeexec "k8s.io/utils/exec/testing"
	"sigs.k8s.io/iptables-wrappers/pkg/xtables"
)

func TestSelectMode(t *testing.T) {
	errDetect := errors.New("could not find any kubelet iptables chains")

	tests := []struct {
		name      string
		mode      xtables.Mode
		detectErr error
		binaries  []string
		want      xtables.Mode
		wantProgs [2]string
	}{
		{
			name:      "detected nft",
			mode:      xtables.NFTMode,
			binaries:  []string{"iptables-nft", "iptables-legacy"},
			want:      xtables.NFTMode,
			wantProgs: [2]string{"iptables-nft", "ip6tables-nft"},
		},
		{
			name:      "detected legacy",
			mode:      xtables.LegacyMode,
			binaries:  []string{"iptables-nft", "iptables-legacy"},
			want:      xtables.LegacyMode,
			wantProgs: [2]string{"iptables-legacy", "ip6tables-legacy"},
		},
		{
			name:      "detection failed, falls back to nft",
			detectErr: errDetect,
			binaries:  []string{"iptables-nft", "iptables-legacy"},
			want:      xtables.NFTMode,
			wantProgs: [2]string{"iptables-nft", "ip6tables-nft"},
		},
		{
			name:      "no mode-specific binaries, uses plain binaries",
			detectErr: errDetect,
			want:      xtables.UnknownMode,
			wantProgs: [2]string{"iptables", "ip6tables"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := hivetest.Logger(t)
			execer := &fakeexec.FakeExec{
				LookPathFunc: func(file string) (string, error) {
					for _, b := range tt.binaries {
						if file == b {
							return "/usr/sbin/" + b, nil
						}
					}
					return "", errors.New("not found")
				},
			}
			detect := func(context.Context, utilexec.Interface) (xtables.Mode, error) {
				if tt.detectErr != nil {
					return xtables.UnknownMode, tt.detectErr
				}
				return tt.mode, nil
			}

			mode := selectMode(t.Context(), logger, execer, detect)
			require.Equal(t, tt.want, mode)

			ip4 := &ipt{logger: logger, prog: "iptables"}
			ip6 := &ipt{logger: logger, prog: "ip6tables"}
			ip4.setMode(mode)
			ip6.setMode(mode)
			require.Equal(t, tt.wantProgs, [2]string{ip4.getProg(), ip6.getProg()})
			require.Equal(t, tt.want, ip4.getMode())
		})
	}
}

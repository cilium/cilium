// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipamcell

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/ipam"
	"github.com/cilium/cilium/pkg/option"
)

func TestOnlyMasqueradeDefaultPoolRequiresBPFMasquerade(t *testing.T) {
	params := ipamParams{AgentConfig: &option.DaemonConfig{EnableBPFMasquerade: false}}
	_, err := newIPAddressManager(params, ipam.Config{OnlyMasqueradeDefaultPool: true})
	require.Error(t, err)
}

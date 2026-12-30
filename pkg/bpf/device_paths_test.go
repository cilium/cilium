// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bpf

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDevicePaths(t *testing.T) {
	require.Equal(t, filepath.Join("/bpffs", "devices", "eth0-123"), DeviceDir("/bpffs", "eth0.123"))
	require.Equal(t, filepath.Join("/bpffs", "devices", "eth0-123", "links"), DeviceLinksDir("/bpffs", "eth0.123"))
}

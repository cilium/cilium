// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bpf

import (
	"path/filepath"
	"strings"
)

// DeviceDir returns the bpffs directory for a network device.
func DeviceDir(base, deviceName string) string {
	// bpffs directory names cannot contain dots. Replacing them with hyphens
	// may cause collisions between names such as eth.0 and eth-0.
	return filepath.Join(base, "devices", strings.ReplaceAll(deviceName, ".", "-"))
}

// DeviceLinksDir returns the bpffs directory for a network device's links.
func DeviceLinksDir(base, deviceName string) string {
	return filepath.Join(DeviceDir(base, deviceName), "links")
}

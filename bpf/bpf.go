// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bpf

import (
	"embed"
)

//go:embed *.o
var Collections embed.FS

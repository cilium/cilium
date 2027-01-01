// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package types

import (
	"log/slog"
)

// Endpoint provides access endpoint configuration information that is necessary
// to compile and load the datapath.
type Endpoint interface {
	Config
	InterfaceName() string
	Logger(subsystem string) *slog.Logger
	StateDir() string
	GetK8sNamespace() string
	GetK8sPodName() string
	GetK8sPodUID() string
}

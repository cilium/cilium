// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"debug/elf"
	"encoding/hex"
	"errors"
)

// compilerEnv lists the environment variables that change what clang compiles.
var compilerEnv = []string{"CPATH", "C_INCLUDE_PATH", "CCC_OVERRIDE_OPTIONS"}

// datapathHash represents a unique enumeration of the datapath configuration.
type datapathHash []byte

// agentBuildID returns the Go build ID of the running binary.
func agentBuildID() ([]byte, error) {
	f, err := elf.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := f.Section(".note.go.buildid")
	if s == nil {
		return nil, errors.New("no Go build ID")
	}
	return s.Data()
}

func (d datapathHash) String() string {
	return hex.EncodeToString(d)
}

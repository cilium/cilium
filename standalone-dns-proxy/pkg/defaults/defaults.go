// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package defaults

const (
	// RuntimePath is the default path to the standalone DNS proxy runtime directory.
	// This is independent of Cilium's runtime directory to ensure SDP can start
	// regardless of Cilium's state.
	RuntimePath = "/var/run/standalone-dns-proxy"

	// CiliumRuntimePath is the path at which Cilium's runtime directory is mounted
	// into the standalone DNS proxy. It is used to reach the agent's FQDNData gRPC
	// socket, and must match the agent's --state-dir.
	CiliumRuntimePath = "/var/run/cilium"

	// ShellSockPath is the path to the UNIX domain socket exposing the debug shell
	ShellSockPath = RuntimePath + "/shell.sock"
)

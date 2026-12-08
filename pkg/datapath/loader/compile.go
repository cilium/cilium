// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"github.com/cilium/cilium/pkg/datapath/loader/types"
	"github.com/cilium/cilium/pkg/lock"
)

const (
	endpointPrefix = "bpf_lxc"
	endpointObj    = endpointPrefix + ".o"
	endpointConfig = endpointPrefix + ".json"

	hostEndpointPrefix = "bpf_host"
	hostEndpointObj    = hostEndpointPrefix + ".o"
	hostEndpointConfig = hostEndpointPrefix + ".json"

	xdpPrefix = "bpf_xdp"
	xdpObj    = xdpPrefix + ".o"
	xdpConfig = xdpPrefix + ".json"

	overlayPrefix = "bpf_overlay"
	overlayObj    = overlayPrefix + ".o"
	overlayConfig = overlayPrefix + ".json"

	wireguardPrefix = "bpf_wireguard"
	wireguardObj    = wireguardPrefix + ".o"
	wireguardConfig = wireguardPrefix + ".json"

	socketObj = "bpf_sock.o"
)

type compilationLock struct {
	lock.RWMutex
}

func NewCompilationLock() types.CompilationLock {
	return &compilationLock{}
}

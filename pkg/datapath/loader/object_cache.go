// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"fmt"
	"io"

	"github.com/cilium/ebpf"

	dpbpf "github.com/cilium/cilium/bpf"
)

type objectCache struct {
	endpoint     *ebpf.CollectionSpec
	hostEndpoint *ebpf.CollectionSpec
	xdp          *ebpf.CollectionSpec
	overlay      *ebpf.CollectionSpec
	wireguard    *ebpf.CollectionSpec
	socket       *ebpf.CollectionSpec
}

func newObjectCache() (*objectCache, error) {
	cache := &objectCache{}
	for _, obj := range []struct {
		name string
		spec **ebpf.CollectionSpec
	}{
		{endpointObj, &cache.endpoint},
		{hostEndpointObj, &cache.hostEndpoint},
		{xdpObj, &cache.xdp},
		{overlayObj, &cache.overlay},
		{wireguardObj, &cache.wireguard},
		{socketObj, &cache.socket},
	} {
		spec, err := loadEmbeddedSpec(obj.name)
		if err != nil {
			return nil, fmt.Errorf("cannot get the spec for %s: %w", obj.name, err)
		}
		*obj.spec = spec
	}
	return cache, nil
}

func loadEmbeddedSpec(name string) (*ebpf.CollectionSpec, error) {
	objFile, err := dpbpf.Collections.Open(name)
	if err != nil {
		return nil, fmt.Errorf("opening eBPF ELF %s: %w", name, err)
	}
	defer objFile.Close()

	spec, err := ebpf.LoadCollectionSpecFromReader(objFile.(io.ReaderAt))
	if err != nil {
		return nil, fmt.Errorf("loading eBPF ELF %s: %w", name, err)
	}
	return spec, nil
}

func (o *objectCache) getEndpointSpec() *ebpf.CollectionSpec {
	return o.endpoint.Copy()
}

func (o *objectCache) getHostEndpointSpec() *ebpf.CollectionSpec {
	return o.hostEndpoint.Copy()
}

func (o *objectCache) getXDPSpec() *ebpf.CollectionSpec {
	return o.xdp.Copy()
}

func (o *objectCache) getOverlaySpec() *ebpf.CollectionSpec {
	return o.overlay.Copy()
}

func (o *objectCache) getWireguardSpec() *ebpf.CollectionSpec {
	return o.wireguard.Copy()
}

func (o *objectCache) getSocketSpec() *ebpf.CollectionSpec {
	return o.socket.Copy()
}

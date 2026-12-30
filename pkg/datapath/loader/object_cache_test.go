// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
)

func TestObjectCacheCopies(t *testing.T) {
	cache, err := newObjectCache()
	require.NoError(t, err)

	for _, tt := range []struct {
		name string
		get  func() *ebpf.CollectionSpec
	}{
		{"endpoint", cache.getEndpointSpec},
		{"hostEndpoint", cache.getHostEndpointSpec},
		{"xdp", cache.getXDPSpec},
		{"overlay", cache.getOverlaySpec},
		{"wireguard", cache.getWireguardSpec},
		{"socket", cache.getSocketSpec},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := tt.get()
			// we are working on a copy
			require.NotEmpty(t, spec.Programs)
			spec.Programs = map[string]*ebpf.ProgramSpec{}
			// we get another copy from the original
			require.NotEmpty(t, tt.get().Programs)
		})
	}
}

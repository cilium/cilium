// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package resolver

import (
	"net/netip"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/hubble/resolver/types"
	"github.com/cilium/cilium/pkg/ipcache"
)

// IPGetter implements types.IPGetter using the IP cache.
type IPGetter struct {
	ipcache *ipcache.IPCache
}

func NewIPGetter(ipcache *ipcache.IPCache) types.IPGetter {
	return &IPGetter{ipcache: ipcache}
}

// GetK8sMetadata implements types.IPGetter.
func (g *IPGetter) GetK8sMetadata(ip netip.Addr) *ipcache.K8sMetadata {
	if g.ipcache == nil {
		return nil
	}
	return g.ipcache.GetK8sMetadata(ip)
}

// LookupSecIDByIP implements types.IPGetter.
func (g *IPGetter) LookupSecIDByIP(ip netip.Addr) (ipcache.Identity, bool) {
	if g.ipcache == nil {
		return ipcache.Identity{}, false
	}
	return g.ipcache.LookupSecIDByIP(ip)
}

// LookupHostIP implements types.IPGetter.
func (g *IPGetter) LookupHostIP(addr cmtypes.AddrCluster) (netip.Addr, bool) {
	if g.ipcache == nil {
		return netip.Addr{}, false
	}
	return g.ipcache.LookupHostIP(addr)
}

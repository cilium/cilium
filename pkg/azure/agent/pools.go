// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package agent

import (
	"net/netip"
	"slices"

	azureTypes "github.com/cilium/cilium/pkg/azure/types"
	"github.com/cilium/cilium/pkg/defaults"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipam"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
)

var poolAccessor = ipam.PoolSpecAccessors{
	UnreleasableCIDRs: func(node *ciliumv2.CiliumNode) []netip.Prefix {
		var cidrs []netip.Prefix
		for _, iface := range node.Status.Azure.Interfaces {
			// Primary IP configurations cannot be removed, even when
			// --azure-use-primary-address exposes them for allocation.
			if iface.IP.Is4() {
				cidrs = append(cidrs, netip.PrefixFrom(iface.IP.Addr, 32))
			}
			if name := node.Spec.Azure.InterfaceName; name != "" && name != iface.Name {
				for _, address := range iface.Addresses {
					if address.IP.Is4() {
						cidrs = append(cidrs, netip.PrefixFrom(address.IP.Addr, 32))
					}
				}
			}
		}
		return cidrs
	},
	FromResource: func(node *ciliumv2.CiliumNode) ipamTypes.IPAMPoolSpec {
		pools := node.Spec.IPAM.Pools

		if len(node.Status.Azure.Interfaces) == 0 {
			return pools
		}

		var cidrs []iputil.Prefix
		for _, iface := range node.Status.Azure.Interfaces {
			for _, address := range iface.Addresses {
				if address.State != azureTypes.StateSucceeded || !address.IP.IsValid() {
					continue
				}
				prefix := netip.PrefixFrom(address.IP.Addr, address.IP.BitLen())
				cidrs = append(cidrs, iputil.PrefixFrom(prefix))
			}
		}

		slices.SortFunc(cidrs, func(a, b iputil.Prefix) int {
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c
			}
			return a.Bits() - b.Bits()
		})
		pools.Allocated = []ipamTypes.IPAMPoolAllocation{
			{
				Pool:         defaults.IPAMDefaultIPPool,
				AllowFirstIP: true,
				AllowLastIP:  true,
				CIDRs:        cidrs,
			},
		}

		return pools
	},
	ToResource: func(node *ciliumv2.CiliumNode, spec ipamTypes.IPAMPoolSpec) bool {
		if !node.Spec.IPAM.Pools.DeepEqual(&spec) {
			node.Spec.IPAM.Pools = spec
			return true
		}
		return false
	},
}

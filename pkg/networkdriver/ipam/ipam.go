// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipam

import (
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/daemon/k8s"
	"github.com/cilium/cilium/pkg/ipam"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/networkdriver/config"
	"github.com/cilium/cilium/pkg/networkdriver/resourceippool"
	"github.com/cilium/cilium/pkg/option"
)

var Cell = cell.Group(
	resourceippool.Cell,
	cell.ProvidePrivate(newMultiPoolManager),
)

func newMultiPoolManager(
	Logger *slog.Logger,
	DaemonCfg *option.DaemonConfig,
	LocalNode k8s.LocalCiliumNodeResource,
	ClientSet k8sClient.Clientset,
	JobGroup job.Group,
	DB *statedb.DB,
	Pools statedb.Table[resourceippool.LocalResourceIPPool],
	driverConf config.Config,
) (*ipam.MultiPoolManager, error) {
	if !ClientSet.IsEnabled() || !driverConf.Enabled {
		return nil, nil
	}

	if !driverConf.IPv4Enabled && !driverConf.IPv6Enabled {
		return nil,
			fmt.Errorf("both IPv4 and IPv6 are disabled, at least one must be enabled to get IP addresses from pools")
	}

	// TODO: we need to implement the pre-allocation logic
	preallocMap, err := ipam.ParseMultiPoolPreAllocMap(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to allocate empty pre-allocation map: %w", err)
	}

	return ipam.NewMultiPoolManager(ipam.MultiPoolManagerParams{
		Logger:               Logger,
		IPv4Enabled:          driverConf.IPv4Enabled,
		IPv6Enabled:          driverConf.IPv6Enabled,
		CiliumNodeUpdateRate: DaemonCfg.IPAMCiliumNodeUpdateRate,
		PreallocMap:          preallocMap,
		Node:                 LocalNode,
		CNClient:             ClientSet.CiliumV2().CiliumNodes(),
		JobGroup:             JobGroup,
		PoolSpecAccessors:    ResourceMultiPoolAccessor,
		PrefixLengthForAddr:  poolCIDRPrefixLength(DB, Pools),
		CIDRRelease:          ipam.CIDRReleaseConfig{Enabled: true},
	}), nil
}

// poolCIDRPrefixLength returns an [ipam.PrefixLengthForAddrFn] that returns the prefix length of
// the pool CIDR containing the address.
func poolCIDRPrefixLength(db *statedb.DB,
	pools statedb.Table[resourceippool.LocalResourceIPPool]) ipam.PrefixLengthForAddrFn {
	return func(poolName ipam.Pool, addr netip.Addr) (int, error) {
		pool, _, found := pools.Get(db.ReadTxn(), resourceippool.TableByNameQuery(string(poolName)))
		if !found {
			return 0, fmt.Errorf("IP pool %q not found in stateDB table", poolName)
		}
		cidr, found := pool.GetContainingCIDR(addr)
		if !found {
			return 0, fmt.Errorf("no CIDR of IP pool %q contains address %s", poolName, addr)
		}
		return cidr.Bits(), nil
	}
}

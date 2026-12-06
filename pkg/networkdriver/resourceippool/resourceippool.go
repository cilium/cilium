// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resourceippool

import (
	"net/netip"
	"strings"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/index"
	"k8s.io/apimachinery/pkg/util/duration"

	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/k8s"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/synced"
	"github.com/cilium/cilium/pkg/k8s/utils"
	"github.com/cilium/cilium/pkg/networkdriver/config"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/time"
)

var Cell = cell.Group(
	cell.ProvidePrivate(newTableAndReflector),
)

// LocalResourceIPPool is Cilium's internal model of a CiliumResourceIPPool.
type LocalResourceIPPool struct {
	Name      string         `json:"name" yaml:"name"`
	IPv4CIDRs []netip.Prefix `json:"ipv4Cidrs,omitempty" yaml:"ipv4Cidrs,omitempty"`
	IPv6CIDRs []netip.Prefix `json:"ipv6Cidrs,omitempty" yaml:"ipv6Cidrs,omitempty"`

	// UpdatedAt is the time when [LocalResourceIPPool] was last updated, e.g. it shows when
	// last change was received from the api-server.
	UpdatedAt time.Time `json:"updatedAt" yaml:"updatedAt"`
}

// LongestPrefixCIDRMatch returns the pool CIDR, for the address family of addr, that qualifies as
// longest prefix match. If no CIDR matches, the returned boolean is set to false.
func (p LocalResourceIPPool) LongestPrefixCIDRMatch(addr netip.Addr) (netip.Prefix, bool) {
	cidrs := p.IPv6CIDRs
	if addr.Is4() {
		cidrs = p.IPv4CIDRs
	}

	var match netip.Prefix
	for _, cidr := range cidrs {
		if cidr.Contains(addr) && (!match.IsValid() || cidr.Bits() > match.Bits()) {
			match = cidr
		}
	}
	return match, match.IsValid()
}

func (p LocalResourceIPPool) TableHeader() []string {
	return []string{
		"Name",
		"IPv4",
		"IPv6",
		"Age",
	}
}

func (p LocalResourceIPPool) TableRow() []string {
	return []string{
		p.Name,
		showCIDRs(p.IPv4CIDRs),
		showCIDRs(p.IPv6CIDRs),
		duration.HumanDuration(time.Since(p.UpdatedAt)),
	}
}

// Statically check that LocalResourceIPPool implements statedb.TableWritable.
var _ statedb.TableWritable = LocalResourceIPPool{}

func showCIDRs(cidrs []netip.Prefix) string {
	var b strings.Builder
	for i, cidr := range cidrs {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(cidr.String())
	}
	return b.String()
}

const tableName = "k8s-cilium-resource-ippools"

var (
	tableByNameIndex = statedb.Index[LocalResourceIPPool, string]{
		Name: "name",
		FromObject: func(obj LocalResourceIPPool) index.KeySet {
			return index.NewKeySet(index.String(obj.Name))
		},
		FromKey:    index.String,
		FromString: index.FromString,
		Unique:     true,
	}

	// TableByNameQuery allows to query resource IP pools by name.
	TableByNameQuery = tableByNameIndex.Query
)

// newTableAndReflector returns a new statedb table holding resource IP pool information and
// associates a k8s reflector to it if k8s support is enabled.
func newTableAndReflector(jg job.Group, db *statedb.DB, cs client.Clientset,
	crdSync promise.Promise[synced.CRDSync],
	driverCfg config.Config) (statedb.Table[LocalResourceIPPool], error) {
	if !driverCfg.Enabled {
		return nil, nil
	}

	table, err := statedb.NewTable(db, tableName, tableByNameIndex)
	if err != nil {
		return nil, err
	}

	if !cs.IsEnabled() {
		return table, nil
	}

	reflCfg := newReflectorConfig(cs, crdSync, table)
	err = k8s.RegisterReflector(jg, db, reflCfg)
	return table, err
}

func newReflectorConfig(cs client.Clientset, crdSync promise.Promise[synced.CRDSync],
	pools statedb.RWTable[LocalResourceIPPool]) k8s.ReflectorConfig[LocalResourceIPPool] {
	lw := utils.ListerWatcherFromTyped(cs.CiliumV2alpha1().CiliumResourceIPPools())
	return k8s.ReflectorConfig[LocalResourceIPPool]{
		Name:          "cilium-resource-ip-pool-k8s-reflector",
		Table:         pools,
		ListerWatcher: lw,
		MetricScope:   "CiliumResourceIPPool",
		Transform:     toPool,
		CRDSync:       crdSync,
	}
}

// toPool transforms a v2alpha1.CiliumResourceIPPool into a LocalResourceIPPool.
func toPool(_ statedb.ReadTxn, obj any) (LocalResourceIPPool, bool) {
	pool, ok := obj.(*v2alpha1.CiliumResourceIPPool)
	if !ok {
		return LocalResourceIPPool{}, false
	}

	local := LocalResourceIPPool{Name: pool.Name, UpdatedAt: time.Now()}
	if pool.Spec.IPv4 != nil {
		local.IPv4CIDRs = unwrapCIDRs(pool.Spec.IPv4.CIDRs)
	}
	if pool.Spec.IPv6 != nil {
		local.IPv6CIDRs = unwrapCIDRs(pool.Spec.IPv6.CIDRs)
	}
	return local, true
}

func unwrapCIDRs(cidrs []iputil.Prefix) []netip.Prefix {
	unwrapped := make([]netip.Prefix, len(cidrs))
	for i, cidr := range cidrs {
		unwrapped[i] = cidr.Unwrap()
	}
	return unwrapped
}

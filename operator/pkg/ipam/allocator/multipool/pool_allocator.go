// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multipool

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/netip"
	"slices"
	"sort"

	"go4.org/netipx"

	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipam"
	"github.com/cilium/cilium/pkg/ipam/cidralloc"
	"github.com/cilium/cilium/pkg/ipam/cidrset"
	"github.com/cilium/cilium/pkg/ipam/types"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

type cidrPool struct {
	v4           []cidralloc.CIDRAllocator
	v6           []cidralloc.CIDRAllocator
	v4MaskSize   int
	v6MaskSize   int
	allowFirstIP bool
	allowLastIP  bool
}

type poolOptions struct {
	allowFirstIP bool
	allowLastIP  bool
}

type PoolOption func(*poolOptions)

func WithAllowFirstIP() PoolOption {
	return func(o *poolOptions) {
		o.allowFirstIP = true
	}
}

func WithAllowLastIP() PoolOption {
	return func(o *poolOptions) {
		o.allowLastIP = true
	}
}

type poolCIDRConfig struct {
	cidr           netip.Prefix
	reservedRanges []netipx.IPRange
}

type cidrSet map[netip.Prefix]struct{}

func (c cidrSet) CIDRSlice() []iputil.Prefix {
	cidrs := make([]iputil.Prefix, 0, len(c))
	for cidr := range c {
		cidrs = append(cidrs, iputil.PrefixFrom(cidr))
	}
	slices.SortFunc(cidrs, func(a, b iputil.Prefix) int { return a.Prefix.Compare(b.Prefix) })
	return cidrs
}

// availableAddrs returns the number of available addresses in this set.
func (c cidrSet) availableAddrs(allowFirstIP, allowLastIP bool) *big.Int {
	total := big.NewInt(0)
	for p := range c {
		total.Add(total, addrsInPrefix(p, allowFirstIP, allowLastIP))
	}
	return total
}

type cidrSets struct {
	v4           cidrSet
	v6           cidrSet
	allowFirstIP bool
	allowLastIP  bool
}

type poolToCIDRs map[string]cidrSets // poolName -> list of allocated CIDRs

type errAllocatorNotReady struct{}

var ErrAllocatorNotReady = errAllocatorNotReady{}

func (m errAllocatorNotReady) Error() string {
	return "allocator not ready"
}

func (m errAllocatorNotReady) Is(target error) bool {
	return errors.Is(target, ErrAllocatorNotReady)
}

// addrsInPrefix calculates the number of usable addresses in a prefix p, or 0 if p is not valid.
func addrsInPrefix(p netip.Prefix, allowFirstIP, allowLastIP bool) *big.Int {
	if !p.IsValid() {
		return big.NewInt(0)
	}

	// compute number of addresses in prefix, i.e. 2^bits
	addrs := new(big.Int)
	addrs.Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits()))

	if addrs.Cmp(big.NewInt(2)) <= 0 {
		return addrs
	}

	if !allowFirstIP {
		addrs.Sub(addrs, big.NewInt(1))
	}
	if !allowLastIP {
		addrs.Sub(addrs, big.NewInt(1))
	}
	if addrs.Sign() < 0 {
		return big.NewInt(0)
	}

	return addrs
}

type PoolAllocator struct {
	logger *slog.Logger

	ipv4Enabled, ipv6Enabled bool

	metrics *Metrics

	mutex   lock.RWMutex
	pools   map[string]cidrPool    // poolName -> pool
	nodes   map[string]poolToCIDRs // nodeName -> pool -> cidrs
	orphans map[string]poolToCIDRs // nodeName -> pool -> list of orphaned CIDRs (CIDRs allocated to nodes but missing their parent pool)
	ready   bool
}

func NewPoolAllocator(logger *slog.Logger, enableIPv4, enableIPv6 bool, metrics *Metrics) *PoolAllocator {
	return &PoolAllocator{
		logger:      logger,
		ipv4Enabled: enableIPv4,
		ipv6Enabled: enableIPv6,
		metrics:     metrics,
		pools:       map[string]cidrPool{},
		nodes:       map[string]poolToCIDRs{},
		orphans:     map[string]poolToCIDRs{},
	}
}

// updatePoolMetricsLocked recomputes and emits the total-blocks gauge for a
// single pool. The total only changes when a pool's CIDRs, mask or reserved
// ranges change, so this is called from UpsertPool. Caller must hold p.mutex.
func (p *PoolAllocator) updatePoolMetricsLocked(poolName string) {
	if !p.metrics.enabled() {
		return
	}
	pool, ok := p.pools[poolName]
	if !ok {
		p.metrics.deletePool(poolName)
		return
	}
	if p.ipv4Enabled {
		p.metrics.setPool(poolName, ipam.IPv4, totalBlocks(pool.v4))
	}
	if p.ipv6Enabled {
		p.metrics.setPool(poolName, ipam.IPv6, totalBlocks(pool.v6))
	}
}

// totalBlocks sums the CIDR-block capacity across a pool's family allocators.
func totalBlocks(allocators []cidralloc.CIDRAllocator) int {
	total := 0
	for _, a := range allocators {
		total += a.Capacity()
	}
	return total
}

func (p *PoolAllocator) RestoreFinished() {
	p.mutex.Lock()
	p.ready = true
	p.mutex.Unlock()
}

func (p *PoolAllocator) cleanupOrphans(node, pool string) {
	switch {
	case len(p.orphans[node][pool].v4) == 0 && len(p.orphans[node][pool].v6) == 0:
		delete(p.orphans[node], pool)
		if len(p.orphans[node]) == 0 {
			delete(p.orphans, node)
		}
	case len(p.orphans[node][pool].v4) == 0:
		cidrs := p.orphans[node][pool]
		p.orphans[node][pool] = cidrSets{
			v6:           cidrs.v6,
			allowFirstIP: cidrs.allowFirstIP,
			allowLastIP:  cidrs.allowLastIP,
		}
	case len(p.orphans[node][pool].v6) == 0:
		cidrs := p.orphans[node][pool]
		p.orphans[node][pool] = cidrSets{
			v4:           cidrs.v4,
			allowFirstIP: cidrs.allowFirstIP,
			allowLastIP:  cidrs.allowLastIP,
		}
	}
}

func (p *PoolAllocator) unorphanCIDR(isV6 bool, node, pool string, cidr netip.Prefix) error {
	p.logger.Info(
		"CIDR from pool already in use by node, marking it as allocated",
		logfields.CIDR, cidr,
		logfields.PoolName, pool,
		logfields.Node, node,
	)
	if err := p.occupyCIDR(node, pool, cidr); err != nil {
		return fmt.Errorf("unable to mark orphaned CIDR %s still used by node %s as allocated: %w", cidr, node, err)
	}
	if isV6 {
		delete(p.orphans[node][pool].v6, cidr)
	} else {
		delete(p.orphans[node][pool].v4, cidr)
	}
	return nil
}

func (p *PoolAllocator) reconcileOrphanCIDRs(pool string, v4, v6 []cidralloc.CIDRAllocator) error {
	var errs []error
	for node, cidrs := range p.orphans {
		for pool, cidrSets := range cidrs {
			for cidr := range cidrSets.v4 {
				if containsCIDR(v4, cidr) {
					errs = append(errs, p.unorphanCIDR(false, node, pool, cidr))
				}
			}
			for cidr := range cidrSets.v6 {
				if containsCIDR(v6, cidr) {
					errs = append(errs, p.unorphanCIDR(true, node, pool, cidr))
				}
			}
		}

		p.cleanupOrphans(node, pool)
	}
	return errors.Join(errs...)
}

// nodePoolsCIDRsDeleter deletes CIDRs from node pools (see PoolAllocator.computeNewCIDRSets).
type nodePoolsCIDRsDeleter func()

// computeNewCIDRSets computes the new list of CIDRs based on the current ones and the new ones
// requested by the user. Notice that deleted CIDRs are not removed from node pools, and must
// explicitly be deleted by calling the returned nodePoolsCIDRsDeleter function.
func (p *PoolAllocator) computeNewCIDRSets(isV6 bool, prevCIDRSets []cidralloc.CIDRAllocator, newCIDRs []netip.Prefix, maskSize int) ([]cidralloc.CIDRAllocator, nodePoolsCIDRsDeleter, error) {
	cidrSets := slices.Clone(prevCIDRSets)

	var newCIDRSets []cidralloc.CIDRAllocator
	var alloc []string

	// Allocate new CIDR set for each CIDR not yet in the pool.
	for _, cidr := range newCIDRs {
		if !hasCIDR(cidrSets, cidr) {
			alloc = append(alloc, cidr.String())
		}
	}
	if len(alloc) > 0 {
		var err error
		newCIDRSets, err = cidrset.NewCIDRSets(isV6, alloc, maskSize)
		if err != nil {
			return nil, nil, err
		}
	}

	var errs []error

	var nodePoolCIDRDeleterFns []func()

	// Compute the list of CIDRs that must be deleted from node pools, because not contained in the
	// new list of CIDRs.
	for i, oldCIDR := range cidrSets {
		if oldCIDR == nil {
			continue
		}
		if slices.ContainsFunc(newCIDRs, oldCIDR.IsClusterCIDR) {
			continue
		}

		cidrSets[i] = nil

		for node, pools := range p.nodes {
			for pool, allocatedCIDRSets := range pools {
				var cidrs cidrSet
				if isV6 {
					cidrs = allocatedCIDRSets.v6
				} else {
					cidrs = allocatedCIDRSets.v4
				}

				for cidr := range cidrs {
					if !oldCIDR.InRange(cidr) {
						continue
					}
					allocated, err := oldCIDR.IsAllocated(cidr)
					if err != nil {
						errs = append(errs, err)
						continue
					}
					if !allocated {
						continue
					}
					p.logger.Warn(
						"CIDR from pool still in use by node",
						logfields.CIDR, cidr,
						logfields.PoolName, pool,
						logfields.Node, node,
					)
					nodePoolCIDRDeleterFns = append(nodePoolCIDRDeleterFns, func() {
						p.markOrphan(node, pool, cidr, allocatedCIDRSets.allowFirstIP, allocatedCIDRSets.allowLastIP)
						delete(cidrs, cidr)
					})
				}
			}
		}
	}

	nodePoolsCIDRsDeleter := nodePoolsCIDRsDeleter(func() {
		for _, nodePoolCIDRDeleterFn := range nodePoolCIDRDeleterFns {
			nodePoolCIDRDeleterFn()
		}
	})

	cidrSets = slices.DeleteFunc(cidrSets, func(a cidralloc.CIDRAllocator) bool { return a == nil })
	cidrSets = append(cidrSets, newCIDRSets...)

	// Check that the updated list of CIDRs has no overlaps.
	if err := checkCIDRSetsOverlap(cidrSets); err != nil {
		return nil, nil, err
	}

	return cidrSets, nodePoolsCIDRsDeleter, errors.Join(errs...)
}

// checkCIDRSetsOverlap checks that there is no overlap among the CIDR of the provided list,
// returning an error otherwise.
func checkCIDRSetsOverlap(cidrSets []cidralloc.CIDRAllocator) error {
	for i := range cidrSets {
		for j := i + 1; j < len(cidrSets); j++ {
			if cidrSets[j].InRange(cidrSets[i].Prefix()) {
				return fmt.Errorf("CIDR %s overlaps with %s", cidrSets[j], cidrSets[i])
			}
		}
	}
	return nil
}

func cidrPrefixes(cidrs []poolCIDRConfig) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(cidrs))

	for i := range cidrs {
		cidrConfig := &cidrs[i]
		prefixes = append(prefixes, cidrConfig.cidr)
	}

	return prefixes
}

type rangesReservation struct {
	allocator cidralloc.CIDRAllocator
	ranges    cidralloc.RangesToReserve
}

// computeRangesToReserve computes, for each allocator, the ranges that must be reserved.
func computeRangesToReserve(allocators []cidralloc.CIDRAllocator, cidrs []poolCIDRConfig) ([]rangesReservation, error) {
	reservedRanges := make(map[netip.Prefix][]netipx.IPRange, len(cidrs))
	for i := range cidrs {
		cidrConfig := &cidrs[i]
		reservedRanges[cidrConfig.cidr] = cidrConfig.reservedRanges
	}

	allocatorsRangesToReserve := make([]rangesReservation, 0, len(reservedRanges))
	for i := range allocators {
		prefix := allocators[i].Prefix()
		rangesToReserve, err := allocators[i].ComputeRangesToReserve(reservedRanges[prefix])
		if err != nil {
			return nil, fmt.Errorf("failed to compute ranges to reserve for CIDR %s: %w", prefix, err)
		}

		allocatorsRangesToReserve = append(allocatorsRangesToReserve, rangesReservation{
			allocator: allocators[i],
			ranges:    rangesToReserve,
		})
	}

	return allocatorsRangesToReserve, nil
}

func validateExistingPool(pool cidrPool, ipv4MaskSize, ipv6MaskSize int, options poolOptions) error {
	if pool.v4MaskSize != ipv4MaskSize {
		return fmt.Errorf("cannot change IPv4 mask size")
	}
	if pool.v6MaskSize != ipv6MaskSize {
		return fmt.Errorf("cannot change IPv6 mask size")
	}
	if pool.allowFirstIP != options.allowFirstIP {
		return fmt.Errorf("cannot change allowFirstIP")
	}
	if pool.allowLastIP != options.allowLastIP {
		return fmt.Errorf("cannot change allowLastIP")
	}
	return nil
}

func (p *PoolAllocator) UpsertPool(poolName string, ipv4CIDRs []poolCIDRConfig, ipv4MaskSize int, ipv6CIDRs []poolCIDRConfig, ipv6MaskSize int, opts ...PoolOption) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	defer p.updatePoolMetricsLocked(poolName)

	var options poolOptions
	for _, opt := range opts {
		opt(&options)
	}

	var v4Prev []cidralloc.CIDRAllocator
	var v6Prev []cidralloc.CIDRAllocator

	pool, exists := p.pools[poolName]
	if exists {
		if err := validateExistingPool(pool, ipv4MaskSize, ipv6MaskSize, options); err != nil {
			return fmt.Errorf("validation failed for existing pool %q: %w", poolName, err)
		}
		v4Prev = pool.v4
		v6Prev = pool.v6
	}

	ipv4Prefixes := cidrPrefixes(ipv4CIDRs)
	ipv6Prefixes := cidrPrefixes(ipv6CIDRs)

	v4, nodePoolsV4CIDRsDeleter, err := p.computeNewCIDRSets(false, v4Prev, ipv4Prefixes, ipv4MaskSize)
	if err != nil {
		return err
	}

	v6, nodePoolsV6CIDRsDeleter, err := p.computeNewCIDRSets(true, v6Prev, ipv6Prefixes, ipv6MaskSize)
	if err != nil {
		return err
	}

	v4RangesToReserve, err := computeRangesToReserve(v4, ipv4CIDRs)
	if err != nil {
		return err
	}
	v6RangesToReserve, err := computeRangesToReserve(v6, ipv6CIDRs)
	if err != nil {
		return err
	}

	nodePoolsV4CIDRsDeleter()
	nodePoolsV6CIDRsDeleter()
	for _, rangesToReserve := range v4RangesToReserve {
		rangesToReserve.allocator.SetReservedRanges(rangesToReserve.ranges)
	}
	for _, rangesToReserve := range v6RangesToReserve {
		rangesToReserve.allocator.SetReservedRanges(rangesToReserve.ranges)
	}

	p.pools[poolName] = cidrPool{
		v4:           v4,
		v6:           v6,
		v4MaskSize:   ipv4MaskSize,
		v6MaskSize:   ipv6MaskSize,
		allowFirstIP: options.allowFirstIP,
		allowLastIP:  options.allowLastIP,
	}

	return p.reconcileOrphanCIDRs(poolName, v4, v6)
}

// DeletePool deletes a pool from p. No new allocations to nodes will be made
// from the pool and all internal bookkeeping is removed. However, nodes will
// still retain their in-flight CIDRs until next time the respective CiliumNode
// is updated. Deleting a non-existing pool (e.g. one which failed to be
// upserted) is a no-op.
func (p *PoolAllocator) DeletePool(poolName string) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	defer p.metrics.deletePool(poolName)

	if _, exists := p.pools[poolName]; !exists {
		return nil
	}

	for node, pools := range p.nodes {
		cidrSets, found := pools[poolName]
		if !found {
			continue
		}
		p.logger.Warn(
			"pool still in use by node",
			logfields.PoolName, poolName,
			logfields.Node, node,
		)
		delete(p.nodes[node], poolName)
		for cidr := range cidrSets.v4 {
			p.markOrphan(node, poolName, cidr, cidrSets.allowFirstIP, cidrSets.allowLastIP)
		}
		for cidr := range cidrSets.v6 {
			p.markOrphan(node, poolName, cidr, cidrSets.allowFirstIP, cidrSets.allowLastIP)
		}
	}

	delete(p.pools, poolName)
	return nil
}

func (p *PoolAllocator) AllocateToNode(nodeName string, pools types.IPAMPoolSpec) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	// We first need to check for CIDRs which we want to occupy, i.e. mark as
	// allocated to the node. This needs to happen before allocations, to avoid
	// handing out the same CIDR twice.
	var err error

	allocatedSet := make(map[string]map[netip.Prefix]struct{}, len(pools.Allocated))
	for _, allocatedPool := range pools.Allocated {
		allocatedSet[allocatedPool.Pool] = make(map[netip.Prefix]struct{}, len(allocatedPool.CIDRs))

		for _, c := range allocatedPool.CIDRs {
			if !c.IsValid() {
				err = errors.Join(err,
					fmt.Errorf("invalid CIDR %q in pool %q", c, ipam.TruncatePoolName(allocatedPool.Pool)))
				continue
			}
			prefix := c.Prefix

			if _, found := p.pools[allocatedPool.Pool]; found {
				if occupyErr := p.occupyCIDR(nodeName, allocatedPool.Pool, prefix); occupyErr != nil {
					err = errors.Join(err, occupyErr)
				}
			} else {
				// pool cannot be found: it must be a pool deleted before the operator restarted.
				// Mark the CIDR as orphan to preserve node allocations.
				p.markOrphan(nodeName, allocatedPool.Pool, prefix, allocatedPool.AllowFirstIP, allocatedPool.AllowLastIP)
				err = errors.Join(err,
					fmt.Errorf("unable to find pool %s, prefix %s is still allocated to the node but is marked as orphan",
						ipam.TruncatePoolName(allocatedPool.Pool), prefix))
			}

			allocatedSet[allocatedPool.Pool][prefix] = struct{}{}
		}
	}

	// release any cidrs no longer present in allocatedPool
	for poolName := range p.nodes[nodeName] {
		retainErrs := p.retainCIDRs(nodeName, poolName, allocatedSet[poolName])
		if retainErrs != nil {
			err = errors.Join(err, retainErrs)
		}
	}
	// release any orphan cidrs no longer present in allocatedPool
	for poolName := range p.orphans[nodeName] {
		retainErrs := p.retainOrphanCIDRs(nodeName, poolName, allocatedSet[poolName])
		if retainErrs != nil {
			err = errors.Join(err, retainErrs)
		}
	}

	// Delay allocation until we have occupied the CIDRs of all existing nodes.
	// The node manager will call us again once it has ensured that all nodes
	// had their CIDRs occupied, after which p.ready will be set to true
	if !p.ready {
		return ErrAllocatorNotReady
	}

	for _, reqPool := range pools.Requested {
		allocatedCIDRs := p.nodes[nodeName][reqPool.Pool]
		pool, ok := p.pools[reqPool.Pool]
		allowFirstIP := ok && pool.allowFirstIP
		allowLastIP := ok && pool.allowLastIP

		if p.ipv4Enabled {
			neededIPv4Addrs := big.NewInt(int64(reqPool.Needed.IPv4Addrs))
			toAllocate := neededIPv4Addrs.Sub(neededIPv4Addrs, allocatedCIDRs.v4.availableAddrs(allowFirstIP, allowLastIP))

			if allocErr := p.allocateCIDRs(nodeName, reqPool.Pool, ipam.IPv4, toAllocate); allocErr != nil {
				err = errors.Join(err,
					fmt.Errorf("failed to allocate ipv4 address for node %q from pool %q: %w",
						nodeName, ipam.TruncatePoolName(reqPool.Pool), allocErr))
			}
		}
		if p.ipv6Enabled {
			neededIPv6Addrs := big.NewInt(int64(reqPool.Needed.IPv6Addrs))
			toAllocate := neededIPv6Addrs.Sub(neededIPv6Addrs, allocatedCIDRs.v6.availableAddrs(allowFirstIP, allowLastIP))

			if allocErr := p.allocateCIDRs(nodeName, reqPool.Pool, ipam.IPv6, toAllocate); allocErr != nil {
				err = errors.Join(err,
					fmt.Errorf("failed to allocate ipv6 address for node %q from pool %q: %w",
						nodeName, ipam.TruncatePoolName(reqPool.Pool), allocErr))
			}
		}
	}
	return err
}

func (p *PoolAllocator) ReleaseNode(nodeName string) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	// Release CIDRs back into pools
	var err error
	for poolName, cidrs := range p.nodes[nodeName] {
		pool, ok := p.pools[poolName]
		if !ok {
			err = errors.Join(err,
				fmt.Errorf("cannot release from non-existing pool: %s", poolName))
			continue
		}

		for cidr := range cidrs.v4 {
			err = errors.Join(err, releaseCIDR(pool.v4, cidr))
		}
		for cidr := range cidrs.v6 {
			err = errors.Join(err, releaseCIDR(pool.v6, cidr))
		}
	}

	// Remove bookkeeping for this node
	delete(p.nodes, nodeName)

	return err
}

func (p *PoolAllocator) AllocatedPools(targetNode string) (pools []types.IPAMPoolAllocation) {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	// we have to aggregate CIDRs allocated from existing pools as well as orphan CIDRs
	poolToCIDRs := poolToCIDRs{}
	for _, poolName := range append(
		slices.Collect(maps.Keys(p.nodes[targetNode])),
		slices.Collect(maps.Keys(p.orphans[targetNode]))...,
	) {
		if _, found := poolToCIDRs[poolName]; found {
			continue
		}
		sets := cidrSets{v4: cidrSet{}, v6: cidrSet{}}
		if nodeSets, ok := p.nodes[targetNode][poolName]; ok {
			sets.allowFirstIP = nodeSets.allowFirstIP
			sets.allowLastIP = nodeSets.allowLastIP
			maps.Copy(sets.v4, nodeSets.v4)
			maps.Copy(sets.v6, nodeSets.v6)
		}
		if orphanSets, ok := p.orphans[targetNode][poolName]; ok {
			if len(sets.v4) == 0 && len(sets.v6) == 0 {
				sets.allowFirstIP = orphanSets.allowFirstIP
				sets.allowLastIP = orphanSets.allowLastIP
			}
			maps.Copy(sets.v4, orphanSets.v4)
			maps.Copy(sets.v6, orphanSets.v6)
		}

		poolToCIDRs[poolName] = sets
	}

	for poolName, cidrs := range poolToCIDRs {
		v4CIDRs := cidrs.v4.CIDRSlice()
		v6CIDRs := cidrs.v6.CIDRSlice()

		pools = append(pools, types.IPAMPoolAllocation{
			Pool:         poolName,
			AllowFirstIP: cidrs.allowFirstIP,
			AllowLastIP:  cidrs.allowLastIP,
			CIDRs:        append(v4CIDRs, v6CIDRs...),
		})
	}

	sort.Slice(pools, func(i, j int) bool {
		return pools[i].Pool < pools[j].Pool
	})

	return pools
}

func (p *PoolAllocator) isAllocated(targetNode, sourcePool string, cidr netip.Prefix) bool {
	var found bool
	switch {
	case cidr.Addr().Is4():
		_, found = p.nodes[targetNode][sourcePool].v4[cidr]
	case cidr.Addr().Is6():
		_, found = p.nodes[targetNode][sourcePool].v6[cidr]
	}
	return found
}

func (p *PoolAllocator) markAllocated(targetNode, sourcePool string, cidr netip.Prefix) {
	pools, ok := p.nodes[targetNode]
	if !ok {
		pools = poolToCIDRs{}
		p.nodes[targetNode] = pools
	}

	cidrs, ok := pools[sourcePool]
	if !ok {
		pool := p.pools[sourcePool]
		cidrs = cidrSets{
			v4:           cidrSet{},
			v6:           cidrSet{},
			allowFirstIP: pool.allowFirstIP,
			allowLastIP:  pool.allowLastIP,
		}
		pools[sourcePool] = cidrs
	}

	switch {
	case cidr.Addr().Is4():
		cidrs.v4[cidr] = struct{}{}
	case cidr.Addr().Is6():
		cidrs.v6[cidr] = struct{}{}
	}
}

func (p *PoolAllocator) markReleased(targetNode, sourcePool string, cidr netip.Prefix) {
	pools, ok := p.nodes[targetNode]
	if !ok {
		return
	}

	cidrs, ok := pools[sourcePool]
	if !ok {
		return
	}

	switch {
	case cidr.Addr().Is4():
		delete(cidrs.v4, cidr)
	case cidr.Addr().Is6():
		delete(cidrs.v6, cidr)
	}

	// remove pool reference if it is now empty
	if len(cidrs.v4) == 0 && len(cidrs.v6) == 0 {
		delete(pools, sourcePool)
	}
}

func (p *PoolAllocator) isOrphan(targetNode, sourcePool string, cidr netip.Prefix) bool {
	var found bool
	switch {
	case cidr.Addr().Is4():
		_, found = p.orphans[targetNode][sourcePool].v4[cidr]
	case cidr.Addr().Is6():
		_, found = p.orphans[targetNode][sourcePool].v6[cidr]
	}
	return found
}

func (p *PoolAllocator) markOrphan(targetNode string, sourcePool string, cidr netip.Prefix, allowFirstIP, allowLastIP bool) {
	pools, ok := p.orphans[targetNode]
	if !ok {
		pools = poolToCIDRs{}
		p.orphans[targetNode] = pools
	}

	cidrs, ok := pools[sourcePool]
	if !ok {
		cidrs = cidrSets{
			v4:           cidrSet{},
			v6:           cidrSet{},
			allowFirstIP: allowFirstIP,
			allowLastIP:  allowLastIP,
		}
		pools[sourcePool] = cidrs
	}

	switch {
	case cidr.Addr().Is4():
		cidrs.v4[cidr] = struct{}{}
	case cidr.Addr().Is6():
		cidrs.v6[cidr] = struct{}{}
	}
}

func (p *PoolAllocator) markReleasedOrphan(targetNode, sourcePool string, cidr netip.Prefix) {
	pools, ok := p.orphans[targetNode]
	if !ok {
		return
	}

	cidrs, ok := pools[sourcePool]
	if !ok {
		return
	}

	switch {
	case cidr.Addr().Is4():
		delete(cidrs.v4, cidr)
	case cidr.Addr().Is6():
		delete(cidrs.v6, cidr)
	}

	p.cleanupOrphans(targetNode, sourcePool)
}

// allocateCIDRs allocates additional IPs from the sourcePool to the targetNode.
// The number of to be allocated IPs in toAllocate may be zero or negative, in
// which case this function is a no-op.
func (p *PoolAllocator) allocateCIDRs(targetNode, sourcePool string, family ipam.Family, toAllocate *big.Int) error {
	zero := new(big.Int)
	if toAllocate.Cmp(zero) <= 0 {
		return nil // nothing to allocate
	}

	pool, ok := p.pools[sourcePool]
	if !ok {
		return fmt.Errorf("cannot allocate from non-existing pool: %s", ipam.TruncatePoolName(sourcePool))
	}

	p.logger.Debug(
		"allocating cidr",
		logfields.TargetNode, targetNode,
		logfields.SourcePool, sourcePool,
		logfields.Family, family,
		logfields.ToAllocate, toAllocate,
	)

	for toAllocate.Cmp(zero) > 0 {
		cidr, err := pool.allocCIDR(family)
		if err != nil {
			return err
		}

		p.markAllocated(targetNode, sourcePool, cidr)
		toAllocate.Sub(toAllocate, addrsInPrefix(cidr, pool.allowFirstIP, pool.allowLastIP))
	}

	return nil
}

func (p *PoolAllocator) occupyCIDR(targetNode, sourcePool string, cidr netip.Prefix) error {
	// avoid allocating CIDRs twice
	if p.isAllocated(targetNode, sourcePool, cidr) {
		return nil
	}

	p.logger.Debug(
		"occupying cidr",
		logfields.TargetNode, targetNode,
		logfields.SourcePool, sourcePool,
		logfields.CIDR, cidr,
	)

	pool, ok := p.pools[sourcePool]
	if !ok {
		return fmt.Errorf("cannot reuse from non-existing pool: %s", ipam.TruncatePoolName(sourcePool))
	}

	err := pool.occupyCIDR(cidr)
	if err != nil {
		return fmt.Errorf("unable to reuse from pool %s: %w", ipam.TruncatePoolName(sourcePool), err)
	}

	p.markAllocated(targetNode, sourcePool, cidr)

	return nil
}

// retainCIDRs releases all CIDRs in sourcePool of targetNode if they are _not_ present in the retain set
func (p *PoolAllocator) retainCIDRs(targetNode, sourcePool string, retain map[netip.Prefix]struct{}) (err error) {
	for prefix := range p.nodes[targetNode][sourcePool].v4 {
		if _, ok := retain[prefix]; ok {
			continue
		}

		releaseErr := p.releaseCIDR(targetNode, sourcePool, prefix)
		if releaseErr != nil {
			err = errors.Join(err, releaseErr)
		}
	}
	for prefix := range p.nodes[targetNode][sourcePool].v6 {
		if _, ok := retain[prefix]; ok {
			continue
		}

		releaseErr := p.releaseCIDR(targetNode, sourcePool, prefix)
		if releaseErr != nil {
			err = errors.Join(err, releaseErr)
		}
	}

	return err
}

// retainOrphanCIDRs releases all orphan CIDRs in sourcePool of targetNode if they are _not_ present in the retain set
func (p *PoolAllocator) retainOrphanCIDRs(targetNode, sourcePool string, retain map[netip.Prefix]struct{}) (err error) {
	for prefix := range p.orphans[targetNode][sourcePool].v4 {
		if _, ok := retain[prefix]; ok {
			continue
		}

		releaseErr := p.releaseOrphanCIDR(targetNode, sourcePool, prefix)
		if releaseErr != nil {
			err = errors.Join(err, releaseErr)
		}
	}
	for prefix := range p.orphans[targetNode][sourcePool].v6 {
		if _, ok := retain[prefix]; ok {
			continue
		}

		releaseErr := p.releaseOrphanCIDR(targetNode, sourcePool, prefix)
		if releaseErr != nil {
			err = errors.Join(err, releaseErr)
		}
	}

	return err
}

func (p *PoolAllocator) releaseCIDR(targetNode, sourcePool string, cidr netip.Prefix) error {
	// do not release CIDRs not allocated to the node
	if !p.isAllocated(targetNode, sourcePool, cidr) {
		return nil
	}

	p.logger.Debug(
		"releasing cidr",
		logfields.TargetNode, targetNode,
		logfields.SourcePool, sourcePool,
		logfields.CIDR, cidr,
	)

	pool, ok := p.pools[sourcePool]
	if !ok {
		return fmt.Errorf("cannot release from non-existing pool: %s", ipam.TruncatePoolName(sourcePool))
	}

	err := pool.releaseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("unable to release from pool %s: %w", ipam.TruncatePoolName(sourcePool), err)
	}

	p.markReleased(targetNode, sourcePool, cidr)

	return nil
}

func (p *PoolAllocator) releaseOrphanCIDR(targetNode, sourcePool string, cidr netip.Prefix) error {
	// do not release orphan CIDRs not previously allocated to the node
	if !p.isOrphan(targetNode, sourcePool, cidr) {
		return nil
	}

	p.logger.Debug(
		"releasing orphan cidr",
		logfields.TargetNode, targetNode,
		logfields.SourcePool, sourcePool,
		logfields.CIDR, cidr,
	)

	p.markReleasedOrphan(targetNode, sourcePool, cidr)

	return nil
}

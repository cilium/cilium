// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package resolver

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/cilium/statedb"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/hubble/resolver/types"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/rate"
	"github.com/cilium/cilium/pkg/time"
)

type clusterAddrKey struct {
	cluster string
	addr    netip.Addr
}

type nodeAddrEntry struct {
	labels []string
	// ambiguous is set when multiple distinct nodes advertise the same address
	// within a lookup scope (e.g., overlapping ClusterMesh IPs or shared router
	// addresses). Lookups for ambiguous entries return nil rather than
	// attributing labels from an arbitrary node.
	ambiguous bool
}

type nodeLabelsSnapshot struct {
	byAddr          map[netip.Addr]nodeAddrEntry
	byClusterAddr   map[clusterAddrKey]nodeAddrEntry
	clusterIDByName map[string]uint32
	localClusterID  uint32
}

// cachedNodeLabels holds the subset of Node fields that affect the lookup
// snapshot. Keep (cachedNodeLabels).equal in sync when adding or removing
// fields here, as equal is used to skip rebuilding the immutable snapshot
// when unrelated Node fields change.
type cachedNodeLabels struct {
	cluster   string
	clusterID uint32
	isLocal   bool
	addrs     []netip.Addr
	labels    []string
}

// NodeLabelsWatcher implements types.NodeLabelsGetter by watching the StateDB
// node table and publishing an immutable address-to-labels snapshot for
// lock-free, allocation-free lookups on the Hubble flow decoding path.
type NodeLabelsWatcher struct {
	ipGetter types.IPGetter
	snapshot atomic.Pointer[nodeLabelsSnapshot]
}

var _ types.NodeLabelsGetter = (*NodeLabelsWatcher)(nil)

// NewNodeLabelsWatcher constructs a NodeLabelsWatcher backed by ipGetter.
func NewNodeLabelsWatcher(ipGetter types.IPGetter) *NodeLabelsWatcher {
	return &NodeLabelsWatcher{
		ipGetter: ipGetter,
	}
}

// Run subscribes to changes on nodes and keeps the lookup snapshot up to date
// until ctx is cancelled.
func (w *NodeLabelsWatcher) Run(ctx context.Context, db *statedb.DB, nodes statedb.Table[*node.Node]) error {
	wtxn := db.WriteTxn(nodes)
	changes, err := nodes.Changes(wtxn)
	wtxn.Commit()
	if err != nil {
		return err
	}
	defer changes.Close()
	defer w.snapshot.Store(nil)

	limiter := rate.NewLimiter(50*time.Millisecond, 1)
	defer limiter.Stop()

	byName := map[string]cachedNodeLabels{}
	for {
		seq, watch := changes.Next(db.ReadTxn())
		dirty := false
		for change := range seq {
			n := change.Object
			name := n.Fullname()
			if change.Deleted {
				if _, ok := byName[name]; ok {
					delete(byName, name)
					dirty = true
				}
				continue
			}

			next := buildCachedNodeLabels(n)
			if prev, ok := byName[name]; ok && prev.equal(next) {
				continue
			}
			byName[name] = next
			dirty = true
		}

		if dirty {
			w.snapshot.Store(buildNodeLabelsSnapshot(byName))
		}

		select {
		case <-ctx.Done():
			return nil
		case <-watch:
		}
		if err := limiter.Wait(ctx); err != nil {
			// ctx is done: return nil for consistency with the ctx.Done() case above.
			return nil
		}
	}
}

// GetNodeLabels returns the sorted key=val labels for the node owning ip.
// When clusterName is non-empty, resolution is scoped to that cluster.
func (w *NodeLabelsWatcher) GetNodeLabels(ip netip.Addr, clusterName string) []string {
	if w == nil || !ip.IsValid() {
		return nil
	}
	snap := w.snapshot.Load()
	if snap == nil {
		return nil
	}
	ip = ip.Unmap()

	// 1. Direct node IP match (host, remote-node, health, ingress endpoints).
	if labels, ok := snap.lookupNode(ip, clusterName); ok {
		return labels
	}

	// 2. Pod IP -> owning host IP via IPCache -> node labels.
	if w.ipGetter == nil {
		return nil
	}
	hostIP, ok := w.lookupHostIP(snap, ip, clusterName)
	if !ok {
		return nil
	}
	labels, _ := snap.lookupNode(hostIP, clusterName)
	return labels
}

func (w *NodeLabelsWatcher) lookupHostIP(snap *nodeLabelsSnapshot, ip netip.Addr, clusterName string) (netip.Addr, bool) {
	if clusterName == "" {
		return w.ipGetter.LookupHostIP(cmtypes.AddrClusterFrom(ip, 0))
	}

	clusterID, known := snap.clusterIDByName[clusterName]
	if !known {
		return netip.Addr{}, false
	}

	if clusterID != 0 && clusterID != snap.localClusterID {
		if hostIP, ok := w.ipGetter.LookupHostIP(cmtypes.AddrClusterFrom(ip, clusterID)); ok {
			return hostIP, true
		}
		// Standard ClusterMesh without cluster-aware addressing stores remote
		// pod IPs without a @clusterID suffix; lookupNode still scopes by clusterName.
		return w.ipGetter.LookupHostIP(cmtypes.AddrClusterFrom(ip, 0))
	}

	if hostIP, ok := w.ipGetter.LookupHostIP(cmtypes.AddrClusterFrom(ip, 0)); ok {
		return hostIP, true
	}
	if clusterID != 0 {
		return w.ipGetter.LookupHostIP(cmtypes.AddrClusterFrom(ip, clusterID))
	}
	return netip.Addr{}, false
}

func (s *nodeLabelsSnapshot) lookupNode(addr netip.Addr, clusterName string) ([]string, bool) {
	if clusterName != "" {
		entry, ok := s.byClusterAddr[clusterAddrKey{cluster: clusterName, addr: addr}]
		if !ok || entry.ambiguous {
			return nil, false
		}
		return entry.labels, true
	}

	entry, ok := s.byAddr[addr]
	if !ok || entry.ambiguous {
		return nil, false
	}
	return entry.labels, true
}

func buildCachedNodeLabels(n *node.Node) cachedNodeLabels {
	cluster := n.Cluster
	if cluster == "" {
		cluster = defaults.ClusterName
	}

	addrs := make([]netip.Addr, 0, len(n.IPAddresses)+4)
	for ac := range n.Addresses() {
		addr := ac.Addr()
		if !slices.Contains(addrs, addr) {
			addrs = append(addrs, addr)
		}
	}

	var lbls []string
	if len(n.Labels) > 0 {
		lbls = sortedLabelSlice(n.Labels)
	}

	return cachedNodeLabels{
		cluster:   cluster,
		clusterID: n.ClusterID,
		isLocal:   n.Local != nil,
		addrs:     addrs,
		labels:    lbls,
	}
}

func (c cachedNodeLabels) equal(other cachedNodeLabels) bool {
	return c.cluster == other.cluster &&
		c.clusterID == other.clusterID &&
		c.isLocal == other.isLocal &&
		slices.Equal(c.addrs, other.addrs) &&
		slices.Equal(c.labels, other.labels)
}

func buildNodeLabelsSnapshot(byName map[string]cachedNodeLabels) *nodeLabelsSnapshot {
	snap := &nodeLabelsSnapshot{
		byAddr:          make(map[netip.Addr]nodeAddrEntry, len(byName)*2),
		byClusterAddr:   make(map[clusterAddrKey]nodeAddrEntry, len(byName)*2),
		clusterIDByName: make(map[string]uint32),
	}

	for _, entry := range byName {
		snap.clusterIDByName[entry.cluster] = entry.clusterID
		if entry.isLocal {
			snap.localClusterID = entry.clusterID
		}
		for _, addr := range entry.addrs {
			if _, exists := snap.byAddr[addr]; exists {
				snap.byAddr[addr] = nodeAddrEntry{ambiguous: true}
			} else {
				snap.byAddr[addr] = nodeAddrEntry{labels: entry.labels}
			}

			ck := clusterAddrKey{cluster: entry.cluster, addr: addr}
			if _, exists := snap.byClusterAddr[ck]; exists {
				snap.byClusterAddr[ck] = nodeAddrEntry{ambiguous: true}
			} else {
				snap.byClusterAddr[ck] = nodeAddrEntry{labels: entry.labels}
			}
		}
	}

	return snap
}

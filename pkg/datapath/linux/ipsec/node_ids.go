// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipsec

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/linux/ipsec/types"
	"github.com/cilium/cilium/pkg/idpool"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maps/nodemap"
	"github.com/cilium/cilium/pkg/node"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
)

const (
	minNodeID = 1
	maxNodeID = idpool.ID(^uint16(0))
)

var _ node.IDHandler = (*NodeIDs)(nil)

// NodeIDs allocates the node IDs used by IPsec and maintains the node map,
// which maps node IP addresses to their node ID and SPI.
//
// Node IDs are local to this agent: they are never shared with other nodes and
// are only used in the packet and XFRM marks of this host. They are therefore
// only allocated when IPsec is enabled.
type NodeIDs struct {
	log            *slog.Logger
	localNodeStore *node.LocalNodeStore
	nodeMap        nodemap.MapV2

	mutex lock.RWMutex
	// Pool of available IDs for nodes.
	pool *idpool.IDPool
	// Node-scoped unique IDs for the nodes.
	idsByIPs map[string]uint16
	// reverse map of the above
	ipsByIDs map[uint16]sets.Set[string]
}

type nodeIDsParams struct {
	cell.In

	Lifecycle      cell.Lifecycle
	Log            *slog.Logger
	LocalNodeStore *node.LocalNodeStore
	NodeMap        nodemap.MapV2
	Config         types.Config
}

type nodeIDsOut struct {
	cell.Out

	NodeIDs   *NodeIDs
	IDHandler node.IDHandler
}

func newNodeIDsCell(p nodeIDsParams) nodeIDsOut {
	nodeIDs := NewNodeIDs(p.Log, p.LocalNodeStore, p.NodeMap)

	// Node IDs are only allocated when IPsec is enabled. Otherwise, the node
	// map isn't read, and entries left by a previous run with IPsec enabled
	// are kept as is: they are restored if IPsec is enabled again.
	if p.Config.Enabled() {
		// The start hook is appended at construction time so that it runs
		// before the start hooks of the components depending on NodeIDs, in
		// particular before node reconciliation begins.
		p.Lifecycle.Append(cell.Hook{
			OnStart: func(cell.HookContext) error {
				nodeIDs.RestoreNodeIDs()
				return nil
			},
		})
	}

	return nodeIDsOut{NodeIDs: nodeIDs, IDHandler: nodeIDs}
}

// NewNodeIDs returns a node ID allocator backed by the given node map.
func NewNodeIDs(log *slog.Logger, localNodeStore *node.LocalNodeStore, nodeMap nodemap.MapV2) *NodeIDs {
	return newNodeIDs(log, localNodeStore, nodeMap, minNodeID, maxNodeID)
}

// NewTestNodeIDs returns a node ID allocator for tests, with a pool of node IDs
// from 1 to maxID.
func NewTestNodeIDs(tb testing.TB, nodeMap nodemap.MapV2, maxID uint16) *NodeIDs {
	tb.Helper()
	return newNodeIDs(hivetest.Logger(tb), node.NewTestLocalNodeStore(node.LocalNode{}),
		nodeMap, minNodeID, idpool.ID(maxID))
}

func newNodeIDs(log *slog.Logger, localNodeStore *node.LocalNodeStore, nodeMap nodemap.MapV2, minID, maxID idpool.ID) *NodeIDs {
	return &NodeIDs{
		log:            log,
		localNodeStore: localNodeStore,
		nodeMap:        nodeMap,
		pool:           idpool.NewIDPool(minID, maxID),
		idsByIPs:       map[string]uint16{},
		ipsByIDs:       map[uint16]sets.Set[string]{},
	}
}

// GetNodeIP returns one of the IP addresses mapped to the given node ID.
func (n *NodeIDs) GetNodeIP(nodeID uint16) string {
	n.mutex.RLock()
	defer n.mutex.RUnlock()

	// Check for local node ID explicitly as local node IPs are not in our maps!
	if nodeID == 0 {
		// Returns local node's IPv4 address if available, IPv6 address otherwise.
		ln, err := n.localNodeStore.Get(context.Background())
		if err != nil {
			logging.Fatal(n.log, "failed to retrieve local node")
		}

		return node.GetCiliumEndpointNodeIP(ln)
	}

	// Otherwise, return one of the IPs matching the given ID.
	for ip := range n.ipsByIDs[nodeID] {
		return ip
	}

	return ""
}

// GetNodeID returns the node ID mapped to the given node IP address.
func (n *NodeIDs) GetNodeID(nodeIP netip.Addr) (uint16, bool) {
	n.mutex.RLock()
	defer n.mutex.RUnlock()

	return n.getNodeIDForIP(nodeIP)
}

func (n *NodeIDs) getNodeIDForIP(nodeIP netip.Addr) (uint16, bool) {
	if !nodeIP.IsValid() {
		return 0, false
	}
	ln, err := n.localNodeStore.Get(context.Background())
	if err != nil {
		logging.Fatal(n.log, "failed to retrieve local node")
	}

	if ln.GetNodeIP(false) == nodeIP || ln.GetNodeIP(true) == nodeIP {
		return 0, true
	}

	if nodeID, exists := n.idsByIPs[nodeIP.String()]; exists {
		return nodeID, true
	}

	return 0, false
}

// IDForNode returns the node ID allocated for any of the IP addresses of the
// given node. If none is found, 0 is returned.
func (n *NodeIDs) IDForNode(node *nodeTypes.Node) uint16 {
	n.mutex.RLock()
	defer n.mutex.RUnlock()

	return n.idForNode(node)
}

func (n *NodeIDs) idForNode(node *nodeTypes.Node) uint16 {
	nodeID := uint16(0)
	for _, addr := range node.IPAddresses {
		if id, exists := n.idsByIPs[addr.IP.String()]; exists {
			nodeID = id
		}
	}
	return nodeID
}

// AllocateForNode allocates a new ID for the given node if one hasn't already
// been assigned, and maps all node IPs to it. If any of the node IPs already
// has an ID associated, then all other node IPs receive the same.
func (n *NodeIDs) AllocateForNode(oldNode *nodeTypes.Node, node *nodeTypes.Node) (uint16, error) {
	n.mutex.Lock()
	defer n.mutex.Unlock()

	return n.allocateForNode(oldNode, node)
}

func (n *NodeIDs) allocateForNode(oldNode *nodeTypes.Node, node *nodeTypes.Node) (uint16, error) {
	var (
		errs           error
		newlyAllocated bool
	)

	// Did we already allocate a node ID for any IP of that node?
	nodeID := n.idForNode(node)

	// Perform an SPI refresh opportunistically.
	// This avoids the scenario where the agent may have been down and didn't
	// catch a NodeDelete event, leaving a stale IP address in the map.
	var SPIChanged = true
	if oldNode != nil {
		SPIChanged = (oldNode.EncryptionKey != node.EncryptionKey)
	}

	if nodeID == 0 {
		nodeID = uint16(n.pool.AllocateID())
		if nodeID == uint16(idpool.NoID) {
			n.log.Error("No more IDs available for nodes",
				logfields.NodeName, node.Name,
			)
			// If we failed to allocate nodeID, don't map any IP to 0 nodeID.
			// This causes later errors like "Found a foreign IP address with the ID of the current node"
			// so we make early return here.
			return nodeID, fmt.Errorf("no available node ID %q", node.Name)
		} else {
			newlyAllocated = true
			n.log.Debug("Allocated new node ID for node",
				logfields.NodeID, nodeID,
				logfields.NodeName, node.Name,
				logfields.SPI, node.EncryptionKey,
			)
		}
	}

	for _, addr := range node.IPAddresses {
		ip := addr.IP.String()
		if id, exists := n.idsByIPs[ip]; exists && id == nodeID {
			if !SPIChanged {
				continue
			}
		} else if exists && id != nodeID {
			// The map is in an inconsistent state. This can occur when a node
			// is deleted while the agent is down and its IPs are reused. To
			// allocate a fresh ID, unmap the IPs of this node, and try again.
			for _, addr := range node.IPAddresses {
				if err := n.unmapNodeID(addr.IP.String()); err != nil {
					n.log.Error("Failed to unmap stale nodeID mapping",
						logfields.IPAddr, ip,
						logfields.Error, err,
					)
				}
			}

			return n.allocateForNode(oldNode, node)
		}
		if err := n.mapNodeID(ip, nodeID, node.EncryptionKey); err != nil {
			n.log.Error("Failed to map node IP address to allocated ID",
				logfields.Error, err,
				logfields.NodeID, nodeID,
				logfields.IPAddr, ip,
				logfields.SPI, node.EncryptionKey,
			)
			errs = errors.Join(errs,
				fmt.Errorf("failed to map IP %s with node ID %d: %w", ip, nodeID, err))
		}
	}
	// Return a new ID to the pool when every map update failed. If at least one
	// update succeeded, the ID belongs to partially realized state that a retry
	// must reuse or clean up.
	if newlyAllocated && errs != nil {
		if _, mapped := n.ipsByIDs[nodeID]; !mapped {
			n.pool.Insert(idpool.ID(nodeID))
		}
	}
	return nodeID, errs
}

// ReleaseForNode deallocates the node ID for the given node, if it was
// allocated, and unmaps all IPs associated with it.
func (n *NodeIDs) ReleaseForNode(oldNode *nodeTypes.Node) error {
	n.mutex.Lock()
	defer n.mutex.Unlock()

	var errs error
	nodeIPs := make(map[string]bool)
	nodeID := n.idForNode(oldNode)

	// Check that all node IDs of the node had the same node ID.
	for _, addr := range oldNode.IPAddresses {
		nodeIPs[addr.IP.String()] = true
		id := n.idsByIPs[addr.IP.String()]
		if nodeID != id {
			n.log.Error("Found two node IDs for the same node",
				logfields.First, id,
				logfields.Second, nodeID,
				logfields.NodeName, oldNode.Name,
				logfields.IPAddr, addr.IP,
			)
			errs = errors.Join(errs, fmt.Errorf("found two node IDs (%d and %d) for the same node", id, nodeID))
		}
	}

	errs = errors.Join(n.deallocateNodeIDLocked(nodeID, nodeIPs, oldNode.Name))
	return errs
}

func (n *NodeIDs) deallocateNodeIDLocked(nodeID uint16, nodeIPs map[string]bool, nodeName string) error {
	var errs error
	for ip := range n.ipsByIDs[nodeID] {
		// Check that only IPs of this node had this node ID.
		if _, isIPOfOldNode := nodeIPs[ip]; !isIPOfOldNode {
			n.log.Error("Found a foreign IP address with the ID of the current node",
				logfields.NodeName, nodeName,
				logfields.IPAddr, ip,
				logfields.NodeID, nodeID,
			)
		}

		if err := n.unmapNodeID(ip); err != nil {
			n.log.Warn("Failed to remove a node IP to node ID mapping",
				logfields.Error, err,
				logfields.NodeID, nodeID,
				logfields.IPAddr, ip,
			)
		}
	}

	if !n.pool.Insert(idpool.ID(nodeID)) {
		n.log.Warn("Attempted to deallocate a node ID that wasn't allocated",
			logfields.NodeID, nodeID,
		)
	}
	n.log.Debug("Deallocated node ID", logfields.NodeID, nodeID)
	return errs
}

// mapNodeID adds a node ID <> IP mapping to the local in-memory indexes and the
// corresponding BPF map. If the BPF update fails, the indexes remain unchanged.
func (n *NodeIDs) mapNodeID(ip string, id uint16, SPI uint8) error {
	nodeIP, err := netip.ParseAddr(ip)
	if err != nil {
		return fmt.Errorf("invalid node IP %s: %w", ip, err)
	}

	if err := n.nodeMap.Update(nodeIP, id, SPI); err != nil {
		return err
	}

	// We only add the IP <> ID mapping in memory once we are sure it was
	// successfully added to the BPF map.
	n.idsByIPs[ip] = id
	setIPsByIDsMapping(n.ipsByIDs, id, ip)

	return nil
}

// unmapNodeID removes a node ID <> IP mapping from the local in-memory indexes
// and the corresponding BPF map. If the BPF update fails, the indexes remain
// unchanged.
func (n *NodeIDs) unmapNodeID(ip string) error {
	// Check error cases first, to avoid having to cancel anything.
	if _, exists := n.idsByIPs[ip]; !exists {
		return fmt.Errorf("cannot remove IP %s from node ID map as it doesn't exist", ip)
	}
	nodeIP, err := netip.ParseAddr(ip)
	if err != nil {
		return fmt.Errorf("invalid node IP %s: %w", ip, err)
	}

	if err := n.nodeMap.Delete(nodeIP); err != nil {
		return err
	}
	if id, exists := n.idsByIPs[ip]; exists {
		delete(n.idsByIPs, ip)

		n.ipsByIDs[id].Delete(ip)
		if n.ipsByIDs[id].Len() == 0 {
			delete(n.ipsByIDs, id)
		}
	}

	return nil
}

// UnmapRemovedIPs takes two lists of node IP addresses: new and old ones.
// It unmaps the node IP to node ID mapping for all the old IP addresses that
// are not in the list of new IP addresses.
func (n *NodeIDs) UnmapRemovedIPs(oldIPs, newIPs []nodeTypes.Address) {
	n.mutex.Lock()
	defer n.mutex.Unlock()

nextOldIP:
	for _, oldAddr := range oldIPs {
		for _, newAddr := range newIPs {
			if newAddr.IP == oldAddr.IP {
				continue nextOldIP
			}
		}
		if err := n.unmapNodeID(oldAddr.IP.String()); err != nil {
			n.log.Warn("Failed to remove a node IP to node ID mapping",
				logfields.Error, err,
				logfields.IPAddr, oldAddr,
			)
		}
	}
}

// DumpNodeIDs returns all node IDs and their associated IP addresses.
func (n *NodeIDs) DumpNodeIDs() []*models.NodeID {
	n.mutex.RLock()
	defer n.mutex.RUnlock()

	nodeIDs := map[uint16]*models.NodeID{}
	for ip, id := range n.idsByIPs {
		if nodeID, exists := nodeIDs[id]; exists {
			nodeID.Ips = append(nodeID.Ips, ip)
			nodeIDs[id] = nodeID
		} else {
			i := int64(id)
			nodeIDs[id] = &models.NodeID{
				ID:  &i,
				Ips: []string{ip},
			}
		}
	}

	dump := make([]*models.NodeID, 0, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		dump = append(dump, nodeID)
	}
	return dump
}

// RestoreNodeIDs restores node IDs and their associated IP addresses from the
// BPF map and into the in-memory indexes.
func (n *NodeIDs) RestoreNodeIDs() {
	// Retrieve node IDs from the BPF map to be able to restore them.
	nodeValues := make(map[string]*nodemap.NodeValueV2)
	incorrectNodeIDs := make(map[string]struct{})
	parse := func(key *nodemap.NodeKey, val *nodemap.NodeValueV2) {
		address := key.IP.String()
		if key.Family == bpf.EndpointKeyIPv4 {
			address = net.IP(key.IP[:net.IPv4len]).String()
		}
		if val.NodeID == 0 {
			incorrectNodeIDs[address] = struct{}{}
		}
		nodeValues[address] = &nodemap.NodeValueV2{
			NodeID: val.NodeID,
			SPI:    val.SPI,
		}
	}

	if err := n.nodeMap.IterateWithCallback(parse); err != nil {
		n.log.Error("Failed to dump content of node map",
			logfields.Error, err)
		return
	}

	n.mutex.Lock()
	defer n.mutex.Unlock()

	n.registerNodeIDAllocations(nodeValues)
	if len(incorrectNodeIDs) > 0 {
		n.log.Warn("Removing incorrect node IP to node ID mappings from the BPF map",
			logfields.Count, len(incorrectNodeIDs))
	}
	for ip := range incorrectNodeIDs {
		if err := n.unmapNodeID(ip); err != nil {
			n.log.Warn("Failed to remove a incorrect node IP to node ID mapping",
				logfields.Error, err,
				logfields.IPAddr, ip,
			)
		}
	}
	n.log.Info("Restored node IDs from the BPF map",
		logfields.Count, len(nodeValues))
}

// Must be called with mutex held.
func (n *NodeIDs) registerNodeIDAllocations(allocatedNodeIDs map[string]*nodemap.NodeValueV2) {
	if len(n.idsByIPs) > 0 {
		// If this happens, we likely have a bug in the startup logic and
		// restored node IDs too late (after new node IDs were allocated).
		n.log.Error("The node ID indexes already contain mappings")
	}

	// We hold both nodeIP=>nodeID indexes and a pool for allocating node IDs.
	// Not only do we need to update the indexes,
	nodeIDs := make(map[uint16]struct{})
	IDsByIPs := make(map[string]uint16)
	IPsByIDs := make(map[uint16]sets.Set[string])
	for ip, val := range allocatedNodeIDs {
		id := val.NodeID
		IDsByIPs[ip] = id
		setIPsByIDsMapping(IPsByIDs, id, ip)
		// ...but we also need to remove any restored nodeID from the pool of IDs
		// available for allocation.
		if _, exists := nodeIDs[id]; !exists {
			nodeIDs[id] = struct{}{}
			if !n.pool.Remove(idpool.ID(id)) {
				// This is just a sanity check. It should never happen as we
				// have checked that we start with a full idpool (0 allocated
				// node IDs) and then only remove them from the idpool if they
				// were already removed.
				n.log.Error("Node ID was already allocated",
					logfields.NodeID, id,
				)
			}
		}
	}

	n.idsByIPs = IDsByIPs
	n.ipsByIDs = IPsByIDs
}

func setIPsByIDsMapping(nodeIPsByIDs map[uint16]sets.Set[string], id uint16, ip string) {
	ips, ok := nodeIPsByIDs[id]
	if !ok {
		ips = sets.New[string]()
		nodeIPsByIDs[id] = ips
	}
	ips.Insert(ip)
}

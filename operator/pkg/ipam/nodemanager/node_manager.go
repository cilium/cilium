// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Copyright 2017 Lyft, Inc.

package nodemanager

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/semaphore"

	"github.com/cilium/cilium/operator/pkg/ipam/allocator"
	ipamStats "github.com/cilium/cilium/operator/pkg/ipam/stats"
	"github.com/cilium/cilium/pkg/backoff"
	"github.com/cilium/cilium/pkg/controller"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/trigger"
)

var ipamNodeIntervalControllerGroup = controller.NewGroup("ipam-node-interval-refresh")

// NodeOperations is the interface an IPAM implementation must provide in order
// to provide IP allocation for a node. The structure implementing this API
// *must* be aware of the node connected to this implementation. This is
// achieved by considering the node context provided in
// AllocationImplementation.CreateNode() function and returning a
// NodeOperations implementation which performs operations in the context of
// that node.
type NodeOperations interface {
	// UpdatedNode is called when an update to the CiliumNode is received.
	UpdatedNode(obj *v2.CiliumNode)

	// PopulateStatusFields is called to give the implementation a chance
	// to populate any implementation specific fields in CiliumNode.Status.
	PopulateStatusFields(resource *v2.CiliumNode)

	// CreateInterface is called to create a new interface. This is only
	// done if PrepareIPAllocation indicates that no more IPs are available
	// (AllocationAction.AvailableForAllocation == 0) for allocation but
	// interfaces are available for creation
	// (AllocationAction.EmptyInterfaceSlots > 0). This function must
	// create the interface *and* allocate up to
	// AllocationAction.MaxIPsToAllocate.
	CreateInterface(ctx context.Context, allocation *AllocationAction, scopedLog *slog.Logger) (int, string, error)

	// ResyncInterfacesAndIPs is called to synchronize the latest list of
	// interfaces and IPs associated with the node. This function is called
	// sparingly as this information is kept in sync based on the success
	// of the functions AllocateIPs(), ReleaseIPs() and CreateInterface().
	// It returns all available ip in node and remaining available interfaces
	// that can either be allocated or have not yet exhausted the instance specific quota of addresses
	// and error occurred during execution.
	ResyncInterfacesAndIPs(ctx context.Context, scopedLog *slog.Logger) (ipamTypes.AllocationMap, ipamStats.InterfaceStats, error)

	// PrepareIPAllocation is called to calculate the number of IPs that
	// can be allocated on the node and whether a new network interface
	// must be attached to the node.
	PrepareIPAllocation(scopedLog *slog.Logger) (*AllocationAction, error)

	// AllocateIPs is called after invoking PrepareIPAllocation and needs
	// to perform the actual allocation.
	AllocateIPs(ctx context.Context, allocation *AllocationAction) error

	AllocateStaticIP(ctx context.Context, staticIPTags ipamTypes.Tags) (netip.Addr, error)

	// PrepareIPRelease is called to calculate whether any IP excess needs
	// to be resolved. It behaves identical to PrepareIPAllocation but
	// indicates a need to release IPs.
	PrepareIPRelease(excessIPs int, scopedLog *slog.Logger) *ReleaseAction

	// ReleaseIPPrefixes is called after invoking PrepareIPRelease and needs to
	// perform the release of IPPrefixes.
	ReleaseIPPrefixes(ctx context.Context, release *ReleaseAction) error

	// ReleaseIPs is called after invoking PrepareIPRelease and needs to
	// perform the release of IPs.
	ReleaseIPs(ctx context.Context, release *ReleaseAction) error

	// GetMaximumAllocatableIPv4 returns the maximum amount of IPv4 addresses
	// that can be allocated to the instance
	GetMaximumAllocatableIPv4() int

	// GetMinimumAllocatableIPv4 returns the minimum amount of IPv4 addresses that
	// must be allocated to the instance.
	GetMinimumAllocatableIPv4() int

	// IsPrefixDelegated helps identify if a node supports prefix delegation
	IsPrefixDelegated() bool

	// GetAttachedCIDRs returns the CIDRs currently attached to the node's
	// network interfaces, as observed by the cloud-specific implementation.
	// Used by multi-pool mode to reconcile the tracking map against ground
	// truth (drop CIDRs no longer attached, seed releases that survived an
	// operator restart), and to add the addresses of attached IPv4 prefixes
	// to the available IPv4 count taken from the AllocationMap returned by
	// ResyncInterfacesAndIPs. Implementations that do not support
	// multi-pool may return nil.
	GetAttachedCIDRs() []netip.Prefix

	// PrepareCIDRRelease maps released CIDRs back to their source
	// network interfaces and returns release actions grouped by interface.
	// Used by multi-pool mode where the agent removes CIDRs from
	// Allocated instead of participating in the IP release handshake.
	PrepareCIDRRelease(releasedCIDRs []netip.Prefix) []*ReleaseAction

	// ReleaseCIDRs performs the release of the CIDRs listed in
	// release.CIDRsToRelease. The cloud-specific implementation is responsible
	// for appropriately handling single-IP CIDRs and larger ones by dispatching to
	// the appropriate underlying APIs. Returns the subset of CIDRs that were
	// successfully released so the caller can prune its tracking state even on
	// partial failure.
	ReleaseCIDRs(ctx context.Context, release *ReleaseAction) (released []netip.Prefix, err error)
}

// AllocationImplementation is the interface an implementation must provide.
// Other than NodeOperations, this implementation is not related to a node
// specifically.
type AllocationImplementation interface {
	// CreateNode is called when the IPAM layer has learned about a new
	// node which requires IPAM services. This function must return a
	// NodeOperations implementation which will render IPAM services to the
	// node context provided.
	CreateNode(obj *v2.CiliumNode, node *Node) NodeOperations

	// GetPoolQuota is called to retrieve the remaining IP addresses in all
	// IP pools known to the IPAM implementation.
	GetPoolQuota() ipamTypes.PoolQuotaMap

	// Resync is called periodically to give the IPAM implementation a
	// chance to resync its own state with external APIs or systems. It is
	// also called when the IPAM layer detects that state got out of sync.
	Resync(ctx context.Context) (time.Time, error)

	// InstanceSync is called to sync the state of the specified instance with
	// external APIs or systems. Implementations must return an error wrapping
	// ErrInstanceNotFound if the external API authoritatively reports that the
	// instance no longer exists.
	InstanceSync(ctx context.Context, instanceID string) (time.Time, error)

	// HasInstance returns whether the instance is in instances
	HasInstance(instanceID string) bool

	// DeleteInstance deletes the instance from instances
	DeleteInstance(instanceID string)
}

// MetricsAPI represents the metrics being maintained by a NodeManager
type MetricsAPI interface {
	MetricsNodeAPI

	AllocationAttempt(typ, status, subnetID string, observe float64)
	ReleaseAttempt(typ, status, subnetID string, observe float64)
	IncInterfaceAllocation(subnetID string)
	AddIPAllocation(subnetID string, allocated int64)
	AddIPRelease(subnetID string, released int64)
	SetInterfaceCandidates(interfaceCandidates int)
	SetEmptyInterfaceSlots(emptyInterfaceSlots int)
	SetAvailableIPsPerSubnet(subnetID string, availabilityZone string, available int)
	SetNodes(category string, nodes int)
	IncResyncCount()
	ObserveBackgroundSync(status string, duration time.Duration)
	PoolMaintainerTrigger() trigger.MetricsObserver
	K8sSyncTrigger() trigger.MetricsObserver
	ResyncTrigger() trigger.MetricsObserver
}

type MetricsNodeAPI interface {
	SetIPAvailable(node string, cap int)
	SetIPUsed(node string, used int)
	SetIPNeeded(node string, needed int)
	DeleteNode(node string)
}

// nodeMap is a mapping of node names to nodes
type nodeMap map[string]*Node

// NodeManager manages all nodes
type NodeManager struct {
	logger               *slog.Logger
	mutex                lock.RWMutex
	nodes                nodeMap
	resyncController     *controller.Manager
	instancesAPI         AllocationImplementation
	k8sAPI               allocator.CiliumNodeGetterUpdater
	metricsAPI           MetricsAPI
	parallelWorkers      int64
	releaseExcessIPs     bool
	excessIPReleaseDelay int
	// stableInstancesAPI is only written while holding mutex for writing,
	// so holders of mutex observe a value that cannot change under them. It
	// is read without mutex by InstancesAPIIsReady.
	stableInstancesAPI atomic.Bool
	prefixDelegation   bool
}

func (n *NodeManager) ClusterSizeDependantInterval(baseInterval time.Duration) time.Duration {
	n.mutex.RLock()
	numNodes := len(n.nodes)
	n.mutex.RUnlock()

	return backoff.ClusterSizeDependantInterval(baseInterval, numNodes)
}

// NewNodeManager returns a new NodeManager
func NewNodeManager(logger *slog.Logger, instancesAPI AllocationImplementation, k8sAPI allocator.CiliumNodeGetterUpdater, metrics MetricsAPI,
	parallelWorkers int64, releaseExcessIPs bool, excessIPReleaseDelay int, prefixDelegation bool) (*NodeManager, error) {
	if parallelWorkers < 1 {
		parallelWorkers = 1
	}

	mngr := &NodeManager{
		logger:               logger,
		nodes:                nodeMap{},
		resyncController:     controller.NewManager(),
		instancesAPI:         instancesAPI,
		k8sAPI:               k8sAPI,
		metricsAPI:           metrics,
		parallelWorkers:      parallelWorkers,
		releaseExcessIPs:     releaseExcessIPs,
		excessIPReleaseDelay: excessIPReleaseDelay,
		prefixDelegation:     prefixDelegation,
	}

	// Assume readiness, the initial blocking resync in Start() will update
	// the readiness
	mngr.SetInstancesAPIReadiness(true)

	return mngr, nil
}

func (n *NodeManager) instancesAPIResync(ctx context.Context) (time.Time, error) {
	syncTime, err := n.instancesAPI.Resync(ctx)
	n.SetInstancesAPIReadiness(err == nil)
	return syncTime, err
}

// Start kicks off the NodeManager by performing the initial state
// synchronization and starting the background sync goroutine
func (n *NodeManager) Start(ctx context.Context) error {
	// Trigger the initial resync in a blocking manner
	if _, err := n.instancesAPIResync(ctx); err != nil {
		return fmt.Errorf("initial synchronization with instances API failed: %w", err)
	}

	// Start an interval based  background resync for safety, it will
	// synchronize the state regularly and resolve eventual deficit if the
	// event driven trigger fails, and also release excess IP addresses
	// if release-excess-ips is enabled
	go func() {
		n.resyncController.UpdateController("ipam-node-interval-refresh",
			controller.ControllerParams{
				Group:       ipamNodeIntervalControllerGroup,
				RunInterval: time.Minute,
				DoFunc: func(ctx context.Context) error {
					start := time.Now()
					syncTime, err := n.instancesAPIResync(ctx)
					if err != nil {
						n.metricsAPI.ObserveBackgroundSync(failed, time.Since(start))
						return err
					}
					n.metricsAPI.ObserveBackgroundSync(success, time.Since(start))
					n.Resync(ctx, syncTime)
					return nil
				},
			})
	}()

	return nil
}

func (n *NodeManager) Stop() {
	n.resyncController.RemoveAllAndWait()
}

// SetInstancesAPIReadiness sets the readiness state of the instances API
func (n *NodeManager) SetInstancesAPIReadiness(ready bool) {
	n.mutex.Lock()
	n.stableInstancesAPI.Store(ready)
	n.mutex.Unlock()
}

// InstancesAPIIsReady returns true if the instances API is stable and ready.
// It does not acquire n.mutex, so that a pool maintenance pass is not blocked
// for the duration of a Resync holding n.mutex.
func (n *NodeManager) InstancesAPIIsReady() bool {
	return n.stableInstancesAPI.Load()
}

// GetNames returns the list of all node names
func (n *NodeManager) GetNames() (allNodeNames []string) {
	n.mutex.RLock()
	defer n.mutex.RUnlock()

	allNodeNames = make([]string, 0, len(n.nodes))

	for name := range n.nodes {
		allNodeNames = append(allNodeNames, name)
	}

	return
}

// Upsert is called whenever a CiliumNode resource has been updated in the
// Kubernetes apiserver. The CiliumNode will be created if it didn't exist before.
func (n *NodeManager) Upsert(resource *v2.CiliumNode) {
	n.mutex.Lock()
	defer n.mutex.Unlock()
	node, ok := n.nodes[resource.Name]
	if !ok {
		node = &Node{
			rootLogger: n.logger,
			name:       resource.Name,
			manager:    n,
			logLimiter: logging.NewLimiter(10*time.Second, 3), // 1 log / 10 secs, burst of 3
			ipv4Alloc: ipAllocAttrs{
				ipsMarkedForRelease: make(map[netip.Addr]time.Time),
				ipReleaseStatus:     make(map[netip.Addr]string),
			},
			excessIPReleaseDelay:           time.Duration(n.excessIPReleaseDelay) * time.Second,
			multiPoolCIDRsMarkedForRelease: make(map[netip.Prefix]time.Time),
		}
		node.logger.Store(node.rootLogger.With(fieldName, resource.Name))

		ctx, cancel := context.WithCancel(context.Background())
		// If InstanceAPI is stale and the instances API is stable then do resync instancesAPI to sync instances
		if !n.instancesAPI.HasInstance(resource.InstanceID()) && n.stableInstancesAPI.Load() {
			if _, err := n.instancesAPI.InstanceSync(ctx, resource.InstanceID()); err != nil {
				node.logger.Load().Warn("Failed to resync the instance from the API after new node was found", logfields.Error, err)
				n.stableInstancesAPI.Store(false)
			} else {
				n.stableInstancesAPI.Store(true)
			}
		}

		node.ops = n.instancesAPI.CreateNode(resource, node)

		backoff := &backoff.Exponential{
			Logger:      n.logger,
			Max:         5 * time.Minute,
			Jitter:      true,
			NodeManager: n,
			Name:        fmt.Sprintf("ipam-pool-maintainer-%s", resource.Name),
			ResetAfter:  10 * time.Minute,
		}
		poolMaintainer, err := trigger.NewTrigger(trigger.Parameters{
			Name:            fmt.Sprintf("ipam-pool-maintainer-%s", resource.Name),
			MinInterval:     10 * time.Millisecond,
			MetricsObserver: n.metricsAPI.PoolMaintainerTrigger(),
			TriggerFunc: func(reasons []string) {
				if err := node.MaintainIPPool(ctx); err != nil {
					// An unstable instances API is a cluster wide failure
					// that every node hits on every attempt, and it is
					// already reported by the instances API resync itself,
					// so don't log it once more per node.
					if !errors.Is(err, errInstancesAPIUnstable) {
						node.logger.Load().Warn("Unable to maintain ip pool of node", logfields.Error, err)
					}
					backoff.Wait(ctx)
				}
			},
			ShutdownFunc: cancel,
		})
		if err != nil {
			node.logger.Load().Error("Unable to create pool-maintainer trigger", logfields.Error, err)
			return
		}

		k8sSync, err := trigger.NewTrigger(trigger.Parameters{
			Name:            fmt.Sprintf("ipam-node-k8s-sync-%s", resource.Name),
			MinInterval:     10 * time.Millisecond,
			MetricsObserver: n.metricsAPI.K8sSyncTrigger(),
			TriggerFunc: func(reasons []string) {
				node.syncToAPIServer()
			},
		})
		if err != nil {
			poolMaintainer.Shutdown()
			node.logger.Load().Error("Unable to create k8s-sync trigger", logfields.Error, err)
			return
		}

		instanceSync, err := trigger.NewTrigger(trigger.Parameters{
			Name:            fmt.Sprintf("ipam-node-instance-sync-%s", resource.Name),
			MinInterval:     10 * time.Millisecond,
			MetricsObserver: n.metricsAPI.ResyncTrigger(),
			TriggerFunc: func(reasons []string) {
				syncTime, err := node.manager.instancesAPI.InstanceSync(ctx, resource.InstanceID())
				if err != nil {
					node.logger.Load().Warn("Unable to sync instance", logfields.Error, err)
					// A transient recovery failure must re-arm the node's one-shot re-trigger.
					// An authoritative instance-not-found error must not re-arm the node's
					// one-shot re-trigger.
					if slices.Contains(reasons, instanceNotFoundSyncReason) && !errors.Is(err, ErrInstanceNotFound) {
						node.reArmInstanceSync()
					}
					return
				}
				node.manager.resyncSingleNode(ctx, node, syncTime)
			},
		})
		if err != nil {
			poolMaintainer.Shutdown()
			k8sSync.Shutdown()
			node.logger.Load().Error("Unable to create instance-sync trigger", logfields.Error, err)
			return
		}
		node.instanceSync = instanceSync

		node.poolMaintainer = poolMaintainer
		node.k8sSync = k8sSync
		n.nodes[node.name] = node
		node.logger.Load().Info("Discovered new CiliumNode custom resource")
	}
	// Update the resource in the node while holding the lock, otherwise resyncs can be
	// triggered prior to the update being applied.
	node.UpdatedResource(resource)
}

// Delete is called after a CiliumNode resource has been deleted via the
// Kubernetes apiserver
func (n *NodeManager) Delete(resource *v2.CiliumNode) {
	n.mutex.Lock()

	if node, ok := n.nodes[resource.Name]; ok {
		// Stop target_node metrics related to this node being emitted.
		n.metricsAPI.DeleteNode(node.name)

		if node.poolMaintainer != nil {
			node.poolMaintainer.Shutdown()
		}
		if node.k8sSync != nil {
			node.k8sSync.Shutdown()
		}
		if node.instanceSync != nil {
			node.instanceSync.Shutdown()
		}
	}

	delete(n.nodes, resource.Name)
	n.mutex.Unlock()

	// Delete the instance from instanceManager. This will cause Update() to
	// invoke instancesAPIResync if this instance rejoins the cluster.
	// This ensures that Node.recalculate() does not use stale data for
	// instances which rejoin the cluster after their configuration has changed.
	// DeleteInstance waits for an in-flight full resync, so call it without n.mutex.
	if resource.Spec.InstanceID != "" {
		n.instancesAPI.DeleteInstance(resource.Spec.InstanceID)
	}
}

// Get returns the node with the given name
func (n *NodeManager) Get(nodeName string) *Node {
	n.mutex.RLock()
	node := n.nodes[nodeName]
	n.mutex.RUnlock()
	return node
}

// GetNodesByIPWatermarkLocked returns all nodes that require addresses to be
// allocated or released, sorted by the number of addresses needed to be operated
// in descending order. Number of addresses to be released is negative value
// so that nodes with IP deficit are resolved first
// The caller must hold the NodeManager lock
func (n *NodeManager) GetNodesByIPWatermarkLocked() []*Node {
	list := make([]*Node, len(n.nodes))
	index := 0
	for _, node := range n.nodes {
		list[index] = node
		index++
	}

	sort.Slice(list, func(i, j int) bool {
		valuei := list[i].GetNeededAddresses()
		valuej := list[j].GetNeededAddresses()
		// Number of addresses to be released is negative value,
		// nodes with more excess addresses are released earlier
		if valuei < 0 && valuej < 0 {
			return valuei < valuej
		}
		return valuei > valuej
	})

	return list
}

type resyncStats struct {
	interfaceCandidates int
	emptyInterfaceSlots int
	nodes               int
	nodesAtCapacity     int
	nodesInDeficit      int
}

// nodeResyncResult is what reconciling one node contributes to the
// cluster-wide stats computed by Resync.
type nodeResyncResult struct {
	stats            Statistics
	allocationNeeded bool
}

// add accounts the result of reconciling one node into the cluster-wide stats.
func (s *resyncStats) add(r nodeResyncResult) {
	// availableOnNode is the number of available IPs on the node at this
	// current moment. It does not take into account the number of IPs that
	// can be allocated in the future.
	availableOnNode := r.stats.IPv4.AvailableIPs - r.stats.IPv4.UsedIPs
	s.interfaceCandidates += r.stats.IPv4.InterfaceCandidates
	s.emptyInterfaceSlots += r.stats.EmptyInterfaceSlots
	s.nodes++

	if r.allocationNeeded {
		s.nodesInDeficit++
	}

	if r.stats.IPv4.RemainingInterfaces == 0 && availableOnNode == 0 {
		s.nodesAtCapacity++
	}
}

// resyncNode recalculates a single node against the instance cache, and
// enqueues the pool maintenance and the apiserver sync it needs. The caller
// must hold the NodeManager mutex, at least for reading, which is also what
// keeps two resyncs of the same node from overlapping: Resync holds it for
// writing, and a node's own instance sync trigger never runs concurrently
// with itself.
func (n *NodeManager) resyncNode(ctx context.Context, node *Node, syncTime time.Time, instancesAPIReady bool) nodeResyncResult {
	node.recalculate(ctx)
	node.updateLastResync(syncTime)
	if instancesAPIReady && !n.instancesAPI.HasInstance(node.InstanceID()) {
		// Recover a node dropped from the instance cache. The caller
		// holds the NodeManager mutex, so the instances API readiness
		// is passed in rather than queried here.
		node.retriggerInstanceSync()
	}
	allocationNeeded := node.allocationNeeded()
	releaseNeeded := node.releaseNeeded()
	if allocationNeeded || releaseNeeded {
		node.poolMaintainer.Trigger()
	}

	nodeStats := node.Stats()

	// Set per Node metrics.
	n.metricsAPI.SetIPAvailable(node.name, nodeStats.IPv4.Capacity)
	n.metricsAPI.SetIPUsed(node.name, nodeStats.IPv4.UsedIPs)
	n.metricsAPI.SetIPNeeded(node.name, nodeStats.IPv4.NeededIPs)

	node.k8sSync.Trigger()

	return nodeResyncResult{
		stats:            nodeStats,
		allocationNeeded: allocationNeeded,
	}
}

// resyncSingleNode reconciles the given node only, after an event scoped to
// it.
func (n *NodeManager) resyncSingleNode(ctx context.Context, node *Node, syncTime time.Time) {
	// The read lock is held for the whole reconcile so that it cannot
	// overlap with Resync reconciling the same node, and so that
	// n.stableInstancesAPI cannot change concurrently.
	n.mutex.RLock()
	defer n.mutex.RUnlock()

	if n.nodes[node.name] != node {
		// Deleted since the event was triggered.
		return
	}
	n.resyncNode(ctx, node, syncTime, n.stableInstancesAPI.Load())
}

// Resync will attend all nodes and resolves IP deficits. The order of
// attendance is defined by the number of IPs needed to reach the configured
// watermarks. Any updates to the node resource are synchronized to the
// Kubernetes apiserver.
func (n *NodeManager) Resync(ctx context.Context, syncTime time.Time) {
	n.mutex.Lock()
	defer n.mutex.Unlock()
	n.metricsAPI.IncResyncCount()

	nodes := n.GetNodesByIPWatermarkLocked()
	results := make([]nodeResyncResult, len(nodes))
	sem := semaphore.NewWeighted(n.parallelWorkers)
	var wg sync.WaitGroup

	for i, node := range nodes {
		if err := sem.Acquire(ctx, 1); err != nil {
			break
		}
		wg.Go(func() {
			defer sem.Release(1)
			// n.mutex is held for the whole duration of Resync, so
			// n.stableInstancesAPI cannot change concurrently. The
			// workers must not acquire the mutex themselves as that
			// would deadlock with the wait below.
			results[i] = n.resyncNode(ctx, node, syncTime, n.stableInstancesAPI.Load())
		})
	}

	// Wait for all started workers so that none of them outlives n.mutex.
	wg.Wait()

	// If ctx was done before every node got a worker, or while the workers
	// were recalculating, the results are partial, so leave the gauges at
	// their previous values.
	if ctx.Err() != nil {
		return
	}

	var stats resyncStats
	for _, r := range results {
		stats.add(r)
	}

	n.metricsAPI.SetInterfaceCandidates(stats.interfaceCandidates)
	n.metricsAPI.SetEmptyInterfaceSlots(stats.emptyInterfaceSlots)
	n.metricsAPI.SetNodes("total", stats.nodes)
	n.metricsAPI.SetNodes("in-deficit", stats.nodesInDeficit)
	n.metricsAPI.SetNodes("at-capacity", stats.nodesAtCapacity)

	for poolID, quota := range n.instancesAPI.GetPoolQuota() {
		n.metricsAPI.SetAvailableIPsPerSubnet(string(poolID), quota.AvailabilityZone, quota.AvailableIPs)
	}
}

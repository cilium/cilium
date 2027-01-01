// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This package contains the agent code used to configure the WireGuard tunnel
// between nodes. The code supports adding and removing peers at run-time
// and the peer information is retrieved via the CiliumNode object.
package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"
	"github.com/go-openapi/strfmt"
	"github.com/vishvananda/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	k8sLabels "k8s.io/apimachinery/pkg/labels"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/backoff"
	"github.com/cilium/cilium/pkg/clustermesh"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/datapath/link"
	"github.com/cilium/cilium/pkg/datapath/linux/linux_defaults"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/datapath/linux/sysctl"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipcache"
	k8sSynced "github.com/cilium/cilium/pkg/k8s/synced"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/mtu"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/nodediscovery"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/wireguard/types"
)

var wgDummyPeerKey = wgtypes.Key{}

// wireguardClient is an interface to mock wgctrl.Client
type wireguardClient interface {
	io.Closer
	Devices() ([]*wgtypes.Device, error)
	Device(name string) (*wgtypes.Device, error)
	ConfigureDevice(name string, cfg wgtypes.Config) error
}

// Upon starting, the agent will create the WireGuard tunnel
// device and the proper routes set. Once restoreFinished() is
// called, obsolete keys and peers, as well as stale AllowedIPs are removed.
// updatePeer() inserts or updates the public key of peers reconciled from the
// node table.
type Agent struct {
	lock.RWMutex

	// These are provided in [newAgent].
	logger            *slog.Logger
	config            Config
	ipCache           *ipcache.IPCache
	sysctl            sysctl.Sysctl
	jobGroup          job.Group
	reconcilerParams  reconciler.Params
	db                *statedb.DB
	mtuTable          statedb.Table[mtu.RouteMTU]
	nodes             statedb.Table[*node.Node]
	nodeWriter        *node.Writer
	nodesReconciler   reconciler.Reconciler[*node.Node]
	localNode         *node.LocalNodeStore
	nodeDiscovery     *nodediscovery.NodeDiscovery
	ipIdentityWatcher *ipcache.LocalIPIdentityWatcher
	clustermesh       *clustermesh.ClusterMesh
	cacheStatus       k8sSynced.CacheStatus

	// These are initialized in [newAgent].
	listenPort       int
	privKeyPath      string
	peerByNodeName   map[string]*peerConfig
	nodeNameByNodeIP map[string]string
	nodeNameByPubKey map[wgtypes.Key]string

	// These are initialized in [Agent.Init].
	optOut   bool
	privKey  wgtypes.Key
	wgClient wireguardClient
}

// Agent parameters.
type params struct {
	cell.In

	Lifecycle cell.Lifecycle

	Logger            *slog.Logger
	Config            Config
	DB                *statedb.DB
	MTUTable          statedb.Table[mtu.RouteMTU]
	NodeWriter        *node.Writer
	JobGroup          job.Group
	ReconcilerParams  reconciler.Params
	Sysctl            sysctl.Sysctl
	LocalNode         *node.LocalNodeStore
	NodeDiscovery     *nodediscovery.NodeDiscovery
	IPIdentityWatcher *ipcache.LocalIPIdentityWatcher
	Clustermesh       *clustermesh.ClusterMesh
	CacheStatus       k8sSynced.CacheStatus
	IPCache           *ipcache.IPCache
}

// newAgent creates a new WireGuard Agent.
func newAgent(p params) *Agent {
	agent := &Agent{
		logger:            p.Logger,
		config:            p.Config,
		db:                p.DB,
		mtuTable:          p.MTUTable,
		nodeWriter:        p.NodeWriter,
		nodes:             p.NodeWriter.Table(),
		jobGroup:          p.JobGroup,
		reconcilerParams:  p.ReconcilerParams,
		sysctl:            p.Sysctl,
		localNode:         p.LocalNode,
		nodeDiscovery:     p.NodeDiscovery,
		ipIdentityWatcher: p.IPIdentityWatcher,
		clustermesh:       p.Clustermesh,
		cacheStatus:       p.CacheStatus,
		ipCache:           p.IPCache,

		listenPort:       types.ListenPort,
		privKeyPath:      filepath.Join(p.Config.StateDir, types.PrivKeyFilename),
		peerByNodeName:   map[string]*peerConfig{},
		nodeNameByNodeIP: map[string]string{},
		nodeNameByPubKey: map[wgtypes.Key]string{},
	}
	p.Lifecycle.Append(agent)
	return agent
}

// Start implements cell.HookInterface.
func (a *Agent) Start(cell.HookContext) error {
	if !a.Enabled() {
		// Delete WireGuard device from previous run (if such exists)
		link.DeleteByName(types.IfaceName)
		return nil
	}

	// Initialize the agent: create the link and the wireguard client.
	if err := a.init(); err != nil {
		return err
	}

	// Parse the label selector for node encryption opt-out.
	sel, err := k8sLabels.Parse(a.config.NodeEncryptionOptOutLabels)
	if err != nil {
		return fmt.Errorf("unable to parse label selector %s: %w", types.NodeEncryptionOptOutLabels, err)
	}

	// Update local node. Must run in the agent.Start itself to ensure the node
	// is already up-to-date when calling `StartDiscovery()` in `newDaemon()`.
	a.localNode.Update(func(ln *node.LocalNode) {
		a.initLocalNodeFromWireGuard(ln, sel)
	})

	// Subscribe the agent to IPCache events if needed. The agent is instantly
	// notified of all identities events in the ipcache.
	if a.needsIPCache() {
		a.ipCache.AddListener(a)
	}

	a.nodeWriter.RegisterReconciler(node.WireGuardNodeReconciler)
	a.nodesReconciler, err = reconciler.Register(
		a.reconcilerParams,
		a.nodes.(statedb.RWTable[*node.Node]),
		(*node.Node).DeepCopy,
		func(n *node.Node, status reconciler.Status) *node.Node {
			n.Statuses = n.Statuses.Set(node.WireGuardNodeReconciler.String(), status)
			return n
		},
		func(n *node.Node) reconciler.Status {
			return n.Statuses.Get(node.WireGuardNodeReconciler.String())
		},
		a,
		nil,
		reconciler.WithoutPruning(),
	)
	if err != nil {
		a.nodeWriter.UnregisterReconciler(node.WireGuardNodeReconciler)
		return fmt.Errorf("registering WireGuard node reconciler: %w", err)
	}
	a.jobGroup.Add(
		// mtu-reconciler updates the link MTU.
		job.OneShot("mtu-reconciler", a.mtuReconciler),
		// peer-gc deletes obsolete peers.
		job.OneShot("peer-gc", a.peerGarbageCollector,
			job.WithRetry(3, &job.ExponentialBackoff{Min: 100 * time.Millisecond, Max: 1 * time.Minute})),
	)

	return nil
}

// Stop implements cell.HookInterface.
func (a *Agent) Stop(cell.HookContext) error {
	if !a.Enabled() {
		return nil
	}

	a.Lock()
	defer a.Unlock()

	err := a.wgClient.Close()

	// Set [wgClient] to nil to prevent further use.
	a.wgClient = nil

	a.nodeWriter.UnregisterReconciler(node.WireGuardNodeReconciler)

	return err
}

// Returns true when enabled. Implements [types.Agent].
func (a *Agent) Enabled() bool {
	return a.config.Enabled()
}

// needsIPCache returns true if the agent should subscribe to IPCache events.
// This is required in native or hybrid routing mode, or if WireguardTrackAllIPsFallback is enabled.
// In tunneling mode, only node IPs (always set via updatePeer) are needed.
func (a *Agent) needsIPCache() bool {
	return a.config.RequiresNativeRouting || a.config.WireguardTrackAllIPsFallback
}

// initLocalNodeFromWireGuard configures the fields on the local node. Called from
// the agent init _before_ the local node is published in the K8s
// CiliumNode CRD or the kvstore.
//
// This method does the following:
//   - It sets the local WireGuard public key (to be read by other nodes). This is
//     always set even opting out from node-to-node encryption.
//   - It reads the local node's labels to determine if the local node wants to
//     opt-out of node-to-node encryption.
//   - If the local node opts out of node-to-node encryption, we set the
//     localNode.EncryptKey to zero. This indicates to other nodes that they
//     should not encrypt node-to-node traffic with us.
func (a *Agent) initLocalNodeFromWireGuard(localNode *node.LocalNode, sel k8sLabels.Selector) {
	a.Lock()
	defer a.Unlock()

	a.logger.Debug("Initializing local node store with WireGuard public key and settings")

	localNode.EncryptionKey = types.StaticEncryptKey
	localNode.WireguardPubKey = a.privKey.PublicKey().String()
	localNode.Annotations[annotation.WireguardPubKey] = localNode.WireguardPubKey

	if a.config.EncryptNode && sel.Matches(k8sLabels.Set(localNode.Labels)) {
		a.logger.Info(
			"Opting out from node-to-node encryption on this node as per "+
				types.NodeEncryptionOptOutLabels+" label selector",
			logfields.Selector, a.config.NodeEncryptionOptOutLabels,
		)
		localNode.Local.OptOutNodeEncryption = true
		localNode.EncryptionKey = 0
	}

	a.optOut = localNode.Local.OptOutNodeEncryption
}

// init creates and configures the local WireGuard tunnel device.
func (a *Agent) init() error {
	a.Lock()
	defer a.Unlock()

	var err error
	a.privKey, err = loadOrGeneratePrivKey(a.privKeyPath)
	if err != nil {
		return fmt.Errorf("failed to load or generate private key: %w", err)
	}

	// Best-effort MTU computation: account for WireGuard overhead including padding.
	// Without this, the kernel defaults to 1500 - 80 = 1420, ignoring alignment padding.
	// Worst case we set 1500 - 95 = 1405; the mtuReconciler will adjust once the MTU table is populated.
	deviceMTU := mtu.EthernetMTU
	if mtuRoute, _, _, found := a.mtuTable.GetWatch(a.db.ReadTxn(), mtu.MTURouteByPrefix(mtu.DefaultPrefixV4)); found {
		deviceMTU = mtuRoute.DeviceMTU
	}
	linkMTU := deviceMTU - mtu.WireguardOverhead

	link := &netlink.Wireguard{
		LinkAttrs: netlink.LinkAttrs{
			Name: types.IfaceName,
			MTU:  linkMTU,
		},
	}

	err = netlink.LinkAdd(link)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		if !errors.Is(err, unix.EOPNOTSUPP) {
			return fmt.Errorf("failed to add WireGuard device: %w", err)
		}

		return fmt.Errorf("WireGuard not supported by the Linux kernel (netlink: %w). "+
			"Please upgrade your kernel, or manually install the kernel module "+
			"(https://www.wireguard.com/install/)", err)
	}

	if a.config.EnableIPv4 {
		if err := a.sysctl.Disable([]string{"net", "ipv4", "conf", types.IfaceName, "rp_filter"}); err != nil {
			return fmt.Errorf("failed to disable rp_filter: %w", err)
		}
	}

	a.wgClient, err = wgctrl.New()
	if err != nil {
		return fmt.Errorf("failed to create the wireguard client: %w", err)
	}

	fwMark := linux_defaults.MagicMarkWireGuardEncrypted
	cfg := wgtypes.Config{
		PrivateKey:   &a.privKey,
		ListenPort:   &a.listenPort,
		ReplacePeers: false,
		FirewallMark: &fwMark,
		Peers:        nil,
	}
	if err := a.wgClient.ConfigureDevice(types.IfaceName, cfg); err != nil {
		return fmt.Errorf("failed to configure WireGuard device: %w", err)
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("failed to set link up: %w", err)
	}

	return nil
}

// mtuReconciler is a job that reconciles changes to the MTU to the WireGuard interface.
// If an error is encountered, the job will retry with exponential backoff.
func (a *Agent) mtuReconciler(ctx context.Context, health cell.Health) error {
	retryTimer := backoff.Exponential{Logger: a.logger, Min: 100 * time.Millisecond, Max: 1 * time.Minute}
	retry := false
	for {
		mtuRoute, _, watch, found := a.mtuTable.GetWatch(a.db.ReadTxn(), mtu.MTURouteByPrefix(mtu.DefaultPrefixV4))
		if found {
			link, err := safenetlink.LinkByName(types.IfaceName)
			if err != nil {
				health.Degraded("failed to get WireGuard link", err)
				retry = true
				goto next
			}

			linkMTU := mtuRoute.DeviceMTU - mtu.WireguardOverhead

			if a.config.EnableIPv6 && linkMTU < mtu.IPv6MinMTU {
				a.logger.Warn("Requested link MTU is below the minimum value, clamping",
					logfields.MTU, linkMTU,
					logfields.MinMTU, mtu.IPv6MinMTU,
				)
				linkMTU = mtu.IPv6MinMTU
			}

			if link.Attrs().MTU != linkMTU {
				if err = netlink.LinkSetMTU(link, linkMTU); err != nil {
					health.Degraded("failed to set WireGuard link mtu", err)
					retry = true
					goto next
				}
			}

			health.OK(fmt.Sprintf("OK (%d)", linkMTU))
		}

		retryTimer.Reset()
		retry = false

	next:
		if retry {
			if err := retryTimer.Wait(ctx); err != nil {
				return nil
			}
		} else {
			select {
			case <-ctx.Done():
				return nil
			case <-watch:
			}
		}
	}
}

// peerGarbageCollector removes obsolete WireGuard peers.
// If restoreFinished fails, the job retries with exponential backoff.
// Other errors typically indicate shutdown (via context cancellation).
//
// Before running, the job waits for the following conditions:
//
//  1. cacheStatus: Wait for local Kubernetes nodes to sync. Ensures we have
//     all remote node data before attempting to remove any peers.
//
//  2. ipCache revision: Ensures IPCache has synced and contains all
//     allowed IPs for remote nodes, avoiding premature deletions.
//
//  3. nodeDiscovery: Waits for kvstore sync to avoid dropping peers
//     that haven't yet been discovered. (No-op in CRD mode.)
//
//  4. ipIdentityWatcher: In kvstore mode, ensures discovery of all
//     remote IPs to avoid removing valid AllowedIPs too early.
//
//  5. clustermesh IP identities: Waits for IPCache sync from remote
//     clusters so that only truly stale AllowedIPs are removed.
func (a *Agent) peerGarbageCollector(ctx context.Context, _ cell.Health) error {
	select {
	case <-ctx.Done():
		return nil
	case <-a.cacheStatus:
	}
	if err := a.ipCache.WaitForRevision(ctx, 1); err != nil {
		return nil
	}
	if err := a.nodeDiscovery.WaitForKVStoreSync(ctx); err != nil {
		return nil
	}
	if err := a.ipIdentityWatcher.WaitForSync(ctx); err != nil {
		return nil
	}
	if a.clustermesh != nil {
		if err := a.clustermesh.IPIdentitiesSynced(ctx); err != nil {
			return nil
		}
	}
	_, initWatch := a.nodes.Initialized(a.db.ReadTxn())
	select {
	case <-initWatch:
	case <-ctx.Done():
		return nil
	}

	// Wait until all nodes up to this point have reconciled to ensure
	// existence of peers derived from them.
	_, _, err := a.nodesReconciler.WaitUntilReconciled(ctx, a.nodes.Revision(a.db.ReadTxn()))
	if err != nil {
		return err
	}

	if err := a.restoreFinished(); err != nil {
		a.logger.Error("Failed to set up WireGuard peers", logfields.Error, err)
		return fmt.Errorf("Failed to set up WireGuard peers: %w", err)
	}
	return nil
}

func (a *Agent) restoreFinished() error {
	a.Lock()
	defer a.Unlock()
	if a.wgClient == nil {
		return nil
	}

	// Delete obsolete peers
	pubKeyToPeerConfig := make(map[wgtypes.Key]*peerConfig)
	for _, peer := range a.peerByNodeName {
		pubKeyToPeerConfig[peer.pubKey] = peer
	}

	dev, err := a.wgClient.Device(types.IfaceName)
	if err != nil {
		return fmt.Errorf("failed to obtain WireGuard device: %w", err)
	}

	for _, p := range dev.Peers {
		if pc, ok := pubKeyToPeerConfig[p.PublicKey]; ok {
			for _, ip := range p.AllowedIPs {
				pfx, ok := netipx.FromStdIPNet(&ip)
				if !ok {
					continue
				}
				if !pc.hasAllowedIP(pfx) {
					pc.queueAllowedIPsRemove(pfx)
				}
			}
			a.logger.Info(
				"Removing obsolete AllowedIPs from WireGuard peer",
				logfields.Endpoint, pc.endpoint,
				logfields.PubKey, pc.pubKey,
			)
			if err := a.updatePeerByConfig(pc); err != nil {
				a.logger.Error("Failed to remove stale AllowedIPs from WireGuard peer",
					logfields.Error, err,
					logfields.Endpoint, pc.endpoint,
				)
				return err
			}
		} else {
			a.logger.Info("Removing obsolete peer", logfields.PubKey, p.PublicKey)
			if err := a.deletePeerByPubKey(p.PublicKey); err != nil {
				return err
			}
		}
	}

	a.logger.Debug("Finished restore")

	return nil
}

func (a *Agent) updatePeer(nodeName, pubKeyHex string, nodeIPv4, nodeIPv6 net.IP) error {
	// To avoid running into a deadlock, we need to lock the IPCache before
	// calling a.Lock(), because IPCache might try to call into
	// OnIPIdentityCacheChange concurrently
	if a.needsIPCache() {
		a.ipCache.RLock()
		defer a.ipCache.RUnlock()
	}

	a.Lock()
	defer a.Unlock()
	if a.wgClient == nil {
		return nil
	}

	pubKey, err := wgtypes.ParseKey(pubKeyHex)
	if err != nil {
		return err
	}

	if pubKey == wgDummyPeerKey {
		return fmt.Errorf("node %q is not allowed to use the dummy peer key", nodeName)
	}

	if prevNodeName, ok := a.nodeNameByPubKey[pubKey]; ok {
		if nodeName != prevNodeName {
			return fmt.Errorf("detected duplicate public key. "+
				"node %q uses same key as existing node %q", nodeName, prevNodeName)
		}
	}

	peer := a.peerByNodeName[nodeName]

	// Reinitialize peer if its public key changed.
	if peer != nil && peer.pubKey != pubKey {
		a.logger.Debug(
			"Pubkey has changed",
			logfields.NodeName, nodeName,
		)
		if err := a.deletePeerByPubKey(peer.pubKey); err != nil {
			return err
		}
		peer = nil
	}

	// Initialize peer if this is the first time we are processing this node.
	if peer == nil {
		peer = &peerConfig{}

		if a.needsIPCache() {
			peer.queueAllowedIPsInsert(a.ipCache.LookupByHostRLocked(nodeIPv4, nodeIPv6)...)
		}
	}

	// Handle Node IP change
	if peer.nodeIPv4 != nil && !peer.nodeIPv4.Equal(nodeIPv4) {
		delete(a.nodeNameByNodeIP, peer.nodeIPv4.String())
		if addr := iputil.AddrFromIP(peer.nodeIPv4); addr.IsValid() {
			peer.queueAllowedIPsRemove(netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	if peer.nodeIPv6 != nil && !peer.nodeIPv6.Equal(nodeIPv6) {
		delete(a.nodeNameByNodeIP, peer.nodeIPv6.String())
		if addr := iputil.AddrFromIP(peer.nodeIPv6); addr.IsValid() {
			peer.queueAllowedIPsRemove(netip.PrefixFrom(addr, addr.BitLen()))
		}
	}

	if a.config.EnableIPv4 && nodeIPv4 != nil {
		if addr := iputil.AddrFromIP(nodeIPv4); addr.IsValid() {
			ipn := netip.PrefixFrom(addr, addr.BitLen())
			if !peer.hasAllowedIP(ipn) {
				peer.queueAllowedIPsInsert(ipn)
			}
		}
	}
	if a.config.EnableIPv6 && nodeIPv6 != nil {
		if addr := iputil.AddrFromIP(nodeIPv6); addr.IsValid() {
			ipn := netip.PrefixFrom(addr, addr.BitLen())
			if !peer.hasAllowedIP(ipn) {
				peer.queueAllowedIPsInsert(ipn)
			}
		}
	}

	ep := ""
	if a.config.TunnelingEnabled && a.config.UnderlayProtocol == tunnel.IPv6 && a.config.EnableIPv6 && nodeIPv6 != nil {
		ep = net.JoinHostPort(nodeIPv6.String(), strconv.Itoa(types.ListenPort))
	} else if a.config.EnableIPv4 && nodeIPv4 != nil {
		ep = net.JoinHostPort(nodeIPv4.String(), strconv.Itoa(types.ListenPort))
	} else if a.config.EnableIPv6 && nodeIPv6 != nil {
		ep = net.JoinHostPort(nodeIPv6.String(), strconv.Itoa(types.ListenPort))
	} else {
		return fmt.Errorf("missing node IP for node %q", nodeName)
	}

	epAddr, err := net.ResolveUDPAddr("udp", ep)
	if err != nil {
		return fmt.Errorf("failed to resolve peer endpoint address: %w", err)
	}

	peer.pubKey = pubKey
	peer.endpoint = epAddr
	peer.nodeIPv4 = nodeIPv4
	peer.nodeIPv6 = nodeIPv6

	a.logger.Debug(
		"Updating peer",
		logfields.NodeName, nodeName,
		logfields.PubKey, pubKeyHex,
		logfields.NodeIPv4, nodeIPv4,
		logfields.NodeIPv6, nodeIPv6,
	)

	if err := a.updatePeerByConfig(peer); err != nil {
		return err
	}

	a.peerByNodeName[nodeName] = peer
	a.nodeNameByPubKey[pubKey] = nodeName
	if nodeIPv4 != nil {
		a.nodeNameByNodeIP[nodeIPv4.String()] = nodeName
	}
	if nodeIPv6 != nil {
		a.nodeNameByNodeIP[nodeIPv6.String()] = nodeName
	}

	return nil
}

func (a *Agent) deletePeer(nodeName string) error {
	// To avoid running into a deadlock, we need to lock the IPCache before
	// calling a.Lock(), because IPCache might try to call into
	// OnIPIdentityCacheChange concurrently
	if a.needsIPCache() {
		a.ipCache.RLock()
		defer a.ipCache.RUnlock()
	}

	a.Lock()
	defer a.Unlock()
	if a.wgClient == nil {
		return nil
	}

	peer := a.peerByNodeName[nodeName]
	if peer == nil {
		a.logger.Warn("Peer to be deleted not found", logfields.Node, nodeName)
		return nil
	}

	if err := a.deletePeerByPubKey(peer.pubKey); err != nil {
		return err
	}

	delete(a.peerByNodeName, nodeName)
	delete(a.nodeNameByPubKey, peer.pubKey)

	if peer.nodeIPv4 != nil {
		delete(a.nodeNameByNodeIP, peer.nodeIPv4.String())
	}
	if peer.nodeIPv6 != nil {
		delete(a.nodeNameByNodeIP, peer.nodeIPv6.String())
	}

	// Another node may share this peer's node IP (e.g. a replacement VM that
	// reused it). Removing the peer above also removed that IP from the
	// kernel, so give it back to the remaining node.
	for otherName, other := range a.peerByNodeName {
		shared := false

		if a.config.EnableIPv4 && other.nodeIPv4 != nil && other.nodeIPv4.Equal(peer.nodeIPv4) {
			addr := iputil.AddrFromIP(other.nodeIPv4)
			other.queueAllowedIPsInsert(netip.PrefixFrom(addr, addr.BitLen()))
			a.nodeNameByNodeIP[other.nodeIPv4.String()] = otherName
			shared = true
		}

		if a.config.EnableIPv6 && other.nodeIPv6 != nil && other.nodeIPv6.Equal(peer.nodeIPv6) {
			addr := iputil.AddrFromIP(other.nodeIPv6)
			other.queueAllowedIPsInsert(netip.PrefixFrom(addr, addr.BitLen()))
			a.nodeNameByNodeIP[other.nodeIPv6.String()] = otherName
			shared = true
		}

		if shared {
			// When Pod IPs are tracked we also need to restore them from the ipcache
			if a.needsIPCache() {
				other.queueAllowedIPsInsert(a.ipCache.LookupByHostRLocked(other.nodeIPv4, other.nodeIPv6)...)
			}
			if err := a.updatePeerByConfig(other); err != nil {
				return err
			}
		}
	}

	return nil
}

func (a *Agent) deletePeerByPubKey(pubKey wgtypes.Key) error {
	if a.wgClient == nil {
		return nil
	}
	a.logger.Debug(
		"Removing peer",
		logfields.PubKey, pubKey,
	)

	peerCfg := wgtypes.PeerConfig{
		PublicKey: pubKey,
		Remove:    true,
	}

	cfg := &wgtypes.Config{
		PrivateKey:   nil,
		ListenPort:   nil,
		FirewallMark: nil,
		ReplacePeers: false,
		Peers:        []wgtypes.PeerConfig{peerCfg},
	}
	if err := a.wgClient.ConfigureDevice(types.IfaceName, *cfg); err != nil {
		return err
	}

	return nil
}

// updatePeerByConfig updates the WireGuard kernel peer config based on peerConfig p
func (a *Agent) updatePeerByConfig(p *peerConfig) error {
	if a.wgClient == nil {
		return nil
	}
	addedIPs, removedIPs := p.queuedAllowedIPUpdates()
	peer := wgtypes.PeerConfig{
		PublicKey:  p.pubKey,
		Endpoint:   p.endpoint,
		AllowedIPs: prefixesToIPNets(addedIPs),
	}
	if a.config.WireguardPersistentKeepalive != 0 {
		peer.PersistentKeepaliveInterval = &a.config.WireguardPersistentKeepalive
	}
	cfg := wgtypes.Config{
		PrivateKey:   nil,
		ListenPort:   nil,
		FirewallMark: nil,
		ReplacePeers: false,
		Peers:        []wgtypes.PeerConfig{peer},
	}

	// ConfigureDevice is called to add new allowedIPs:
	// 1. during the first call to updatePeer;
	// 2. when there are changes to the node's public key or IPs;
	// 3. on IPcache upsertions.
	if len(addedIPs) > 0 {
		a.logger.Debug(
			"Updating peer config",
			logfields.Endpoint, p.endpoint,
			logfields.PubKey, p.pubKey,
			logfields.IPAddrs, peer.AllowedIPs,
		)

		if err := a.wgClient.ConfigureDevice(types.IfaceName, cfg); err != nil {
			return fmt.Errorf("while adding IPs to peer: %w", err)
		}
	}

	// WireGuard's netlink API does not support direct removal of allowed IPs
	// from a peer. Instead you must use the WGPEER_F_REPLACE_ALLOWEDIPS flag
	// (set through the Go API with ReplaceAllowedIPs) to completely remove
	// all IPs from a peer and rebuild the allowed IPs list from scratch. This
	// removal and subsequent addition of IPs is non-atomic, meaning packets
	// sent to allowed IPs may be dropped during device updates as the transmit
	// path fails to look up the peer associated with an IP during this window.
	// This is most evident for UDP sockets, with calls to send and sendto
	// returning EHOSTUNREACH. Luckily, the API enables one peer to "steal" an
	// IP from another by simply assigning the allowed IP to another peer. We
	// exploit this property here to first move IPs we want to remove to a
	// "dummy peer" and then drain all the IPs from that peer using
	// WGPEER_F_REPLACE_ALLOWEDIPS. This hack is necessary to avoid disrupting
	// traffic when allowed IPs must be removed.
	if len(removedIPs) > 0 {
		cfg.Peers = []wgtypes.PeerConfig{
			{
				PublicKey:  wgDummyPeerKey,
				AllowedIPs: prefixesToIPNets(removedIPs),
			},
		}

		a.logger.Debug(
			"Moving removed IPs to dummy peer",
			logfields.Endpoint, p.endpoint,
			logfields.PubKey, wgDummyPeerKey,
			logfields.IPAddrs, removedIPs,
		)

		if err := a.wgClient.ConfigureDevice(types.IfaceName, cfg); err != nil {
			return fmt.Errorf("while moving removed IPs to dummy peer: %w", err)
		}

		a.logger.Debug(
			"Deleting dummy peer",
			logfields.PubKey, wgDummyPeerKey,
			logfields.IPAddrs, removedIPs,
		)

		if err := a.deletePeerByPubKey(wgDummyPeerKey); err != nil {
			return fmt.Errorf("while deleting dummy peer: %w", err)
		}
	}

	p.finishAllowedIPSync(addedIPs)
	p.finishAllowedIPSync(removedIPs)

	return nil
}

func loadOrGeneratePrivKey(filePath string) (key wgtypes.Key, err error) {
	bytes, err := os.ReadFile(filePath)
	if os.IsNotExist(err) {
		key, err = wgtypes.GeneratePrivateKey()
		if err != nil {
			return wgtypes.Key{}, fmt.Errorf("failed to generate wg private key: %w", err)
		}

		err = os.WriteFile(filePath, key[:], 0600)
		if err != nil {
			return wgtypes.Key{}, fmt.Errorf("failed to save wg private key: %w", err)
		}

		return key, nil
	} else if err != nil {
		return wgtypes.Key{}, fmt.Errorf("failed to load wg private key: %w", err)
	}

	return wgtypes.NewKey(bytes)
}

// OnIPIdentityCacheChange implements ipcache.IPIdentityMappingListener
func (a *Agent) OnIPIdentityCacheChange(modType ipcache.CacheModification, cidrCluster cmtypes.PrefixCluster, oldHostIP, newHostIP net.IP,
	_ *ipcache.Identity, _ ipcache.Identity, _ uint8, _ *ipcache.K8sMetadata, _ uint8) {
	prefix := cidrCluster.AsPrefix()

	// This function is invoked from the IPCache with the
	// ipcache.IPIdentityCache lock held. We therefore need to be careful when
	// calling into ipcache.IPIdentityCache from Agent to avoid potential
	// deadlocks.
	a.Lock()
	defer a.Unlock()

	// We are only interested in IPCache entries where the hostIP is set, i.e.
	// updates with oldHostIP set for deleted entries and newHostIP set
	// for newly created entries.
	// A special case (i.e. an entry without a hostIP) is the remote node entry
	// itself when node-to-node encryption is enabled. We handle that case in
	// updatePeer(), i.e. we add any required remote node IPs to AllowedIPs
	// there.
	// If we do not find a WireGuard peer for a given hostIP, we intentionally
	// ignore the IPCache upserts here. We instead assume that updatePeer() will
	// eventually be called once a node starts participating in WireGuard
	// (or if its host IP changed). updatePeer initializes the allowedIPs
	// of newly discovered hostIPs by querying the IPCache, which will contain
	// all updates we might have skipped here before the hostIP was known.
	//
	// Note that we also ignore encryptKey here - it is only used by the
	// datapath. We only ever add AllowedIPs based on IPCache updates for nodes
	// which for which we already know the public key. If a node opts out of
	// encryption, it will not announce it's public key and thus will not be
	// part of the nodeNameByNodeIP map.
	var updatedPeer *peerConfig
	switch {
	case modType == ipcache.Delete && oldHostIP != nil:
		if nodeName, ok := a.nodeNameByNodeIP[oldHostIP.String()]; ok {
			if peer := a.peerByNodeName[nodeName]; peer != nil {
				if peer.hasAllowedIP(prefix) {
					peer.queueAllowedIPsRemove(prefix)
					updatedPeer = peer
				}
			}
		}
	case modType == ipcache.Upsert && newHostIP != nil:
		if nodeName, ok := a.nodeNameByNodeIP[newHostIP.String()]; ok {
			if peer := a.peerByNodeName[nodeName]; peer != nil {
				if !peer.hasAllowedIP(prefix) {
					peer.queueAllowedIPsInsert(prefix)
					updatedPeer = peer
				}
			}
		}
	}

	if updatedPeer != nil {
		var err error
		retryTimer := backoff.Exponential{Logger: a.logger, Min: 10 * time.Millisecond, Max: 100 * time.Millisecond}
		for range 3 {
			if err = a.updatePeerByConfig(updatedPeer); err == nil {
				break
			}
			_ = retryTimer.Wait(context.Background())
		}
		if err != nil {
			a.logger.Error(
				"Failed to update WireGuard peer after ipcache update",
				logfields.Error, err,
				logfields.Modification, modType,
				logfields.IPAddr, prefix.Addr(),
				logfields.OldNode, oldHostIP,
				logfields.NewNode, newHostIP,
				logfields.PubKey, updatedPeer.pubKey,
			)
		}
	}
}

// IfaceIndex returns the index of the Wireguard interface.
func (a *Agent) IfaceIndex() (uint32, error) {
	if !a.Enabled() {
		return 0, nil
	}

	return link.GetIfIndex(types.IfaceName)
}

// IfaceBufferMargins() returns the buffer margins of the Wireguard interface.
func (a *Agent) IfaceBufferMargins() (uint16, uint16, error) {
	if !a.Enabled() {
		return 0, 0, nil
	}

	return link.GetIfBufferMargins(types.IfaceName)
}

// Status returns the state of the WireGuard tunnel managed by this instance.
// If withPeers is true, then the details about each connected peer are
// are populated as well.
func (a *Agent) Status(withPeers bool) (*models.WireguardStatus, error) {
	if !a.Enabled() {
		return nil, nil
	}

	a.Lock()
	if a.wgClient == nil {
		a.Unlock()
		return nil, fmt.Errorf("agent has stopped")
	}
	dev, err := a.wgClient.Device(types.IfaceName)
	a.Unlock()

	if err != nil {
		return nil, fmt.Errorf("failed to get device: %w", err)
	}

	var peers []*models.WireguardPeer
	if withPeers {
		peers = make([]*models.WireguardPeer, 0, len(dev.Peers))
		for _, p := range dev.Peers {
			allowedIPs := make([]string, 0, len(p.AllowedIPs))
			for _, ip := range p.AllowedIPs {
				allowedIPs = append(allowedIPs, ip.String())
			}

			peer := &models.WireguardPeer{
				PublicKey:         p.PublicKey.String(),
				Endpoint:          p.Endpoint.String(),
				LastHandshakeTime: strfmt.DateTime(p.LastHandshakeTime),
				AllowedIps:        allowedIPs,
				TransferTx:        p.TransmitBytes,
				TransferRx:        p.ReceiveBytes,
			}
			peers = append(peers, peer)
		}
	}

	var nodeEncryptionStatus = "Disabled"
	if a.config.EncryptNode {
		if a.optOut {
			nodeEncryptionStatus = "OptedOut"
		} else {
			nodeEncryptionStatus = "Enabled"
		}
	}

	status := &models.WireguardStatus{
		NodeEncryption: nodeEncryptionStatus,
		Interfaces: []*models.WireguardInterface{{
			Name:       dev.Name,
			ListenPort: int64(dev.ListenPort),
			PublicKey:  dev.PublicKey.String(),
			PeerCount:  int64(len(dev.Peers)),
			Peers:      peers,
		}},
		NodeEncryptOptOutLabels: a.config.NodeEncryptionOptOutLabels,
	}

	return status, nil
}

// peerConfig represents the kernel state of each WireGuard peer.
// In order to be able to add and remove individual IPs from the
// `AllowedIPs` list, we store a `peerConfig` for each known WireGuard peer.
// When a peer is first discovered via node manager, we obtain the remote
// peers `AllowedIPs` by querying Cilium's user-space copy of the IPCache
// in the agent. In addition, we also subscribe to IPCache updates in the
// WireGuard agent and update the `AllowedIPs` list of known peers
// accordingly.
type peerConfig struct {
	pubKey             wgtypes.Key
	endpoint           *net.UDPAddr
	nodeIPv4, nodeIPv6 net.IP
	allowedIPs         set.Set[netip.Prefix]
	needsInsert        set.Set[netip.Prefix]
	needsRemove        set.Set[netip.Prefix]
}

// queueAllowedIPsInsert adds ip to the list of IPs that need to be inserted
// during the next update to this peer. The update is queued regardless of the
// current state of p.allowedIPs, so callers should use hasAllowedIP to
// avoid unnecessary updates.
func (p *peerConfig) queueAllowedIPsInsert(ips ...netip.Prefix) {
	for _, ip := range ips {
		p.needsInsert.Insert(ip)
		p.needsRemove.Remove(ip)
	}
}

// queueAllowedIPsRemove adds ip to the list of IPs that need to be removed
// during the next update to this peer. The update is queued regardless of the
// current state of p.allowedIPs, so callers should use hasAllowedIP to
// avoid unnecessary updates.
func (p *peerConfig) queueAllowedIPsRemove(ips ...netip.Prefix) {
	for _, ip := range ips {
		p.needsRemove.Insert(ip)
		p.needsInsert.Remove(ip)
	}
}

// queuedAllowedIPUpdates returns the set of allowed IP insertions and removals
// that are currently pending. If enableAllowedIPRemovals has not yet been
// called, this method will not return any removals.
func (p *peerConfig) queuedAllowedIPUpdates() (insert []netip.Prefix, remove []netip.Prefix) {
	return p.needsInsert.AsSlice(), p.needsRemove.AsSlice()
}

// hasAllowedIP returns true if ip has been synced to this peer on the device.
func (p *peerConfig) hasAllowedIP(ip netip.Prefix) bool {
	return p.allowedIPs.Has(ip)
}

// finishAllowedIPSync signals that any queued updates for the given ips have
// been processed and synced to the device. This removes these ips from the
// update queues.
func (p *peerConfig) finishAllowedIPSync(ips []netip.Prefix) {
	for _, ip := range ips {
		if p.needsInsert.Has(ip) {
			p.allowedIPs.Insert(ip)
			p.needsInsert.Remove(ip)
		}

		if p.needsRemove.Has(ip) {
			p.allowedIPs.Remove(ip)
			p.needsRemove.Remove(ip)
		}
	}
}

func prefixesToIPNets(prefixes []netip.Prefix) []net.IPNet {
	if len(prefixes) == 0 {
		return nil
	}
	ipnets := make([]net.IPNet, 0, len(prefixes))
	for _, pfx := range prefixes {
		ipnets = append(ipnets, *netipx.PrefixIPNet(pfx))
	}
	return ipnets
}

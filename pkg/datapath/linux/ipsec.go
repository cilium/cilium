// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package linux

import (
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/datapath/linux/ipsec"
	ipsecTypes "github.com/cilium/cilium/pkg/datapath/linux/ipsec/types"
	"github.com/cilium/cilium/pkg/datapath/linux/linux_defaults"
	"github.com/cilium/cilium/pkg/datapath/linux/route"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/node"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/option"
)

var (
	exactMatchMaskIPv4 = net.IPv4Mask(255, 255, 255, 255)
	exactMatchMaskIPv6 = net.CIDRMask(128, 128)
	wildcardIP         = net.ParseIP(wildcardIPv4)
	wildcardCIDR       = &net.IPNet{IP: wildcardIP, Mask: net.IPv4Mask(0, 0, 0, 0)}
	wildcardIP6        = net.ParseIP(wildcardIPv6)
	wildcardCIDR6      = &net.IPNet{IP: wildcardIP6, Mask: net.CIDRMask(0, 128)}
)

func upsertIPsecLog(log *slog.Logger, err error, spec string, loc, rem *net.IPNet, spi uint8, nodeID uint16) error {
	scopedLog := log.With(
		logfields.Reason, spec,
		logfields.SPI, spi,
		logfields.LocalIP, loc,
		logfields.RemoteIP, rem,
		logfields.NodeID, fmt.Sprintf("0x%x", nodeID),
	)
	if err != nil {
		scopedLog.Error("IPsec enable failed", logfields.Error, err)
		return fmt.Errorf("failed to enable ipsec with %s using local IP %s, rem %s, spi %d: %w",
			spec,
			loc.String(),
			rem.String(),
			spi, err)
	} else {
		scopedLog.Debug("IPsec enable succeeded")
	}
	return nil
}

func (n *linuxNodeHandler) registerIpsecMetricOnce() {
	n.ipsecMetricOnce.Do(func() {
		if err := metrics.Register(n.ipsecMetricCollector); err != nil {
			n.log.Error("IPSec metrics registration failed. No metrics will be reported!",
				logfields.Error, err,
			)
		}
	})
}

// prefixesToIPNets yields the *net.IPNet form of each prefix, the form the
// xfrm and route helpers still consume.
func prefixesToIPNets(prefixes []netip.Prefix) iter.Seq[*net.IPNet] {
	return func(yield func(*net.IPNet) bool) {
		for _, p := range prefixes {
			if !yield(netipx.PrefixIPNet(p)) {
				return
			}
		}
	}
}

func (n *linuxNodeHandler) enableIPsec(oldNode, newNode *nodeTypes.Node, nodeID uint16) error {
	var errs error
	if oldNode != nil && oldNode.BootID != newNode.BootID {
		n.ipsecUpdateNeeded[newNode.Identity()] = true
	}
	_, updateExisting := n.ipsecUpdateNeeded[newNode.Identity()]
	statesUpdated := true

	// In endpoint routes mode we use the stack to route packets after
	// the packet is decrypted so set skb->mark to zero from XFRM stack
	// to avoid confusion in netfilters and conntrack that may be using
	// the mark fields. This uses XFRM_OUTPUT_MARK added in 4.14 kernels.
	zeroMark := option.Config.EnableEndpointRoutes

	if n.nodeConfig.EnableIPv4 && (newNode.IPv4AllocCIDR.IsValid() || n.subnetEncryption()) {
		update, err := n.enableIPsecIPv4(oldNode, newNode, nodeID, zeroMark, updateExisting)
		statesUpdated = statesUpdated && update
		errs = errors.Join(errs, err)
	}
	if n.nodeConfig.EnableIPv6 && (newNode.IPv6AllocCIDR.IsValid() || n.subnetEncryption()) {
		update, err := n.enableIPsecIPv6(oldNode, newNode, nodeID, zeroMark, updateExisting)
		statesUpdated = statesUpdated && update
		errs = errors.Join(errs, err)
	}

	if updateExisting && statesUpdated {
		delete(n.ipsecUpdateNeeded, newNode.Identity())
	}

	return errs
}

// enableIPSecIPv4DoSubnetEncryption is used to configure IPSec for a node that
// hosts multiple PodCIDR subnets.
func (n *linuxNodeHandler) enableIPSecIPv4DoSubnetEncryption(newNode *nodeTypes.Node, nodeID uint16, zeroMark, updateExisting bool, errs error) (bool, error) {
	statesUpdated := true

	remoteCiliumInternalAddr := newNode.GetCiliumInternalIPv4()
	if !remoteCiliumInternalAddr.IsValid() {
		return false, errs
	}
	remoteCiliumInternalIP := net.IP(remoteCiliumInternalAddr.AsSlice())
	remoteIP := remoteCiliumInternalIP

	localCiliumInternalIP := n.nodeConfig.CiliumInternalIPv4
	localCiliumInternalIPNetIP := net.IP(localCiliumInternalIP.AsSlice())
	localIP := localCiliumInternalIPNetIP

	if !n.nodeConfig.NodeIPv4.IsValid() {
		errs = errors.Join(errs, fmt.Errorf("failed to get local ipv4 for ipsec link"))
		return false, errs
	}
	localNodeInternalIP := net.IP(n.nodeConfig.NodeIPv4.AsSlice())
	remoteNodeInternalIP := net.IP(newNode.GetNodeIP(false).AsSlice())

	// Check if we should use the NodeInternalIPs instead of the
	// CiliumInternalIPs for the IPsec encapsulation.
	if !n.ipsecCfg.UseCiliumInternalIP() {
		localIP = localNodeInternalIP
		remoteIP = remoteNodeInternalIP
	}

	// The common bits which are consistent between XFRM policy/state creation.
	template := &ipsecTypes.Parameters{
		LocalBootID:    node.GetBootID(n.log),
		RemoteBootID:   newNode.BootID,
		RemoteNodeID:   nodeID,
		ReqID:          ipsec.DefaultReqID,
		RemoteRebooted: updateExisting,
		ZeroOutputMark: zeroMark,
	}

	for cidr := range prefixesToIPNets(n.nodeConfig.GetIPv4PodSubnets()) {
		params := ipsecTypes.NewParameters(template)
		params.Dir = ipsec.IPSecDirOut
		params.SourceSubnet = wildcardCIDR
		params.DestSubnet = cidr
		params.SourceTunnelIP = &localIP
		params.DestTunnelIP = &remoteIP
		spi, err := n.ipsecAgent.UpsertIPsecEndpoint(params)
		errs = errors.Join(errs, upsertIPsecLog(n.log, err, "out IPv4", params.SourceSubnet, params.DestSubnet, spi, nodeID))
		if err != nil {
			statesUpdated = false
		}
	}

	// insert fwd rule
	params := ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirFwd
	params.SourceSubnet = wildcardCIDR
	params.DestSubnet = wildcardCIDR
	params.SourceTunnelIP = &net.IP{}
	params.DestTunnelIP = &localIP
	spi, err := n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "fwd IPv4", params.SourceSubnet, params.DestSubnet, spi, nodeID))

	params = ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirIn
	params.SourceSubnet = wildcardCIDR
	params.DestSubnet = wildcardCIDR
	params.SourceTunnelIP = &remoteCiliumInternalIP
	params.DestTunnelIP = &localCiliumInternalIPNetIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "in CiliumInternalIPv4", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	// we just need to update the tunnel ips here...
	params.SourceTunnelIP = &remoteNodeInternalIP
	params.DestTunnelIP = &localNodeInternalIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "in NodeInternalIPv4", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	return statesUpdated, errs
}

// enableIPSecIPv4Do is used to configure IPSec for a node that hosts
// a single PodCIDR subnets.
func (n *linuxNodeHandler) enableIPSecIPv4Do(oldNode, newNode *nodeTypes.Node, nodeID uint16, updateExisting bool, errs error) (bool, error) {
	var err error
	statesUpdated := true
	var spi uint8

	remoteCiliumInternalAddr := newNode.GetCiliumInternalIPv4()
	if !remoteCiliumInternalAddr.IsValid() {
		return false, errs
	}
	remoteCiliumInternalIP := net.IP(remoteCiliumInternalAddr.AsSlice())
	remoteIP := remoteCiliumInternalIP

	localCiliumInternalIP := n.nodeConfig.CiliumInternalIPv4
	localIP := net.IP(localCiliumInternalIP.AsSlice())

	// The common bits which are consistent between XFRM policy/state creation.
	template := &ipsecTypes.Parameters{
		LocalBootID:    node.GetBootID(n.log),
		RemoteBootID:   newNode.BootID,
		RemoteNodeID:   nodeID,
		ReqID:          ipsec.DefaultReqID,
		RemoteRebooted: updateExisting,
		ZeroOutputMark: false,
	}

	// we have to take into account all the CIDRs and not only the added ones here,
	// since some other ipsec related parameters beside the remote CIDR might have been changed
	// (e.g: RemoteBootID, RemoteNodeID and so on)
	for remoteCIDR := range prefixesToIPNets(newNode.GetIPv4AllocCIDRs()) {
		params := ipsecTypes.NewParameters(template)
		params.Dir = ipsec.IPSecDirOut
		params.SourceSubnet = wildcardCIDR
		params.DestSubnet = remoteCIDR
		params.SourceTunnelIP = &localIP
		params.DestTunnelIP = &remoteIP
		spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
		errs = errors.Join(errs, upsertIPsecLog(n.log, err, "ADD out IPv4", params.SourceSubnet, params.DestSubnet, spi, nodeID))
		if err != nil {
			statesUpdated = false
		}
	}

	var removedCIDRs []netip.Prefix
	if oldNode != nil {
		oldSet := sets.New(oldNode.GetIPv4AllocCIDRs()...)
		newSet := sets.New(newNode.GetIPv4AllocCIDRs()...)
		removedCIDRs = oldSet.Difference(newSet).UnsortedList()
	}

	for remoteCIDR := range prefixesToIPNets(removedCIDRs) {
		if err := n.ipsecAgent.DeleteXfrmPolicyOut(nodeID, remoteCIDR); err != nil {
			nodeIDStr := fmt.Sprintf("0x%x", nodeID)
			scopedLog := n.log.With(
				logfields.Reason, "v4 XFRM policy OUT deletion",
				logfields.CIDR, remoteCIDR,
				logfields.NodeID, fmt.Sprintf("0x%x", nodeID),
				logfields.Error, err,
			)
			scopedLog.Error("IPsec enable failed", logfields.Error, err)
			errs = errors.Join(errs, fmt.Errorf("failed to delete v4 XFRM policy OUT with nodeID %s and remote CIDR %v: %w", nodeIDStr, remoteCIDR, err))
			statesUpdated = false
		}
	}

	// insert fwd rule
	params := ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirFwd
	params.SourceSubnet = wildcardCIDR
	params.DestSubnet = wildcardCIDR
	params.SourceTunnelIP = &net.IP{}
	params.DestTunnelIP = &localIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "fwd IPv4", params.SourceSubnet, params.DestSubnet, spi, nodeID))

	params = ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirIn
	params.SourceSubnet = wildcardCIDR
	params.DestSubnet = wildcardCIDR
	params.SourceTunnelIP = &remoteIP
	params.DestTunnelIP = &localIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "in IPv4", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	if !n.nodeConfig.EnableEncapsulation {
		return statesUpdated, errs
	}

	if !n.nodeConfig.NodeIPv4.IsValid() {
		n.log.Warn("unable to enable encrypted overlay IPsec, nil local internal IP")
		return false, errs
	}
	localUnderlayIP := net.IP(n.nodeConfig.NodeIPv4.AsSlice())
	remoteUnderlayAddr := newNode.GetNodeIP(false)
	if !remoteUnderlayAddr.IsValid() {
		n.log.Warn("unable to enable encrypted overlay IPsec, nil remote internal IP for node", logfields.Node, newNode.Name)
		return false, errs
	}
	remoteUnderlayIP := net.IP(remoteUnderlayAddr.AsSlice())

	localOverlayIPExactMatch := &net.IPNet{IP: localUnderlayIP, Mask: exactMatchMaskIPv4}
	remoteOverlayIPExactMatch := &net.IPNet{IP: remoteUnderlayIP, Mask: exactMatchMaskIPv4}

	params = ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirOut
	params.SourceSubnet = localOverlayIPExactMatch
	params.DestSubnet = remoteOverlayIPExactMatch
	params.SourceTunnelIP = &localUnderlayIP
	params.DestTunnelIP = &remoteUnderlayIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "overlay out IPv4", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	params = ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirIn
	params.SourceSubnet = wildcardCIDR
	params.DestSubnet = wildcardCIDR
	params.SourceTunnelIP = &remoteUnderlayIP
	params.DestTunnelIP = &localUnderlayIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "overlay in IPv4", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	return statesUpdated, errs
}

func (n *linuxNodeHandler) enableIPsecIPv4(oldNode, newNode *nodeTypes.Node, nodeID uint16, zeroMark, updateExisting bool) (bool, error) {
	var spi uint8
	var errs error

	errs = errors.Join(errs, ipsec.IPsecDefaultDropPolicy(false))
	errs = errors.Join(errs, upsertIPsecLog(n.log, errs, "default-drop IPv4", wildcardCIDR, wildcardCIDR, spi, 0))

	// If we are the local node, we have much less work to do, handle this first.
	if newNode.IsLocal() {
		return true, errs
	}

	// A node update that doesn't contain a BootID will cause the creation
	// of non-matching XFRM IN and OUT states across the cluster as the
	// BootID is used to generate per-node key pairs. Non-matching XFRM
	// states will result in XfrmInStateProtoError, causing packet drops.
	// An empty BootID should thus be treated as an error, and Cilium
	// should not attempt to derive per-node keys from it.
	if newNode.BootID == "" {
		n.log.Debug("Unable to enable IPsec for node with empty BootID", logfields.Node, newNode.Name)
		return false, errs
	}

	if n.subnetEncryption() {
		return n.enableIPSecIPv4DoSubnetEncryption(newNode, nodeID, zeroMark, updateExisting, errs)
	}
	return n.enableIPSecIPv4Do(oldNode, newNode, nodeID, updateExisting, errs)
}

func (n *linuxNodeHandler) enableIPSecIPv6DoSubnetEncryption(newNode *nodeTypes.Node, nodeID uint16, zeroMark, updateExisting bool, errs error) (bool, error) {
	statesUpdated := true

	remoteCiliumInternalAddr := newNode.GetCiliumInternalIPv6()
	if !remoteCiliumInternalAddr.IsValid() {
		return false, errs
	}
	remoteCiliumInternalIP := net.IP(remoteCiliumInternalAddr.AsSlice())
	remoteIP := remoteCiliumInternalIP

	localCiliumInternalIP := n.nodeConfig.CiliumInternalIPv6
	localCiliumInternalIPNetIP := net.IP(localCiliumInternalIP.AsSlice())
	localIP := localCiliumInternalIPNetIP

	if !n.nodeConfig.NodeIPv6.IsValid() {
		errs = errors.Join(errs, fmt.Errorf("failed to get local ipv6 for ipsec link"))
		return false, errs
	}
	localNodeInternalIP := net.IP(n.nodeConfig.NodeIPv6.AsSlice())
	remoteNodeInternalIP := net.IP(newNode.GetNodeIP(true).AsSlice())

	// Check if we should use the NodeInternalIPs instead of the
	// CiliumInternalIPs for the IPsec encapsulation.
	if !n.ipsecCfg.UseCiliumInternalIP() {
		localIP = localNodeInternalIP
		remoteIP = remoteNodeInternalIP
	}

	// The common bits which are consistent between XFRM policy/state creation.
	template := &ipsecTypes.Parameters{
		LocalBootID:    node.GetBootID(n.log),
		RemoteBootID:   newNode.BootID,
		RemoteNodeID:   nodeID,
		ReqID:          ipsec.DefaultReqID,
		RemoteRebooted: updateExisting,
		ZeroOutputMark: zeroMark,
	}

	for cidr := range prefixesToIPNets(n.nodeConfig.GetIPv6PodSubnets()) {
		params := ipsecTypes.NewParameters(template)
		params.Dir = ipsec.IPSecDirOut
		params.SourceSubnet = wildcardCIDR6
		params.DestSubnet = cidr
		params.SourceTunnelIP = &localIP
		params.DestTunnelIP = &remoteIP
		spi, err := n.ipsecAgent.UpsertIPsecEndpoint(params)
		errs = errors.Join(errs, upsertIPsecLog(n.log, err, "out IPv6", params.SourceSubnet, params.DestSubnet, spi, nodeID))
		if err != nil {
			statesUpdated = false
		}
	}

	params := ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirFwd
	params.SourceSubnet = wildcardCIDR6
	params.DestSubnet = wildcardCIDR6
	params.SourceTunnelIP = &net.IP{}
	params.DestTunnelIP = &localIP
	spi, err := n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "fwd IPv6", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	params = ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirIn
	params.SourceSubnet = wildcardCIDR6
	params.DestSubnet = wildcardCIDR6
	params.SourceTunnelIP = &remoteCiliumInternalIP
	params.DestTunnelIP = &localCiliumInternalIPNetIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "in CiliumInternalIPv6", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	// we just need to update the tunnel ips here...
	params.SourceTunnelIP = &remoteNodeInternalIP
	params.DestTunnelIP = &localNodeInternalIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "in NodeInternalIPv6", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	return statesUpdated, errs
}

func (n *linuxNodeHandler) enableIPSecIPv6Do(oldNode, newNode *nodeTypes.Node, nodeID uint16, updateExisting bool, errs error) (bool, error) {
	var err error
	statesUpdated := true
	var spi uint8

	remoteCiliumInternalAddr := newNode.GetCiliumInternalIPv6()
	if !remoteCiliumInternalAddr.IsValid() {
		return false, errs
	}
	remoteCiliumInternalIP := net.IP(remoteCiliumInternalAddr.AsSlice())
	remoteIP := remoteCiliumInternalIP

	localCiliumInternalIP := n.nodeConfig.CiliumInternalIPv6
	localIP := net.IP(localCiliumInternalIP.AsSlice())

	// The common bits which are consistent between XFRM policy/state creation.
	template := &ipsecTypes.Parameters{
		LocalBootID:    node.GetBootID(n.log),
		RemoteBootID:   newNode.BootID,
		RemoteNodeID:   nodeID,
		ReqID:          ipsec.DefaultReqID,
		RemoteRebooted: updateExisting,
		ZeroOutputMark: false,
	}

	// we have to take into account all the CIDRs and not only the added ones here,
	// since some other ipsec related parameters beside the remote CIDR might have been changed
	// (e.g: RemoteBootID, RemoteNodeID and so on)
	for remoteCIDR := range prefixesToIPNets(newNode.GetIPv6AllocCIDRs()) {
		params := ipsecTypes.NewParameters(template)
		params.Dir = ipsec.IPSecDirOut
		params.SourceSubnet = wildcardCIDR6
		params.DestSubnet = remoteCIDR
		params.SourceTunnelIP = &localIP
		params.DestTunnelIP = &remoteIP
		spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
		errs = errors.Join(errs, upsertIPsecLog(n.log, err, "out IPv6", params.SourceSubnet, params.DestSubnet, spi, nodeID))
		if err != nil {
			statesUpdated = false
		}
	}

	var removedCIDRs []netip.Prefix
	if oldNode != nil {
		oldSet := sets.New(oldNode.GetIPv6AllocCIDRs()...)
		newSet := sets.New(newNode.GetIPv6AllocCIDRs()...)
		removedCIDRs = oldSet.Difference(newSet).UnsortedList()
	}

	for remoteCIDR := range prefixesToIPNets(removedCIDRs) {
		if err := n.ipsecAgent.DeleteXfrmPolicyOut(nodeID, remoteCIDR); err != nil {
			nodeIDStr := fmt.Sprintf("0x%x", nodeID)
			scopedLog := n.log.With(
				logfields.Reason, "v6 XFRM policy OUT deletion",
				logfields.CIDR, remoteCIDR,
				logfields.NodeID, fmt.Sprintf("0x%x", nodeID),
				logfields.Error, err,
			)
			scopedLog.Error("IPsec enable failed", logfields.Error, err)
			errs = errors.Join(errs, fmt.Errorf("failed to delete v6 XFRM policy OUT with nodeID %s and remote CIDR %v: %w", nodeIDStr, remoteCIDR, err))
			statesUpdated = false
		}
	}

	// insert forward policy
	params := ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirFwd
	params.SourceSubnet = wildcardCIDR6
	params.DestSubnet = wildcardCIDR6
	params.SourceTunnelIP = &net.IP{}
	params.DestTunnelIP = &localIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "fwd IPv6", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	params = ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirIn
	params.SourceSubnet = wildcardCIDR6
	params.DestSubnet = wildcardCIDR6
	params.SourceTunnelIP = &remoteIP
	params.DestTunnelIP = &localIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "in IPv6", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	if !n.nodeConfig.EnableEncapsulation {
		return statesUpdated, errs
	}

	if !n.nodeConfig.NodeIPv6.IsValid() {
		n.log.Warn("unable to enable encrypted overlay IPsec, nil local internal IP")
		return false, errs
	}
	localUnderlayIP := net.IP(n.nodeConfig.NodeIPv6.AsSlice())
	remoteUnderlayAddr := newNode.GetNodeIP(true)
	if !remoteUnderlayAddr.IsValid() {
		n.log.Warn("unable to enable encrypted overlay IPsec, nil remote internal IP for node", logfields.Node, newNode.Name)
		return false, errs
	}
	remoteUnderlayIP := net.IP(remoteUnderlayAddr.AsSlice())

	localOverlayIPExactMatch := &net.IPNet{IP: localUnderlayIP, Mask: exactMatchMaskIPv6}
	remoteOverlayIPExactMatch := &net.IPNet{IP: remoteUnderlayIP, Mask: exactMatchMaskIPv6}

	params = ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirOut
	params.SourceSubnet = localOverlayIPExactMatch
	params.DestSubnet = remoteOverlayIPExactMatch
	params.SourceTunnelIP = &localUnderlayIP
	params.DestTunnelIP = &remoteUnderlayIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "overlay out IPv6", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	params = ipsecTypes.NewParameters(template)
	params.Dir = ipsec.IPSecDirIn
	params.SourceSubnet = wildcardCIDR6
	params.DestSubnet = wildcardCIDR6
	params.SourceTunnelIP = &remoteUnderlayIP
	params.DestTunnelIP = &localUnderlayIP
	spi, err = n.ipsecAgent.UpsertIPsecEndpoint(params)
	errs = errors.Join(errs, upsertIPsecLog(n.log, err, "overlay in IPv6", params.SourceSubnet, params.DestSubnet, spi, nodeID))
	if err != nil {
		statesUpdated = false
	}

	return statesUpdated, errs
}

func (n *linuxNodeHandler) enableIPsecIPv6(oldNode, newNode *nodeTypes.Node, nodeID uint16, zeroMark, updateExisting bool) (bool, error) {
	var errs error
	var spi uint8

	errs = errors.Join(errs, ipsec.IPsecDefaultDropPolicy(true))
	errs = errors.Join(errs, upsertIPsecLog(n.log, errs, "default-drop IPv6", wildcardCIDR6, wildcardCIDR6, spi, 0))

	if newNode.IsLocal() {
		return true, errs
	}

	// A node update that doesn't contain a BootID will cause the creation
	// of non-matching XFRM IN and OUT states across the cluster as the
	// BootID is used to generate per-node key pairs. Non-matching XFRM
	// states will result in XfrmInStateProtoError, causing packet drops.
	// An empty BootID should thus be treated as an error, and Cilium
	// should not attempt to derive per-node keys from it.
	if newNode.BootID == "" {
		n.log.Debug("Unable to enable IPsec for node with empty BootID", logfields.Node, newNode.Name)
		return false, errs
	}

	if n.subnetEncryption() {
		return n.enableIPSecIPv6DoSubnetEncryption(newNode, nodeID, zeroMark, updateExisting, errs)
	}
	return n.enableIPSecIPv6Do(oldNode, newNode, nodeID, updateExisting, errs)
}

func (n *linuxNodeHandler) subnetEncryption() bool {
	return len(n.nodeConfig.IPv4PodSubnets) > 0 || len(n.nodeConfig.IPv6PodSubnets) > 0
}

func (n *linuxNodeHandler) removeDecryptRules() error {
	rule := route.Rule{
		Priority: 1,
		Mask:     linux_defaults.RouteMarkMask,
		Table:    linux_defaults.RouteTableIPSec,
		Protocol: linux_defaults.RTProto,
	}

	rule.Mark = linux_defaults.RouteMarkDecrypt
	if err := route.DeleteRule(netlink.FAMILY_V4, rule); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("delete previous IPv4 decrypt rule failed: %w", err)
		}
	}

	if err := route.DeleteRouteTable(linux_defaults.RouteTableIPSec, netlink.FAMILY_V4); err != nil {
		n.log.Warn("Deletion of IPSec routes failed", logfields.Error, err)
	}

	rule.Mark = linux_defaults.RouteMarkDecrypt
	if err := route.DeleteRule(netlink.FAMILY_V6, rule); err != nil {
		if !os.IsNotExist(err) && !errors.Is(err, unix.EAFNOSUPPORT) {
			return fmt.Errorf("delete previous IPv6 decrypt rule failed: %w", err)
		}
	}

	return nil
}

func (n *linuxNodeHandler) deleteIPsec(oldNode *nodeTypes.Node) error {
	var errs error
	scopedLog := n.log.With(logfields.NodeName, oldNode.Name)
	scopedLog.Debug("Removing IPsec configuration for node")

	nodeID := n.getNodeIDForNode(oldNode)
	if nodeID == 0 {
		scopedLog.Warn("No node ID found for node.")
	} else {
		errs = errors.Join(errs, n.ipsecAgent.DeleteIPsecEndpoint(nodeID))
	}

	delete(n.ipsecUpdateNeeded, oldNode.Identity())

	return errs
}

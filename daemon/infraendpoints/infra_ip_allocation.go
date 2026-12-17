// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package infraendpoints

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	cniinvoke "github.com/containernetworking/cni/pkg/invoke"
	"github.com/google/renameio/v2"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/cilium/cilium/daemon/cmd/cni"
	"github.com/cilium/cilium/pkg/common"
	linuxrouting "github.com/cilium/cilium/pkg/datapath/linux/routing"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	datapathTables "github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/defaults"
	iputil "github.com/cilium/cilium/pkg/ip"
	"github.com/cilium/cilium/pkg/ipam"
	ipamOption "github.com/cilium/cilium/pkg/ipam/option"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/mtu"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/rate"
	"github.com/cilium/cilium/pkg/resiliency"
	"github.com/cilium/cilium/pkg/time"
)

type infraIPAllocatorParams struct {
	cell.In

	Logger           *slog.Logger
	JobGroup         job.Group
	DaemonConfig     *option.DaemonConfig
	Config           config
	DB               *statedb.DB
	Routes           statedb.Table[*datapathTables.Route]
	NodeAddrs        statedb.Table[datapathTables.NodeAddress]
	NodeAddressing   node.Addressing
	LocalNodeStore   *node.LocalNodeStore
	MTU              mtu.MTU
	IPAM             *ipam.IPAM
	CNIConfigManager cni.CNIConfigManager
	CNIExec          cniinvoke.Exec
	NewNetNS         delegatedIPAMNetNSFactory
}

type InfraIPAllocator interface {
	AllocateIPs(ctx context.Context) error
	GetHealthEndpointRouting() (ipv4, ipv6 *linuxrouting.RoutingInfo)
}

var _ InfraIPAllocator = &infraIPAllocator{}

// infraIPAllocator is responsible to create infra related IPs (router, ingress & health)
type infraIPAllocator struct {
	logger           *slog.Logger
	jobGroup         job.Group
	daemonConfig     *option.DaemonConfig
	config           config
	db               *statedb.DB
	routes           statedb.Table[*datapathTables.Route]
	nodeAddressing   node.Addressing
	localNodeStore   *node.LocalNodeStore
	mtuManager       mtu.MTU
	ipAllocator      ipamAllocator
	cniConfigManager cni.CNIConfigManager

	// cniExec and newNetNS are used to invoke the delegated IPAM plugin, and are
	// replaced in tests to avoid running real plugins and creating network namespaces.
	cniExec  cniinvoke.Exec
	newNetNS delegatedIPAMNetNSFactory

	// healthEndpointRouting is the information required to set up the health
	// endpoint's IPv4 routing in ENI or AlibabaCloud IPAM mode
	healthEndpointRouting *linuxrouting.RoutingInfo

	// healthEndpointRoutingV6 is the information required to set up the health
	// endpoint's IPv6 routing in ENI or AlibabaCloud IPAM mode
	healthEndpointRoutingV6 *linuxrouting.RoutingInfo
}

type ipamAllocator interface {
	AllocateIPWithoutSyncUpstream(ip netip.Addr, owner string, pool ipam.Pool) (*ipam.AllocationResult, error)
	AllocateNextFamilyWithoutSyncUpstream(family ipam.Family, owner string, pool ipam.Pool) (result *ipam.AllocationResult, err error)
	AllocateNextFamily(family ipam.Family, owner string, pool ipam.Pool) (result *ipam.AllocationResult, err error)
	ExcludeIP(ip netip.Addr, owner string, pool ipam.Pool)
	ReleaseIP(ip netip.Addr, pool ipam.Pool) error
}

func newInfraIPAllocator(params infraIPAllocatorParams) InfraIPAllocator {
	return &infraIPAllocator{
		logger:           params.Logger,
		jobGroup:         params.JobGroup,
		daemonConfig:     params.DaemonConfig,
		config:           params.Config,
		db:               params.DB,
		routes:           params.Routes,
		nodeAddressing:   params.NodeAddressing,
		localNodeStore:   params.LocalNodeStore,
		mtuManager:       params.MTU,
		ipAllocator:      params.IPAM,
		cniConfigManager: params.CNIConfigManager,
		cniExec:          params.CNIExec,
		newNetNS:         params.NewNetNS,
	}
}

const (
	mismatchRouterIPsMsg = "Mismatch of router IPs found during restoration. The Kubernetes resource contained %s, while the filesystem contained %s. Using the router IP from the Kubernetes resource. To change the router IP, specify --%s and/or --%s."
)

func (r *infraIPAllocator) GetHealthEndpointRouting() (ipv4, ipv6 *linuxrouting.RoutingInfo) {
	return r.healthEndpointRouting, r.healthEndpointRoutingV6
}

func (r *infraIPAllocator) allocateRouterIPv4(ctx context.Context, family node.AddressingFamily, fromK8s, fromFS net.IP) (net.IP, error) {
	if r.daemonConfig.LocalRouterIPv4 != "" {
		routerIP := net.ParseIP(r.daemonConfig.LocalRouterIPv4)
		if routerIP == nil {
			return nil, fmt.Errorf("invalid local-router-ip: %s", r.daemonConfig.LocalRouterIPv4)
		}
		if r.nodeAddressing.IPv4().AllocationCIDR().Contains(iputil.AddrFromIP(routerIP)) {
			r.logger.Warn("Specified router IP is within IPv4 podCIDR.")
		}
		return routerIP, nil
	}

	return r.reallocateRouterIPs(ctx, family, fromK8s, fromFS)
}

func (r *infraIPAllocator) allocateRouterIPv6(ctx context.Context, family node.AddressingFamily, fromK8s, fromFS net.IP) (net.IP, error) {
	if r.daemonConfig.LocalRouterIPv6 != "" {
		routerIP := net.ParseIP(r.daemonConfig.LocalRouterIPv6)
		if routerIP == nil {
			return nil, fmt.Errorf("invalid local-router-ip: %s", r.daemonConfig.LocalRouterIPv6)
		}
		if r.nodeAddressing.IPv6().AllocationCIDR().Contains(iputil.AddrFromIP(routerIP)) {
			r.logger.Warn("Specified router IP is within IPv6 podCIDR.")
		}
		return routerIP, nil
	}

	return r.reallocateRouterIPs(ctx, family, fromK8s, fromFS)
}

// reallocateOldRouterIPs attempts to reallocate the old router IP from IPAM.
// It prefers fromK8s over fromFS. If neither IPs can be re-allocated, log
// messages are emitted and the function returns nil.
func (r *infraIPAllocator) reallocateOldRouterIPs(fromK8s, fromFS net.IP) (result *ipam.AllocationResult) {
	if fromK8s == nil && fromFS == nil {
		// We do nothing in this case because there are no router IPs to restore.
		return nil
	}

	// If we have both an IP from the filesystem and an IP from the Kubernetes
	// resource, and they are not equal, emit a warning.
	if fromK8s != nil && fromFS != nil && !fromK8s.Equal(fromFS) {
		r.logger.Warn(
			fmt.Sprintf(
				mismatchRouterIPsMsg,
				fromK8s, fromFS, option.LocalRouterIPv4, option.LocalRouterIPv6,
			),
		)
		// Above is just a warning; we still want to set the router IP regardless.
	}

	// Router IPs from the Kubernetes resource (Node or CiliumNode) are
	// preferred over the IPs found on the filesystem.
	var err error
	if fromK8s != nil {
		result, err = r.ipAllocator.AllocateIPWithoutSyncUpstream(iputil.AddrFromIP(fromK8s), "router", ipam.PoolDefault())
		if err != nil {
			r.logger.Warn(
				"Unable to restore router IP from kubernetes",
				logfields.Error, err,
				logfields.IPAddr, fromK8s,
			)
			result = nil
		}
		// Fall back to using the IP from the filesystem if available
	}

	// If we were not able to restore the IP from the Kubernetes resource, try
	// to use the IP from the filesystem.
	if result == nil && fromFS != nil {
		result, err = r.ipAllocator.AllocateIPWithoutSyncUpstream(iputil.AddrFromIP(fromFS), "router", ipam.PoolDefault())
		if err != nil {
			r.logger.Warn(
				"Unable to restore router IP from filesystem",
				logfields.Error, err,
				logfields.IPAddr, fromFS,
			)
			result = nil
		}
		// Fall back to allocating a fresh IP
	}

	if result == nil {
		r.logger.Warn("Router IP could not be re-allocated. Need to re-allocate. This will cause brief network disruption")
	}

	return result
}

func (r *infraIPAllocator) allocateNextFromPool(ctx context.Context, family ipam.Family, owner string) (*ipam.AllocationResult, error) {
	result, err := r.ipAllocator.AllocateNextFamilyWithoutSyncUpstream(family, owner, ipam.PoolDefault())
	if err == nil {
		return result, nil
	}

	if _, ok := errors.AsType[*ipam.ErrPoolNotReadyYet](err); !ok {
		return nil, err
	}

	// The pool is not yet provisioned by the operator. Fall back to
	// AllocateNextFamily which triggers an upstream K8s sync to request
	// pool provisioning, then retry until the pool becomes available.
	bo := wait.Backoff{
		Duration: 500 * time.Millisecond,
		Factor:   1.5,
		Jitter:   0.1,
		Steps:    20,
	}

	var lastErr error
	err = wait.ExponentialBackoffWithContext(ctx, bo, func(ctx context.Context) (bool, error) {
		var allocErr error
		result, allocErr = r.ipAllocator.AllocateNextFamily(family, owner, ipam.PoolDefault())
		if allocErr == nil {
			return true, nil
		}

		if _, ok := errors.AsType[*ipam.ErrPoolNotReadyYet](allocErr); ok {
			lastErr = allocErr
			return false, nil
		}

		return true, allocErr
	})

	if err != nil {
		if lastErr != nil {
			return nil, fmt.Errorf("timed out allocating IP: %w", lastErr)
		}
		return nil, fmt.Errorf("unable to allocate next IP: %w", err)
	}
	return result, nil
}

// waitForENIBackoff bounds how long waitForENI waits for an ENI. It covers the
// ENI device configurator, which pauses for a second after an ENI shows up to
// let udev rename it before bringing it up.
var waitForENIBackoff = wait.Backoff{
	Duration: 250 * time.Millisecond,
	Factor:   2,
	Jitter:   0.2,
	Steps:    6,
}

// waitForENI waits for the ENI with the given MAC to show up. In ENI mode it
// also waits for the link to be up.
func (r *infraIPAllocator) waitForENI(ctx context.Context, macAddr mac.MAC) error {
	findENIByMAC := func(ctx context.Context) (bool, error) {
		links, err := safenetlink.LinkList()
		if err != nil {
			return false, fmt.Errorf("unable to list interfaces: %w", err)
		}

		for _, l := range links {
			// filter out slave devices
			if l.Attrs().RawFlags&unix.IFF_SLAVE != 0 {
				continue
			}
			if bytes.Equal(l.Attrs().HardwareAddr, macAddr.HardwareAddr()) {
				return !(r.daemonConfig.IPAM == ipamOption.IPAMENI && l.Attrs().RawFlags&unix.IFF_UP == 0), nil
			}
		}
		return false, nil
	}

	return wait.ExponentialBackoffWithContext(ctx, waitForENIBackoff, findENIByMAC)
}

func (r *infraIPAllocator) reallocateRouterIPs(ctx context.Context, family node.AddressingFamily, fromK8s, fromFS net.IP) (routerIP net.IP, err error) {
	// Avoid allocating external IP
	r.ipAllocator.ExcludeIP(family.PrimaryExternal(), "node-ip", ipam.PoolDefault())

	// (Re-)allocate the router IP. If not possible, allocate a fresh IP.
	// In that case, the old router IP needs to be removed from cilium_host
	// by the caller.
	// This will also cause disruption of networking until all endpoints
	// have been regenerated.
	result := r.reallocateOldRouterIPs(fromK8s, fromFS)
	if result == nil {
		ipfamily := ipam.DeriveFamily(family.PrimaryExternal())
		result, err = r.allocateNextFromPool(ctx, ipfamily, "router")
		if err != nil {
			return nil, fmt.Errorf("unable to allocate router IP for family %s: %w", ipfamily, err)
		}
	}

	ipfamily := ipam.DeriveFamily(family.PrimaryExternal())
	masq := (ipfamily == ipam.IPv4 && r.daemonConfig.EnableIPv4Masquerade) ||
		(ipfamily == ipam.IPv6 && r.daemonConfig.EnableIPv6Masquerade)

	if (r.daemonConfig.IPAM == ipamOption.IPAMENI ||
		r.daemonConfig.IPAM == ipamOption.IPAMAlibabaCloud ||
		r.daemonConfig.IPAM == ipamOption.IPAMAzure) && result != nil {
		var routingInfo *linuxrouting.RoutingInfo
		routingInfo, err = r.newRoutingInfo(result, masq)
		if err != nil {
			return nil, fmt.Errorf("failed to create router info: %w", err)
		}

		// Wait for the ENI to show up before configuring routes and rules, to
		// avoid netlink failing to find the ifindex by its MAC.
		if r.daemonConfig.IPAM == ipamOption.IPAMENI || r.daemonConfig.IPAM == ipamOption.IPAMAlibabaCloud {
			if err := r.waitForENI(ctx, result.PrimaryMAC); err != nil {
				r.logger.Error("Unable to find ENI netlink interface, this will likely lead to an error in configuring the router routes and rules",
					logfields.MACAddr, result.PrimaryMAC,
				)
			}
		}

		if err = routingInfo.ReconcileEndpointRules(
			result.IP,
			true,
		); err != nil {
			return nil, fmt.Errorf("failed to reconcile router IP rules and routes: %w", err)
		}

		r.jobGroup.Add(job.OneShot("egress-route-reconciler", func(ctx context.Context, health cell.Health) error {
			// Limit the rate of reconciliation if for whatever reason the routes
			// table is very busy. Once every 30 seconds seems reasonable as a
			// worst case scenario.
			limiter := rate.NewLimiter(30*time.Second, 1)
			defer limiter.Stop()

			for {
				// The ENI device configurator owns ENI MTU; other modes still rely on RoutingInfo.
				if r.daemonConfig.IPAM != ipamOption.IPAMENI {
					if err := routingInfo.WithOptions(
						linuxrouting.WithMTU(r.mtuManager.GetDeviceMTU()),
					); err != nil {
						health.Degraded("Failed to refresh egress route MTU", err)
						limiter.Wait(ctx)
						continue
					}
				}
				watchSet, err := routingInfo.ReconcileGatewayRoutes(
					r.db.ReadTxn(),
					r.routes,
				)
				if err != nil {
					health.Degraded("Failed to install egress routes", err)
					limiter.Wait(ctx)
					continue
				}

				health.OK("Egress routes installed")

				limiter.Wait(ctx)

				_, err = watchSet.Wait(ctx, 0)
				if err != nil {
					return err
				}
			}
		}))
	}

	return net.IP(result.IP.AsSlice()).To16(), nil
}

func (r *infraIPAllocator) allocateHealthIPs(ctx context.Context, oldV4HealthIP netip.Addr, oldV6HealthIP netip.Addr) error {
	if !r.daemonConfig.EnableHealthChecking || !r.daemonConfig.EnableEndpointHealthChecking {
		return nil
	}
	var healthIPv4, healthIPv6 netip.Addr
	if r.daemonConfig.EnableIPv4 {
		var result *ipam.AllocationResult
		var err error
		healthIPv4 = oldV4HealthIP
		if healthIPv4.IsValid() {
			result, err = r.ipAllocator.AllocateIPWithoutSyncUpstream(healthIPv4, "health", ipam.PoolDefault())
			if err != nil {
				r.logger.Warn(
					"unable to re-allocate health IPv4, a new health IPv4 will be allocated",
					logfields.Error, err,
					logfields.IPv4, healthIPv4,
				)
				healthIPv4 = netip.Addr{}
			}
		}
		if !healthIPv4.IsValid() {
			result, err = r.allocateNextFromPool(ctx, ipam.IPv4, "health")
			if err != nil {
				return fmt.Errorf("unable to allocate health IPv4: %w, see https://cilium.link/ipam-range-full", err)
			}
			// Track the address we now hold, not just the one we tried to
			// restore: the IPv6 arm below releases it if it cannot allocate.
			healthIPv4 = result.IP
			r.localNodeStore.Update(func(n *node.LocalNode) { n.IPv4HealthIP = iputil.AddrFrom(result.IP) })
		}

		r.logger.Debug("Allocated IPv4 health endpoint address", logfields.IPAddr, result.IP)

		// In ENI and AlibabaCloud ENI mode, we require the gateway and the ENI
		// MAC addr in order to set up rules and routes on the local node to
		// direct endpoint traffic out of the ENIs.
		if r.daemonConfig.IPAM == ipamOption.IPAMENI || r.daemonConfig.IPAM == ipamOption.IPAMAlibabaCloud {
			if r.healthEndpointRouting, err = r.parseRoutingInfo(result); err != nil {
				r.logger.Warn("Unable to allocate health information for ENI", logfields.Error, err)
			}
		}
	}

	if r.daemonConfig.EnableIPv6 {
		var result *ipam.AllocationResult
		var err error
		healthIPv6 = oldV6HealthIP
		if healthIPv6.IsValid() {
			result, err = r.ipAllocator.AllocateIPWithoutSyncUpstream(healthIPv6, "health", ipam.PoolDefault())
			if err != nil {
				r.logger.Warn(
					"unable to re-allocate health IPv6, a new health IPv6 will be allocated",
					logfields.Error, err,
					logfields.IPv6, healthIPv6,
				)
				healthIPv6 = netip.Addr{}
			}
		}
		if !healthIPv6.IsValid() {
			result, err = r.allocateNextFromPool(ctx, ipam.IPv6, "health")
			if err != nil {
				if healthIPv4.IsValid() {
					r.ipAllocator.ReleaseIP(healthIPv4, ipam.PoolDefault())
					r.localNodeStore.Update(func(n *node.LocalNode) { n.IPv4HealthIP = iputil.Addr{} })
				}
				return fmt.Errorf("unable to allocate health IPv6: %w, see https://cilium.link/ipam-range-full", err)
			}
			r.localNodeStore.Update(func(n *node.LocalNode) { n.IPv6HealthIP = iputil.AddrFrom(result.IP) })
		}

		r.logger.Debug("Allocated IPv6 health endpoint address", logfields.IPAddr, result.IP)

		// In ENI mode, we require the gateway and the ENI MAC addr in order to
		// set up rules and routes on the local node to direct endpoint traffic
		// out of the ENIs.
		if r.daemonConfig.IPAM == ipamOption.IPAMENI {
			if r.healthEndpointRoutingV6, err = r.parseRoutingInfo(result); err != nil {
				r.logger.Warn("Unable to allocate health information for ENI", logfields.Error, err)
			}
		}
	}
	return nil
}

func (r *infraIPAllocator) allocateIngressIPs(ctx context.Context, oldV4IngressIP netip.Addr, oldV6IngressIP netip.Addr) error {
	// When envoy config is disabled but delegated IPAM is in use,
	// clean up any stale ingress IPs from a previous run, restored or cached.
	if r.daemonConfig.IPAM == ipamOption.IPAMDelegatedPlugin &&
		!r.daemonConfig.EnableEnvoyConfig &&
		(oldV4IngressIP.IsValid() || oldV6IngressIP.IsValid() || r.hasDelegatedIPAMLease(delegatedIPAMOwnerIngress)) {
		if err := r.deallocateIngressIPsWithDelegatedIPAM(ctx); err != nil {
			// Best-effort cleanup: we cannot block agent startup on a misbehaving external plugin.
			r.logger.Warn("Failed to deallocate stale ingress IPs with delegated IPAM", logfields.Error, err)
		}
	}

	if !r.daemonConfig.EnableEnvoyConfig {
		return nil
	}

	// When using delegated IPAM, ingress IPs are allocated via the external
	// CNI IPAM plugin rather than the internal allocator.
	if r.daemonConfig.IPAM == ipamOption.IPAMDelegatedPlugin {
		return r.allocateIngressIPsWithDelegatedIPAM(ctx)
	}

	ingressIPv4 := oldV4IngressIP
	if r.daemonConfig.EnableIPv4 {
		var result *ipam.AllocationResult
		var err error

		// Reallocate the same address as before, if possible
		if ingressIPv4.IsValid() {
			result, err = r.ipAllocator.AllocateIPWithoutSyncUpstream(ingressIPv4, "ingress", ipam.PoolDefault())
			if err != nil {
				r.logger.Warn("unable to re-allocate ingress IPv4.",
					logfields.Error, err,
					logfields.SourceIP, ingressIPv4,
				)
				result = nil
			}
		}

		// Allocate a fresh IP if not restored, or the reallocation of the restored
		// IP failed
		if result == nil {
			result, err = r.allocateNextFromPool(ctx, ipam.IPv4, "ingress")
			if err != nil {
				return fmt.Errorf("unable to allocate ingress IPs: %w, see https://cilium.link/ipam-range-full", err)
			}
		}

		ingressIPv4 = result.IP
		r.localNodeStore.Update(func(n *node.LocalNode) { n.IPv4IngressIP = iputil.AddrFrom(result.IP) })
		r.logger.Debug("Allocated IPv4 Ingress address", logfields.IPAddr, result.IP)

		// In ENI and AlibabaCloud ENI mode, we require the gateway and the ENI
		// MAC addr in order to set up rules and routes on the local node to
		// direct ingress traffic out of the ENIs.
		if r.daemonConfig.IPAM == ipamOption.IPAMENI || r.daemonConfig.IPAM == ipamOption.IPAMAlibabaCloud {
			if ingressRouting, err := r.parseRoutingInfo(result); err != nil {
				r.logger.Warn("Unable to allocate ingress information for ENI", logfields.Error, err)
			} else {
				// The ingress IP may sit on a different ENI than the router IP, so
				// wait for its ENI to show up before configuring routes and rules,
				// to avoid netlink failing to find the ifindex by its MAC.
				if err := r.waitForENI(ctx, result.PrimaryMAC); err != nil {
					r.logger.Error("Unable to find ENI netlink interface, this will likely lead to an error in configuring the ingress routes and rules",
						logfields.MACAddr, result.PrimaryMAC,
					)
				}

				if err := ingressRouting.Configure(
					result.IP,
					false,
				); err != nil {
					r.logger.Warn("Error while configuring ingress IP rules and routes.", logfields.Error, err)
				}
			}
		}
	}

	// Only allocate if enabled and not restored already
	if r.daemonConfig.EnableIPv6 {
		var result *ipam.AllocationResult
		var err error

		// Reallocate the same address as before, if possible
		ingressIPv6 := oldV6IngressIP
		if ingressIPv6.IsValid() {
			result, err = r.ipAllocator.AllocateIPWithoutSyncUpstream(ingressIPv6, "ingress", ipam.PoolDefault())
			if err != nil {
				r.logger.Warn("unable to re-allocate ingress IPv6.",
					logfields.Error, err,
					logfields.SourceIP, ingressIPv6,
				)
				result = nil
			}
		}

		// Allocate a fresh IP if not restored, or the reallocation of the restored
		// IP failed
		if result == nil {
			result, err = r.allocateNextFromPool(ctx, ipam.IPv6, "ingress")
			if err != nil {
				if ingressIPv4.IsValid() {
					r.ipAllocator.ReleaseIP(ingressIPv4, ipam.PoolDefault())
					r.localNodeStore.Update(func(n *node.LocalNode) { n.IPv4IngressIP = iputil.Addr{} })
				}
				return fmt.Errorf("unable to allocate ingress IPs: %w, see https://cilium.link/ipam-range-full", err)
			}
		}

		r.localNodeStore.Update(func(n *node.LocalNode) { n.IPv6IngressIP = iputil.AddrFrom(result.IP) })
		r.logger.Debug("Allocated IPv6 Ingress address", logfields.IPAddr, result.IP)

		// In ENI mode, we require the gateway and the ENI MAC addr in order to
		// set up rules and routes on the local node to direct ingress traffic
		// out of the ENIs.
		if r.daemonConfig.IPAM == ipamOption.IPAMENI {
			if ingressRouting, err := r.parseRoutingInfo(result); err != nil {
				r.logger.Warn("Unable to allocate ingress information for ENI", logfields.Error, err)
			} else {
				// The ingress IP may sit on a different ENI than the router IP, so
				// wait for its ENI to show up before configuring routes and rules,
				// to avoid netlink failing to find the ifindex by its MAC.
				if err := r.waitForENI(ctx, result.PrimaryMAC); err != nil {
					r.logger.Error("Unable to find ENI netlink interface, this will likely lead to an error in configuring the ingress routes and rules",
						logfields.MACAddr, result.PrimaryMAC,
					)
				}

				if err := ingressRouting.Configure(result.IP, false); err != nil {
					r.logger.Warn("Error while configuring ingress IP rules and routes.", logfields.Error, err)
				}
			}
		}
	}

	return nil
}

func (r *infraIPAllocator) AllocateIPs(ctx context.Context) error {
	// fetch local node. be aware that updating the local node via localNodeStore.Update doesn't update this instance!
	localNode, err := r.localNodeStore.Get(ctx)
	if err != nil {
		return fmt.Errorf("failed to get local node: %w", err)
	}

	// Fetch the router (`cilium_host`) IPs in case they were set a priori from
	// the Kubernetes or CiliumNode resource in the K8s subsystem.
	restoredRouterIPIPv4FromK8s := net.IP(localNode.GetCiliumInternalIPv4().AsSlice())
	restoredRouterIPv6FromK8s := net.IP(localNode.GetCiliumInternalIPv6().AsSlice())
	// Fetch the router IPs from the filesystem in case they were set a priori
	restoredRouterIPIPv4FromFS, restoredRouterIPIPv6FromFS := r.extractCiliumHostIPFromFS()

	if err := r.allocateRouterIPs(ctx, restoredRouterIPIPv4FromK8s, restoredRouterIPIPv4FromFS, restoredRouterIPv6FromK8s, restoredRouterIPIPv6FromFS); err != nil {
		return fmt.Errorf("failed to allocate router IPs: %w", err)
	}

	if err := r.allocateServiceLoopbackIPs(); err != nil {
		return fmt.Errorf("failed to allocate service loopback IPs: %w", err)
	}

	if err := r.allocateIngressIPs(ctx, localNode.IPv4IngressIP.Addr, localNode.IPv6IngressIP.Addr); err != nil {
		return fmt.Errorf("failed to allocate ingress IPs: %w", err)
	}

	if err := r.allocateHealthIPs(ctx, localNode.IPv4HealthIP.Addr, localNode.IPv6HealthIP.Addr); err != nil {
		return fmt.Errorf("failed to allocate health IPs: %w", err)
	}

	return nil
}

const routerIPsStateFile = "router-ips.json"

// routerIPs are the cilium_host addresses persisted across agent restarts.
type routerIPs struct {
	IPv4 netip.Addr `json:"ipv4,omitzero"`
	IPv6 netip.Addr `json:"ipv6,omitzero"`
}

func (r *infraIPAllocator) routerIPsPath() string {
	return filepath.Join(r.daemonConfig.StateDir, routerIPsStateFile)
}

// loadRouterIPs returns the persisted router IPs, or the zero value if missing or unreadable.
func (r *infraIPAllocator) loadRouterIPs() routerIPs {
	path := r.routerIPsPath()
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.logger.Warn("Failed to read persisted router IPs, ignoring them",
				logfields.Error, err,
				logfields.Path, path,
			)
		}
		return routerIPs{}
	}

	var ips routerIPs
	if err := json.Unmarshal(data, &ips); err != nil {
		r.logger.Warn("Failed to parse persisted router IPs, ignoring them",
			logfields.Error, err,
			logfields.Path, path,
		)
		return routerIPs{}
	}
	return ips
}

func (r *infraIPAllocator) saveRouterIPs(ips routerIPs) error {
	path := r.routerIPsPath()
	data, err := json.Marshal(ips)
	if err != nil {
		return fmt.Errorf("failed to marshal router IPs: %w", err)
	}
	if err := renameio.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("failed to write router IPs %q: %w", path, err)
	}
	return nil
}

// extractCiliumHostIPFromFS returns the cilium_host IPv4 and IPv6 addresses
// persisted by a previous agent run, or by an older agent in node_config.h,
// falling back to the addresses currently assigned to cilium_host.
func (r *infraIPAllocator) extractCiliumHostIPFromFS() (net.IP, net.IP) {
	ips := r.loadRouterIPs()
	ipv4GW, ipv6Router := net.IP(ips.IPv4.AsSlice()), net.IP(ips.IPv6.AsSlice())
	if ipv4GW != nil || ipv6Router != nil {
		r.logger.Info(
			"Restored router address from filesystem",
			logfields.IPv4, ipv4GW,
			logfields.IPv6, ipv6Router,
			logfields.File, r.routerIPsPath(),
		)
		return ipv4GW, ipv6Router
	}

	nodeConfig := filepath.Join(r.daemonConfig.GetGlobalsDir(), legacyNodeConfigFile)
	ipv4GW, ipv6Router = getCiliumHostIPsFromNodeConfig(nodeConfig)
	if ipv4GW != nil || ipv6Router != nil {
		r.logger.Info(
			"Restored router address from node_config",
			logfields.IPv4, ipv4GW,
			logfields.IPv6, ipv6Router,
			logfields.File, nodeConfig,
		)
		return ipv4GW, ipv6Router
	}

	ipv4GW, ipv6Router = getCiliumHostIPsFromNetDev(defaults.HostDevice)
	if ipv4GW != nil || ipv6Router != nil {
		r.logger.Info(
			"Restored router address from device",
			logfields.IPv4, ipv4GW,
			logfields.IPv6, ipv6Router,
			logfields.Device, defaults.HostDevice,
		)
	}

	return ipv4GW, ipv6Router
}

func (r *infraIPAllocator) allocateServiceLoopbackIPs() error {
	if r.daemonConfig.EnableIPv6 {
		// Allocate IPv6 service loopback IP
		serviceLoopbackIPv6, err := netip.ParseAddr(r.config.ServiceLoopbackIPv6)
		if err != nil {
			return fmt.Errorf("invalid IPv6 service loopback address: %w", err)
		}
		if !serviceLoopbackIPv6.Is6() {
			return fmt.Errorf("service-loopback-ipv6 must be an IPv6 address, got: %s", r.config.ServiceLoopbackIPv6)
		}
		r.localNodeStore.Update(func(n *node.LocalNode) { n.Local.ServiceLoopbackIPv6 = serviceLoopbackIPv6 })
		r.logger.Debug("Allocated IPv6 service loopback address", logfields.IPAddr, serviceLoopbackIPv6)
	}

	if r.daemonConfig.EnableIPv4 {
		// Allocate IPv4 service loopback IP
		serviceLoopbackIPv4, err := netip.ParseAddr(r.config.ServiceLoopbackIPv4)
		if err != nil {
			return fmt.Errorf("invalid IPv4 service loopback address: %w", err)
		}
		if !serviceLoopbackIPv4.Is4() {
			return fmt.Errorf("service-loopback-ipv4 must be an IPv4 address, got: %s", r.config.ServiceLoopbackIPv4)
		}
		r.localNodeStore.Update(func(n *node.LocalNode) { n.Local.ServiceLoopbackIPv4 = serviceLoopbackIPv4 })
		r.logger.Debug("Allocated IPv4 service loopback address", logfields.IPAddr, serviceLoopbackIPv4)
	}

	return nil
}

func (r *infraIPAllocator) allocateRouterIPs(ctx context.Context, restoredRouterIPv4FromK8s net.IP, restoredRouterIPv4FromFS net.IP, restoredRouterIPv6FromK8s net.IP, restoredRouterIPv6FromFS net.IP) error {
	var v4, v6 net.IP
	var err error

	// With delegated IPAM the agent can't allocate the router addresses from
	// its own pool: unless a static one is configured, lease them from the
	// delegated IPAM plugin, so that each node gets its own.
	delegated := r.daemonConfig.IPAM == ipamOption.IPAMDelegatedPlugin
	leaseV4 := delegated && r.daemonConfig.EnableIPv4 && r.daemonConfig.LocalRouterIPv4 == ""
	leaseV6 := delegated && r.daemonConfig.EnableIPv6 && r.daemonConfig.LocalRouterIPv6 == ""

	if delegated && !leaseV4 && !leaseV6 && r.hasDelegatedIPAMLease(delegatedIPAMOwnerRouter) {
		if err := r.deallocateDelegatedIPs(ctx, delegatedIPAMOwnerRouter); err != nil {
			r.logger.Warn("Failed to release delegated router IP lease", logfields.Error, err)
		}
	}

	if leaseV4 || leaseV6 {
		leasedV4, leasedV6, err := r.allocateDelegatedIPs(ctx, delegatedIPAMOwnerRouter)
		if err != nil {
			return fmt.Errorf("failed to allocate router IPs via delegated IPAM: %w", err)
		}

		v4 = leasedV4.AsSlice()
		v6 = leasedV6.AsSlice()

		r.logger.Info("Allocated router addresses via delegated IPAM",
			logfields.IPv4, v4,
			logfields.IPv6, v6,
		)
	}

	if r.daemonConfig.EnableIPv4 {
		if !leaseV4 {
			v4, err = r.allocateRouterIPv4(ctx, r.nodeAddressing.IPv4(), restoredRouterIPv4FromK8s, restoredRouterIPv4FromFS)
			if err != nil {
				return err
			}
		}

		if v4 != nil {
			r.localNodeStore.Update(func(n *node.LocalNode) { n.SetCiliumInternalIP(iputil.AddrFromIP(v4)) })
			r.logger.Debug("Allocated IPv4 Router address", logfields.IPAddr, v4)
		}
	}

	if r.daemonConfig.EnableIPv6 {
		if !leaseV6 {
			v6, err = r.allocateRouterIPv6(ctx, r.nodeAddressing.IPv6(), restoredRouterIPv6FromK8s, restoredRouterIPv6FromFS)
			if err != nil {
				return err
			}
		}

		if v6 != nil {
			r.localNodeStore.Update(func(n *node.LocalNode) { n.SetCiliumInternalIP(iputil.AddrFromIP(v6)) })
			r.logger.Debug("Allocated IPv6 Router address", logfields.IPAddr, v6)
		}
	}

	// Clean up any stale IPs from the `cilium_host` interface
	r.removeOldCiliumHostIPs(ctx, v4, v6)

	if err := r.saveRouterIPs(routerIPs{IPv4: iputil.AddrFromIP(v4), IPv6: iputil.AddrFromIP(v6)}); err != nil {
		r.logger.Warn("Unable to persist router IPs", logfields.Error, err)
	}

	return nil
}

func (r *infraIPAllocator) parseRoutingInfo(result *ipam.AllocationResult) (*linuxrouting.RoutingInfo, error) {
	masquerade := r.daemonConfig.EnableIPv6Masquerade
	if result.IP.Is4() {
		masquerade = r.daemonConfig.EnableIPv4Masquerade
	}
	return r.newRoutingInfo(result, masquerade)
}

func (r *infraIPAllocator) newRoutingInfo(result *ipam.AllocationResult, masquerade bool) (*linuxrouting.RoutingInfo, error) {
	options := []linuxrouting.RoutingInfoOption{
		linuxrouting.WithMasquerade(masquerade),
	}
	if r.daemonConfig.IPAM != ipamOption.IPAMENI {
		options = append(options,
			linuxrouting.WithMTU(r.mtuManager.GetDeviceMTU()),
			linuxrouting.WithLinkState(true),
		)
	}
	if r.daemonConfig.IPAM == ipamOption.IPAMAzure {
		options = append(options, linuxrouting.WithCompatEgressPriority())
	}

	return linuxrouting.NewRoutingInfo(
		result.GatewayIP.String(),
		result.PrimaryMAC,
		result.InterfaceNumber,
		options...,
	)
}

// removeOldCiliumHostIPs calls removeOldRouterState() for both IPv4 and IPv6
// in a retry loop.
func (r *infraIPAllocator) removeOldCiliumHostIPs(ctx context.Context, restoredRouterIPv4, restoredRouterIPv6 net.IP) {
	gcHostIPsFn := func(ctx context.Context, retries int) (done bool, err error) {
		var errs error
		if r.daemonConfig.EnableIPv4 {
			errs = errors.Join(errs, r.removeOldRouterState(false, restoredRouterIPv4))
		}
		if r.daemonConfig.EnableIPv6 {
			errs = errors.Join(errs, r.removeOldRouterState(true, restoredRouterIPv6))
		}
		if resiliency.IsRetryable(errs) && !errors.As(errs, &netlink.LinkNotFoundError{}) {
			r.logger.Warn(
				"Failed to remove old router IPs from cilium_host.",
				logfields.Error, errs,
				logfields.Attempt, retries,
			)
			return false, nil
		}
		return true, errs
	}
	if err := resiliency.Retry(ctx, 100*time.Millisecond, 3, gcHostIPsFn); err != nil {
		r.logger.Error("Restore of the cilium_host ips failed. Manual intervention is required to remove all other old IPs.", logfields.Error, err)
	}
}

// removeOldRouterState will try to ensure that the only IP assigned to the
// `cilium_host` interface is the given restored IP. If the given IP is nil,
// then it attempts to clear all IPs from the interface.
func (r *infraIPAllocator) removeOldRouterState(ipv6 bool, restoredIP net.IP) error {
	l, err := safenetlink.LinkByName(defaults.HostDevice)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		// There's no old state remove as the host device doesn't exist.
		// This is always the case when the agent is started for the first time.
		return nil
	}
	if err != nil {
		return resiliency.Retryable(err)
	}

	family := netlink.FAMILY_V4
	if ipv6 {
		family = netlink.FAMILY_V6
	}
	addrs, err := safenetlink.AddrList(l, family)
	if err != nil {
		return resiliency.Retryable(err)
	}

	isRestoredIP := func(a netlink.Addr) bool {
		return restoredIP != nil && restoredIP.Equal(a.IP)
	}
	if len(addrs) == 0 || (len(addrs) == 1 && isRestoredIP(addrs[0])) {
		return nil // nothing to clean up
	}

	r.logger.Info("More than one stale router IP was found on the cilium_host device after restoration, cleaning up old router IPs.")

	for _, a := range addrs {
		if isRestoredIP(a) {
			continue
		}
		r.logger.Debug(
			"Removing stale router IP from cilium_host device",
			logfields.IPAddr, a.IP,
		)
		if e := netlink.AddrDel(l, &a); e != nil {
			err = errors.Join(err, resiliency.Retryable(fmt.Errorf("failed to remove IP %s: %w", a.IP, e)))
		}
	}

	return err
}

// TODO: Remove in v1.22. Agents up to v1.20 stored the router IPs in a comment
// in node_config.h.
const (
	legacyNodeConfigFile = "node_config.h"
	legacyRestoreV4Addr  = "cilium.v4.internal.raw "
	legacyRestoreV6Addr  = "cilium.v6.internal.raw "
)

func getCiliumHostIPsFromNodeConfig(nodeConfig string) (ipv4GW, ipv6Router net.IP) {
	// ipLen is the length of the IP address stored in the node_config.h
	// it has the same length for both IPv4 and IPv6.
	const ipLen = net.IPv6len

	var hasIPv4, hasIPv6 bool
	f, err := os.Open(nodeConfig)
	switch {
	case err != nil:
	default:
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			txt := scanner.Text()
			switch {
			case !hasIPv6 && strings.Contains(txt, legacyRestoreV6Addr):
				defineLine := strings.Split(txt, legacyRestoreV6Addr)
				if len(defineLine) != 2 {
					continue
				}
				ipv6 := common.C2GoArray(defineLine[1])
				if len(ipv6) != ipLen {
					continue
				}
				ipv6Router = net.IP(ipv6)
				hasIPv6 = true
			case !hasIPv4 && strings.Contains(txt, legacyRestoreV4Addr):
				defineLine := strings.Split(txt, legacyRestoreV4Addr)
				if len(defineLine) != 2 {
					continue
				}
				ipv4 := common.C2GoArray(defineLine[1])
				if len(ipv4) != ipLen {
					continue
				}
				ipv4GW = net.IP(ipv4)
				hasIPv4 = true
			}
		}
	}
	return ipv4GW, ipv6Router
}

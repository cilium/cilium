.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _ip_bypass:

****************
IP bypass (Beta)
****************

.. include:: /beta.rst

IP bypass makes Cilium skip packets of host addresses that it does not manage,
for example addresses that the host assigns to workloads outside of Kubernetes
on a device that Cilium also uses. Tools on the node list these addresses in
BPF maps. On native devices, Cilium lets the following packets pass without
processing them:

- Ingress packets with a destination address in the maps, except packets that
  Cilium decrypted with IPsec
- Egress packets with a source address in the maps, except packets that carry
  a Cilium mark other than the host mark, for example pod, proxy, tunnel or
  encrypted traffic

Enable IP bypass
================

.. tabs::

    .. group-tab:: Helm

       .. cilium-helm-install::
          :namespace: kube-system
          :set: ipBypass.enabled=true

    .. group-tab:: ConfigMap

       .. code-block:: yaml

           enable-ip-bypass: "true"

       Restart the Cilium agent pods to apply the change:

       .. code-block:: shell-session

           $ kubectl -n kube-system rollout restart ds/cilium

Manage addresses
================

When IP bypass is enabled, the Cilium agent creates one map per enabled IP
family at startup:

- ``/sys/fs/bpf/tc/globals/cilium_ip_bypass_v4``
- ``/sys/fs/bpf/tc/globals/cilium_ip_bypass_v6``

These paths use the default BPF filesystem root ``/sys/fs/bpf`` (Helm value
``bpf.root``). Access the maps by path, because the kernel truncates both map
names to ``cilium_ip_bypas``. The key is the IP address in network byte order.
The value is one byte and is ignored. Each map holds up to 1024 addresses.

For example, add addresses with ``bpftool`` as root on the node:

.. code-block:: shell-session

    # bpftool map update pinned /sys/fs/bpf/tc/globals/cilium_ip_bypass_v4 key 192 0 2 10 value 1
    # bpftool map update pinned /sys/fs/bpf/tc/globals/cilium_ip_bypass_v6 \
          key hex 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 10 value 1

List the addresses with ``cilium-dbg`` in the Cilium agent pod on the node:

.. code-block:: shell-session

    $ kubectl -n kube-system exec cilium-xxxxx -- cilium-dbg bpf ipbypass list
    IP ADDRESS
    192.0.2.10
    2001:db8::10

Remove an address:

.. code-block:: shell-session

    # bpftool map delete pinned /sys/fs/bpf/tc/globals/cilium_ip_bypass_v4 key 192 0 2 10

The maps behave as follows:

- Opening a map fails with ``ENOENT`` when IP bypass or the IP family is
  disabled, or when the agent has not created the map yet.
- Entries persist across agent restarts and datapath reloads.
- When the agent starts with IP bypass disabled, it removes the maps.
- A Cilium upgrade that changes the map definition replaces the maps with empty
  ones. Node reboots also clear the maps.

Tools that manage the addresses must not create the maps. After agent restarts,
Cilium upgrades and node reboots, they must reopen the maps by path and rewrite
all entries.

What Cilium skips
=================

Cilium applies none of the following to bypassed packets, so only list
addresses whose traffic needs none of them:

- Network policy, including the host firewall
- Load balancing, including NodePort, HostPort, LoadBalancer and external IPs
- NAT, including BPF masquerading
- Encryption with IPsec or WireGuard, including strict mode
- Bandwidth Manager
- Hubble flows, monitor events and metrics

With the host firewall enabled, host services that listen on all addresses are
reachable on bypassed addresses without host policy.

The following still apply to bypassed addresses:

- XDP programs on native devices, for example for XDP acceleration
- VLAN filtering (``--vlan-bpf-bypass``)
- Socket load balancing
- Cilium programs on other devices, and iptables rules

IP bypass only affects egress packets if Cilium processes them on native
devices. Cilium does so only when a feature requires it, for example
kube-proxy replacement, BPF masquerading, the host firewall or encryption.

Address requirements
====================

Only list host addresses that Cilium does not use. Do not list:

- Node addresses that Cilium uses for NodePort Services, HostPort,
  masquerading, direct routing, tunneling or encryption
- LoadBalancer, external or egress gateway IPs
- Pod IPs, Service backend addresses, the ``CiliumInternalIP`` of the node or
  SRv6 SIDs

Cilium does not validate the addresses in the maps. Listing such an address
breaks the Cilium features that use it.

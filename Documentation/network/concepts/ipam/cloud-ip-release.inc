.. Shared description of agent-driven IP release for the cloud IPAM modes
   (ENI, Azure, Alibaba Cloud). Included from the "IP Release" section of each
   of those pages; provider-specific details follow the include.

IP release (IPv4 only) is decided by the agent and disabled by default. Enable it 
with the Helm value ``ipam.cloudRelease.enabled=true`` (agent option
``--ipam-cloud-release``). When release is disabled, the agent keeps every
IPv4 CIDR assigned to the node and the operator never releases IPv4s from the
node.

When release is enabled, the agent considers a CIDR of
``spec.ipam.pools.allocated`` for release once none of its IPs are used by pods
and the remaining CIDRs still provide the free IPs needed to satisfy
``spec.ipam.pre-allocate`` and ``spec.ipam.min-allocate``. The CIDR must stay
in that state for the delay configured with the Helm value
``ipam.cloudRelease.delay`` (agent option ``--ipam-cloud-release-delay``,
default ``3m``). If one of its IPs is allocated, or the CIDR is needed again to
satisfy the pre-allocation before the delay has elapsed, the CIDR is kept and
the delay starts over the next time it becomes unused.

Once the delay has elapsed, the agent stops allocating from the CIDR, removes
it from ``spec.ipam.pools.allocated`` and lists it in
``spec.ipam.pools.released``. The agent does not reclaim a released CIDR. The
operator releases the CIDRs listed in ``spec.ipam.pools.released`` without any
further delay. It does not count them as available on the node, so if demand
grows again before they have been released, the operator allocates new
addresses instead of handing the released ones back to the agent.

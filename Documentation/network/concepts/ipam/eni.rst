.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _ipam_eni:

#######
AWS ENI
#######

The AWS ENI allocator is specific to Cilium deployments running in the AWS
cloud and performs IP allocation based on IPs of `AWS Elastic Network Interfaces (ENI)
<https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-eni.html>`__ by
communicating with the AWS EC2 API.

The architecture ensures that only a single operator communicates with the EC2
service API to avoid rate-limiting issues in large clusters. A pre-allocation
watermark is used to maintain a number of IP addresses to be available for use
on nodes at all times without needing to contact the EC2 API when a new pod is
scheduled in the cluster.

.. note::

    ENI IPAM mode supports IPv6 in a **beta** capacity, see
    :ref:`ipam_eni_ipv6`. This is being tracked in :gh-issue:`18405`.


************
Architecture
************

The AWS ENI allocator builds on top of the multi-pool allocator. Each node
creates a ``ciliumnodes.cilium.io`` custom resource matching the node name when
Cilium starts up for the first time on that node. It contacts the EC2 metadata
API to retrieve the instance ID, instance type, and VPC ID, then it populates
the custom resource with this information. ENI allocation parameters
are provided as agent configuration options and are passed into the custom
resource as well.

The Cilium operator listens for new ``ciliumnodes.cilium.io`` custom resources
and starts managing the IPAM aspect automatically. It scans the EC2 instances
for existing ENIs with associated IPs and publishes them, ENI by ENI, in the
``status.eni.enis`` field. It then constantly monitors the aggregate IP demand
each agent reports in ``spec.ipam.pools.requested`` and automatically creates
ENIs and allocates more IPs as needed to meet the IP pre-allocation watermark.
This ensures that there are always IPs available.

Division of responsibilities between the operator and the agent
===============================================================

The operator is the sole component talking to the EC2 API. It owns ENI
lifecycle (creation, attachment, deletion) and IP/prefix assignment, and records
the resulting state in ``status.eni.enis`` on each ``CiliumNode``.

The agent never calls the EC2 API. On startup, it reads its VPC CIDRs from the
EC2 instance metadata service. If ``ipv4-native-routing-cidr`` is not set, the
agent uses the VPC primary CIDR as the native routing CIDR, otherwise it
validates that the configured CIDR overlaps one of the VPC CIDRs. As there is no
per-node pod CIDR in ENI mode, the VPC CIDRs are also the pod subnets that IPsec
encryption builds its policies from.

The Cilium agent on each node consumes ``status.eni.enis`` and translates it into
the multi-pool allocator's view of the world:

* Each secondary IP becomes a host-prefix CIDR (``/32`` for IPv4) and each
  delegated prefix is kept as its native CIDR (``/28`` for IPv4, ``/80`` for
  IPv6). These CIDRs are published under the ``default`` pool in
  ``spec.ipam.pools.allocated``.
* The agent allocates pod IPs locally out of those CIDRs. Unlike the CRD
  allocator, it does **not** write a per-IP entry to ``status.ipam.used`` for
  each allocation.
* The agent reports its aggregate demand in ``spec.ipam.pools.requested`` under
  the ``default`` pool, split into ``ipv4-addrs`` and ``ipv6-addrs``, which the
  operator reads to decide how many IPs, prefixes, and ENIs to provision.

Note that unlike the standard :ref:`multi-pool mode <ipam_crd_multi_pool>`,
where the operator writes ``spec.ipam.pools.allocated`` from cluster-wide
``CiliumPodIPPool`` resources, in ENI mode the agent is the sole writer of
``spec.ipam.pools.allocated`` and derives it from the operator-maintained
``status.eni.enis``. No ``CiliumPodIPPool`` resources are involved, and the
``ipam.cilium.io/ip-pool`` pod annotation used to select a pool in the standard
multi-pool mode is not supported either: all allocations come from the
``default`` pool.

The selection of subnets to use for allocation as well as attachment of
security groups to new ENIs can be controlled separately for each node. This
makes it possible to hand out pod IPs with differing security groups on
individual nodes.

The corresponding datapath is described in section :ref:`aws_eni_datapath`.

*************
Configuration
*************

* The Cilium agent and operator must be run with the option ``--ipam=eni`` or
  the option ``ipam: eni``  must be set in the ConfigMap. This will enable ENI
  allocation in both the node agent and operator. When installing via Helm, the
  flag ``eni.enabled=true`` must also be set. This flag configures all
  requirements for AWS ENI environments, such as operator image selection,
  enabling endpoint routes, CiliumNode management, and IPv4 masquerade defaults.

* In most scenarios, it makes sense to automatically create the
  ``ciliumnodes.cilium.io`` custom resource when the agent starts up on a node
  for the first time. To enable this, specify the option
  ``--auto-create-cilium-node-resource`` or set
  ``auto-create-cilium-node-resource: "true"`` in the ConfigMap.

* If IPv4s are limited, set the Helm value
  ``ipam.operator.releaseExcessIPs=true`` (operator option
  ``--ipam-release-excess-ips``). When enabled, the operator checks the number
  of IPv4s regularly and attempts to release excess free IPv4s from the ENI.

* It is generally a good idea to enable metrics in the Operator as well with
  the option ``--enable-metrics``. See the section :ref:`install_metrics` for
  additional information on how to install and run Prometheus including the
  Grafana dashboard.

* By default, ENIs will be tagged with the cluster name, to allow Cilium
  Operator to garbage collect these ENIs if left dangling. The cluster name is
  either extracted from Cilium's own ``cluster-name`` flag or from the
  ``aws:eks:cluster-name`` tag on the operator's EC2 instance. If neither
  cluster name is available, a static default cluster name is assumed and
  ENI garbage collection will be performed across all such unnamed clusters.
  You may override this behavior by setting a cluster-specific ``--eni-gc-tags``
  tag set.

Custom ENI Configuration
========================

Custom ENI configuration can be defined from Helm or with a custom CNI
configuration ``ConfigMap``.

If you configure both Helm and Custom CNI for the same field, Custom CNI is
preferred over Helm configuration.

Helm
----

The ENI configuration can be specified via Helm, using either the ``--set`` flag
or a values file.

The following example configures Cilium to:

* Use subnets with the tag ``foo=bar`` to create ENIs.
* Use index 1 as the first interface for pod IP allocation.
* Set the minimum number of IPs to allocate to 10.

.. cilium-helm-upgrade::
   :namespace: kube-system
   :extra-args: --reuse-values
   :set: eni.enabled=true
         eni.nodeSpec.subnetTags={foo=bar}
         eni.nodeSpec.firstInterfaceIndex=1
         ipam.nodeSpec.ipamMinAllocate=10

The full list of available options can be found in the :ref:`helm_reference`
section in the ``eni.nodeSpec`` and ``ipam.nodeSpec`` sections.

Create a CNI configuration
--------------------------

Create a ``cni-config.yaml`` file based on the template below. Fill in the
``subnet-tags`` field, assuming that the subnets in AWS have the tags applied
to them:

.. code-block:: yaml

   apiVersion: v1
   kind: ConfigMap
   metadata:
     name: cni-configuration
     namespace: kube-system
   data:
     cni-config: |-
       {
         "cniVersion":"0.3.1",
         "name":"cilium",
         "plugins": [
           {
             "cniVersion":"0.3.1",
             "type":"cilium-cni",
             "eni": {
               "subnet-tags":{
                 "foo":"true"
               }
             }
           }
         ]
       }

Additional parameters may be configured in the ``eni`` or ``ipam`` section of
the CNI configuration file. See the list of ENI allocation parameters below
for a reference of the supported options.

Deploy the ``ConfigMap``:

.. code-block:: shell-session

   kubectl apply -f cni-config.yaml

Configure Cilium with subnet-tags-filter
----------------------------------------

Using the instructions above to deploy Cilium and CNI config, specify the
following additional arguments to Helm:

.. code-block:: shell-session

   --set cni.customConf=true \
   --set cni.configMap=cni-configuration

ENI Allocation Parameters
=========================

The following parameters are available to control the ENI creation and IP
allocation:

``InstanceType``
  The AWS EC2 instance type

  *This field is automatically populated when using ``--auto-create-cilium-node-resource``*

``spec.eni.vpc-id``
  The VPC identifier used to create ENIs and select AWS subnets for IP
  allocation.

  *This field is automatically populated when using ``--auto-create-cilium-node-resource``*

``spec.eni.availability-zone``
  The availability zone used to create ENIs and select AWS subnets for IP
  allocation.

  *This field is automatically populated when using ``--auto-create-cilium-node-resource``*

``spec.eni.node-subnet-id``
  The subnet ID of the first ENI of a node. Used as a fallback for subnet
  selection in the case where no subnet IDs or tags are configured.

  *This field is automatically populated when using ``--auto-create-cilium-node-resource``*

``spec.ipam.min-allocate``
  The minimum number of IPs that must be allocated when the node is first
  bootstrapped. It defines the minimum base socket of addresses that must be
  available. After reaching this watermark, the PreAllocate logic takes over
  to continue allocating IPs.

  If unspecified, no minimum number of IPs is required.

``spec.ipam.pre-allocate``
  The number of IP addresses that must be available for allocation at all
  times. It defines the buffer of addresses available immediately without
  requiring the operator to get involved.

  If unspecified, this value defaults to 8.

``spec.ipam.static-ip-tags``
  A map of tags to select a pool of IPs from which to assign a static IP to the node.

  If unspecified, no tags are required.

``spec.eni.first-interface-index``
  The index of the first ENI to use for IP allocation, e.g. if the node has
  ``eth0``, ``eth1``, ``eth2`` and FirstInterfaceIndex is set to 1, then only
  ``eth1`` and ``eth2`` will be used for IP allocation, ``eth0`` will be
  ignored for PodIP allocation.

  If unspecified, this value defaults to 0 which means that ``eth0`` will
  be used for pod IPs.

``spec.eni.security-group-tags``
  The list of tags which will be used to filter the security groups to
  attach to any ENI that is created and attached to the instance.

  If unspecified, the security group IDs passed in
  ``spec.eni.security-groups`` field will be used.

``spec.eni.security-groups``
  The list of security group IDs to attach to any ENI that is created
  and attached to the instance.

  If unspecified, the security group IDs of ``eth0`` will be used.

``spec.eni.subnet-ids``
  The subnet IDs used to select the AWS subnets for IP allocation. This is an
  additional requirement on top of requiring to match the availability zone and
  VPC of the instance. This parameter is mutually exclusive with and has priority
  over ``spec.eni.subnet-tags``.

  If unspecified, it will let the operator pick any available subnet in the AZ
  with the most IP addresses available.

``spec.eni.subnet-tags``
  The tags used to select the AWS subnets for IP allocation. This is an
  additional requirement on top of requiring to match the availability zone and
  VPC of the instance.

  If unspecified, no tags are required.

``spec.eni.exclude-interface-tags``
  The tags used to exclude interfaces from IP allocation. Any ENI attached to
  a node which matches this set of tags will be ignored by Cilium and may be
  used for other purposes. This parameter can be used in combination with
  ``subnet-tags`` or ``first-interface-index`` to exclude additional interfaces.

  If unspecified, no tags are used to exclude interfaces.

``spec.eni.use-primary-address``
  Whether an ENI's primary address should be available for allocations on the node.

  If unspecified, this option is disabled.

``spec.eni.disable-prefix-delegation``
  Whether ENI prefix delegation should be disabled on this node (IPv4 only).

  If unspecified, this option is disabled.


``spec.eni.delete-on-termination``
  Remove the ENI when the instance is terminated

  If unspecified, this option is enabled.

``spec.eni.ena-express``
  Whether ENIs attached to the instance use `ENA Express
  <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-express.html>`__.
  ``disabled`` doesn't configure ENA Express, ``enabled`` enables it if the
  instance type supports it, and ``inherit`` uses the ENA Express configuration
  of the primary ENI. See :ref:`ipam_eni_ena_express`.

  If unspecified, this option is disabled.

``spec.eni.ena-express-udp``
  Whether UDP traffic uses ENA Express on ENIs attached to the instance when
  ``spec.eni.ena-express`` is ``enabled``.

  If unspecified, this option is disabled.

``spec.eni.ena-queue-count``
  The number of ENA queues to request for each ENI that Cilium attaches to the
  node: ``default``, ``auto`` or a positive number of queues. See
  :ref:`ipam_eni_ena_queues`.

  If unspecified, the agent writes ``default``, which leaves the number of
  queues to AWS.

.. _ipam_eni_ena_queues:

****************
ENA queue counts
****************

On instance types which support flexible ENA queues, the number of ENA queues
of a network interface can be chosen when the interface is attached. Cilium can
request a queue count for the ENIs it attaches, which is useful on nodes where
the number of queues AWS assigns by default is lower than the number of vCPUs.

Set the queue count with the ``eni.nodeSpec.enaQueueCount`` Helm value, which
maps to the ``--eni-ena-queue-count`` agent flag and to
``spec.eni.ena-queue-count`` of the ``CiliumNode`` resource:

.. code-block:: shell-session

    helm upgrade cilium |CHART_RELEASE| \
      --namespace kube-system \
      --reuse-values \
      --set eni.nodeSpec.enaQueueCount=auto

``auto`` requests one queue per vCPU, capped by the maximum number of queues per
interface of the instance type. More queues than vCPUs do not help, as network
drivers do not create more queues than there are CPUs.

AWS only accepts a power of two as the number of queues of an attachment, while
the vCPU count of an instance is not necessarily one, so ``auto`` rounds **up**:
on an instance type with 12 vCPUs and a maximum of 16 queues per interface it
requests 16, which yields one queue per CPU, where 8 would leave four CPUs
without one. The surplus counts against the queue budget of the instance even
though the driver does not create it.

An explicit count is rounded **down** instead, as it is an upper bound the
configuration asked for. So is a count reduced to what the budget has left.

Should AWS reject the number of queues regardless, the ENI is attached with the
default of the instance type: a queue count is a tuning knob, and IP allocation
on a node never stops because of one.

``default`` leaves the number of queues to AWS. It is the value the agent writes
when nothing is configured, so the setting in effect can always be read off the
node, and it is also the way to opt a single node or node pool out where a
broader configuration applies:

.. code-block:: shell-session

    $ kubectl get ciliumnodes -o custom-columns='NODE:.metadata.name,ENA_QUEUE_COUNT:.spec.eni.ena-queue-count'
    NODE                             ENA_QUEUE_COUNT
    ip-10-0-1-10.ec2.internal        auto
    ip-10-0-1-11.ec2.internal        default

To tune node pools independently, for example because they run different
instance types, set the flag per pool with a ``CiliumNodeConfig`` resource
rather than cluster wide.

Interfaces which Cilium does not attach
=======================================

The queue count only applies to ENIs which Cilium creates and attaches. The
primary interface, and any interface attached before Cilium runs, keep the
number of queues they were attached with, typically the one set by the launch
template. Changing the setting does not change ENIs which are already attached
either: it takes effect on the next ENI Cilium attaches.

.. _ipam_eni_ena_queue_budget:

ENA queues limit the number of ENIs
===================================

ENA queues are a budget shared by all interfaces of an instance, including the
primary interface and interfaces Cilium does not manage. A high number of queues
per ENI therefore reduces the number of ENIs, and with it the number of pods,
which fit on the node.

Cilium accounts for the budget as follows:

#. The requested queue count is reduced to the maximum number of queues the
   instance type allows per interface.
#. It is then reduced to the number of queues left in the budget of the
   instance. Cilium logs a warning when it does so, as the ENI is attached with
   fewer queues than requested.
#. Once the budget is exhausted, Cilium stops attaching ENIs to the node and
   logs a warning. Pods which need an IP address from an additional ENI stay
   pending until the queue count is lowered, or until IP addresses become
   available on the ENIs already attached.

With prefix delegation enabled (``eni.awsEnablePrefixDelegation``), a single ENI
holds enough IP addresses for a typical node, so the budget is rarely reached.
It becomes relevant on nodes which need many ENIs: when prefix delegation is
disabled, and when Cilium falls back to individual IP addresses because the
subnet has run out of contiguous ``/28`` prefixes. On such nodes, consider a
lower queue count or an ``ipam-max-allocate`` bounding the ENIs a node needs.

The number of queues each ENI runs with is reported per ENI in the
``CiliumNode`` resource, which makes the consumption of the budget visible:

.. code-block:: shell-session

    $ kubectl get ciliumnode ip-10-0-1-10 -o json | jq -r '.status.eni.enis[] | "\(.id)\t\(.number)\t\(.["ena-queue-count"])"'
    eni-0a1b2c3d4e5f60718     0       8
    eni-0a1b2c3d4e5f60719     1       32

The AWS API only reports a queue count for interfaces attached with a requested
count, so interfaces Cilium did not attach, the primary one among them, are
reported with the default of the instance type. That is the number they run
with, and the number counted against the budget.

.. _ipam_eni_ipv6:

**********
IPv6 usage
**********

.. note::

   IPv6 support in ENI IPAM mode is currently a beta feature. Please provide
   feedback and file a `GitHub issue
   <https://github.com/cilium/cilium/issues/new/choose>`_ if you experience any
   problems. Progress is tracked in :gh-issue:`18405`.

ENI IPAM mode can allocate and use IPv6 addresses in addition to IPv4. Both
dual stack (IPv4 and IPv6) and IPv6-only Cilium configurations are supported.
Note that regardless of the Cilium configuration, each ENI is still created in
a dual stack subnet (see `Subnet requirements`_ below). When IPv6 is enabled,
the operator assigns a delegated IPv6 prefix (a ``/80``) to an ENI on demand,
and the agent hands out IPv6 pod addresses out of that prefix. Because a single
``/80`` prefix already provides a very large address space, the operator only
assigns one IPv6 prefix per node and never releases it until the node is
deleted.

To enable IPv6, run Cilium with IPv6 enabled on top of the ENI IPAM
configuration, for example via Helm:

.. cilium-helm-install::
   :namespace: kube-system
   :set: ipam.mode=eni
         eni.enabled=true
         ipv6.enabled=true

How IPv6 allocation differs from IPv4
=====================================

IPv6 allocation intentionally behaves differently from the IPv4 flow described
in `Operational Details`_:

* **Prefix-only, one per node.** The operator does not expand the IPv6 prefix
  into individual addresses. When an agent reports IPv6 demand
  (``ipv6-addrs`` in ``spec.ipam.pools.requested``) and no IPv6 prefix is yet
  attached to any of the node's ENIs, the operator assigns exactly one ``/80``
  prefix. The prefix is assigned either at ENI creation (via
  ``Ipv6PrefixCount``) or to an existing ENI using the ``AssignIpv6Addresses``
  EC2 API call. Because a single ``/80`` provides an enormous address space, no
  further IPv6 prefixes are requested for the node.
* **No watermarks.** The ``pre-allocate``, ``min-allocate`` and
  ``max-allocate`` settings, as well as the deficit
  and excess calculations, apply to IPv4 only. IPv6 has a simple boolean demand:
  request one prefix if the agent needs IPv6 and none is present.
* **No release.** IPv6 prefixes are never released by
  ``--ipam-release-excess-ips``; a node's IPv6 prefix lives until the
  ``CiliumNode`` (and thus the node) is deleted.

The assigned prefix is recorded in the ``ipv6-prefixes`` field of the ENI in
``status.eni.enis`` and, like IPv4 CIDRs, is published by the agent under the
``default`` pool in ``spec.ipam.pools.allocated``.

Subnet requirements
===================

Because IPv4 and IPv6 addresses for a node are pulled from the same ENI, and an
ENI is created in a single subnet, that subnet must be **dual stack** (it must
have both an IPv4 CIDR and an IPv6 CIDR associated with it). If the selected
subnet does not have an IPv6 CIDR, IPv6 prefix allocation will not succeed.
Ensure that any subnets selected via ``spec.eni.subnet-ids`` or
``spec.eni.subnet-tags`` (see `ENI Allocation Parameters`_) are configured for
dual stack.

**IPv6-only subnets are not supported.** Even in an IPv6-only Cilium
configuration, Cilium currently assumes that every ENI has at least a primary
IPv4 address, so each ENI must still be created in a dual stack subnet from
which that IPv4 address can be assigned.

*******************
Operational Details
*******************

Cache of ENIs, Subnets, and VPCs
================================

The operator maintains a list of all EC2 ENIs, VPCs and subnets associated with
the AWS account in a cache. For this purpose, the operator performs the
following EC2 API operations:

 * ``DescribeNetworkInterfaces``
 * ``DescribeSubnets``
 * ``DescribeVpcs``
 * ``DescribeRouteTables``

.. note::

   The VPCs are only cached to populate the VPC fields of ``status.eni.enis``
   (``vpc.id``, ``vpc.primary-cidr``, and ``vpc.cidrs``). These fields are
   deprecated: the agent reads the VPC ID from ``spec.eni.vpc-id`` and the VPC
   CIDRs from the EC2 instance metadata service instead. They will be removed in
   a future release, along with the need for the ``DescribeVpcs`` operation.

The cache is updated once per minute or after an IP allocation or ENI creation
has been performed. When triggered based on an allocation or creation, the
operation is performed at most once per second.

Publication of available ENI IPs
================================

Following the update of the cache, all CiliumNode custom resources representing
nodes are updated to publish eventual new IPs that have become available.

In this process, all ENIs with an interface index greater than
``spec.eni.first-interface-index`` are scanned for all available IPs and
delegated prefixes. Each ENI meeting these criteria, together with its associated
addresses and prefixes, is recorded in ``status.eni.enis``. The agent then
derives the allocatable CIDRs from ``status.eni.enis`` and publishes them under
the ``default`` pool in ``spec.ipam.pools.allocated`` (see
`Division of responsibilities between the operator and the agent`_).

If this update caused the custom resource to change, the custom resource is
updated using the Kubernetes API methods ``Update()`` and/or ``UpdateStatus()``
if available.

Determination of ENI IP deficits or excess
==========================================

The operator constantly monitors all nodes and detects deficits in available
ENI IP addresses. The check to recognize a deficit is performed on two
occasions:

 * When a ``CiliumNode`` custom resource is updated
 * All nodes are scanned at a regular interval (once per minute)

If ``--ipam-release-excess-ips`` is enabled, the check to recognize IPv4 excess
is performed at the interval-based scan.

When determining whether a node has a deficit in IP addresses, the following
calculation is performed:

.. code-block:: go

     // availableIPs is the number of IPs across all CIDRs published in
     // spec.ipam.pools.allocated (default pool); usedIPs is the number
     // currently assigned to pods.
     neededIPs = max(spec.ipam.pre-allocate - (availableIPs - usedIPs), spec.ipam.min-allocate - availableIPs)
     if spec.ipam.max-allocate > 0 {
      neededIPs = min(max(spec.ipam.max-allocate - availableIPs, 0), neededIPs)
     }

For excess IPv4 calculation:

.. code-block:: go

     // availableIPs and usedIPs are as defined above.
     upperBound := max(spec.ipam.min-allocate, usedIPs + spec.ipam.pre-allocate)
     excessIPs = max(availableIPs - upperBound, 0)

Upon detection of a deficit, the node is added to the list of nodes which
require IP address allocation. When a deficit is detected using the
interval-based scan, the allocation order of nodes is determined based on the
severity of the deficit, i.e. the node with the biggest deficit will be at the front of
the allocation queue. Nodes that need to release IPv4s are behind nodes that need
allocation.

The allocation queue is handled on demand but at most once per second.

IP Allocation
=============

When performing IP allocation for a node with an address deficit, the operator
first looks at the ENIs which are already attached to the instance represented
by the CiliumNode resource. All ENIs with an interface index greater than
``spec.eni.first-interface-index`` are considered for use.

.. note::

   In order to not use ``eth0`` for IP allocation, set
   ``spec.eni.first-interface-index`` to ``1`` to skip the first interface in
   line.

The operator will then pick the first already allocated ENI which meets the
following criteria:

 * The ENI has addresses associated which are not yet used or the number of
   addresses associated with the ENI is less than the instance type-specific
   limit.

 * The subnet associated with the ENI has IPs available for allocation.

The following formula is used to determine how many IPs are allocated on the ENI:

.. code-block:: go

      // surgeAllocate kicks in if numPendingPods is greater than NeededAddresses
      min(AvailableOnSubnet, min(AvailableOnENI, NeededAddresses + surgeAllocate))

.. note::

   In scenarios where the pre-allocated number is lower than the number of pending pods on the node, the operator will
   pro-actively allocate more than the pre-allocated number of IPs to avoid having to wait for the next allocation
   cycles.

This means that the number of IPs allocated in a single allocation cycle can be
less than what is required to fulfill ``spec.ipam.pre-allocate``.

IPs are allocated via ``AssignPrivateIpAddresses`` EC2 API calls. When no more ENIs
are available meeting the above criteria, a new ENI is created.

IP Release
==========

IP release (IPv4 only) is driven by the agent removing CIDRs from
``spec.ipam.pools.allocated``. When the multi-pool agent has fully freed a CIDR
(all of its IPs are unused and the node has excess capacity), it removes that
CIDR from ``spec.ipam.pools.allocated``. The operator tracks CIDRs that
disappear from this field and, after the delay configured by
``--excess-ip-release-delay`` (Helm value ``ipam.operator.excessIPReleaseDelay``,
default 1800 seconds) has elapsed, releases the corresponding resources from AWS:

* A host-prefix CIDR (a single secondary IP) is released with
  ``UnassignPrivateIpAddresses``.
* A delegated ``/28`` prefix is released as a whole with ``UnassignENIPrefixes``.

There is no limit on ENIs per subnet, so ENIs remain attached to the node even
after their IPs are released, see `ENI Deletion Policy`_.

.. note::

   IP release only happens when the operator runs with
   ``--ipam-release-excess-ips=true``.


ENI Creation
============

As long as an instance type is capable of allocating additional ENIs, ENIs are
allocated automatically based on demand.

When allocating an ENI, a subnet is picked to create the ENI in based on the
following criteria:

 * The VPC ID of the subnet matches ``spec.eni.vpc-id``
 * The Availability Zone of the subnet matches
   ``spec.eni.availability-zone``

If set, ``spec.eni.subnet-ids`` or ``spec.eni.subnet-tags`` are used to further
narrow down the set of candidate subnets. Any subnet with an ID in
``subnet-ids`` is a candidate, whereas a subnet must match all ``subnet-tags``
to be a candidate. Note that when ``subnet-ids`` is set, ``subnet-tags`` are
ignored. If multiple subnets match, the subnet with the most available addresses
is selected.

If neither ``subnet-ids`` nor ``subnet-tags`` are set, the operator consults
``spec.eni.node-subnet-id``, attempting to create the ENI in the same subnet as
the primary ENI of the instance. If this is not possible (e.g. if there are not
enough IPs in said subnet), the operator will look for a subnet in the same
route table as the node's subnet. If this is not possible, it will fall back to
creating the ENI in the largest subnet matching VPC and Availability Zone.

After selecting a subnet, the interface index is determined. For this purpose,
all existing ENIs are scanned and the first unused index greater than
``spec.eni.first-interface-index`` is selected.

The ENI is then created and attached to the EC2 instance using the
``CreateNetworkInterface`` and ``AttachNetworkInterface`` API calls.

The Security Group IDs attached to the ENI are computed in the following order:

 1. The field ``spec.eni.security-groups`` is consulted first. If this is set
    then these will be the Security Group IDs attached to the newly created ENI.
 2. The field ``spec.eni.security-group-tags`` is consulted. If this is set then
    the operator will list all Security Groups in the account and will attach to
    the ENI the ones that match the list of tags passed.
 3. Finally if none of the above fields are set then the newly created ENI will
    inherit the security group IDs of ``eth0`` of the instance.

The ENA Express configuration of the ENI attachment is determined by
``spec.eni.ena-express``, see :ref:`ipam_eni_ena_express`.

The description will be in the following format:

.. code-block:: go

     "Cilium-CNI (<EC2 instance ID>)"

If the ENI tagging feature is enabled then the ENI will be tagged with the provided information.

.. _ipam_eni_ena_express:

ENA Express
===========

`ENA Express <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-express.html>`__
is configured per ENI attachment, and traffic only uses it when it is enabled
on both the sending and the receiving ENI.

The primary ENI of an instance, and any other ENI attached at launch, is
configured by whatever launches the instance, such as Karpenter or an EC2
launch template. Additional ENIs attached by the Cilium Operator are configured
according to ``spec.eni.ena-express``:

 * ``disabled`` (default): ENA Express isn't configured.
 * ``enabled``: ENA Express is enabled if the instance type supports it, and
   UDP traffic uses ENA Express if ``spec.eni.ena-express-udp`` is set. If the
   instance type doesn't support ENA Express, the operator logs a warning and
   attaches the ENI without it.
 * ``inherit``: The ENA Express configuration of the primary ENI is used,
   including whether UDP traffic uses ENA Express, and
   ``spec.eni.ena-express-udp`` is ignored. Pods get the same ENA Express
   behavior regardless of which ENI their IPs are allocated from, and ENA
   Express is enabled on a node by enabling it on the primary ENI at launch
   time.

The setting is populated from the ``eni-ena-express`` and
``eni-ena-express-udp`` agent options, which are set for all nodes with the
``eni.nodeSpec.enaExpress`` and ``eni.nodeSpec.enaExpressUDP`` Helm values.
The agent fails to start if ``eni-ena-express`` isn't one of the modes above,
or if ``eni-ena-express-udp`` is set and ``eni-ena-express`` isn't
``enabled``. To only configure ENA Express on selected nodes, use a
:ref:`CiliumNodeConfig <per-node-configuration>` in the namespace Cilium is
installed in:

.. code-block:: yaml

    apiVersion: cilium.io/v2
    kind: CiliumNodeConfig
    metadata:
      namespace: kube-system
      name: ena-express
    spec:
      nodeSelector:
        matchLabels:
          example.com/ena-express: "true"
      defaults:
        eni-ena-express: enabled
        eni-ena-express-udp: "true"

The ENA Express configuration of each ENI is reported in
``status.eni.enis.<eni-id>.ena-express`` of the CiliumNode.

.. note::

   * The setting only applies to ENIs attached after it takes effect. ENIs
     which are already attached keep their ENA Express configuration, and a
     change to a CiliumNodeConfig only takes effect once the Cilium agent pod
     on the node is restarted.
   * Cilium derives the pod MTU from the primary ENI, not from the ENIs it
     attaches, and doesn't change the MTU for ENA Express. New TCP connections
     clamp their MSS automatically, but UDP traffic needs an MTU of 8900 or
     lower to use ENA Express. With ``enabled`` and a primary ENI left at the
     default MTU of 9001, pods get an MTU of 9001 and their UDP traffic
     doesn't use ENA Express. To use ENA Express for UDP, set the MTU of the
     primary ENI to 8900 or lower, or set the ``MTU`` Helm value. See the `AWS
     documentation
     <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-express.html>`__
     for the other requirements of ENA Express, including its limitations in
     Local Zones.

ENI Deletion Policy
===================

ENIs can be marked for deletion when the EC2 instance to which the ENI is
attached is terminated. In order to enable this, the option
``spec.eni.delete-on-termination`` can be enabled. If enabled, the ENI
is modified after creation using ``ModifyNetworkInterfaceAttribute`` to specify this
deletion policy.

Node Termination
================

When a node or instance terminates, the Kubernetes apiserver will send a node
deletion event. This event will be picked up by the operator and the operator
will delete the corresponding ``ciliumnodes.cilium.io`` custom resource.

.. _ec2privileges:

*******************
Required Privileges
*******************

The following EC2 privileges are required by the Cilium operator in order to
perform ENI creation and IP allocation:

 * ``DeleteNetworkInterface``
 * ``DescribeInstanceTypes``
 * ``DescribeNetworkInterfaces``
 * ``DescribeSubnets``
 * ``DescribeVpcs``
 * ``DescribeRouteTables``
 * ``DescribeSecurityGroups``
 * ``CreateNetworkInterface``
 * ``AttachNetworkInterface``
 * ``ModifyNetworkInterfaceAttribute``
 * ``AssignPrivateIpAddresses``
 * ``CreateTags``
 * ``DescribeManagedPrefixLists``
 * ``GetManagedPrefixListEntries``

If ENI GC is enabled (which is the default), and ``--cluster-name`` and ``--eni-gc-tags`` are not set to custom values:

 * ``DescribeTags``

If releasing excess IPs is enabled:

 * ``UnassignPrivateIpAddresses``

If IPv6 is enabled (see :ref:`ipam_eni_ipv6`):

 * ``AssignIpv6Addresses``

If ``--instance-tags-filter`` is used:

 * ``DescribeInstances``

The following privilege is optional, but recommended:

 * ``GetSecurityGroupsForVpc``

The operator resyncs the list of security groups of the VPC on every IPAM sync,
but only retains their ID, VPC ID and tags. ``GetSecurityGroupsForVpc`` returns
exactly those fields, whereas ``DescribeSecurityGroups`` also returns the full
ingress and egress rule sets, which are deserialized and then discarded. Granting
this privilege roughly halves the memory allocated per security group resync.

When the privilege is not granted, the operator logs a warning once and falls
back to ``DescribeSecurityGroups``, so deployments that cannot be updated keep
working unchanged. ``DescribeSecurityGroups`` remains required either way, as it
is still used when no VPC ID is known.


*******
Metrics
*******

The IPAM metrics are documented in the section :ref:`ipam_metrics`.

******************
Node Configuration
******************

The IP address and routes on ENIs attached to the instance will be
managed by the Cilium agent. Therefore, any system service trying to manage
newly attached network interfaces will interfere with Cilium's configuration.
Common scenarios are ``NetworkManager`` or ``systemd-networkd`` automatically
performing DHCP on these interfaces or removing Cilium's IP address when the
carrier is temporarily lost. Be sure to disable these services or configure
your Linux distribution to not manage the newly attached ENI devices.
The following examples configure all Linux network devices named ``eth*``
except ``eth0`` as unmanaged.

.. tabs::

   .. group-tab:: Network Manager

        .. code-block:: shell-session

            # cat <<EOF >/etc/NetworkManager/conf.d/99-unmanaged-devices.conf
            [keyfile]
            unmanaged-devices=interface-name:eth*,except:interface-name:eth0
            EOF
            # systemctl reload NetworkManager

   .. group-tab:: systemd-networkd

        .. code-block:: shell-session

            # cat <<EOF >/etc/systemd/network/99-unmanaged-devices.network
            [Match]
            Name=eth[1-9]*

            [Link]
            Unmanaged=yes
            EOF
            # systemctl restart systemd-networkd

.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _lb_ipam:

********************************************
LoadBalancer IP Address Management (LB IPAM)
********************************************

LB IPAM is a feature that allows Cilium to assign IP addresses to Services of
type ``LoadBalancer``. This functionality is usually left up to a cloud provider,
however, when deploying in a private cloud environment, these facilities are not
always available.

LB IPAM works in conjunction with features such as :ref:`bgp_control_plane` and :ref:`l2_announcements`. Where
LB IPAM is responsible for allocation and assigning of IPs to Service objects and
other features are responsible for load balancing and/or advertisement of these
IPs. 

Use :ref:`bgp_control_plane` to advertise the IP addresses assigned by LB IPAM over BGP and :ref:`l2_announcements` to advertise them locally.

LB IPAM is always enabled but dormant. The controller is awoken when the first
IP Pool is added to the cluster.

.. _lb_ipam_pools:

Pools
#####

LB IPAM has the notion of IP Pools which the administrator can create to tell 
Cilium which IP ranges can be used to allocate IPs from.

A basic IP Pools with both an IPv4 and IPv6 range looks like this:

.. code-block:: yaml

    apiVersion: "cilium.io/v2"
    kind: CiliumLoadBalancerIPPool
    metadata:
      name: "blue-pool"
    spec:
      blocks:
      - cidr: "10.0.10.0/24"
      - cidr: "2004::0/112"
      - start: "20.0.20.100"
        stop: "20.0.20.200"

.. caution::

    Pay attention to the dashes in the YAML file: the ``start`` and ``stop``
    fields together define a single, independent block and must be specified as
    one item in the ``blocks`` sequence.

After adding the pool to the cluster, it appears like so.

.. code-block:: shell-session

    $ kubectl get ippools                           
    NAME        DISABLED   CONFLICTING   IPS AVAILABLE   AGE
    blue-pool   false      False         65892           2s

.. warning::

  Updating an IP pool can result in IP addresses being reassigned and service IPs
  could change. See :gh-issue:`40358`


CIDRs, Ranges and reserved IPs
------------------------------

An IP pool can have multiple blocks of IPs. A block can be specified with CIDR
notation (<prefix>/<bits>) or a range notation with a start and stop IP. As
pictured in :ref:`lb_ipam_pools`.

When CIDRs are used to specify routable IP ranges, you might not want to allocate
the first and the last IP of a CIDR. Typically the first IP is the 
"network address" and the last IP is the "broadcast address". In some networks
these IPs are not usable and they do not always play well with all network 
equipment. By default, LB-IPAM uses all IPs in a given CIDR.

If you wish to reserve the first and last IPs of CIDRs, you can set the 
``.spec.allowFirstLastIPs`` field to ``No``.

This option is ignored for /32 and /31 IPv4 CIDRs and /128 and /127 IPv6 CIDRs 
since these only have 1 or 2 IPs respectively.

This setting only applies to blocks specified with ``.spec.blocks[].cidr`` and not to
blocks specified with ``.spec.blocks[].start`` and ``.spec.blocks[].stop``.

Allocation Strategy
-------------------

By default, LB IPAM hands out the lowest available IP in a block. When that
predictability is undesirable, a block can instead allocate pseudo-random IPs
from its free addresses with the optional ``.spec.blocks[].allocatorType``
field:

- ``Hash`` (default): allocates the lowest available IP, so addresses are handed
  out sequentially.
- ``Random``: allocates a pseudo-random free IP. The returned addresses are not
  sequential or predictable, but allocations remain unique and freed IPs are
  reused.

The field applies per block and to both CIDR and ``start``/``stop`` blocks. The
first and last IPs of CIDRs are still governed by ``.spec.allowFirstLastIPs``
regardless of the allocator used.

.. code-block:: yaml

    apiVersion: "cilium.io/v2"
    kind: CiliumLoadBalancerIPPool
    metadata:
      name: "random-pool"
    spec:
      blocks:
      - cidr: "10.0.10.0/24"
        allocatorType: "Random"
      - start: "20.0.20.100"
        stop: "20.0.20.200"
        allocatorType: "Random"

Changing ``allocatorType`` on an existing pool rebuilds the allocator for that
block. Service IPs that are still inside the block are kept; only new
allocations use the new strategy.

Service Selectors
-----------------

IP Pools have an optional ``.spec.serviceSelector`` field which allows administrators
to limit which services can get IPs from which pools using a `label selector <https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/>`__.
The pool will allocate to any service if no service selector is specified.

.. code-block:: yaml

   apiVersion: "cilium.io/v2"
   kind: CiliumLoadBalancerIPPool
   metadata:
     name: "blue-pool"
   spec:
     blocks:
     - cidr: "20.0.10.0/24"
     serviceSelector:
       matchExpressions:
         - {key: color, operator: In, values: [blue, cyan]}

.. code-block:: yaml

   apiVersion: "cilium.io/v2"
   kind: CiliumLoadBalancerIPPool
   metadata:
     name: "red-pool"
   spec:
     blocks:
     - cidr: "20.0.10.0/24"
     serviceSelector:
       matchLabels:
         color: red

There are a few special purpose selector fields which don't match on labels but
instead on other metadata like ``.meta.name`` or ``.meta.namespace``.

=============================== ===================
Selector                        Field
------------------------------- -------------------
io.kubernetes.service.namespace ``.meta.namespace``
io.kubernetes.service.name      ``.meta.name``
=============================== ===================

For example:

.. code-block:: yaml

    apiVersion: "cilium.io/v2"
    kind: CiliumLoadBalancerIPPool
    metadata:
      name: "blue-pool"
    spec:
      blocks:
      - cidr: "20.0.10.0/24"
      serviceSelector:
        matchLabels:
          "io.kubernetes.service.namespace": "tenant-a"

.. _lb_ipam_security_considerations:

Security considerations
-----------------------

Users who can create or modify Service objects can set Service labels. If a
pool's ``.spec.serviceSelector`` matches only labels that tenants can modify,
tenants can add matching labels to request IP addresses from the pool.
Selectors based only on labels that tenants can modify do not provide a
security boundary between tenants.

A request for a specific IP address through ``.spec.loadBalancerIP`` or the
``lbipam.cilium.io/ips`` annotation remains unsatisfied if another service
holds the address and the services cannot share the address. LB IPAM
retries pending requests when addresses are released, without guaranteeing
request order. If a service is deleted and recreated, another tenant's
service can receive the released address if the pool selects that service.
The recreated service has no priority to reclaim its previous IP address.

Anyone who can read a Service can read its
``lbipam.cilium.io/sharing-key`` annotation. Setting
``lbipam.cilium.io/sharing-cross-namespace`` to ``*`` permits otherwise
compatible services in any namespace to share the IP address. Sharing
across namespaces also requires the same nonempty sharing key, mutual namespace
permission, and the compatibility conditions described in
:ref:`lb_ipam_sharing_keys`. Leave sharing across namespaces disabled unless
needed. If you enable sharing across namespaces, explicitly allow only trusted
namespaces instead of ``*``.

To isolate IP pools between tenants in separate namespaces, restrict pools
using the ``io.kubernetes.service.namespace`` special selector field.

Conflicts
---------

IP Pools are not allowed to have overlapping CIDRs. When an administrator does
create pools which overlap, a soft error is caused. The last added pool will be
marked as ``Conflicting`` and no further allocation will happen from that pool.
Therefore, administrators should always check the status of all pools after making
modifications.

For example, if we add 2 pools (``blue-pool`` and ``red-pool``) both with the same
CIDR, we will see the following:

.. code-block:: shell-session

    $ kubectl get ippools
    NAME        DISABLED   CONFLICTING   IPS AVAILABLE   AGE
    blue-pool   false      False         254             25m
    red-pool    false      True          254             11s

The reason for the conflict is stated in the status and can be accessed like so

.. code-block:: shell-session

    $ kubectl get ippools/red-pool -o jsonpath='{.status.conditions[?(@.type=="cilium.io/PoolConflict")].message}'
    Pool conflicts since CIDR '20.0.10.0/24' overlaps CIDR '20.0.10.0/24' from IP Pool 'blue-pool'

or

.. code-block:: shell-session

    $ kubectl describe ippools/red-pool
    Name:         red-pool
    #[...]
    Status:
      Conditions:
        #[...]
            Last Transition Time:  2022-10-25T14:09:05Z
            Message:               Pool conflicts since CIDR '20.0.10.0/24' overlaps CIDR '20.0.10.0/24' from IP Pool 'blue-pool'
            Observed Generation:   1
            Reason:                cidr_overlap
            Status:                True
            Type:                  cilium.io/PoolConflict
        #[...]

Disabling a Pool
-----------------

IP Pools can be disabled. Disabling a pool will stop LB IPAM from allocating
new IPs from the pool, but doesn't remove existing allocations. This allows
an administrator to slowly drain pool or reserve a pool for future use.

.. code-block:: yaml

    apiVersion: "cilium.io/v2"
    kind: CiliumLoadBalancerIPPool
    metadata:
      name: "blue-pool"
    spec:
      blocks:
      - cidr: "20.0.10.0/24"
      disabled: true

.. code-block:: shell-session

    $ kubectl get ippools          
    NAME        DISABLED   CONFLICTING   IPS AVAILABLE   AGE
    blue-pool   true       False         254             41m

Status
------

The IP Pool's status contains additional counts which can be used to monitor
the amount of used and available IPs. A machine parsable output can be obtained like so.

.. code-block:: shell-session

    $ kubectl get ippools -o jsonpath='{.items[*].status.conditions[?(@.type!="cilium.io/PoolConflict")]}' | jq
    {
      "lastTransitionTime": "2022-10-25T14:08:55Z",
      "message": "254",
      "observedGeneration": 1,
      "reason": "noreason",
      "status": "Unknown",
      "type": "cilium.io/IPsTotal"
    }
    {
      "lastTransitionTime": "2022-10-25T14:08:55Z",
      "message": "254",
      "observedGeneration": 1,
      "reason": "noreason",
      "status": "Unknown",
      "type": "cilium.io/IPsAvailable"
    }
    {
      "lastTransitionTime": "2022-10-25T14:08:55Z",
      "message": "0",
      "observedGeneration": 1,
      "reason": "noreason",
      "status": "Unknown",
      "type": "cilium.io/IPsUsed"
    }

Or human readable output like so

.. code-block:: shell-session

    $ kubectl describe ippools/blue-pool
    Name:         blue-pool
    Namespace:    
    Labels:       <none>
    Annotations:  <none>
    API Version:  cilium.io/v2
    Kind:         CiliumLoadBalancerIPPool
    #[...]
    Status:
      Conditions:
        #[...]
        Last Transition Time:  2022-10-25T14:08:55Z
        Message:               254
        Observed Generation:   1
        Reason:                noreason
        Status:                Unknown
        Type:                  cilium.io/IPsTotal
        Last Transition Time:  2022-10-25T14:08:55Z
        Message:               254
        Observed Generation:   1
        Reason:                noreason
        Status:                Unknown
        Type:                  cilium.io/IPsAvailable
        Last Transition Time:  2022-10-25T14:08:55Z
        Message:               0
        Observed Generation:   1
        Reason:                noreason
        Status:                Unknown
        Type:                  cilium.io/IPsUsed

Services
########

Any service with ``.spec.type=LoadBalancer`` can get IPs from any pool as long
as the IP Pool's service selector matches the service.

Lets say we add a simple service.

.. code-block:: yaml

    apiVersion: v1
    kind: Service
    metadata:
      name: service-red
      namespace: example
      labels:
        color: red
    spec:
      type: LoadBalancer
      ports:
      - port: 1234

This service will appear like so.

.. code-block:: shell-session

    $ kubectl -n example get svc
    NAME          TYPE           CLUSTER-IP      EXTERNAL-IP   PORT(S)          AGE
    service-red   LoadBalancer   10.96.192.212   <pending>     1234:30628/TCP   24s

The ExternalIP field has a value of ``<pending>`` which means no LB IPs have been assigned.
When LB IPAM is unable to allocate or assign IPs for the service, it will update the service
conditions in the status.

The service conditions can be checked like so:

.. code-block:: shell-session

    $ kubectl -n example get svc/service-red -o jsonpath='{.status.conditions}' | jq
    [
      {
        "lastTransitionTime": "2022-10-06T13:40:48Z",
        "message": "There are no enabled CiliumLoadBalancerIPPools that match this service",
        "reason": "no_pool",
        "status": "False",
        "type": "io.cilium/lb-ipam-request-satisfied"
      }
    ]

After updating the service labels to match our ``blue-pool`` from before we see:

.. code-block:: shell-session

    $ kubectl -n example get svc
    NAME          TYPE           CLUSTER-IP      EXTERNAL-IP   PORT(S)          AGE
    service-red   LoadBalancer   10.96.192.212   20.0.10.163   1234:30628/TCP   12m

    $ kubectl -n example get svc/service-red -o jsonpath='{.status.conditions}' | jq
    [
      {
        "lastTransitionTime": "2022-10-06T13:40:48Z",
        "message": "There are no enabled CiliumLoadBalancerIPPools that match this service",
        "reason": "no_pool",
        "status": "False",
        "type": "io.cilium/lb-ipam-request-satisfied"
      },
      {
        "lastTransitionTime": "2022-10-06T13:52:55Z",
        "message": "",
        "reason": "satisfied",
        "status": "True",
        "type": "io.cilium/lb-ipam-request-satisfied"
      }
    ]

IPv4 / IPv6 families + policy
-----------------------------

LB IPAM supports IPv4 and/or IPv6 in SingleStack or `DualStack <https://kubernetes.io/docs/concepts/services-networking/dual-stack/>`__ mode. 
Services can use the ``.spec.ipFamilyPolicy`` and ``.spec.ipFamilies`` fields to change
the requested IPs.

If ``.spec.ipFamilyPolicy`` isn't specified, ``SingleStack`` mode is assumed. 
If both IPv4 and IPv6 are enabled in ``SingleStack`` mode, an IPv4 address is allocated.

If ``.spec.ipFamilyPolicy`` is set to ``PreferDualStack``, LB IPAM will attempt to allocate 
both an IPv4 and IPv6 address if both are enabled on the cluster. If only IPv4 or only IPv6 is
enabled on the cluster, the service is still considered "satisfied".

If ``.spec.ipFamilyPolicy`` is set to ``RequireDualStack`` LB IPAM will attempt to allocate
both an IPv4 and IPv6 address. The service is considered "unsatisfied" If IPv4 
or IPv6 is disabled on the cluster.

The order of ``.spec.ipFamilies`` has no effect on LB IPAM but is significant for cluster IP
allocation which isn't handled by LB IPAM.

LoadBalancerClass
-----------------

Kubernetes >= v1.24 supports `multiple load balancers <https://kubernetes.io/docs/concepts/services-networking/service/#load-balancer-class>`_ 
in the same cluster. Picking between load balancers is done with the ``.spec.loadBalancerClass`` field. 
When LB IPAM is enabled it allocates and assigns IPs for services with 
no load balancer class set.

LB IPAM only does IP allocation and doesn't provide load balancing services by itself. Therefore,
users should pick one of the following Cilium load balancer classes, all of which use LB IPAM
for allocation (if the feature is enabled):

=============================== ========================
loadBalancerClass               Feature
------------------------------- ------------------------
``io.cilium/bgp-control-plane`` :ref:`bgp_control_plane`
------------------------------- ------------------------
``io.cilium/l2-announcer``      :ref:`l2_announcements`
=============================== ========================

If the ``.spec.loadBalancerClass`` is set to a class which isn't handled by Cilium's LB IPAM, 
then Cilium's LB IPAM will ignore the service entirely, not even setting a condition in the status. 

By default, if the ``.spec.loadBalancerClass`` field is not set, Cilium's LB IPAM will assume it can 
allocate IPs for the service from its configured pools. If this isn't the desired behavior, you can 
configure LB-IPAM to only allocate IPs for services from its configured pools when it has a recognized 
load balancer class by setting the following configuration in the Helm chart or ConfigMap:

.. tabs::
    .. group-tab:: Helm

        .. cilium-helm-upgrade::
           :namespace: kube-system
           :extra-args: --reuse-values
           :set: defaultLBServiceIPAM=none

    .. group-tab:: ConfigMap

        .. code-block:: yaml

            default-lb-service-ipam: none

Requesting IPs
--------------

Services can request specific IPs. The legacy way of doing so is via ``.spec.loadBalancerIP``
which takes a single IP address. This method has been deprecated in k8s v1.24 but is supported
until its future removal.

The new way of requesting specific IPs is to use annotations, ``lbipam.cilium.io/ips`` in the case
of Cilium LB IPAM. This annotation takes a comma-separated list of IP addresses, allowing for
multiple IPs to be requested at once.

The service selector of the IP Pool still applies, requested IPs will not be allocated or assigned
if the services don't match the pool's selector.

Don't configure the annotation to request the first or last IP of an IP pool. They are reserved 
for the network and broadcast addresses respectively.

.. code-block:: yaml

    apiVersion: v1
    kind: Service
    metadata:
      name: service-blue
      namespace: example
      labels:
        color: blue
      annotations:
        "lbipam.cilium.io/ips": "20.0.10.100,20.0.10.200"
    spec:
      type: LoadBalancer
      ports:
      - port: 1234

.. code-block:: shell-session

    $ kubectl -n example get svc                
    NAME           TYPE           CLUSTER-IP     EXTERNAL-IP               PORT(S)          AGE
    service-blue   LoadBalancer   10.96.26.105   20.0.10.100,20.0.10.200   1234:30363/TCP   43s

.. _lb_ipam_sharing_keys:

Sharing Keys
------------

Services can share the same IP or set of IPs with other services. This is done by setting the ``lbipam.cilium.io/sharing-key`` annotation on the service.
Services that have the same sharing key annotation will share the same IP or set of IPs. The sharing key is a string that can be any value.

.. warning::

   Sharing keys are not supported together with :ref:`l2_announcements`. L2 announcements elect one node per service, and the elections for services sharing an IP are independent. This can result in multiple nodes responding to ARP or NDP requests for the same IP, which may cause traffic to flap between nodes.

.. code-block:: yaml

  apiVersion: v1
  kind: Service
  metadata:
    name: service-blue
    namespace: example
    labels:
      color: blue
    annotations:
      "lbipam.cilium.io/sharing-key": "1234"
  spec:
    type: LoadBalancer
    ports:
    - port: 1234

.. code-block:: yaml

  apiVersion: v1
  kind: Service
  metadata:
    name: service-red
    namespace: example
    labels:
      color: red
    annotations:
      "lbipam.cilium.io/sharing-key": "1234"
  spec:
    type: LoadBalancer
    ports:
    - port: 2345

.. code-block:: shell-session

  $ kubectl -n example get svc
  NAME           TYPE           CLUSTER-IP     EXTERNAL-IP               PORT(S)          AGE
  service-blue   LoadBalancer   10.96.26.105   20.0.10.100               1234:30363/TCP   43s
  service-red    LoadBalancer   10.96.26.106   20.0.10.100               2345:30131/TCP   43s

As long as the services are compatible, they will be allocated the same IP. Services with the same sharing key are compatible when all of the following hold:

* They do not expose the same port with the same protocol.
* They have the same ``externalTrafficPolicy``.
* With ``externalTrafficPolicy: Local``, both use a selector; a service without one can never share. They must also select the same set of pods, unless they opt out as described in :ref:`lb_ipam_sharing_different_pods`.
* They are in the same namespace, or both permit the other namespace as described below.

Incompatible services are allocated different IPs, which will be added to the set of IPs belonging to the sharing key.
If a service has a sharing key and also requests a specific IP, the service will be allocated the requested IP and it will be added to the set of IPs belonging to that sharing key.

By default, sharing IPs across namespaces is not allowed. To allow sharing across a namespace, set the ``lbipam.cilium.io/sharing-cross-namespace`` annotation to the namespaces the service can be shared with. The value must be a comma-separated list of namespaces. The annotation must be present on both services. You can allow all namespaces with ``*``.

The owner of a shared IP is the service that has held the IP the longest. The
``lastTransitionTime`` of the ``cilium.io/IPAMRequestSatisfied`` condition in
the status of a service shows when Cilium satisfied the request of the
service. A service that requests a specific IP does not become the owner if
another service already holds the IP.

When a service stops permitting the namespace of another service that shares
the same IP, for example because you remove the namespace from the
``lbipam.cilium.io/sharing-cross-namespace`` annotation, the two services can
no longer share the IP. Cilium allocates a new IP to the service that stops
permitting, with one exception. If the owner stops permitting a namespace and
the other conditions for sharing the IP still hold, the owner keeps the IP. In
that case, Cilium allocates a new IP to the services in the namespaces that
the owner no longer permits.

Cilium does not allocate another IP to a service that requested a specific IP
and can no longer share the IP. Instead, Cilium sets the
``cilium.io/IPAMRequestSatisfied`` condition of the service to ``False`` with
the reason ``already_allocated_incompatible_service``. To check the conditions
of a service, run:

.. code-block:: shell-session

    $ kubectl -n <namespace> get svc/<name> -o jsonpath='{.status.conditions}' | jq

.. _lb_ipam_sharing_different_pods:

Sharing an IP across services that select different pods
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

When multiple services with the same sharing key use ``externalTrafficPolicy: Local``, LB IPAM requires those services to select the same set of backend pods by default. This guarantees that any node receiving traffic for the shared IP has a backend for every service sharing it; otherwise traffic would be dropped on nodes without a backend.

This requirement can be relaxed when an external traffic delivery mechanism ensures traffic is only delivered to nodes with available backends, for example a deployment that uses an external L4-aware load balancer that probes each service's ``healthCheckNodePort`` to determine which nodes are eligible to receive traffic.

Set the ``lbipam.cilium.io/sharing-permit-different-pods: "true"`` annotation on all services with the same sharing key to relax this requirement. LB IPAM will then allow the services to share an IP even when their selectors differ. Services without a selector (Endpoints-based) will still be rejected because LB IPAM cannot determine which nodes are eligible to receive traffic.

.. warning::

   This annotation disables a safety check. The user is responsible for ensuring traffic only reaches nodes that have a backend for the destination service.

   Cilium's built-in BGP is **not** L4 aware. It advertises the shared IP from every node that hosts a backend for at least one service using the sharing key, so a node without a backend for one of those services still attracts traffic for it. Using the ``lbipam.cilium.io/sharing-permit-different-pods: "true"`` annotation with services that use Cilium's BGP can result in dropped traffic. To mitigate this, consider backing every service with the same sharing key by a DaemonSet with matching node coverage, so all nodes host all backends.

   Cilium's L2 announcements do not support sharing keys at all, with or without this annotation.

In the examples below, ``externalTrafficPolicy: Local`` makes Kubernetes auto-assign a per-service ``spec.healthCheckNodePort``. An external L4-aware load balancer must use that node port for its per-service health checks so that traffic for each service is sent only to nodes that have a backend for it.

.. code-block:: yaml

  apiVersion: v1
  kind: Service
  metadata:
    name: service-blue
    namespace: example
    annotations:
      "lbipam.cilium.io/sharing-key": "1234"
      "lbipam.cilium.io/sharing-permit-different-pods": "true"
  spec:
    type: LoadBalancer
    externalTrafficPolicy: Local
    selector:
      app: blue
    ports:
    - port: 1234

.. code-block:: yaml

  apiVersion: v1
  kind: Service
  metadata:
    name: service-red
    namespace: example
    annotations:
      "lbipam.cilium.io/sharing-key": "1234"
      "lbipam.cilium.io/sharing-permit-different-pods": "true"
  spec:
    type: LoadBalancer
    externalTrafficPolicy: Local
    selector:
      app: red
    ports:
    - port: 2345

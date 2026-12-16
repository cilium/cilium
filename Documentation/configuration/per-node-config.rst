.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _per-node-configuration:

**********************
Per-node configuration
**********************

The Cilium agent process (a.k.a. DaemonSet) supports setting configuration
on a per-node basis. This allows overriding :ref:`cilium-config-configmap`
for a node or set of nodes. It is managed by CiliumNodeConfig objects.

This feature is useful for:

- Gradually rolling out changes.
- Selectively enabling features that require specific hardware:

    * :ref:`XDP acceleration`
    * :ref:`ipv6_big_tcp`

CiliumNodeConfig objects
------------------------

A CiliumNodeConfig object allows for overriding ConfigMap / Agent arguments.
It consists of a set of fields and a label selector. The label selector
defines to which nodes the configuration applies. As is the standard with
Kubernetes, an empty LabelSelector (e.g. ``{}``) selects all nodes.

.. note::
    Creating or modifying a CiliumNodeConfig will not cause changes to take effect
    until pods are deleted and re-created (or their node is restarted).


Example: node-local IPv4 egress
-------------------------------

An IPv6 pod network running Cilium as its standalone CNI can give pods a
node-local IPv4 address for outbound connections. Each selected node allocates
from its own copy of the configured block, so nodes can reuse the same CIDR.
The configured IPAM backend continues to supply IPv6 addresses. Cilium
masquerades outbound IPv4 traffic behind the node's egress interface address.
Pods use IPv6 for Kubernetes Services and inter-node traffic, and Kubernetes
and Cilium publish only their IPv6 addresses.

Set ``ipv4-egress-local-cidr`` on nodes that have IPv4 connectivity. Choose a
block that does not overlap the underlay, any routable IPv4 pod or service
CIDRs, or other IPv4 destinations the pods need to reach. The block doubles
as the IPv4 masquerade exclusion and is blocked as a destination for workloads.

.. code-block:: yaml

    apiVersion: cilium.io/v2
    kind: CiliumNodeConfig
    metadata:
      namespace: kube-system
      name: node-local-ipv4-egress
    spec:
      nodeSelector: {}
      defaults:
        ipv4-egress-local-cidr: "192.168.0.0/24"
        enable-ipv4: "true"
        enable-ipv6: "true"
        enable-ipv4-masquerade: "true"
        enable-bpf-masquerade: "true"

Use Kubernetes, cluster-pool, multi-pool, CRD-backed, or AWS ENI IPAM and run
matching versions of the Cilium agent and CNI plugin. Configure the upstream
IPAM backend to supply IPv6 addresses only where the installation allows it.
With multi-pool IPAM, pod pool selection applies to IPv6 and node-local IPv4
always comes from the configured block. With AWS ENI IPAM, the block must be
outside the VPC IPv4 CIDRs. Node-local IPv4 traffic follows the host's routing
rules. Each selected egress interface needs an IPv4 address and BPF
masquerading. IPv6 continues to use per-ENI routing.

Leave ``ipv4-native-routing-cidr``, ``ipv4-service-range``, and
``local-router-ipv4`` unset when using ``ipv4-egress-local-cidr``. Cilium
allocates the router address from the local pool. To avoid address conflicts,
keep ``ipv4-service-loopback-address`` (default ``169.254.42.1``) outside the pool.
Use node label selectors to configure a different block on a subset of nodes.
Recreate the selected Cilium agent pods and workloads so the CNI configures
their interfaces and kubelet publishes their IPv6 addresses.

Example: selective XDP enablement
---------------------------------

To enable :ref:`XDP acceleration` only on nodes with necessary
hardware, one would label the relevant nodes and override their configuration.

.. code-block:: yaml

    apiVersion: cilium.io/v2
    kind: CiliumNodeConfig
    metadata:
      namespace: kube-system
      name: enable-xdp
    spec:
      nodeSelector:
        matchLabels:
          io.cilium.xdp-offload: "true"
      defaults:
        bpf-lb-acceleration: native

Example: KubeProxyReplacement Rollout
-------------------------------------

To roll out :ref:`kube-proxy replacement <kubeproxy-free>` in a gradual manner,
you may also wish to use the CiliumNodeConfig feature. This will label all migrated
nodes with ``io.cilium.migration/kube-proxy-replacement: true``

.. warning::

    You must have installed Cilium with the Helm values ``k8sServiceHost`` and
    ``k8sServicePort``. Otherwise, Cilium will not be able to reach the Kubernetes
    APIServer after kube-proxy is uninstalled.

    You can apply these two values to a running cluster via ``helm upgrade``.

#. Patch kube-proxy to only run on unmigrated nodes.

    .. code-block:: shell-session

        kubectl -n kube-system patch daemonset kube-proxy --patch '{"spec": {"template": {"spec": {"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": [{"key": "io.cilium.migration/kube-proxy-replacement", "operator": "NotIn", "values": ["true"]}]}]}}}}}}}'

#. Configure Cilium to use kube-proxy replacement on migrated nodes

    .. code-block:: shell-session

        cat <<EOF | kubectl apply --server-side -f -
        apiVersion: cilium.io/v2
        kind: CiliumNodeConfig
        metadata:
          namespace: kube-system
          name: kube-proxy-replacement
        spec:
          nodeSelector:
            matchLabels:
              io.cilium.migration/kube-proxy-replacement: "true"
          defaults:
            kube-proxy-replacement: "true"
            kube-proxy-replacement-healthz-bind-address: "'0.0.0.0:10256'"

        EOF

#. Select a node to migrate. Optionally, cordon and drain that node:

    .. code-block:: shell-session

        export NODE=kind-worker
        kubectl label node $NODE --overwrite 'io.cilium.migration/kube-proxy-replacement=true'
        kubectl cordon $NODE

#. Delete Cilium DaemonSet to reload configuration:

    .. code-block:: shell-session

        kubectl -n kube-system delete pod -l k8s-app=cilium --field-selector spec.nodeName=$NODE

#. Ensure Cilium has the correct configuration:

    .. code-block:: shell-session

        kubectl -n kube-system exec $(kubectl -n kube-system get pod -l k8s-app=cilium --field-selector spec.nodeName=$NODE -o name) -c cilium-agent -- \
            cilium config get kube-proxy-replacement
        true

#. Uncordon node

    .. code-block:: shell-session

        kubectl uncordon $NODE

#. Cleanup: set default to kube-proxy-replacement:

    .. code-block:: shell-session

        cilium config set --restart=false kube-proxy-replacement true
        cilium config set --restart=false kube-proxy-replacement-healthz-bind-address '0.0.0.0:10256'
        kubectl -n kube-system delete ciliumnodeconfig kube-proxy-replacement

#. Cleanup: delete kube-proxy daemonset, unlabel nodes

    .. code-block:: shell-session

        kubectl -n kube-system delete daemonset kube-proxy
        kubectl label node --all --overwrite 'io.cilium.migration/kube-proxy-replacement-'

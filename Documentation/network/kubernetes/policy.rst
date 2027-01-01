.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _k8s_policy:

**************
Network Policy
**************

If you are running Cilium on Kubernetes, you can benefit from Kubernetes
distributing policies for you. In this mode, Kubernetes is responsible for
distributing the policies across all nodes and Cilium will automatically apply
the policies. Multiple formats are available to configure network policies natively
with Kubernetes:

- The standard `NetworkPolicy` resource which supports L3 and L4 policies
  at ingress or egress of the Pod.

- The `ClusterNetworkPolicy` format (v1alpha2) which supports
  cluster-scoped policies.

- The extended `CiliumNetworkPolicy` format which is available as a
  :term:`CustomResourceDefinition` which supports specification of policies
  at Layers 3-7 for both ingress and egress.

- The `CiliumClusterwideNetworkPolicy` format which is a cluster-scoped
  :term:`CustomResourceDefinition` for specifying cluster-wide policies to be enforced
  by Cilium. The specification is same as that of `CiliumNetworkPolicy` with
  no specified namespace.

Cilium supports running multiple of these policy types at the same time.
However caution should be applied when using multiple policy types at the same
time, as it can be confusing to understand the complete set of allowed traffic
across multiple policy types.  If close attention is not applied this may lead
to unintended policy allow behavior.

.. _NetworkPolicy:
.. _networkpolicy_state:

NetworkPolicy
=============

For more information, see the official `NetworkPolicy documentation
<https://kubernetes.io/docs/concepts/services-networking/network-policies/>`_.

.. note::

    By default, ``ipBlock`` rules in NetworkPolicy do not match intra-cluster IPs (such as Pod or Node IPs). Setting the :ref:`--policy-cidr-match-mode <cidr_select_nodes>` option (or equivalent Helm value ``policyCIDRMatchMode``) to ``pods`` or ``nodes`` allows ``ipBlock`` rules to match intra-cluster IPs.

.. _ClusterNetworkPolicy:

Kubernetes ClusterNetworkPolicy
===============================

Support for the Kubernetes ClusterNetworkPolicy (KCNP) is available starting with Cilium 1.20.
For more information, see the official `ClusterNetworkPolicy documentation
<https://network-policy-api.sigs.k8s.io/api-overview/>`_.

.. _ClusterNetworkPolicy_enable:

Enabling KCNP
-------------

Support for Kubernetes ClusterNetworkPolicy is controlled with the ``--enable-k8s-cluster-network-policy`` flag (or equivalent Helm value ``k8sClusterNetworkPolicy.enabled``). The default value is ``true``.

When enabled, the Cilium Operator automatically installs the standard-channel Kubernetes ClusterNetworkPolicy Custom Resource Definition (CRD) from `sigs.k8s.io/network-policy-api <https://sigs.k8s.io/network-policy-api>`_ and keeps it up to date as part of Cilium upgrades. The Cilium Agent waits for the CRD to be available before it starts, and fails to start if the CRD is not available within the ``--crd-wait-timeout`` duration.

If you prefer to manage the installation of the Kubernetes ClusterNetworkPolicy CRD yourself, set the ``--k8s-cluster-network-policy-install-crds`` operator flag (or equivalent Helm value ``k8sClusterNetworkPolicy.installCRDs``) to ``false`` and install the CRD before the Cilium Agent starts:

.. code-block:: shell-session

    $ kubectl apply -f https://raw.githubusercontent.com/kubernetes-sigs/network-policy-api/v0.3.1/config/crd/standard/policy.networking.k8s.io_clusternetworkpolicies.yaml

To use experimental features, apply the experimental-channel CRD instead. The Cilium Operator only installs and upgrades the standard-channel CRD. It never replaces an experimental-channel CRD with the standard-channel one, so you must upgrade it yourself:

.. code-block:: shell-session

    $ kubectl apply -f https://raw.githubusercontent.com/kubernetes-sigs/network-policy-api/v0.3.1/config/crd/experimental/policy.networking.k8s.io_clusternetworkpolicies.yaml

.. note::

    When ``k8sClusterNetworkPolicy.installCRDs`` is ``true``, the Cilium Operator checks the version of the installed CRD on startup. If the installed CRD is older than the CRD version bundled with Cilium but cannot be upgraded automatically, for example because it is an experimental-channel CRD, the Cilium Operator logs a warning.

The KCNP API specifies that CIDR rules must also match pod and node IPs. For full conformance, set the :ref:`--policy-cidr-match-mode <cidr_select_nodes>` flag to ``pods,nodes``.

.. _ClusterNetworkPolicy_rbac:

RBAC Requirements
-----------------

The Cilium Helm chart grants the required permissions automatically. If you manage RBAC manifests outside of Helm, grant the following permissions:

- **Cilium Agent**: ``get``, ``list``, and ``watch`` on ``clusternetworkpolicies`` in the ``policy.networking.k8s.io`` API group.
- **Cilium Operator**: ``update`` on the ``clusternetworkpolicies.policy.networking.k8s.io`` ``CustomResourceDefinition``. This is only required when the Cilium Operator manages the CRD (``k8sClusterNetworkPolicy.installCRDs=true``).

Tiers
-----

The KCNP API uses tiers as top-level groupings for policy evaluation. Policy rules are evaluated in the following order:

1. **Admin tier**: High-priority security rules set by cluster administrators.
2. **NetworkPolicy tier**: Workload and cluster rules, including standard `NetworkPolicy`, `CiliumNetworkPolicy`, and `CiliumClusterwideNetworkPolicy`.
3. **Baseline tier**: Default guardrails set by cluster administrators.

A Kubernetes ClusterNetworkPolicy can be assigned to either the Admin or Baseline tier. Rules in the Admin tier take precedence over all policies at the NetworkPolicy tier level, including CiliumClusterwideNetworkPolicy, CiliumNetworkPolicy, and standard NetworkPolicy resources and cannot be overridden by them. Keep this in mind when migrating from CiliumClusterwideNetworkPolicy to Kubernetes ClusterNetworkPolicy.

ClusterMesh
-----------

When ``clustermesh.policyDefaultLocalCluster`` is ``true`` (the default), ``pods``, ``namespaces``, and ``nodes`` peers match only pods and nodes in the local cluster unless a cluster is explicitly targeted. To select pods in other clusters, use a ``pods`` peer whose ``podSelector`` matches the ``io.cilium.k8s.policy.cluster`` label. ``namespaces`` peers cannot target specific clusters.

.. _ClusterNetworkPolicy_domain_names:

Domain Names
------------

.. note::

    ``domainNames`` peers are an experimental feature of the KCNP API and
    require the experimental-channel CRD.

Egress rules can select destinations by domain name with ``domainNames``
peers. Cilium implements them with :ref:`DNS based <DNS based>` policies: DNS
traffic from the selected pods is sent through the DNS proxy, which learns the
IPs of the allowed names. For this to work, Cilium must know which DNS servers
the pods use. Configure them with the following Helm values:

- ``dnsProxy.dnsServerService``: the Kubernetes Service of the DNS servers,
  in the form ``namespace/name``. Defaults to ``kube-system/kube-dns``.
- ``dnsProxy.dnsServerIPs``: a list of IP addresses of DNS servers.
- ``dnsProxy.dnsServerPorts``: a list of DNS server ports. Defaults to ``53``.

If ``dnsProxy.dnsServerIPs`` is set, ``dnsProxy.dnsServerService`` is
ignored. If ``dnsProxy.dnsServerService`` is set to an empty string and no
IPs are set, Cilium does not allow any DNS traffic for ``domainNames`` peers,
and the selected pods cannot resolve the names.

The DNS traffic to the configured DNS servers is implicitly allowed for all
pods selected by a policy with ``domainNames`` peers. To prevent this, create
explicit deny rules for the pods which should not have DNS access.

For ``dnsProxy.dnsServerService``, the configured ports are Service ports.
Cilium enforces policy after Service translation, so it translates them to the
backend ports of the Service, and allows DNS traffic to the pods selected by
the Service. Other ports of the Service, such as a metrics port, are not
allowed. For a Service without a selector, Cilium allows the backend IPs
instead. Unless the Service is explicitly marked as a ClusterMesh global
Service (``service.cilium.io/global: "true"``), the generated pod selector is
pinned to the local cluster and remote cluster backends are ignored.

.. warning::

    Any principal with write access to the Service configured in
    ``dnsProxy.dnsServerService`` or its ``EndpointSlice`` objects controls
    which pods, IPs, and ports are allowed as trusted DNS resolvers for
    ``domainNames`` rules across the cluster. Place this Service in a
    restricted namespace (such as ``kube-system``) and restrict RBAC
    permissions to modify the Service and its ``EndpointSlice`` objects.

For ``dnsProxy.dnsServerIPs``, the configured ports are used as they are. The
IPs are matched as CIDRs, so by default they only match DNS servers outside
the cluster and do not match pods, nodes, or node-local addresses such as the
address of a node-local DNS cache. When :ref:`--policy-cidr-match-mode <cidr_select_nodes>`
includes ``pods`` or ``nodes``, CIDR rules also match pod or node IPs, which
can match unrelated workloads if those IPs are reassigned. Use
``dnsProxy.dnsServerService`` for DNS servers that run in the cluster.

Port ranges are not supported, since DNS rules cannot be applied to port
ranges. The configuration is validated when the Cilium Agent starts, and the
Cilium Agent fails to start if it is not valid.

For example, to use a different DNS service:

.. parsed-literal::

    helm upgrade cilium |CHART_RELEASE| \\
      --namespace kube-system \\
      --reuse-values \\
      --set dnsProxy.dnsServerService=my-dns/coredns

.. _CiliumNetworkPolicy:

CiliumNetworkPolicy
===================

The `CiliumNetworkPolicy` is very similar to the standard `NetworkPolicy`. The
purpose is to provide the functionality which is not yet supported in
`NetworkPolicy`. Ideally all of the functionality will be merged into the
standard resource format and this CRD will no longer be required.

The raw specification of the resource in Go looks like this:

.. code-block:: go

        type CiliumNetworkPolicy struct {
                // +deepequal-gen=false
                metav1.TypeMeta `json:",inline"`
                // +deepequal-gen=false
                metav1.ObjectMeta `json:"metadata"`

                // Spec is the desired Cilium specific rule specification.
                Spec *api.Rule `json:"spec,omitempty"`

                // Specs is a list of desired Cilium specific rule specification.
                Specs api.Rules `json:"specs,omitempty"`

                // Status is the status of the Cilium policy rule
                //
                // +deepequal-gen=false
                // +kubebuilder:validation:Optional
                Status CiliumNetworkPolicyStatus `json:"status"`
        }

Metadata
  Describes the policy. This includes:

    * Name of the policy, unique within a namespace
    * Namespace of where the policy has been injected into
    * Set of labels to identify a resource in Kubernetes

Spec
  Field which contains a :ref:`policy_rule`.
Specs
  Field which contains a list of :ref:`policy_rule`. This field is useful if
  multiple rules must be removed or added automatically.

Status
  Provides visibility into whether the policy has been successfully applied.

Examples
========

See :ref:`l3_policy`, :ref:`l4_policy` and :ref:`l7_policy` for detailed lists
of example policies.


.. _CiliumClusterwideNetworkPolicy:

CiliumClusterwideNetworkPolicy
==============================

`CiliumClusterwideNetworkPolicy` is similar to `CiliumNetworkPolicy`, except
(1) policies defined by `CiliumClusterwideNetworkPolicy` are non-namespaced and are
cluster-scoped, and (2) it enables the use of :ref:`NodeSelector`. Internally
the policy is identical to `CiliumNetworkPolicy` and thus the effects of this
policy specification are also same.

The raw specification of the resource in Go looks like this:

.. code-block:: go

        type CiliumClusterwideNetworkPolicy struct {
                // Spec is the desired Cilium specific rule specification.
                Spec *api.Rule

                // Specs is a list of desired Cilium specific rule specification.
                Specs api.Rules

                // Status is the status of the Cilium policy rule.
                //
                // The reason this field exists in this structure is due a bug in the k8s
                // code-generator that doesn't create a `UpdateStatus` method because the
                // field does not exist in the structure.
                //
                // +kubebuilder:validation:Optional
                Status CiliumNetworkPolicyStatus
        }

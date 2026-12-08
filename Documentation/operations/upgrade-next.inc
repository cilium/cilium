.. _next_release_required_changes:

|NEXT_RELEASE| Upgrade Notes
----------------------------

Action Required
~~~~~~~~~~~~~~~

If you are using the following features in your environment, then you may need
to take action because of changes to the behavior of these features. Read the
notes carefully below to understand what to do during upgrade.

* The ``clustermesh.apiserver.tls.authMode`` option is now set by default to
  ``cluster``. If you are using ``clustermesh.useAPIServer=true`` and
  ``clustermesh.apiserver.tls.auto.enabled=false``, you should replace the remote
  certificate in each cluster with a ``remote-<cluster-name>`` Common Name
  instead of ``remote`` or set ``clustermesh.apiserver.tls.authMode`` back to
  ``migration`` or ``legacy``. If you have a different configuration, you are
  not expected to take any action and the transition to
  ``clustermesh.apiserver.tls.authMode=cluster`` should be fully transparent for you.
* Cilium mutual authentication support has been removed after deprecation. If
  you use mutual authentication, remove that configuration before upgrading.
  Consider using :ref:`encryption_ztunnel` instead.
* Egress policy rules that combine ``toServices`` with ``toPorts`` no longer
  allow traffic to any destination on those ports when the referenced Service
  doesn't exist or is selector-less with no backends. Such rules now deny that
  traffic until the Service exists and, if selector-less, has backends. If you
  have rules like this, ensure the referenced Services exist and have backends
  before upgrading.
* Cilium doesn't emit packet traces from native devices anymore, to reduce the
  CPU consumption. If you need these traces, you can restore them with the
  ``--trace-netdev`` flag or the ``monitor.netdevTracing`` Helm value.
* Support for the Kubernetes :ref:`ClusterNetworkPolicy` is now enabled by
  default. The Cilium Operator installs the ``ClusterNetworkPolicy`` CRD, and
  the Cilium Agent waits for it before starting. If you set
  ``operator.skipCRDCreation=true``, either install the CRD before upgrading or
  set ``k8sClusterNetworkPolicy.enabled=false``. See
  :ref:`ClusterNetworkPolicy_enable`. If you manage RBAC manifests outside of
  Helm, see :ref:`ClusterNetworkPolicy_rbac`.
* The Cilium agent now fails to start if the kernel lacks BTF
  (``CONFIG_DEBUG_INFO_BTF=y``), which is listed in the
  :ref:`kernel requirements <admin_kernel_version>`. Previously, the agent could
  start on such kernels but failed to load some BPF programs. Ensure all nodes
  run a kernel with BTF before upgrading.
* ``CiliumPodIPPool`` objects that set ``spec.ipv4.pool`` or ``spec.ipv6.pool``
  must now have one ``pool`` entry for each CIDR in ``cidrs``. For example, if
  ``cidrs`` lists ``10.0.0.0/24`` and ``10.0.1.0/24``, ``pool`` must list both.
  Leave ``pool`` empty if you do not need per-CIDR settings. The API server also
  rejects CIDRs with host bits set, such as ``10.0.0.1/24`` (use
  ``10.0.0.0/24`` instead), duplicate ``cidrs`` entries, and IPv6 CIDRs with
  uppercase letters. Existing objects that break these rules are rejected the
  next time you edit them, so fix them before you change them.
* During Pod creation, CNI ADD now checks whether a requested HostPort is
  already in use by a host process or conflicts with the configured NodePort range
  and rejects the Pod if it is. If you intentionally use HostPort to redirect a port
  that is already used by a host process, set the Helm value
  ``cni.checkHostPortConflict=false``.
* Cilium now validates the encoding of TLS certificates and CA bundles used
  for policy and Envoy Secret Discovery Service (SDS), and checks that private
  keys match their certificates. If a policy Secret rotation contains invalid
  TLS material, the operator keeps the previous synced copy, logs an error, and
  emits a Warning Event on the source Secret. The agent emits a Warning Event on
  a Secret whose invalid TLS material it cannot publish to Envoy. Correct the
  source Secret to complete the rotation. See :ref:`tls_secret_rotation` for
  monitoring and verification steps.
* Cilium now requires Gateway API CRDs v1.7.0. In this version the
  ``sessionPersistence.sessionName`` and ``sessionPersistence.cookieConfig``
  fields of ``HTTPRoute`` and ``GRPCRoute`` are replaced by
  ``sessionPersistence.cookie.name`` and
  ``sessionPersistence.cookie.lifetimeType``. If you use named session
  persistence cookies, update your manifests to the new fields when you
  upgrade the CRDs. Otherwise the name is dropped, Cilium generates a cookie
  name instead, and existing sessions lose their persistence once.
* If you release unused IPs in AWS ENI or Alibaba Cloud IPAM mode with operator
  options, IPs are no longer released after the upgrade. Replace with the following
  options:

  * ``--aws-release-excess-ips`` or ``--alibaba-cloud-release-excess-ips`` on the operator:
    set helm value ``ipam.cloudRelease.enabled=true`` or agent option``--ipam-cloud-release``.
  * ``--excess-ip-release-delay``: set helm value ``ipam.cloudRelease.delay`` or agent option
    ``--ipam-cloud-release-delay``, for example ``30m`` for the previous default.
    The new default is ``3m``.

  Helm value ``eni.awsReleaseExcessIPs=true`` keeps working, but is considered deprecated
  and will be removed in a future release. See :ref:`ipam_eni` and :ref:`ipam_alibabacloud`.

Informational Notes
~~~~~~~~~~~~~~~~~~~

* Annotations in the ``cec.cilium.io/*`` namespace supplied through Gateway or
  GAMMA infrastructure metadata are no longer propagated to internally
  generated ``CiliumEnvoyConfig`` resources. They remain on generated Services,
  where they have no effect, to preserve Gateway API infrastructure metadata
  propagation. This prevents user-controlled infrastructure metadata from
  changing proxy and policy behavior.
* The ``cilium-dbg preflight migrate-identity`` utility is deprecated and scheduled
  for removal in a subsequent release. Refer to :ref:`kvstore_to_crd_migration` for
  information on how to leverage the "Double Write" identity allocation mode to
  migrate from KVStore to CRD identity allocation mode.

* Local EndpointSlices mirrored for MCS-API Services may be recreated during
  upgrade, briefly interrupting access to backends from this cluster. This only
  affects EndpointSlice names longer than 40 characters after removing the
  Service name prefix. EndpointSlices generated from Pods by the
  kube-controller-manager are unaffected.
* Setting ``operator.unmanagedPodWatcher.selector`` to ``""`` now restarts all
  unmanaged Pods. Previously this only restarted kube-dns Pods.
  ``operator.unmanagedPodWatcher.selector`` defaults to ``k8s-app=kube-dns``,
  so this remains the default behavior if you have not explicitly configured
  the option.
* Hubble now resolves interface names from the devices table instead of a
  link cache refreshed every 15 seconds. New interfaces get their name in
  flows right away. Once an interface is deleted, flows show its ifindex
  instead of its name right away, rather than up to 15 seconds later.
* Cluster Mesh services use a new data representation in v1.21, as described in
  `ClusterMesh Service v2
  <https://github.com/cilium/design-cfps/blob/main/cilium/CFP-41953-clustermesh-service-v2.md>`_.

  As part of the migration to this new representation, EndpointSlices
  synchronized from remote clusters through EndpointSliceSync (enabled with
  ``clustermesh.enableEndpointSliceSynchronization=true``) will be recreated.
  This affects global Services annotated with
  ``service.cilium.io/global-sync-endpoint-slices: "true"``, headless global
  Services, and headless Services exported through MCS-API. Consumers of
  these EndpointSlices, such as DNS and third-party controllers, may briefly
  lose remote endpoints. Cilium's load balancing (including through Cilium
  Gateway API) does not read EndpointSlices synchronized by EndpointSliceSync
  and is therefore not affected by this recreation.
* The ``spec.ipam.max-above-watermark`` field of the ``CiliumNode`` CRD is
  deprecated, no longer has any effect, and will be removed in v1.22. The
  operator no longer allocates additional IPs beyond ``spec.ipam.pre-allocate``
  and ``spec.ipam.min-allocate``. On nodes where this field was set and excess
  IP release is enabled, IPs previously kept because of this field are
  released after the upgrade. Use ``spec.ipam.pre-allocate`` instead to keep a
  larger buffer of free IPs.
* The Azure and Alibaba Cloud IPAM modes now use the multi-pool allocator in
  the agent, as the ENI IPAM mode has since v1.20. Agents report their address
  demand in ``spec.ipam.pools.requested`` and the prefixes they retain in
  ``spec.ipam.pools.allocated`` of their ``CiliumNode``, instead of reading
  ``spec.ipam.pool`` and reporting per-IP usage in ``status.ipam.used``. To
  support rolling upgrades and rollbacks, the operator detects which protocol
  each agent uses and keeps publishing ``spec.ipam.pool`` and processing
  ``status.ipam.used`` for nodes that still run a v1.20 agent. If you inspect
  these fields to troubleshoot IP allocation, check ``spec.ipam.pools`` on
  upgraded nodes and ``spec.ipam.pool`` and ``status.ipam.used`` on nodes that
  have not been upgraded yet. Support for agents using ``status.ipam.used`` in
  these modes will be removed in v1.22.
* In the AWS ENI, Azure and Alibaba Cloud IPAM modes, the agent now decides
  which unused IPv4 addresses are released, and the operator releases them.
  During the upgrade, nodes that still run a v1.20 agent do not release
  addresses in AWS ENI mode.

Changes to Features
~~~~~~~~~~~~~~~~~~~

New Options
###########

The following options have been introduced in this version of Cilium:

* Packet monitoring, including monitor aggregation, can now be configured with
  the following Helm values: ``monitor.sidecar``, ``monitor.aggregation``,
  ``monitor.aggregationInterval``, ``monitor.aggregationFlags``, and
  ``monitor.traceIPOption``.
* The Prometheus container port names can now be configured via the Helm values
  ``prometheus.portName``, ``operator.prometheus.portName``,
  ``envoy.prometheus.portName``, ``hubble.metrics.portName``,
  ``hubble.relay.prometheus.portName``,
  ``clustermesh.apiserver.metrics.portName``,
  ``clustermesh.apiserver.metrics.kvstoremesh.portName``, and
  ``clustermesh.apiserver.metrics.etcd.portName``. These default to their existing
  names and support custom scrape configurations that require specific named
  ports.
* ``CiliumPodIPPool`` gained the ``spec.ipv4.pool`` and ``spec.ipv6.pool``
  fields, which carry per-CIDR configuration. Each entry references a CIDR from
  ``cidrs`` and may set ``reservedRanges`` to exclude IP ranges from allocation.
  These fields are only available in ``cilium.io/v2``. See
  :ref:`update_existing_ciliumpodippools_with_reservedranges`.
* The agent option ``--ipam-cloud-release`` (Helm value
  ``ipam.cloudRelease.enabled``) enables releasing unused IPv4 addresses in the
  AWS ENI, Azure and Alibaba Cloud IPAM modes. ``--ipam-cloud-release-delay``
  (Helm value ``ipam.cloudRelease.delay``) sets how long an address has to stay
  unused before it is released. Releasing addresses is now also supported in
  Azure mode.
* The ``ipam.defaultIPPool`` Helm value (``--ipam-default-ip-pool`` option of
  the agent and the operator) sets the name of the default IP pool in
  Multi-Pool IPAM mode. It defaults to ``default``.
* The ``ipam.onlyMasqueradeDefaultPool`` Helm value (agent flag
  ``--only-masquerade-default-pool``) skips masquerading for the pods of all IP
  pools except the default pool in Multi-Pool IPAM mode. It is disabled by
  default.
* The ``--trace-netdev`` flag (Helm value ``monitor.netdevTracing``) enables packet
  traces from native devices. Cilium disables packet tracing on native devices
  by default.
* The ``k8sClusterNetworkPolicy.installCRDs`` Helm value (operator flag
  ``--k8s-cluster-network-policy-install-crds``) controls whether the Cilium
  Operator installs and manages the Kubernetes ``ClusterNetworkPolicy`` CRD. It
  defaults to ``true``. Set it to ``false`` if you prefer to manage the CRD by
  other means.
* The ``--enable-qos`` option (Helm value ``qos.enabled``) installs and watches
  the new ``CiliumQoSMechanism``, ``CiliumQoSClass`` and ``CiliumQoSPolicy``
  CRDs in ``cilium.io/v2alpha1``. It is disabled by default. These resources do
  not affect traffic yet.
* The ``cni.checkHostPortConflict`` Helm value (``--cni-check-host-port-conflict`` agent flag)
  controls whether Cilium checks whether a Pod HostPort conflicts with an existing
  listener in the host network namespace. Defaults to ``true``.
* The ``securityContext.extraCapabilities.ciliumAgent`` Helm value allows appending
  additional capabilities to the agent container without overriding the default set.
* The ``--enable-shared-policy`` agent flag (Helm value ``bpf.sharedPolicy``)
  enables the alpha node-scoped shared policy map instead of per-endpoint
  policy maps. It is disabled by default. ``--bpf-policy-shared-map-max`` sets
  the maximum total entries in the shared policy map (default ``2097152``), and
  ``--bpf-policy-shared-map-endpoint-max`` caps the entries a single endpoint
  may use (default ``16384``, ``0`` for no limit). See :ref:`shared-policy-map`.

Changed Options
###############

The following options have been modified in this version of Cilium to behave
differently than in prior releases:

* ``enable-remote-node-masquerade`` is now enabled by default with BPF
  masquerading.
* ``enable-remote-node-masquerade`` will now only masquerade traffic to
  ExternalIP node addresses. Traffic to InternalIP node addresses will not be
  masqueraded anymore.
* ``bpf.hostLegacyRouting`` now defaults to true on new Cilium deployments.
* ``bpf.masquerade`` is enabled by default on new Cilium deployments.
* The SPIRE Helm values have moved from ``authentication.mutual.spire.*`` to
  ``encryption.ztunnel.spire.*`` because mutual authentication has been removed
  and SPIRE is now only used by ztunnel. The previous
  ``authentication.mutual.spire.enabled`` switch has been removed. To use SPIRE
  as the ztunnel CA backend, set ``encryption.enabled=true``,
  ``encryption.type=ztunnel``, and ``encryption.ztunnel.ca.type=spire``. To use
  an external SPIRE deployment instead of the chart-managed SPIRE resources, set
  ``encryption.ztunnel.spire.install.enabled=false``. When reusing saved Helm
  values, clear the old value with ``--set authentication.mutual.spire=null``
  even if SPIRE was disabled, as the CLI may have saved affinity settings there.
* ``operator.unmanagedPodWatcher.selector`` now defaults to
  ``k8s-app=kube-dns`` in the Helm chart instead of ``null``, which already
  resolved to the same selector.
* The ``k8sClusterNetworkPolicy.enabled`` Helm value (agent flag
  ``--enable-k8s-cluster-network-policy``) now defaults to ``true``. The
  Kubernetes ``ClusterNetworkPolicy`` CRD, which previously had to be installed
  manually, is now installed by the Cilium Operator. See
  :ref:`ClusterNetworkPolicy` for details.

Deprecated Options
##################

The following options have been deprecated in this version of Cilium. A future
version of Cilium will remove these options, so if you use these options then
you may need to take action to migrate to an alternative.

* Node encryption, enabled with ``encryption.nodeEncryption`` and only
  compatible with WireGuard, is deprecated and will be removed in v1.22. Please
  reach out if you are interested to maintain this feature.

* The ``cilium.io/v2alpha1`` API version of ``CiliumPodIPPool`` is deprecated
  and will be removed in a future release. ``cilium.io/v2`` is now the storage
  version. Update existing manifests or tooling that references
  ``cilium.io/v2alpha1`` to use ``cilium.io/v2`` instead.

* The agent option ``--fixed-identity-mapping`` is deprecated and will be removed
  in a future release.

* The agent option ``--enable-xdp-prefilter`` is deprecated and will be removed
  in a future release.

* The operator options ``--aws-release-excess-ips`` and
  ``--excess-ip-release-delay`` are deprecated, no longer have any effect, and
  will be removed in v1.22. Use the agent options ``--ipam-cloud-release`` and
  ``--ipam-cloud-release-delay`` (Helm values ``ipam.cloudRelease.enabled``
  and ``ipam.cloudRelease.delay``) instead.

* The operator option ``--alibaba-cloud-release-excess-ips`` is deprecated and
  will be removed in v1.22. It only applies to nodes that run a v1.20 agent.
  Use ``--ipam-cloud-release`` (Helm value ``ipam.cloudRelease.enabled``)
  instead.

* The Helm value ``eni.awsReleaseExcessIPs`` is deprecated in favor of
  ``ipam.cloudRelease.enabled`` and will be removed in v1.22. It is only used
  when ``ipam.cloudRelease.enabled`` is not set.

* The ``monitor.enabled`` Helm value is deprecated in favor of
  ``monitor.sidecar``.

* The ``bpf.monitorAggregation`` Helm value is deprecated in favor of
  ``monitor.aggregation``.

* The ``bpf.monitorInterval`` Helm value is deprecated in favor of
  ``monitor.aggregationInterval``.

* The ``bpf.monitorFlags`` Helm value is deprecated in favor of
  ``monitor.aggregationFlags``.

* The ``bpf.monitorTraceIPOption`` Helm value is deprecated in favor of
  ``monitor.traceIPOption``.

Removed Options
###############

The following options were previously deprecated, and they are now removed
from Cilium.

* The ``--aws-use-primary-address`` operator flag has been removed. Whether an
  ENI's primary IP is available for pod allocation is now determined per node by
  the ``spec.eni.use-primary-address`` field of the ``CiliumNode`` resource,
  which is populated from the ``--eni-use-primary-address`` agent flag (Helm
  value ``eni.nodeSpec.usePrimaryAddress``). This makes the CiliumNode spec the
  single source of truth and removes the possibility of the operator-wide flag
  disagreeing with the per-node value. Deployments configured through the Helm
  chart are unaffected, as the chart only ever wired the agent-side value. If
  you passed ``--aws-use-primary-address`` directly on the operator, set
  ``eni.nodeSpec.usePrimaryAddress=true`` (equivalently, the
  ``--eni-use-primary-address`` agent flag) instead to retain the same behavior.
* The previously deprecated ``clustermesh.apiserver.kvstoremesh.enabled`` helm
  value has been removed, and KVStoreMesh is now unconditionally enabled when the
  clustermesh-apiserver is enabled.
* The ``--tofqdns-pre-cache`` agent flag and the corresponding Helm value
  ``dnsProxy.preCache`` have been removed. The pre-cache file was only ever
  needed to carry DNS mappings across the v1.3 to v1.4 upgrade. Agents restore
  their DNS cache from the persisted per-endpoint DNS history on restart, so no
  replacement is required.
* The hidden ``--bypass-ip-availability-upon-restore`` agent flag has been
  removed. It was a temporary workaround for an ENI IPAM upgrade issue
  introduced in v1.10, and has had no effect in ENI mode since the agent moved
  to the multi-pool allocator in v1.20, nor in Azure mode with this release.
* The deprecated ``cilium.io/v2alpha1`` API version of the BGP CRDs has been
  removed. Use ``cilium.io/v2`` instead, which has been available since Cilium 1.18.

Changes to Metrics
~~~~~~~~~~~~~~~~~~

Added Metrics
#############

* ``cilium_operator_ces_events_skipped_total`` has been added. It counts the
  ``CiliumEndpointSlice`` watch events that did not trigger a reconciliation
  because the CES already matched its desired state, for example when the
  informer echoes the operator's own writes. The ``reason`` label is either
  ``unchanged`` (an upsert event for a CES that already matches its desired
  state) or ``unmapped`` (a delete event for a CES with no mapped
  ``CiliumEndpoint``).
* ``cilium_operator_ipam_requested_ips`` has been added. It reports the number
  of IPs requested by each node, including the ``spec.ipam.pre-allocate``
  buffer and the ``spec.ipam.min-allocate`` floor.

Changed Metrics
###############

* The ``cilium_endpoint_regeneration_time_stats_seconds`` metric no longer
  emits the ``bpfCompilation`` and ``bpfWaitForELF`` values of the ``scope``
  label. Datapath programs are now loaded from embedded objects rather than
  compiled at runtime. These label values were already absent when their
  recorded duration was zero. Update any dashboards or queries that rely on
  them.

Deprecated Metrics
##################

* TODO

Removed Metrics
###############

* ``cilium_operator_ipam_used_ips`` has been removed. To track the number of
  IPs in use on a node, use the agent metric ``cilium_ip_addresses`` instead.

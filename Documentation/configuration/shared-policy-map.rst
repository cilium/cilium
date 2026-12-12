.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _shared-policy-map:

Shared Policy Map
=================

.. include:: ../alpha.rst

By default, Cilium maintains a separate eBPF policy map for each local
endpoint. On nodes running many pods with identical network policies, the same
policy entries are duplicated across every endpoint's map, increasing memory
usage and policy update work.

With the shared policy map enabled, Cilium aggregates network policy rules in a
node-scoped eBPF policy map shared by endpoints with identical policies.
Sharing entries reduces eBPF map memory usage and allows incremental policy
updates to be applied once for all endpoints sharing that policy instead of
once per endpoint.

Configuration
-------------

Enable the shared policy map via Helm:

.. code-block:: shell-session

   helm upgrade cilium cilium/cilium --namespace kube-system \
     --reuse-values \
     --set bpf.sharedPolicy=true

Additional ``cilium-agent`` flags control capacity and overflow behavior (see
:doc:`../cmdref/cilium-agent` for defaults and full flag descriptions):

- ``--enable-shared-policy``: Use a node-scoped shared policy map instead of
  per-endpoint policy maps.
- ``--bpf-policy-shared-map-max``: Maximum number of entries in the shared
  policy map on a node. Changing this value requires an agent restart.
- ``--bpf-policy-shared-map-endpoint-max``: Maximum number of entries a single
  endpoint's policy may use in the shared policy map (``0`` disables the cap;
  must be non-negative and no greater than ``--bpf-policy-shared-map-max``).
  Applies only when ``--enable-shared-policy`` is enabled.
- ``--enable-endpoint-lockdown-on-policy-overflow``: Deny all ingress and
  egress traffic for an endpoint when its policy does not fit in the shared
  policy map or exceeds ``--bpf-policy-shared-map-endpoint-max``, until its
  policy fits again (see :ref:`lockdown_mode`).

Monitoring and alerts
---------------------

When ``--enable-shared-policy`` is enabled, endpoints do not have per-endpoint
policy maps, so ``cilium_bpf_map_pressure{map_name="cilium_policy_v3_*"}`` is
not emitted. Instead, the agent reports shared map utilization every 10 seconds
via:

.. code-block:: text

   cilium_bpf_map_pressure{map_name="cilium_policy_shared"}

This gauge reports ``entries / max_entries`` across the shared policy map
(including stale entries pending cleanup and desired entries for policy updates
that failed because the map was full, so values above ``1.0`` indicate
overflow) and is emitted when utilization exceeds
``--bpf-policy-map-pressure-metrics-threshold`` (configured via
``bpf.policyMapPressureMetricsThreshold``). See :ref:`metrics` for details on
``bpf_map_pressure``.

In addition to the metric, the agent logs warnings on threshold crossings:

- At 90% utilization (``>= 0.9``): ``Shared policy map nearing capacity``
- At 100% utilization (``>= 1.0``): ``Shared policy map is full``

Each warning logs once per crossing and re-arms once utilization drops back
below the threshold.

Operational considerations and caveats
--------------------------------------

Shared capacity and cross-namespace impact
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Because the shared policy map is shared across all endpoints on a node, a
workload with a large policy (for example, matching many CIDR or FQDN
identities) can fill the map and cause subsequent policy updates for other
endpoints on the same node, including endpoints in other namespaces, to fail
with ``ENOSPC``. Behavior on overflow depends on whether :ref:`lockdown_mode`
is enabled:

- **With lockdown disabled:** Endpoints whose updates fail keep their
  existing policy in the datapath while regeneration retries with backoff
  until space becomes available.
- **With** ``--enable-endpoint-lockdown-on-policy-overflow=true`` **:** Only the
  endpoints whose policy update fails to fit (or exceeds
  ``--bpf-policy-shared-map-endpoint-max``) are locked down; endpoints whose
  policies are not updated keep working. When the policy fits again, lockdown
  ends automatically.

In multi-tenant clusters, alert on
``cilium_bpf_map_pressure{map_name="cilium_policy_shared"}`` and tune
``--bpf-policy-shared-map-endpoint-max`` to bound how many entries any single
endpoint can consume.

Recovery
~~~~~~~~

If the shared policy map fills up on a node, you can recover by:

#. Inspecting high-cardinality selectors with ``cilium-dbg policy selectors``
   (see :ref:`policymap_pressure_and_overflow`) and tightening or removing the
   offending policy or workload so map space is freed.
#. Increasing ``--bpf-policy-shared-map-max`` and restarting the Cilium agent.

Limitations
~~~~~~~~~~~

- ``cilium-dbg bpf policy add`` and ``cilium-dbg bpf policy delete`` are not
  currently supported when the shared policy map is enabled.
- Per-entry packet and byte counters are not tracked in the shared policy map;
  ``cilium-dbg bpf policy get`` prints ``-`` for those columns.

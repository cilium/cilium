.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _shared-policy-map:

Shared Policy Map
=================

.. note::

   This is an alpha feature.

By default, Cilium creates a separate eBPF policy map
(``cilium_policy_v3_<endpoint-id>``) for each local endpoint. When many pods on
a node share identical policies, those entries are duplicated across every
per-endpoint map.

With the shared policy map enabled, endpoints share a single node-scoped
``BPF_MAP_TYPE_LPM_TRIE`` map (``cilium_policy_shared``) indexed by rule set
ID, paired with a per-endpoint overlay map (``cilium_policy_overlay``) that maps
each endpoint ID to its active rule set ID. Endpoints with identical policies
reference the same rule set, reducing eBPF map memory usage and allowing
incremental policy updates to shared rule sets to be batched in place.

Configuration
-------------

Enable the shared policy map via Helm:

.. code-block:: shell-session

   helm upgrade cilium cilium/cilium --namespace kube-system \
     --reuse-values \
     --set bpf.sharedPolicy=true

This sets the agent flag ``--enable-shared-policy=true`` (default ``false``).

Additional agent flags control capacity and isolation:

.. list-table::
   :widths: 35 15 50
   :header-rows: 1

   * - Flag
     - Default
     - Description
   * - ``--enable-shared-policy``
     - ``false``
     - Use the node-scoped ``cilium_policy_shared`` and
       ``cilium_policy_overlay`` maps instead of per-endpoint policy maps.
   * - ``--bpf-policy-shared-map-max``
     - ``2097152``
     - Maximum number of entries in ``cilium_policy_shared`` across all active
       rule sets on the node. Changing this value requires an agent restart,
       which recreates the pinned map.
   * - ``--bpf-policy-shared-map-endpoint-max``
     - ``16384``
     - Maximum number of entries a single endpoint's policy may use in
       ``cilium_policy_shared`` (defaults to the per-endpoint
       ``--bpf-policy-map-max`` default; ``0`` disables the per-endpoint cap).
       Applies only when ``--enable-shared-policy`` is enabled. Must be
       non-negative and no greater than ``--bpf-policy-shared-map-max``.
   * - ``--enable-endpoint-lockdown-on-policy-overflow``
     - ``false``
     - Deny all ingress and egress traffic for an endpoint when its policy does
       not fit in ``cilium_policy_shared`` or exceeds
       ``--bpf-policy-shared-map-endpoint-max``, until its policy fits again.

Monitoring and alerts
---------------------

When ``--enable-shared-policy`` is enabled, endpoints do not have per-endpoint
policy maps, so ``cilium_bpf_map_pressure{map_name="cilium_policy_v3_*"}`` is
not emitted. Instead, the agent reports shared map utilization every 10 seconds
via:

.. code-block:: text

   cilium_bpf_map_pressure{map_name="cilium_policy_shared"}

This gauge reports ``entries / max_entries`` across all active rule sets
(including unused rule sets pending deletion) and is emitted whenever the shared
map is non-empty. See :ref:`metrics` for details on ``bpf_map_pressure``.

In addition to the metric, the agent logs warnings on threshold crossings:

- At 90% utilization (``>= 0.9``): ``Shared policy map nearing capacity``
- At 100% utilization (``>= 1.0``): ``Shared policy map is full``

Each warning logs once per crossing and re-arms once utilization drops back
below the threshold.

Operational considerations and caveats
--------------------------------------

Shared capacity and cross-namespace impact
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Because ``cilium_policy_shared`` is shared across all endpoints on a node, a
workload with a large policy (for example, matching many CIDR or FQDN
identities) can fill the map and cause subsequent policy updates for other
endpoints on the same node, including endpoints in other namespaces, to fail
with ``ENOSPC``.

- **With lockdown disabled (default):** Endpoints whose updates fail keep their
  existing rule set in the datapath while regeneration retries with backoff
  until space becomes available.
- **With** ``--enable-endpoint-lockdown-on-policy-overflow=true`` **:** Only the
  endpoints whose policy update fails to fit (or exceeds
  ``--bpf-policy-shared-map-endpoint-max``) are locked down; endpoints whose
  policies are not updated keep working. When the policy fits again, lockdown
  ends automatically. See :ref:`lockdown_mode`.

In multi-tenant clusters, alert on
``cilium_bpf_map_pressure{map_name="cilium_policy_shared"}`` and tune
``--bpf-policy-shared-map-endpoint-max`` (default ``16384``) to bound how many
entries any single endpoint can consume.

Recovery
~~~~~~~~

If ``cilium_policy_shared`` fills up on a node, operators can recover by:

#. Inspecting high-cardinality selectors with ``cilium-dbg policy selectors``
   (see :ref:`policymap_pressure_and_overflow`) and tightening or removing the
   offending policy or workload so rule set space is freed.
#. Increasing ``--bpf-policy-shared-map-max`` and restarting the Cilium agent
   (note that resizing recreates the pinned map).
#. Disabling ``bpf.sharedPolicy`` and restarting the Cilium agent to fall back
   to per-endpoint policy maps.

CLI and per-entry statistics
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

- ``cilium-dbg bpf policy get`` reads the endpoint's active rule set from
  ``cilium_policy_shared`` and reports its ``RuleSetID``.
- ``cilium-dbg bpf policy add`` and ``cilium-dbg bpf policy delete`` are
  rejected when the shared policy map is enabled, because other endpoints may
  share the same rule set.
- Per-entry packet and byte counters are not tracked in
  ``cilium_policy_shared``; ``cilium-dbg bpf policy get`` prints ``-`` for
  those columns.

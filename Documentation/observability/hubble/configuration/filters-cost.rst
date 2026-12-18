.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _hubble_filters_cost_limits:

******************************
Hubble flow filter cost limits
******************************

Hubble evaluates flow filters against every flow it observes, so filters that
are expensive to evaluate slow down the processing of all flows. To bound this
cost, Hubble computes the cost of a set of flow filters when it builds them,
and rejects the filters if their cost exceeds the limit of their use. The cost
is about what it takes to evaluate the filters against one flow, in units of a
filter matching a single verdict.

Uses of flow filters
====================

Each use of flow filters has its own limit:

.. list-table::
   :header-rows: 1

   * - Use
     - Flow filters
     - Default limit
   * - ``grpc``
     - The requests to Hubble's gRPC API, such as ``hubble observe``. This
       includes requests through Hubble Relay and requests from the Hubble CLI
       within the Cilium agent pod, through the local Unix domain socket.
     - ``25000``
   * - ``export``
     - The flow exporters, see :doc:`export`.
     - No limit
   * - ``metrics``
     - The flow metrics, see :ref:`hubble_exported_metrics`.
     - No limit

Only ``grpc`` has a limit by default, as any client of Hubble's API sends its
own flow filters. The operator defines the flow filters of ``export`` and
``metrics`` in the configuration of the agent.

The default limit of ``grpc`` fits, for example, about 250 endpoint label
selectors or wildcard FQDN patterns, 140 node label selectors, eight to ten HTTP
path or DNS query regular expressions, three HTTP URL ones, or eight CEL
expressions with a comprehension, four if they match on both endpoints. It
rejects CEL expressions with nested comprehensions.

Rejected flow filters
=====================

A request whose flow filters exceed the limit fails with the gRPC code
``InvalidArgument`` and the message ``flow filters exceed the cost budget``,
followed by the limit. Through Hubble Relay, each node reports this error
instead, and ``hubble observe`` prints it on its error output.

The flow filters of an exporter or a metric that exceed the limit are rejected
in the same way as invalid flow filters.

Configure the limits
====================

Set the limit of each use with the ``hubble.filtersCostLimits`` Helm value,
``0`` for no limit. A use that the value does not set keeps its default limit.
For example, to raise the limit of ``grpc`` and limit the flow exporters:

.. parsed-literal::

   helm upgrade cilium |CHART_RELEASE| \\
      --namespace kube-system \\
      --reuse-values \\
      --set hubble.filtersCostLimits.grpc=50000 \\
      --set hubble.filtersCostLimits.export=50000

Without Helm, set the ``--hubble-filters-cost-limits`` flag of the agent, for
example ``--hubble-filters-cost-limits=grpc=50000,export=50000``.

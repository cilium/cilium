.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _gs_gateway_ext_proc:

********************************
External Processing (ext_proc)
********************************

Use a ``CiliumEnvoyExtProcFilter`` to send HTTP request and response data to a
trusted gRPC processor for inspection or modification. A Gateway API
``HTTPRoute`` or ``GRPCRoute`` can reference the filter through ``ExtensionRef``
when attached to a ``Gateway`` or ``ListenerSet``. GAMMA ``Service`` parents
are not supported.

Enable external processing
==========================

Follow the :ref:`Gateway API installation instructions <gs_gateway_api_prerequisites>`
and set ``gatewayAPI.enableExtensionRefFilters=true`` when installing or
upgrading Cilium. Enabling Gateway API installs the filter CRD, but routes
cannot use it until you opt in.

If you manage the operator without Helm, set
``--enable-gateway-api-extension-ref-filters`` and grant the operator service
account ``get``, ``list``, and ``watch`` on ``ciliumenvoyextprocfilters`` in the
``cilium.io`` API group across namespaces.

.. include:: ../echo-app.rst

Attach a processor to a rule
============================

Download :download:`ext-proc.yaml <../../../../examples/kubernetes/gateway/ext-proc.yaml>`.
Replace the placeholder image with a server that implements the
`Envoy External Processing API <https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/ext_proc/v3/external_processor.proto>`__
over HTTP/2 without TLS on port 4317. Configure it to add the response header
``x-ext-proc: processed``. By default, Envoy sends request and response headers,
including any credentials and cookies, but not bodies or trailers.

.. literalinclude:: ../../../../examples/kubernetes/gateway/ext-proc.yaml
   :language: yaml

Apply the edited manifest in the same namespace as the echo app. Wait for the
processor Deployment and the Gateway to become ready:

.. code-block:: shell-session

    $ kubectl apply -f ext-proc.yaml
    $ kubectl rollout status deployment/ext-proc-service --timeout=2m
    $ kubectl wait --for=condition=Programmed gateway/ext-proc-gateway --timeout=2m

Both paths reach the same echo backend. Only ``/api`` should include the
``x-ext-proc: processed`` response header.

.. code-block:: shell-session

    $ GATEWAY=$(kubectl get gateway ext-proc-gateway -o jsonpath='{.status.addresses[0].value}')
    $ curl --fail --silent --show-error --dump-header - --output /dev/null "http://$GATEWAY/api"
    $ curl --fail --silent --show-error --dump-header - --output /dev/null "http://$GATEWAY/"

Filter and Service references
=============================

Place at most one ext_proc ``ExtensionRef`` in each rule's ``filters`` list.
Different rules can reuse the same filter or use different filters. A route can
reference only filters in its own namespace. On an ``HTTPRoute``, put ext_proc
before ``ExternalAuth``. Authorization sees the request headers after processing.

The filter's ``spec.backendRef`` selects a Service by name and numeric TCP
Service port. ``ExternalName`` Services are not supported. The namespace defaults
to the filter's namespace. To use a Service in another namespace, create a
``ReferenceGrant`` in the Service's namespace that allows a
``cilium.io/CiliumEnvoyExtProcFilter`` from the filter's namespace to reference
the core ``Service``.

Use ``spec.processingMode`` to choose which headers, bodies, and trailers Envoy
sends. ``spec.messageTimeout`` sets the deadline for each message exchange; it
defaults to ``200ms`` and cannot exceed ``1h``. Processor failures fail closed.
The processor cannot override the configured mode or force Envoy to select a
different route by clearing its route cache.

Troubleshoot route status
=========================

Check the route status for the affected ``Gateway`` or ``ListenerSet`` parent:

* **Invalid filter declaration:** More than one ext_proc reference, ext_proc
  after ``ExternalAuth``, or ext_proc in ``backendRefs[].filters`` makes a rule
  invalid. If that rule wins normal route selection, Cilium returns a direct
  HTTP 500 without calling a processor or backend. The request does not fall
  through, and other rules still serve requests they win. For an otherwise
  eligible parent, the ``Accepted`` message identifies the affected rules.
  If only some rules have invalid declarations, the parent stays
  ``Accepted=True`` and reports ``PartiallyInvalid=True`` with reason
  ``IncompatibleFilters`` unless another feature already set that condition.
  If all rules have invalid declarations, the parent reports ``Accepted=False``
  with reason ``IncompatibleFilters`` and no ext_proc ``PartiallyInvalid``
  condition. The 500 matches still apply on otherwise eligible listeners.
  Cilium neither drops the invalid matches nor falls back to the last valid
  route configuration.
* **Unresolved reference:** The parent reports ``ResolvedRefs=False`` and the
  affected rule returns a direct HTTP 500 when it wins. For example, a missing
  filter, processor Service, or TCP port yields ``BackendNotFound``. A missing
  grant for a cross-namespace Service yields ``RefNotPermitted``. With the
  feature disabled, a filter reference yields ``InvalidKind``. A valid reference
  does not guarantee that the processor has ready endpoints.

If references resolve but processing fails, check the processor's health and
Envoy's ext_proc counters, such as ``streams_failed`` and ``message_timeouts``.
The per-filter stats prefix takes the form ``ceepf.<namespace>.<name>.``, with
``-`` and ``.`` within those names escaped as ``_2d`` and ``_2e`` respectively.
See :ref:`metrics` for Envoy metrics setup.

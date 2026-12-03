.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _gs_gateway_ext_proc:

***********************************************
External Processing (ext_proc) Filter Example
***********************************************

Cilium supports attaching an Envoy
`External Processing <https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter>`__
(ext_proc) filter to individual ``HTTPRoute`` or ``GRPCRoute`` rules using the
Gateway API ``ExtensionRef`` filter type, only for ``Gateway`` or ``ListenerSet``
parents. The ext_proc filter sends HTTP request and response data to an external
gRPC service for inspection or mutation before forwarding to the backend.

GAMMA ``Service`` parents do not support ext_proc.

This feature uses the ``CiliumEnvoyExtProcFilter`` CRD to define the ext_proc
filter configuration. A Route can only reference a filter in its own namespace.
Installing Cilium with Gateway API support creates the CRD but does not enable
Route references.

Enable the Feature
==================

Follow the :ref:`Gateway API installation instructions <gs_gateway_api_prerequisites>`.
In addition to the Gateway API settings, set ``gatewayAPI.enableExtensionRefFilters=true``
when installing or upgrading Cilium. If you manage the operator without Helm,
set ``--enable-gateway-api-extension-ref-filters`` and grant its service account
``get``, ``list``, and ``watch`` on ``ciliumenvoyextprocfilters`` in the
``cilium.io`` API group across namespaces.

.. include:: ../echo-app.rst

Deploy the ext_proc Filter
==========================

The example below deploys a Gateway, an HTTPRoute with two rules, a
``CiliumEnvoyExtProcFilter``, and a minimal ext_proc gRPC service. Only
the ``/api`` rule references the ext_proc filter; requests to ``/``
are forwarded without external processing.

.. Note::

    Download :download:`ext-proc.yaml <../../../../examples/kubernetes/gateway/ext-proc.yaml>`.
    In your local copy, replace the placeholder image in the ``ext-proc-service``
    Deployment with a server that implements the
    `Envoy External Processing API <https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/ext_proc/v3/external_processor.proto>`__
    over HTTP/2 without TLS on port 4317. Configure it to add the response header
    ``x-ext-proc: processed``. By default, Envoy sends request and response
    headers, but not bodies or trailers. Use a processor you trust with those
    headers, including credentials and cookies.

.. literalinclude:: ../../../../examples/kubernetes/gateway/ext-proc.yaml
     :language: yaml

Apply the edited manifest in the same namespace as the echo application:

.. code-block:: shell-session

    $ kubectl apply -f ext-proc.yaml
    $ kubectl rollout status deployment/ext-proc-service --timeout=2m

Verify the Gateway is ready:

.. code-block:: shell-session

    $ kubectl get gateway ext-proc-gateway
    NAME                CLASS    ADDRESS          PROGRAMMED   AGE
    ext-proc-gateway    cilium   172.18.255.200   True         30s

.. Note::

    Some providers like EKS use a fully-qualified domain name rather than an IP address.

Make HTTP Requests
==================

Both paths reach the same echo backend. Compare their response headers: only
``/api`` should include ``x-ext-proc: processed``.

.. code-block:: shell-session

    $ GATEWAY=$(kubectl get gateway ext-proc-gateway -o jsonpath='{.status.addresses[0].value}')
    $ curl --fail --silent --show-error --dump-header - --output /dev/null "http://$GATEWAY/api"
    $ curl --fail --silent --show-error --dump-header - --output /dev/null "http://$GATEWAY/"

Operational Responsibility
==========================

``CiliumEnvoyExtProcFilter`` is an advanced integration point. Cilium is
responsible for resolving the Gateway API ``ExtensionRef``, enforcing
``ReferenceGrant`` for cross-namespace backend references, and generating the
Envoy configuration that connects Gateway traffic to the external processor.

.. Note::

    When both filters apply to an HTTPRoute rule, ``ext_proc`` runs **before**
    ExternalAuth (``ext_authz``) on requests. The authorization filter therefore
    sees request headers as modified by the processor. Cilium sets ``route_cache_action`` to
    ``RETAIN`` so that processor requests to clear the route cache do not change
    the matched route. It also sets ``failure_mode_allow`` and
    ``allow_mode_override`` to ``false``: processing errors fail closed, and the
    processor cannot override the configured processing mode.

ExtensionRef ordering and validity
==================================

Cilium preserves the declaration order of ext_proc ``ExtensionRef`` filters
within a rule. On an HTTPRoute, every ext_proc reference must appear before
``ExternalAuth``. A rule can use several different ext_proc filters, but it
cannot reference the same filter twice. Different rules can reuse a filter.

Check the Route conditions for the affected Gateway or ListenerSet parent:

* **Conflicting filter orders across rules:** If all references resolve but a
  rule's filter order conflicts with a higher-precedence rule, Cilium drops
  its matches only when the Route has a valid sibling rule on that listener.
  The Route remains ``Accepted=True`` and reports ``PartiallyInvalid=True``
  with a ``Dropped Rule`` message. A lower-precedence match can then serve the
  request. Without a valid sibling, Cilium retains the matches as HTTP 500 and
  reports ``Accepted=False`` with reason ``OrderingConflict``.
* **Invalid filter declaration:** Placing ext_proc after ``ExternalAuth``,
  repeating the same reference, or placing it in ``backendRefs[].filters``
  retains the affected rule's matches as HTTP 500. There is no fallback. With
  a valid sibling, the Route remains ``Accepted=True``; this error alone does
  not set ``PartiallyInvalid``. Without a valid sibling, the parent reports
  ``Accepted=False`` with reason ``IncompatibleFilters``.
* **Unresolved reference:** The parent reports ``ResolvedRefs=False`` and the
  affected rule's matches return HTTP 500. For example, a missing processor
  Service or TCP port yields ``BackendNotFound``. Endpoint readiness does not
  affect reference resolution.

Even when references resolve, a request fails if Envoy cannot reach the
processor. Cilium does not expose Envoy's fail-open option.

The external processor implementation is owned by the operator. This includes
security policy behavior, WAF rules, processor availability, processor latency,
scaling, and any domain-specific allow/block decision metrics. Cilium exposes
Envoy-side health signals for the ext_proc hop, but it does not validate or
support arbitrary processor or WAF policy semantics.

Observability and Metrics
=========================

With the standalone Envoy DaemonSet, enable ``envoy.prometheus.enabled=true``.
If you use Prometheus Operator, also set ``envoy.prometheus.serviceMonitor.enabled=true``.
To inspect the endpoint on its default port, run the following commands in
separate terminals:

.. code-block:: shell-session

    $ kubectl -n kube-system port-forward svc/cilium-envoy 9964:9964
    $ curl -s localhost:9964/metrics | grep ext_proc

When Envoy runs inside the Cilium agent instead of the standalone Envoy
DaemonSet, scrape or port-forward the agent's Envoy metrics endpoint instead.
See :ref:`metrics` for the general Cilium and Envoy metrics configuration.

Envoy emits ext_proc counters in the HTTP connection manager stats scope. Cilium
sets an Envoy ``stat_prefix`` derived from the ``CiliumEnvoyExtProcFilter``
resource identity using the format ``ceepf.<namespace>.<name>.``. Within the
namespace and name components, ``-`` is encoded as ``_2d`` and ``.`` as
``_2e``. For a filter named ``my-ext-proc`` in namespace ``default``, the
prefix is ``ceepf.default.my_2dext_2dproc.``. This keeps names such as
``foo-bar`` and ``foo.bar`` distinct in Envoy metrics.

The most useful Envoy ext_proc counters are:

================================== ==============================================================
Counter                            Meaning
================================== ==============================================================
``streams_started``                gRPC streams opened to the external processor.
``stream_msgs_sent``               Processing messages sent to the external processor.
``stream_msgs_received``           Processing messages received from the external processor.
``streams_failed``                 gRPC stream errors between Envoy and the external processor.
``message_timeouts``               Processor responses that exceeded ``messageTimeout``.
``spurious_msgs_received``         Protocol/order errors from the external processor.
``rejected_header_mutations``      Header mutations rejected by Envoy.
``immediate_responses_sent``       Responses generated directly by the external processor.
================================== ==============================================================

For security-sensitive use cases such as WAFs, alert on non-zero rates of
``message_timeouts``, ``streams_failed``, ``spurious_msgs_received``, and
``rejected_header_mutations``.

Envoy metric names are flattened and sanitized when exposed as Prometheus
metrics. Check the names on the running endpoint. For ``default/my-ext-proc``,
the timeout rate is:

.. code-block:: promql

    sum(rate(envoy_http_ext_proc_ceepf_default_my_2dext_2dproc_message_timeouts[5m]))

Hubble HTTP metrics remain useful for end-to-end Gateway request visibility, but
they do not isolate processor latency. To measure it, time each processing
message at the external processor, from receipt to response. The duration of
the entire gRPC stream can include time spent waiting for the application backend.

CiliumEnvoyExtProcFilter Reference
==================================

The ``CiliumEnvoyExtProcFilter`` CRD accepts the following fields. The
resource can also be referenced by its short name ``ceepf``, for example
``kubectl get ceepf``.

``backendRef`` (required)
    The processor Service's ``name`` and numeric TCP ``port``. Services of type
    ``ExternalName`` are not supported. The optional ``namespace`` defaults to
    the filter's namespace. For a cross-namespace reference, a ``ReferenceGrant``
    in the Service's namespace must allow ``cilium.io/CiliumEnvoyExtProcFilter``
    from the filter's namespace to reference the core ``Service``.

``processingMode`` (optional)
    Controls which parts of the HTTP request and response are sent to the
    ext_proc service. Sub-fields: ``requestHeaderMode``,
    ``responseHeaderMode``, ``requestBodyMode``, ``responseBodyMode``,
    ``requestTrailerMode``, ``responseTrailerMode``.

``messageTimeout`` (optional)
    Timeout for an individual message exchange with the ext_proc service. If
    omitted, Envoy uses its default of ``200ms``. The maximum Envoy accepts is
    ``1h``. Use GEP-2257 duration syntax: a bare ``0`` is invalid, and ``0s``
    triggers an immediate timeout rather than disabling it.

Example with processing mode and timeout:

.. code-block:: yaml

    apiVersion: cilium.io/v2alpha1
    kind: CiliumEnvoyExtProcFilter
    metadata:
      name: my-ext-proc
    spec:
      backendRef:
        name: ext-proc-service
        port: 4317
      messageTimeout: 500ms
      processingMode:
        requestHeaderMode: SEND
        responseHeaderMode: SKIP
        requestBodyMode: BUFFERED
        responseBodyMode: NONE

.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _gs_gateway_api:

*******************
Gateway API Support
*******************

What is Gateway API?
####################

Gateway API is a Kubernetes SIG-Network subproject to design a successor for
the Ingress object. It is a set of resources that model service networking in
Kubernetes, and is designed to be role-oriented, portable, expressive, and
extensible.

See the `Gateway API site <https://gateway-api.sigs.k8s.io/>`__ for more details.

Cilium Gateway API Support
##########################

Cilium supports Gateway API |GATEWAY_API_VERSION| for below resources, all the Core conformance
tests are passed.

- `GatewayClass <https://gateway-api.sigs.k8s.io/reference/api-types/gatewayclass/>`_
- `Gateway <https://gateway-api.sigs.k8s.io/reference/api-types/gateway/>`_
- `HTTPRoute <https://gateway-api.sigs.k8s.io/reference/api-types/httproute/>`_
- `GRPCRoute <https://gateway-api.sigs.k8s.io/reference/api-types/grpcroute/>`__
- `TLSRoute <https://gateway-api.sigs.k8s.io/reference/api-types/tlsroute/>`__
- `BackendTLSPolicy <https://gateway-api.sigs.k8s.io/reference/api-types/policy/backendtlspolicy/>`__
- `ReferenceGrant <https://gateway-api.sigs.k8s.io/reference/api-types/referencegrant/>`_
- `ListenerSet <https://gateway-api.sigs.k8s.io/reference/api-types/listenerset/>`__
- `TCPRoute <https://gateway-api.sigs.k8s.io/reference/api-types/tcproute/>`__
- `UDPRoute <https://gateway-api.sigs.k8s.io/reference/api-types/udproute/>`__

Additionally, Cilium provides ``CiliumGatewayClassConfig`` CRD, which can be referenced in
`GatewayClass.parametersRef <https://gateway-api.sigs.k8s.io/reference/api-types/gatewayclass/#gatewayclass-parameters>`_.

.. admonition:: Video
 :class: attention

  If you'd like more insights on Cilium's Gateway API support, check out `eCHO episode 58: Cilium Service Mesh and Ingress <https://www.youtube.com/watch?v=60epwCxO8G4&index=80&t=2024s>`__.

.. _gs_gateway_api_prerequisites:
.. include:: installation.rst

.. include:: ../ingress-reference.rst

.. _gs_gateway_host_network_mode:
.. include:: host-network-mode.rst

.. _gs_gateway_addresses:
.. include:: addresses.rst

.. _gs_tls_options:
.. include:: tls-options.rst

.. _gs_gateway_crd_management:
.. include:: crd-management.rst

Examples
########

Please refer to one of the below examples on how to use and leverage
Cilium's Gateway API features:

.. toctree::
   :maxdepth: 1
   :glob:

   http
   https
   grpc
   splitting
   session-persistence
   header
   parameterized-gatewayclass
   default-tls-certificate
   backendtlspolicy
   access-logs
   listenerset

More examples can be found in the :gateway-api-scm:`upstream repository <examples>`.

Troubleshooting
###############

.. include:: troubleshooting.rst

.. This file was not reviewed by a human before submission

.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _gs_gateway_https:

*************
HTTPS Example
*************

This example builds on the previous :ref:`gs_gateway_http` and add TLS
termination for two HTTP routes. For simplicity, the second route to ``productpage``
is omitted.

.. literalinclude:: ../../../../examples/kubernetes/gateway/basic-https.yaml
     :language: yaml

.. include:: ../tls-cert.rst

Deploy the Gateway and HTTPRoute
================================

The Gateway configuration for this demo provides the similar routing to the
``details`` and ``productpage`` services.


.. tabs::

    .. group-tab:: Self-signed Certificate

        .. parsed-literal::

            $ kubectl apply -f \ |SCM_WEB|\/examples/kubernetes/gateway/basic-https.yaml

    .. group-tab:: cert-manager

        .. parsed-literal::

            $ kubectl apply -f \ |SCM_WEB|\/examples/kubernetes/gateway/basic-https.yaml

        To tell cert-manager that this Ingress needs a certificate, annotate the
        Gateway with the name of the CA issuer we previously created:

        .. code-block:: shell-session

            $ kubectl annotate gateway tls-gateway cert-manager.io/issuer=ca-issuer

        This creates a Certificate object along with a Secret containing the TLS
        certificate.

        .. code-block:: shell-session

            $ kubectl get certificate,secret demo-cert
            NAME                                    READY   SECRET      AGE
            certificate.cert-manager.io/demo-cert   True    demo-cert   29s
            NAME               TYPE                DATA   AGE
            secret/demo-cert   kubernetes.io/tls   3      29s

External IP address will be shown up in Gateway. Also, the host names should be shown up in
related HTTPRoutes.

.. code-block:: shell-session

    $ kubectl get gateway tls-gateway
    NAME          CLASS    ADDRESS         PROGRAMMED   AGE
    tls-gateway   cilium   10.104.247.23   True         29s

    $ kubectl get httproutes https-app-route-1 https-app-route-2
    NAME                HOSTNAMES                      AGE
    https-app-route-1   ["bookinfo.cilium.rocks"]      29s
    https-app-route-2   ["hipstershop.cilium.rocks"]   29s

Update ``/etc/hosts`` with the host names and IP address of the Gateway:

.. code-block:: shell-session

    $ sudo perl -ni -e 'print if !/\.cilium\.rocks$/d' /etc/hosts; sudo tee -a /etc/hosts \
      <<<"$(kubectl get gateway tls-gateway -o jsonpath='{.status.addresses[0].value}') bookinfo.cilium.rocks hipstershop.cilium.rocks"

Make HTTPS Requests
===================

.. tabs::

    .. group-tab:: Self-signed Certificate

        By specifying the CA's certificate on a curl request, you can say that you trust certificates
        signed by that CA.

        .. code-block:: shell-session

            $ curl --cacert minica.pem -v https://bookinfo.cilium.rocks/details/1
            $ curl --cacert minica.pem -v https://hipstershop.cilium.rocks/

        If you prefer, instead of supplying the CA you can specify ``-k`` to tell the
        curl client not to validate the server's certificate. Without either, you
        will get an error that the certificate was signed by an unknown authority.

        Specifying -v on the curl request, you can see that the TLS handshake took
        place successfully.

    .. group-tab:: cert-manager

        .. code-block:: shell-session

            $ curl https://bookinfo.cilium.rocks/details/1
            $ curl https://hipstershop.cilium.rocks/

.. _gateway_api_session_ticket_keys:

Share TLS Session Ticket Keys
=============================

By default, each Envoy instance generates its own TLS session ticket keys.
Sharing keys is an opt-in performance optimization, not a security improvement.
It lets clients resume TLS sessions when they connect to a different Envoy
instance serving the same Gateway. Set a rotation interval from ``5m`` through
``480h`` (20 days) when installing or upgrading Cilium. Start with a short
interval such as ``1h``; the maximum is a limit, not a recommendation:

.. code-block:: yaml

    gatewayAPI:
      enabled: true
      sessionTicketKeyRotationInterval: 1h

The operator automatically creates an Opaque Secret named
``cilium-gateway-session-tickets-<gateway-uid>`` for each Gateway in
``gatewayAPI.secretsNamespace.name``. Envoy instances serving the same Gateway
share its keys across TLS-terminating listeners. Different Gateways, including
a Gateway recreated with the same name, use independent keys. No manually
created Secret is required. This also works when
``gatewayAPI.secretsNamespace.sync`` is disabled.

The current encryption key is stored as ``tls.sessionticket.key``. The previous
key is retained as ``tls.sessionticket.key.1`` for one additional rotation
interval, allowing existing tickets to be decrypted during rotation. If the
operator is at least one full interval late for a scheduled rotation, it
generates a fresh current key without keeping either old key.

Updates are propagated through SDS without restarting Envoy. Operator restarts
reuse the stored keys and rotation timestamp rather than resetting the schedule.
Session resumption applies to new TLS connections. It does not preserve an
existing connection when the Envoy process handling it exits.
Changing the rotation interval requires restarting the operator, for example
with ``kubectl -n kube-system rollout restart deployment/cilium-operator`` if
``operator.rollOutPods`` is disabled.

The default value, ``0s``, disables managed shared keys and retains Envoy's
per-instance keys. Setting the interval back to ``0s`` stops management without
deleting the Secret; Gateway listeners no longer reference it. While management
is enabled, the operator removes Secrets for deleted Gateways.

.. warning::

    Restrict access to the managed Secret. Anyone who can read it can obtain the
    keys for all Envoy instances serving that Gateway. A leaked key can allow
    session impersonation and expose recorded TLS 1.2 traffic. For TLS 1.3,
    whether recorded traffic is exposed depends on the resumption mode: PSK-only
    resumption lacks the forward secrecy of resumption that uses an ephemeral
    Diffie–Hellman exchange.

When enabling managed keys, Envoy waits for the SDS Secret and does not fall
back to per-instance keys. If the operator cannot reconcile the Secret, the
Gateway reports ``cilium.io/SessionTicketSecretReady=False``. Check the Secret
namespace, the operator's permissions, and the operator logs. This condition
reports Kubernetes Secret management failures, not whether Envoy loaded the
Secret.

Emergency rotation
------------------

If a key may have been exposed, first restrict access to the Secret so the
replacement key is not exposed. With managed rotation enabled, remove the
``gateway.cilium.io/session-ticket-key-rotated-at`` annotation from the affected
Secret without changing its key data. The operator generates a new current key
and discards both old slots. Setting the timestamp to an earlier value is not
equivalent: a normal rotation can retain the old current key.

Verify that the timestamp has been restored and the previous slot is absent.
Once Envoy receives the new key, clients presenting old tickets must perform a
full handshake. Rotation does not terminate established connections or protect
traffic that was already exposed.


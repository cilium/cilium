.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _encryption_ztunnel:

*************************************
Ztunnel Transparent Encryption (Beta)
*************************************

.. include:: /beta.rst

This guide explains how to configure Cilium to use ztunnel for transparent
encryption and mutual TLS (mTLS) authentication between Cilium-managed endpoints.
ztunnel is a purpose-built per-node proxy that provides transparent Layer 4 mTLS
encryption and authentication for pod-to-pod communication.

When ztunnel is enabled in Cilium, the agent running on each cluster node
establishes a control plane connection with the local ztunnel proxy. Cilium
enrolls pods into the mesh on a per-namespace basis, allowing fine-grained
control over which workloads participate in mTLS encryption. Enrolled pods have
their traffic transparently redirected to the ztunnel proxy using iptables rules
configured in their network namespace, where the traffic is encrypted and
authenticated using mutual TLS before being sent to the destination.


Generating secrets for authentication
=====================================

.. warning::

   By default (``encryption.ztunnel.ca.type=internal``), Cilium uses a
   built-in CA to issue workload certificates. The built-in CA is intended
   for testing and evaluation only. Do not use it in production.

Cilium's ztunnel integration requires a set of private keys and accompanying
to certificates be present via Kubernetes secrets. This follows the same pattern
as IPsec key injections.

These keys can be generated with the following bash script prior to deploying
Cilium.

.. literalinclude:: ../../../examples/kubernetes-ztunnel/generate-secrets.sh
   :language: bash

The 'bootstrap' keys are used to secure the connection between ztunnel and
Cilium's xDS and certificate server implementation.

The 'ca' keys are used as the root certificate for creating in-memory and
ephemeral client certificates on ztunnel's request.

Enable ztunnel in Cilium
========================

Before you install Cilium with ztunnel enabled, ensure that:

* The necessary Kubernetes secrets are available.
* Cluster Mesh is not enabled (ztunnel is currently not compatible with Cluster Mesh).

.. tabs::

    .. group-tab:: Cilium CLI

       If you are deploying Cilium with the Cilium CLI, pass the following
       options:

       .. parsed-literal::

          cilium install --version |CHART_VERSION| \\
             --set encryption.enabled=true \\
             --set encryption.type=ztunnel

    .. group-tab:: Helm

       If you are deploying Cilium with Helm by following
       :ref:`k8s_install_helm`, pass the following options:

       .. parsed-literal::

           helm install cilium |CHART_RELEASE| \\
             --namespace kube-system \\
             --set encryption.enabled=true \\
             --set encryption.type=ztunnel


Enrolling Namespaces
====================

After enabling ztunnel in Cilium, you need to explicitly enroll namespaces to
enable mTLS encryption for their workloads. This is done by applying a label
to the namespace:

.. code-block:: shell-session

    kubectl label namespace <namespace-name> io.cilium/mtls-enabled=true

To verify that a namespace is enrolled:

.. code-block:: shell-session

    kubectl get namespace <namespace-name> --show-labels

When a namespace is enrolled:

* All existing pods in the namespace (except ztunnel pods themselves) are enrolled
* Iptables rules are configured in each pod's network namespace for traffic redirection
* Pod metadata is sent to the ztunnel proxy via the ZDS protocol
* Future pods created in the namespace are automatically enrolled

To disenroll a namespace:

.. code-block:: shell-session

    kubectl label namespace <namespace-name> io.cilium/mtls-enabled-

This will:

#. Disenroll all pods in the namespace from ztunnel
#. Remove the iptables rules from each pod's network namespace
#. Notify ztunnel to stop processing traffic for those workloads

Validate the Setup
==================

#. Check that ztunnel has been enabled:

   .. code-block:: shell-session

      kubectl -n kube-system describe cm cilium-config | grep enable-ztunnel -A2

   You should see output indicating that ztunnel encryption is enabled.

#. Check which namespaces are enrolled:

   .. code-block:: shell-session

      kubectl get namespaces -l io.cilium/mtls-enabled=true

   This shows all namespaces labeled for ztunnel enrollment.

   To verify that these namespaces are actually enrolled in the StateDB table:

   .. code-block:: shell-session

      kubectl exec -n kube-system ds/cilium -- cilium-dbg statedb dump | jq '.["mtls-enrolled-namespaces"]'

   The results of this query should show which namespaces have been successfully
   processed by the enrollment reconciler.

#. Run a ``bash`` shell in one of the Cilium pods hosting a mtls-enrolled pod with
   ``kubectl -n kube-system exec -ti pod/<cilium-pod-hosting-mtls-pod> -- bash``
   and execute the following commands:

   Install tcpdump

   .. code-block:: shell-session

       $ apt-get update
       $ apt-get -y install tcpdump

   Check that traffic is encrypted. In the example below, this can be verified
   by the fact that packets will have a destination port of 15008 (HBONE).
   In the example below, ``eth0`` is the interface used for pod-to-pod
   communication. Replace this interface with e.g. ``cilium_vxlan`` if
   tunneling is enabled.

   .. code-block:: shell-session

       tcpdump -i eth0 port 15008
       tcpdump: verbose output suppressed, use -v or -vv for full protocol decode
       listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
       13:00:06.982499 IP 10.244.1.95.15008 > 10.244.2.3.33446: ...
       13:00:06.982536 IP 10.244.2.3.33446 > 10.244.1.95.15008: ...
       13:00:06.982675 IP 10.244.2.3.33446 > 10.244.1.95.15008: ...


Which traffic is encrypted
==========================

The following table denotes which traffic is encrypted with ztunnel depending
on whether the communicating endpoints are enrolled and where they are located.
Traffic is only encrypted when both the source and the destination are enrolled
in ztunnel.

Unlike :ref:`encryption_wg` and :ref:`encryption_ipsec`, which only encrypt
traffic leaving a node, ztunnel also encrypts traffic between enrolled pods on
the same node.

+------------------+-------------------------+-----------+
| Origin           | Destination             | Encrypted |
+==================+=========================+===========+
| Enrolled Pod     | local or remote         | Yes       |
|                  | Enrolled Pod            |           |
+------------------+-------------------------+-----------+
| Enrolled Pod     | local or remote         | No        |
|                  | Non-enrolled Pod        |           |
+------------------+-------------------------+-----------+
| Non-enrolled Pod | local or remote         | No        |
|                  | Enrolled Pod            |           |
+------------------+-------------------------+-----------+
| Enrolled Pod     | local or remote Node    | No        |
+------------------+-------------------------+-----------+
| Node             | local or remote         | No        |
|                  | Enrolled Pod            |           |
+------------------+-------------------------+-----------+

* **Enrolled Pod**: Cilium-managed K8s Pod running in a namespace enrolled in
  ztunnel.
* **Non-enrolled Pod**: Cilium-managed K8s Pod running in a namespace that is
  not enrolled in ztunnel.
* **Node**: K8s host running Cilium, or Pod running in the host network
  namespace. Nodes cannot be enrolled in ztunnel.
* **local** / **remote**: The destination runs on the same node as the origin
  or on a different node, respectively.

Rolling replacement and draining
================================

The ``ztunnel-cilium`` DaemonSet runs in its own pod network namespace with
``RollingUpdate`` (``maxSurge: 1``, ``maxUnavailable: 0``) so a replacement
proxy can start and pass its own pod-scoped ``/healthz/ready`` probe on port
``15021`` while the existing proxy continues serving traffic on the same node.

During a replacement overlap:

* Cilium's ZDS server maintains concurrent connections to both the outgoing and
  replacement ztunnel instances, replays the enrolled pod snapshot to the
  replacement, and fans out subsequent endpoint enrollments and removals
  to all active connections.
* Cilium's xDS control plane serves workload discovery over the node-local Unix
  domain socket ``/var/run/cilium/ztunnel-xds.sock`` (mode ``0600``) and fans
  out updates to each active stream independently. xDS is never exposed on node
  internal IP addresses.
* Both ztunnel instances share the in-pod proxy listener ports
  (``15008``/``15006``/``15001``) via ``SO_REUSEPORT`` while keeping newly
  admitted connections mTLS-authenticated.
* Once the replacement pod is Ready, Kubernetes sends ``SIGTERM`` to the old
  pod. The chart exports ``TERMINATION_GRACE_PERIOD_SECONDS`` from
  ``encryption.ztunnel.terminationGracePeriodSeconds`` (default ``30``), so
  ztunnel drains established connections up to its finite internal deadline
  (``terminationGracePeriodSeconds - 5`` seconds for values above 10 seconds,
  25 seconds by default) before closing any remaining connections prior to
  ``SIGKILL``.
* Chart-only upgrades that do not modify the ztunnel pod specification do not
  roll unchanged ``ztunnel-cilium`` pods.

Limitations
===========

* The ztunnel integration currently only supports enrollment via namespace
  labels. Pod-level enrollment is not supported.

* Only TCP traffic is currently supported for mTLS encryption. UDP and other
  protocols are not redirected to ztunnel.

* The integration requires iptables support in the kernel and cannot be used
  with environments that do not support iptables (such as some minimal container
  runtimes).

* Ztunnel interferes with Cilium network policy as traffic is encrypted before
  it leaves the pod, meaning L4 policies won't work except for directly
  targeting the ztunnel HBONE port (15008).

* Rolling replacement provides graceful connection draining within the finite
  ``encryption.ztunnel.terminationGracePeriodSeconds`` window rather than a
  zero-loss handoff: long-lived connections that do not finish within the drain
  deadline are closed before ``SIGKILL``, and new connections racing final
  listener shutdown during proxy exit can still reset.

* The released ``cilium/ztunnel`` CA client (``v1.0.0``) only supports HTTPS
  over TCP (not Unix domain sockets) and does not support mutual TLS client
  certificate authentication. When using the non-production built-in CA
  (``encryption.ztunnel.ca.type=internal``) with the default empty
  ``encryption.ztunnel.caAddress``, the local Cilium agent serves only the CA
  service (never xDS) on node internal IP addresses on TCP port ``15012`` over
  TLS and authenticates every request with a per-node root-only bearer token
  written to ``/var/run/cilium/ztunnel-ca.token`` (mode ``0600``), rotated on
  each agent restart. ``ztunnel-cilium`` pods connect to
  ``https://$(HOST_IP):15012`` (or ``https://[$(HOST_IP)]:15012`` on IPv6-only
  clusters) with ``ALT_CA_HOSTNAME=localhost`` and
  ``AUTH_TOKEN=/var/run/cilium/ztunnel-ca.token``, and gate container startup
  on a read-only ``File`` ``hostPath`` mount of
  ``/var/run/cilium/ztunnel-ca.token`` so ``cilium/ztunnel`` never falls back
  to a literal static token string. Access is not granted based on source IP,
  namespace, or pod labels. If Cilium host firewall or cluster network policies
  block traffic from ``ztunnel-cilium`` pods to the node IP on TCP port
  ``15012``, permit that traffic explicitly. On IPv6-primary dual-stack
  clusters using ``ca.type=internal`` where ``status.hostIP`` is an IPv6
  address, set ``encryption.ztunnel.caAddress="https://[$(HOST_IP)]:15012"``,
  configure ``ALT_CA_HOSTNAME=localhost`` and
  ``AUTH_TOKEN=/var/run/cilium/ztunnel-ca.token`` via
  ``encryption.ztunnel.extraEnv``, and mount
  ``/var/run/cilium/ztunnel-ca.token`` (``type: File``, ``readOnly: true``) at
  ``/run/cilium-ztunnel/ca.token`` via ``encryption.ztunnel.extraVolumeMounts``
  and ``encryption.ztunnel.extraVolumes``.

* Upgrading from an earlier Cilium ``v1.20`` chart where ``ztunnel-cilium``
  used ``hostNetwork: true`` triggers a one-time DaemonSet rollout of
  ``ztunnel-cilium``. Cilium retains its loopback-only TLS listener on port
  ``15012`` (serving CA and xDS strictly to loopback peers) so existing
  ``hostNetwork: true`` proxies keep running while nodes upgrade. If
  ``ztunnel-cilium`` surges on a node before the local ``cilium`` agent has
  upgraded to create ``/var/run/cilium/ztunnel-ca.token`` and
  ``/var/run/cilium/ztunnel-xds.sock``, kubelet holds the surging pod from
  starting while ``maxUnavailable: 0`` keeps the existing proxy serving until
  the local ``cilium`` agent completes its upgrade.

Known Issues
============

* The built-in CA (``encryption.ztunnel.ca.type=internal``) is for testing
  only and is not suitable for production. See
  `Generating secrets for authentication`_. Integration with SPIRE
  (``encryption.ztunnel.ca.type=spire``) is in progress and will be the
  recommended CA for production use.

* Cluster Mesh is not currently supported when ztunnel is enabled. Attempting
  to enable both will result in a validation error.

* Pods without a network namespace path (such as host-networked pods) cannot
  be enrolled in ztunnel and will be skipped during enrollment.


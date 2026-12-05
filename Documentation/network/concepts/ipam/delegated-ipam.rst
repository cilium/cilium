.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _delegated_ipam:

##############
Delegated IPAM
##############

The delegated IPAM mode allows Cilium to delegate IP address management to an
external CNI IPAM plugin, following the standard `CNI delegation model
<https://www.cni.dev/docs/spec/#section-4-plugin-delegation>`__. This means
that instead of Cilium handling IP allocation for pods, an external plugin is
responsible for providing IP addresses, while Cilium focuses on configuring the
network and managing endpoints.

*************
Configuration
*************

The Cilium agent must run with ``ipam: delegated-plugin``. Since the Cilium
agent doesn't manage pod IPs, a static IP for the ``cilium_host`` interface must
be set with ``local-router-ipv4`` (for example ``169.254.23.0``).

The Cilium CNI plugin is configured with the delegated IPAM plugin in the
``ipam`` section of its CNI configuration. The Cilium CNI plugin invokes the
delegated IPAM plugin on both pod addition and deletion: on an Add request, the
delegated IPAM plugin allocates an IP address for the pod, and on a Delete
request it releases it. The ``type`` field names the IPAM plugin binary, which
is looked up in the CNI bin directory.

The following is an example CNI configuration, for instance
``/etc/cni/net.d/05-cilium.conflist``:

.. code-block:: json

    {
      "cniVersion": "0.3.1",
      "name": "cilium",
      "plugins": [
        {
          "type": "cilium-cni",
          "ipam": {
            "type": "my-ipam-plugin"
          },
          "enable-debug": true,
          "log-file": "/var/log/cilium-cni.log"
        }
      ]
    }

The Cilium agent reads this file to learn the delegated IPAM configuration.
Configure Cilium to use it with ``cni.customConf=true`` and
``cni.readCniConf=/host/etc/cni/net.d/05-cilium.conflist``.

.. _delegated_ipam_infra_ips:

***************************
Infrastructure IP Addresses
***************************

Besides pod IPs, the Cilium agent needs some addresses for itself, such as the
ingress IP used as the source of Envoy's upstream connections for Ingress and
Gateway API. With delegated IPAM, the agent obtains these addresses from the
same IPAM plugin, running it from the host CNI bin directory, mounted in the
agent at ``/host/opt/cni/bin``. Each lease appears in the plugin's state under
the container ID ``cilium-<name>-<node name>``, for example
``cilium-ingress-node1``. The agent caches the leased addresses and reuses them
across restarts, and releases them once they're no longer needed.

Plugin Requirements
===================

To allocate infrastructure IP addresses, the IPAM plugin must:

- Be able to run from the Cilium agent container. CNI plugins usually assume
  they run in the host mount namespace, so any files, sockets or state
  directories the plugin uses must be mounted in the agent.
- Not depend on the container's network interface or network namespace. For
  example, the ``dhcp`` plugin, which sends DHCP requests from the container's
  interface, isn't supported.
- Not require a Kubernetes Pod object, for example to look up the pod name or
  its annotations.
- Keep each allocation until it's released with ``DEL``.

************
IPAM Plugins
************

- Azure: :ref:`azure_delegated_ipam`
- ``host-local``, used by the Cilium delegated IPAM conformance tests

***********
Limitations
***********

- A static ``local-router-ipv4`` is required until the router IP can be leased.
- Endpoint health checking isn't supported and must be disabled.
- Envoy configuration (Ingress, Gateway API) isn't supported yet.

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

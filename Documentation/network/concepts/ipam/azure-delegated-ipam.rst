.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _azure_delegated_ipam:

####################
Azure Delegated IPAM
####################

Azure CNI Powered by Cilium uses :ref:`delegated_ipam` with the Azure IPAM plugin
(``azure-ipam``), which collaborates closely with the AKS (Azure Kubernetes Service)
control plane components to seamlessly integrate with the broader Azure Virtual Network stack.

************
Architecture
************

.. image:: azure_delegated_ipam_arch.png
    :align: center

Azure Delegated Ipam allocator builds on top of CRD-backed allocator. AKS control plane creates ``NodeNetworkConfig``
custom resource on each node matching node name. This custom resource contains unique ip prefix for node ``status.primaryIP``
in overlay mode or block of unique IP addresses in PodSubnet mode. Delegated Ipam Agent running on each node receives this resource and
manages the IP Allocation for pods within node. It makes sure IPs are programmed on Azure Network stack before
giving out IPs to Cilium CNI.

*************
Configuration
*************

See :ref:`delegated_ipam` for the required Cilium settings. On AKS, the Azure CNS component
writes the CNI configuration to ``/etc/cni/net.d/05-cilium.conflist``. The following JSON
snippet represents Cilium CNI config with Azure Delegated IPAM configuration.

.. code-block:: json

        {
          "cniVersion": "0.3.1",
          "name": "cilium",
          "plugins": [
            {
              "type": "cilium-cni",
              "ipam": {
                "type": "azure-ipam"
               },
               "enable-debug": true,
               "log-file": "/var/log/cilium-cni.log"
            }
          ]
        }

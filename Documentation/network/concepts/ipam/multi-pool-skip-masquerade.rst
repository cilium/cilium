.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _ipam_crd_multi_pool_skip_masquerade:

Skipping masquerading for IP pools
##################################

In the Multi-Pool IP Address Management (IPAM) mode, you can turn masquerading
off for the pods of selected IP pools. When such a pod connects to a destination
outside the cluster, the destination sees the IP address of the pod instead of
the IP address of its node.

Skipping masquerading is available starting with Cilium 1.19. For the reasons to
skip masquerading and the interaction with other masquerading settings, see
:ref:`masquerade_behaviour`.

Prerequisites
*************

* Cilium runs in the :ref:`Multi-Pool IPAM mode <ipam_crd_multi_pool>`.
* Cilium uses eBPF-based masquerading, for example because you set the Helm
  option ``bpf.masquerade=true``. See :ref:`masq_modes`.
* Your network routes the return traffic for the pod IP addresses to the nodes,
  for example because you advertise the addresses with the Border Gateway
  Protocol (BGP). See :ref:`bgp-adverts-multipool`.

Skip masquerading for a pool
****************************

To skip masquerading for the pods of a pool, annotate the ``CiliumPodIPPool`` of
the pool. The following example creates a pool with the annotation:

.. literalinclude:: ../../../../examples/kubernetes-multi-pool/skip-masquerade-pool.yaml
    :language: yaml

The value of the ``ipam.cilium.io/skip-masquerade`` annotation must be the
string ``"true"``. The other fields are the same as in any other pool. With
iptables-based masquerading, Cilium ignores the annotation.

Apply the manifest with:

.. parsed-literal::

    $ kubectl apply -f \ |SCM_WEB|\/examples/kubernetes-multi-pool/skip-masquerade-pool.yaml

To annotate an existing pool, run:

.. code-block:: shell-session

    $ kubectl annotate ciliumpodippool <pool-name> ipam.cilium.io/skip-masquerade=true

The agents read the annotation each time they allocate an IP address for a pod,
so you do not need to restart the agents.

Skip masquerading for all pools except the default pool
*******************************************************

The ``--only-masquerade-default-pool`` flag of the Cilium agent skips
masquerading for the pods of every pool except the default pool. To skip
masquerading for the default pool as well, annotate the default pool. The
default pool can differ between nodes. See
:ref:`ipam_crd_multi_pool_default_pool`. With iptables-based masquerading, the
agent does not start if you set the flag.

To turn on the flag with Helm, set the ``ipam.onlyMasqueradeDefaultPool`` value.
The last command restarts the agents, because the agents read the flag at
startup:

.. cilium-helm-upgrade::
   :namespace: kube-system
   :extra-args: --reuse-values --set ipam.onlyMasqueradeDefaultPool=true
   :post-commands: kubectl -n kube-system rollout restart ds/cilium

Apply the change to pods
************************

A change of the annotation or the flag does not affect pods that already run.

To choose the pool of a pod, annotate the pod or its namespace with
``ipam.cilium.io/ip-pool=<pool-name>``, or define selectors on the pool. See
:ref:`the pool selection rules <ipam_crd_multi_pool_pool_selection>`.

Recreate the pods to apply a change. For a deployment, run:

.. code-block:: shell-session

    $ kubectl rollout restart deployment/<deployment-name>

Verify that masquerading is skipped
***********************************

#. Check the annotation of the pool:

   .. code-block:: shell-session

       $ kubectl get ciliumpodippool skip-masquerade-pool -o jsonpath='{.metadata.annotations.ipam\.cilium\.io/skip-masquerade}'
       true

#. Create a test pod that uses the pool, and look up the IP address and the node
   of the pod:

   .. code-block:: shell-session

       $ kubectl run test-pod --image=nicolaka/netshoot --annotations=ipam.cilium.io/ip-pool=skip-masquerade-pool -- sleep 3600
       $ kubectl get pod test-pod -o wide
       NAME       READY   STATUS    RESTARTS   AGE   IP           NODE      NOMINATED NODE   READINESS GATES
       test-pod   1/1     Running   0          21s   10.40.0.37   worker1   <none>           <none>

#. List the BPF endpoint entries on the node of the pod. The following output is
   shortened to the entries of the test pod and of a pod from a regular pool:

   .. code-block:: shell-session

       $ kubectl -n kube-system get pod -l app.kubernetes.io/name=cilium-agent --field-selector spec.nodeName=worker1 -o name
       pod/cilium-x2j7q
       $ kubectl -n kube-system exec pod/cilium-x2j7q -- cilium-dbg bpf endpoint list
       IP ADDRESS      LOCAL ENDPOINT INFO
       10.40.0.37:0    id=1423  sec_id=4113  flags=0x000C ifindex=21  mac=2e:4b:5b:97:e4:1a nodemac=fa:16:3e:2c:11:90 parent_ifindex=0   rt_info:0
       fd00:40::25:0   id=1423  sec_id=4113  flags=0x000C ifindex=21  mac=2e:4b:5b:97:e4:1a nodemac=fa:16:3e:2c:11:90 parent_ifindex=0   rt_info:0
       10.10.0.114:0   id=902   sec_id=37856 flags=0x0000 ifindex=19  mac=9e:0d:a2:55:7c:3b nodemac=fa:16:3e:2c:11:90 parent_ifindex=0   rt_info:0
       fd00::72:0      id=902   sec_id=37856 flags=0x0000 ifindex=19  mac=9e:0d:a2:55:7c:3b nodemac=fa:16:3e:2c:11:90 parent_ifindex=0   rt_info:0

   The ``flags`` field is a bit mask. The bit ``0x0004`` means that Cilium does
   not masquerade IPv4 connections of the endpoint. The bit ``0x0008`` means the
   same for IPv6. The test pod has both bits set, ``0x000C``. Cilium writes the
   same flags for every IP address of an endpoint. The flags of a masqueraded
   endpoint have neither bit set.

#. Connect from the pod to a server outside the cluster:

   .. code-block:: shell-session

       $ kubectl exec test-pod -- curl -s http://<server-ip>

   On the server, check the source IP address of the connection, for example in
   the access log or with ``tcpdump``. The source IP address is the IP address
   of the pod, not the IP address of the node.

Turn off skipping masquerading
******************************

To stop skipping masquerading for a pool, remove the annotation from the pool.
The agents do not need to restart:

.. code-block:: shell-session

    $ kubectl annotate ciliumpodippool <pool-name> ipam.cilium.io/skip-masquerade-

To turn off the flag, run the same Helm upgrade with
``ipam.onlyMasqueradeDefaultPool=false``. The command restarts the agents.

Recreate the pods to apply the change.

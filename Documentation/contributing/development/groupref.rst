.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _policy_resource_references:

Extending Network Policy with Kubernetes Resource References
============================================================

.. warning::

   This guide is for downstream Cilium distributors who understand Cilium's
   policy subsystem and security identity internals. You need to write Go code
   and maintain custom Cilium agent and operator binaries. Be very sure you
   actually need this before using it, as you can break Cilium’s functionality
   or even compromise security. Use it at your own risk and know what you’re
   doing.

The ``groupRef`` option extends the existing ``fromGroups`` and ``toGroups``
fields in ``CiliumNetworkPolicy`` (CNP) and ``CiliumClusterwideNetworkPolicy``
(CCNP). It lets you select Layer 3 ingress sources or egress destinations
through a cluster-scoped Kubernetes resource in either allow or deny rules.
For example, this CNP allows pods labeled ``app: test-client`` to send
traffic to members of a ``MyGroup`` resource named ``group0``.

.. code-block:: yaml

   apiVersion: cilium.io/v2
   kind: CiliumNetworkPolicy
   metadata:
     name: allow-group0
   spec:
     endpointSelector:
       matchLabels:
         app: test-client
     egress:
     - toGroups:
       - groupRef:
           group: example.com
           kind: MyGroup
           name: group0

The downstream Cilium distribution implements the controller for the ``MyGroup``
and a small piece of code to convert resource reference to the identity label
selector.

Use this extension mechanism when you need a private integration in your custom
Cilium build. The shared extension point avoids carrying changes to upstream
policy types, validation, sanitization, and conversion. Prefer :ref:`existing
Layer 3 selectors <l3_policy>` when they already express the policy. For a
public integration, such as a public cloud provider similar to the :ref:`AWS
integration <aws_metadata_with_policy>`, consider extending the upstream
CNP and CCNP directly.

Typical use case
----------------

In this example, the ``MyGroup`` resource named ``group0`` describes a "group".
A controller associates the group with labeled Cilium security identities. The
agent calls the provider to turn the reference to ``group0`` into a selector for
those labels and applies the rule to matching identities. The operator reports
policy validation independently.

.. figure:: _static/policy-resource-references-sequence.svg
   :alt: The operator validates the policy and reports its status while the agent independently resolves the group reference and applies the policy.

..
   Mermaid source for the sequence diagram. The SVG is generated from
   mermaid.live.

   sequenceDiagram
       actor User
       participant API as Kubernetes API
       participant Controller as Group controller
       participant Operator as Cilium operator
       participant Agent as Cilium agent
       participant Provider as Agent provider
       participant Datapath

       User->>API: Apply MyGroup group0
       API-->>Controller: Group watch event
       Controller->>Agent: Associate group with labeled identities
       User->>API: Apply CiliumNetworkPolicy referencing group0
       par Report policy status
           API-->>Operator: Policy watch event
           Operator->>Operator: Validate policy and provider selector
           Operator->>API: Report Valid condition
       and Apply policy
           API-->>Agent: Policy watch event
           Agent->>Provider: Resolve group0
           Provider-->>Agent: Return label selector
           Agent->>Agent: Validate policy and match identity labels
           Agent->>Datapath: Program policy for matching identities
       end

Your custom Cilium setup needs at least three components:

#. A cluster-scoped resource definition, ``MyGroup`` in the ``example.com`` API
   group, that describes groups such as ``group0``.
#. A controller that keeps :ref:`security identity <identity>` associations with
   groups.
#. A provider for ``example.com`` group and ``MyGroup`` kind that turns a
   reference to ``group0`` into a selector for its identity label.

The following steps assume your resource and identity controller are in place.

Write and register a provider
-----------------------------

The below snippet shows a minimal provider implementation for ``example.com``
group and ``MyGroup`` kind.

.. code-block:: golang

   func registerProvider(cfg ProviderConfig) error {
           if !cfg.Register {
                   return nil
           }
           gk := schema.GroupKind{
                   Group: "example.com",
                   Kind: "MyGroup",
           }
           return api.RegisterGroupRefProvider(gk, func(ref api.GroupRef) api.EndpointSelector {
                   // This callback runs only for the group and kind registered above.
                   return api.NewESFromLabels(
                           labels.NewLabel(
                                   "example.com/group-name",
                                   ref.Name,
                                   "mygroup",
                           ),
                   )
           })
   }

Add ``cell.Invoke(registerProvider)`` to both the agent and operator Hives to
register the provider during initialization. Hive supplies dependencies such
as ``ProviderConfig`` to ``registerProvider``.

The callback function must be a side-effect-free function that simply converts
group reference to a label selector. It must return the same selector for the
same group reference. The returned selector must not be an empty selector (such
as ``api.EndpointSelector{}``), wildcard selector (the selector without match
condition) or invalid selector (the selector with invalid match expression
operator).

.. important::

   At the moment, there's no backward compatibility guarantee for the provider
   interfaces. Always check your provider works prior to the upgrade.

References
----------

* `CFP-50262`_
* `api.RegisterGroupRefProvider GoDoc`_

.. _CFP-50262: https://github.com/cilium/design-cfps/blob/main/cilium/CFP-50262-policy-extension-api.md
.. _api.RegisterGroupRefProvider GoDoc: https://pkg.go.dev/github.com/cilium/cilium/pkg/policy/api@main#RegisterGroupRefProvider

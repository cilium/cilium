# Security review guidance for agents

Use this guide before reviewing Cilium for vulnerabilities and again before
handing off a finding. Read the [Cilium threat model](../Documentation/security/threat-model.rst),
[security policy](https://github.com/cilium/cilium/security/policy), and
[Generative AI Policy](https://github.com/cilium/community/blob/main/AI-POLICY.md).
Use the documentation and configuration from the affected release or commit.
This guide applies the existing threat model to a review. The security policy
governs scope, supported versions, and disclosure.

## Start with the boundary

Record the **attacker → entry point → protected asset** before assigning impact.

1. **Attacker.** Pick the closest actor in the threat model. Record the exact
   starting access, including network position, pod or host privileges, and
   credentials. For Kubernetes, identify the principal, API group, resource,
   subresource, verb, and namespace or cluster scope. Record any admission
   settings, mounts, socket access, or control of another component that the
   finding requires. Show how the actor obtains each required capability in
   the deployment under review.
2. **Boundary.** Cite the guarantee and the configuration in which it applies.
   Separate shipped defaults, documented production controls, and deployment
   choices. If a report depends on an absent control, show why the affected
   configuration is supported for the claimed guarantee, or show a failure
   with the control in place. If the documentation is ambiguous, state the
   ambiguity and the outcome under each interpretation.
3. **Impact.** Compare what the same actor can already do to the same target
   with what the actor gains through the finding. A new code path to the same
   access is generally a hardening opportunity. A distinct principal, asset,
   system, or stronger effect can matter even if the attacker starts with high
   privileges. Keep the setup administrator separate from the attacker during
   validation.

## Check the relevant boundary

- **Kubernetes RBAC and internal state.** A namespaced object is scoped in the
  Kubernetes API. Check separately who is expected to write it and what
  effects are promised to stay in that namespace. Treat
  `CiliumEnvoyConfig` and `CiliumClusterwideEnvoyConfig` writes as trusted
  administrator operations. For writes to `CiliumEndpoint`,
  `CiliumEndpointSlice`, `CiliumIdentity`, or `CiliumNode`, identify the
  intended writer, actual RBAC and admission checks, and what that write
  already lets the principal change. For agent or operator credentials, check
  the actual permissions of the specific service account. See the [API server
  attacker in the threat model](../Documentation/security/threat-model.rst)
  and [L7 traffic management
  caveats](../Documentation/network/servicemesh/l7-traffic-management.rst).
- **Delegated policy and routing.** A namespaced `CiliumNetworkPolicy` governs
  selected endpoints in its namespace and can select peers elsewhere. Show an
  effect beyond the policy author's authority over those endpoints. For
  Secrets, distinguish being able to reference, synchronize, read, and consume
  a Secret. Check who authorizes each step and which principal can observe any
  resulting effect. For Gateway API, identify the exact object and reference
  type, then verify the applicable attachment and `ReferenceGrant` rules in
  the installed API version. Evaluate the original API caller's authority
  when a privileged controller generates Envoy config on its behalf. See
  [Namespaced policies](../Documentation/security/policy/kubernetes.rst),
  [TLS visibility and Secret handling](../Documentation/security/tls-visibility.rst),
  and [Gateway API](../Documentation/network/servicemesh/gateway-api/gateway-api.rst).
- **Host access and local control APIs.** Distinguish a normal pod, a limited
  host-network or host-PID process, and a root-equivalent principal on the
  affected node. Check effective capabilities in the relevant namespace and
  access to host files, the runtime, and the actual socket. Treat control
  access to the Cilium agent API as privileged. To claim that a lesser actor
  reaches a local API, demonstrate that reachability from the lesser actor's
  position. Consider separately any effect on another node, control plane,
  or operator workstation. See the [host attacker profiles](../Documentation/security/threat-model.rst),
  [Cilium agent API](../Documentation/api.rst), and [Host Firewall](../Documentation/security/host-firewall.rst).
- **Cluster Mesh and state stores.** Connected clusters form a single trust
  domain. A compromised member control plane can influence other members.
  Check that the claimed actor can produce state through the supported
  interface with its actual permissions. A raw write using privileged etcd
  credentials is evidence for a privileged state writer. A less privileged
  actor changing trusted state through an allowed interface warrants its own
  analysis. See the [Cluster Mesh security model](../Documentation/network/clustermesh/intro.rst)
  and [key-value store attacker](../Documentation/security/threat-model.rst).
- **Datapath, DNS, encryption, and observability.** Verify that the policy
  selects the target and direction and that the observed packet takes the
  claimed path. Account for host versus workload traffic, proxy identity,
  routing mode, feature flags, and other applied policies. For `toFQDNs`, use
  the intended trusted resolver and verify the DNS policy scope. For
  encryption, identify the traffic covered by the configured mode and what
  the attacker can see or inject. For Hubble, distinguish peer transport from
  client access to Relay, UI, metrics, or exports, and check the documented
  access controls. See [policy enforcement modes](../Documentation/security/policy/intro.rst),
  [policy caveats](../Documentation/security/policy/caveats.rst),
  [DNS policy](../Documentation/security/policy/layer7.rst),
  [transparent encryption](../Documentation/security/network/encryption.rst),
  and [Hubble TLS](../Documentation/observability/hubble/configuration/tls.rst).
- **CI, release artifacts, and dependencies.** For CI, follow the actual trust
  path from contributor input to release artifacts or infrastructure, release
  credentials, required checks, or signing. Execution that only builds or
  pushes development artifacts to `quay.io/cilium/*-ci` falls outside the
  [security policy's CI scope](https://github.com/cilium/cilium/security/policy).
  For a dependency, confirm the affected code and package build in a shipped
  artifact, including vendor backports, and show how Cilium exposes the path.

## Validate and hand off

1. Identify the affected version, component, feature maturity, and required
   configuration. Check Kubernetes, CRD, and kernel versions where relevant.
   Verify that the referenced flags, API fields, and entry points exist and
   that the manifests are accepted and realized. Check [published Cilium
   advisories](https://github.com/cilium/cilium/security/advisories) for known
   reports and fixes. A private report may already exist.
2. Prefer an end-to-end reproduction in an authorized, isolated environment.
   Use the minimum attacker permissions and recommended controls relevant to
   the claim. Record the expected result, observed result, and a comparison
   case that isolates the change. For policy, verify the traffic outcome and
   the enforcement point. For availability, measure who loses service, for
   how long, and under what load. A code-reading conclusion or synthetic test
   is supporting evidence. Say explicitly which steps are still unverified.
3. Align the disposition with the security policy. Expected behavior,
   ordinary defects, and defense-in-depth changes can follow the normal
   contribution process once disclosure is appropriate. Follow the policy's
   beta-only routing after checking for impact on stable features. If a
   plausible security impact or scope question remains, keep the material
   private and flag the uncertainty to the human reporter.
4. Give the human reporter the evidence below and pause for their review.
   The human verifies the claim, owns the wording and submission, and reports
   AI use accurately under the project's Generative AI Policy. Use the
   private intake named in the security policy for a suspected vulnerability.

### Threat model acknowledgment

Include these answers in the private report. Cite a section and revision or
version for each source. Answer in the context of this finding.

- Which threat model actor, feature documentation, and security policy scope
  provision apply?
- What permissions and network position does the attacker start with? Which
  setup actions require a separate principal?
- Who or what should be protected from that actor? Which recommended controls
  were in effect?
- What could the actor already do to the target? What does the finding add,
  and who is affected?
- Which version and configuration were tested? What was expected, what was
  observed, and what remains uncertain? Provide reproduction evidence in the
  corresponding report field.

# Resource Registry

The Gateway API reconciler's resource registry holds a `Resource` for each Kubernetes kind the reconciler handles.
A resource provides a concrete object type for controller-runtime and can declare status, indexes, watches, and loading.
`helpers.ResourceConfig` holds the options that enable or configure optional resources.

## Adding a resource

1. If the resource is optional, add its options to `helpers.ResourceConfig`.
2. Implement the resource in this package. Use an existing resource as a template.
3. Declare whether the resource has a status subresource with `HasStatusSubresource`.
4. Add indexes in [indexers](../indexers) and register them through `ShouldIndex` and `GetIndexers`.
   Index functions must work without a Kubernetes client so tests can register them when building the client.
5. Add dependency watches in [watch-handlers](../watch-handlers) and register them through `ShouldWatch` and
   `GetWatchHandlers`. Cover changes and deletion of referenced objects so their dependents are reconciled.

## Choosing an extension point

- A filter resolver handles `ExtensionRef` entries that route authors put on a rule. It resolves references in a
  batch by group and kind. The reconciler uses those results for route status and ingestion, and passes filter
  definitions to translation. [Filter resolver](../routefilters/resolver.go)
- A policy resolver evaluates its own target references against attached routes. It contributes effects and owns
  the policy's ancestor status. Filter and policy effects share the same representation for HTTP rules.
  [Policy resolver](../routepolicies/resolver.go)
- A `TranslationExtension` operates on the translated `CiliumEnvoyConfig` before persistence. Use the filter or
  policy resolver for route-scoped behavior. The post-translation hook cannot change the HTTP filter chain
  associated with an RDS name. [Translation extension](../translation_extension.go)

Register resolvers with the resource for their group and kind. Put Kubernetes reads in a registry `Loadable`, which
runs during loading and makes typed inputs available for that reconcile. Cover dependency invalidation separately
with watches. A resolver must enforce its extension's namespace and attachment rules even when its inputs
were loaded successfully. [Registry interfaces](resource_registry.go)

## Filter validation and policy effect order

Set `RequireConfigKey` on an HTTP filter definition when every activation must select a per-route config.
An activation with an empty key is valid only for definitions that allow default activation.
The framework validates filter names and checks configs using the protobuf's generated validation where
available. TLS network filters require a decodable typed config and cannot replace the terminal TCP proxy.

Policy effects are combined in ascending policy GroupKind string order. Within one resolver's contribution,
effects retain their declared order. TLS network filters run in that order ahead of the terminal TCP proxy.
HTTP filters continue to run by their registered priorities.

The initial OSS framework includes all current effect types. Extension authors are responsible for registering
dependency watches. The framework does not enforce watch coverage. Listener-level policy targets are
unsupported in the initial implementation. Premature CDS retirement and the remaining review follow-ups
are deferred.

## Rule composition and filter order

Ingestion applies a rule's extension references first, then any policy effects for its named section. The first
rejected reference determines the rule's failure response, normally HTTP 500. A direct response from the first
pass ends composition for that rule. Otherwise, applicable effects are combined by listener protocol. Conflicting
direct responses within one pass produce HTTP 500. A terminal policy response supersedes earlier filter
activations, request-header changes, rewrites, and redirects, including generated HTTP-to-HTTPS redirects.
[Gateway ingestion](../../model/ingestion/gateway.go)

In the HTTP connection manager, CORS, ExternalAuth, endpoint picking (EPP through `ext_proc`), and session
persistence run ahead of every extension when enabled. CORS precedes ExternalAuth, and the router is last.
Earlier filters can see request data before an extension denies the request or the router removes a header.
The Gateway must trust those configured services with the request data they receive.

The order of references on a rule affects how effects are collected. Envoy runs extension filters by ascending
registered integer priority. Two registrations with the same priority prevent the reconciler from starting.
A single registration can create several instances, ordered by their group-kind-qualified names. Use the same
qualified name in the filter definition and route activation. Extensions are disabled at the virtual host and
enabled on routes that use them. [Envoy filter translation](../../model/translation/envoy_route_filters.go)

An optional filter definition's `Build` callback receives the active per-route configs as protobuf `Any`
values, deduplicated by type URL and serialized bytes and sorted by those same fields. It builds the shared
filter config and can contribute clusters. Use the Gateway-qualified cluster name supplied by the build context.
[Filter resource builder](../../model/translation/http_filter_resources.go)

Translation builds the final HCM filter chain before serialization and derives the versioned RDS name from that
chain. A route-only update can keep the same name. A listener draining with the previous chain retains its
original RDS reference. Safe cluster and route retirement across delayed ACKs or NACKs still requires live xDS
coverage. [HCM translation](../../model/translation/envoy_http_connection_manager.go)

## Status and failures

Reject expected configuration errors where the originating reference or policy is known. A failed filter batch
rejects the references of that kind while preserving other filter results. Loader API failures and context errors
can still stop the reconcile. Later policy resolution or Envoy build failures can still block publication for
the Gateway. A successful translation can also be rejected by Envoy.

Policy status is written before translation. `Accepted` describes resolution and attachment. Dataplane
programming is a separate outcome, and a reconcile can write partial status. Optimistic-lock conflicts schedule
a retry while valid effects can still be published. Other status write errors can stop the reconcile.
[Policy resolution and status](../routepolicies/resolver.go)

The framework passes routes with accepted Gateway or ListenerSet attachments to policy resolvers. Resolvers
enforce target selection within their extension's supported kinds and namespaces. They can expand a
whole-Route or whole-Gateway target to individual rules, identified by section name or rule index.

The shared attachment helper selects the most specific competing policy of the same kind per attachment.
A named rule wins over a whole Route, which wins over a whole Gateway. Equal specificity is ordered by
creation time, then namespace and name. Policies still apply to the attachments they win, and ancestor
status names winning policies where a policy loses.

L4 resolvers that write frontend Service annotations register non-overlapping qualified prefixes and a
conflict value per prefix. They return values keyed by registered prefix. Ingestion adds the effective port
and protocol. Identical values can share a key. Conflicting values use the registered fallback and produce a
Gateway condition. The Service stores the keys written by policy reconciliation so a later reconcile can
remove them even after the resolver is unregistered.

## Upgrade behavior and GAMMA

Invalid, missing, and unsupported `ExtensionRef` references can now return HTTP 500 for the affected match
where older versions ignored the reference. Check the Route's `ResolvedRefs` condition for the affected parent
and use its message to identify the rejected reference.

Extension filters and policies are unsupported for GAMMA Service parents. An `ExtensionRef` on a Service-attached
rule is reported as unsupported and the affected match returns HTTP 500. Extension policies have no effect on
Service attachments. A Route with both Gateway and Service parents can therefore behave differently per parent.
[GAMMA reconciliation](../gamma_reconcile.go)

## Testing extensions

Exercise reference and dependency changes through the Gateway API controller and validate the generated
configuration against Envoy. Cover live xDS addition, rotation, and removal with existing connections
and delayed ACKs or NACKs.

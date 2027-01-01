# Service Map Entry Types and Interactions

This document describes the load-balancer service map entry types in `pkg/loadbalancer` and how they interact across the reflectors, `Writer`, `redirectpolicy` controller, and `BPFOps` reconciler.

## 1. Standard Entry Types

`SVCType` (`pkg/loadbalancer/loadbalancer.go`) defines the service frontend types:

- `SVCTypeClusterIP`
- `SVCTypeNodePort`
- `SVCTypeLoadBalancer`
- `SVCTypeExternalIPs`
- `SVCTypeHostPort`
- `SVCTypeLocalRedirect`

Each `Frontend` is keyed by `L3n4Addr` (IP, port, protocol, scope) and reconciled by `BPFOps` (`pkg/loadbalancer/reconciler/bpf_reconciler.go`) into BPF service map entries (`Service4Key`/`Service6Key` -> `Service4Value`/`Service6Value`):

- **Master slot (slot 0):** Stores backend count, `RevNat` (`ServiceID`), and `ServiceFlags` (type, traffic policy, NAT policy, forwarding mode, routability, source-range checks, L7 proxy redirect).
- **Backend slots (1..N):** Reference backend IDs.
- **Programming gate (`shouldProgram`):** When KPR is disabled, only `SVCTypeClusterIP`, `SVCTypeLocalRedirect`, and `SVCTypeExternalIPs` are programmed into BPF maps.

## 2. Wildcard Protocol-Agnostic Entries (`ClusterIP`, `LoadBalancer`)

Wildcard entries catch traffic to a service VIP for unknown protocol/port combinations so the datapath can drop it.

- **Eligibility (`IsWildcardCandidate` in `pkg/loadbalancer/frontend.go`):** Only `SVCTypeClusterIP` and `SVCTypeLoadBalancer` frontends with `ScopeExternal`.
- **Reconciler conditions (`bpf_reconciler.go`):** `upsertWildcard` runs only when `IsWildcardCandidate(fe)`, `ops.isWildcardClass(svc)`, `ops.useWildcards()` (`--bpf-lb-enable-wildcard-entries`, default `true`), and `!isLocalAddr(fe.Address.Addr())` (suppressed if the VIP clashes with a local node address).
- **BPF representation:** Keyed by `(IP, WildcardPortNumber=0, WildcardProtoNumber=u8proto.ANY, ScopeExternal)` with `RevNat=0` and basic `SvcType` flags.
- **Reference counting:** Multiple frontends sharing the same `(IP, Scope)` share one wildcard entry, tracked via `wildcardRefCount` in `ops.frontendStates`. `deleteWildcard` removes the BPF entry only when the last parent frontend is deleted or becomes ineligible.

## 3. Wildcard Zero-Address Entries (`NodePort`, `HostPort`)

`SVCTypeNodePort` and `SVCTypeHostPort` frontends can use an unspecified zero address (`netip.IPv4Unspecified()` / `0.0.0.0` or `netip.IPv6Unspecified()` / `::`) to match any node IP for that port/protocol.

- **Surrogate detection (`pkg/loadbalancer/maps/types.go`):** `Service4Key.IsSurrogate()` and `Service6Key.IsSurrogate()` return `true` when `GetAddress().IsUnspecified()`.
- **Routability (`bpf_reconciler.go`):** `isRoutable` is explicitly `false` when `svcKey.IsSurrogate()` is `true`.

## 4. `LocalRedirect`

`SVCTypeLocalRedirect` sets `serviceFlagLocalRedirect` in the BPF service value flags and is always programmed even when KPR is disabled. It is produced by `CiliumLocalRedirectPolicy` (LRP) in two modes (`pkg/loadbalancer/redirectpolicy/controller.go`):

- **Synthetic frontends** (`AddressMatcher`)
- **Redirected frontends** (`ServiceMatcher`)

### 4.a `AddressMatcher` Synthetic Frontends

In `LRPTypeAddressMatcher` mode, there is no existing Kubernetes `Service` or `Frontend` to match against:

- **Creation:** When matching local pods exist, the LRP controller calls `Writer.UpsertFrontend` to create synthetic `Frontend` entries with `Type: SVCTypeLocalRedirect` and `ServiceName: lrpServiceName` for each address in `lrp.FrontendMappings`.
- **Conflict protection:** If a non-`SVCTypeLocalRedirect` frontend already owns the address, the controller refuses to override it.
- **Fallback:** When `len(pods) == 0`, the controller deletes the synthetic `SVCTypeLocalRedirect` frontend (only if owned by `lrpServiceName`) so traffic falls back.

## 4.b `ServiceMatcher` Redirected Frontends

In `LRPTypeServiceMatcher` mode, the LRP targets an existing Kubernetes `Service`:

- **Redirection:** The LRP controller watches `SVCTypeClusterIP` frontends matching `lrp.ServiceID` (`FrontendByServiceName`) and calls `Writer.SetRedirectTo(wtxn, fe, &lrpServiceName)` when `shouldRedirectFrontend` is true (or `nil` to clear).
- **Backend resolution (`pkg/loadbalancer/writer/writer.go`):** When `fe.RedirectTo != nil`, `Writer` resolves backends from `*fe.RedirectTo` instead of `fe.ServiceName`.
- **BPF reconciliation (`bpf_reconciler.go`):** The `Frontend` keeps `fe.Type == SVCTypeClusterIP`, but `BPFOps` overrides `svcType = SVCTypeLocalRedirect` when `fe.RedirectTo != nil`, programming `serviceFlagLocalRedirect` into the BPF map.

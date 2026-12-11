# TODO: Per-Process Rule-Based Policy Routing & Endpoint Selection

## Problem Statement

Currently, `gh::Interface::PolicyRule` ([src/interface/InterfaceCommonTypes.hpp](../../../src/interface/InterfaceCommonTypes.hpp)) binds a process (via executable path, `ProcessSequence`, or `ProcessSubtree`) to a **single flat `RoutingAction`**:

- `ByPassRoute`
- `DiscardRoute`
- `EndpointRoute` (one fixed `VpnEndpoint`)
- `DnsForwardRoute` (one fixed `DnsPacketEndpoint`)
- `VpnSplitRoute` (internal C++ callback `gh::VpnSplitRule`)

This model is too coarse for real-world per-application routing scenarios:

1. **All-or-nothing per-process routing**: A single process (e.g., `chrome.exe`, `code.exe`, a terminal, or a game) cannot route some destinations through Endpoint A, others through Endpoint B, local/LAN destinations via `ByPass`, and specific traffic (e.g., QUIC `UDP:443` or DoH) via `Discard`.
2. **Ad-hoc internal callbacks (`VpnSplitRoute`)**: Splitting traffic within a single process currently requires writing a bespoke C++ `VpnSplitRule::Callback` (used for the VPN process's own `UdpDynMux` / `DnsUpstream` local ports, and for `dnscache`'s `UDP:53` vs DoH port split). Upper applications cannot express per-process rules declaratively through `PlatformInterface`.
3. **No policy-level LAN / subnet bypass**: `RoutingModeWinDivert` removed early `is_link_local()` and `InSameSubnet()` bypass checks so local routing can be controlled cleanly at the policy level. Without destination-aware rules inside a process policy, proxied processes cannot selectively bypass local subnets or private CIDRs.
4. **Single fixed endpoint per policy**: `EndpointRoute` points to a single `VpnEndpoint` with no support for multi-endpoint selection, priority failover, health-aware fallback, or destination-based endpoint steering.

---

## Proposed Architecture: Composable Per-Process Policy Rules

Extend `PolicyRule` so a process policy can hold either a simple flat action (fast path, backward compatible) or an **ordered rule chain** evaluated against each new flow's connection tuple (`ConnectionTracker::ConnectionKey`) and runtime context, producing a routing decision and selecting an endpoint dynamically.

```mermaid
flowchart LR
    Conn["New Flow<br/>(ConnectionKey)"] --> Flow["FlowTracker<br/>(Key -> PID)"]
    Flow --> Tree["ProcessTreeTracker<br/>(PID -> ProcessPolicy)"]
    Tree --> Eval["PolicyEvaluator<br/>(Ordered Rules: Matchers -> Decision)"]

    Eval -->|"ByPass"| ActBypass["ByPassRoute"]
    Eval -->|"Discard"| ActDiscard["DiscardRoute"]
    Eval -->|"DnsForward"| ActDns["DnsForwardRoute"]
    Eval -->|"SelectEndpoint"| EpSel["EndpointSelector<br/>(Direct / Failover / RTT / Hash)"]

    EpSel -->|"Healthy"| ActEp["EndpointRoute(VpnEndpoint)"]
    EpSel -->|"None Available"| Fallback["Fallback Action<br/>(Discard or ByPass)"]
```

---

## 1. Rule Model & Match Predicates

A **Process Policy** consists of:
- **`Scope`**: `SingleProcess` or `ProcessSubtree` (unchanged).
- **`Rules`**: Ordered list of `{ Id/Name, Matcher, Decision }` evaluated top-to-bottom (**first match wins**).
- **`DefaultDecision`**: Terminal action when no rule matches (defaults to `ByPassRoute`).

### Matchable Flow & Context Attributes

All core network fields are already parsed into `ConnectionTracker::ConnectionKey` (`Ip4TcpKey`, `Ip6TcpKey`, `Ip4UdpKey`, `Ip6UdpKey`, `IcmpKey`, `Icmp6Key`):

| Category | Matcher | Examples |
| :--- | :--- | :--- |
| **Destination IP / CIDR** | Exact IPv4/IPv6, CIDR prefix, or reference to a named/shared `IpSet` | `10.0.0.0/8`, `fe80::/10`, `@lan-subnets`, `@geoip-cn`, `@corp-ips` |
| **Destination Port** | Single port, port range, or port list | `53`, `443`, `853`, `8000-8999` |
| **Source IP / Local Port** | Local IP/CIDR or local port (also covers `VpnSplitRule` local-port use cases) | Local UDP port bound by `UdpDynMux` / `DnsUpstream` |
| **Protocol & Address Family** | Transport protocol and IP version | `TCP`, `UDP`, `ICMP`, `ICMPv6`, `IPv4`, `IPv6` |
| **Domain / Tag (Optional)** | Match destination IP against a reverse IP-to-domain / tag cache populated by `DnsForwarder` (`OnDnsQueryResult`) | `*.internal.corp`, `*.example.com` |
| **Dynamic Built-in Sets** | Engine-maintained sets updated automatically from OS state | `@same-subnet` / `@local-interfaces` (via `InterfaceMonitor`), `@private-ip`, `@link-local` |

### Logical Combinators

Matchers should be composable via algebraic expressions:
- `AllOf(Matcher...)` (logical AND)
- `AnyOf(Matcher...)` (logical OR)
- `Not(Matcher)` (logical NOT)

For example:
- `dnscache` hijacking becomes a declarative rule chain:
  1. `AllOf(Proto(UDP), DstPort(53))` → `DnsForward(dnsListener)`
  2. `AnyOf(AllOf(Proto(TCP|UDP), DstPort(443)), AllOf(Proto(TCP), DstPort(853)))` → `DohAction`
  3. Default → `ByPass`
- Browser split routing:
  1. `DstIpSet(@same-subnet)` → `ByPass`
  2. `AllOf(Proto(UDP), DstPort(443))` → `Discard` (disable QUIC if desired)
  3. `DstIpSet(@corp-domains)` → `SelectEndpoint(CorpFailoverGroup)`
  4. Default → `SelectEndpoint(DefaultVpn)`

---

## 2. Routing Decisions & Endpoint Selection

Each matched rule produces a **Decision**:

- **`ByPass`**: Route directly outside the VPN.
- **`Discard`**: Silently drop packets.
- **`DnsForward`**: Forward packets to a `gh::DnsPacketEndpoint`.
- **`SelectEndpoint`**: Resolve a concrete `VpnEndpoint` using a configurable selection strategy:
  1. **Direct**: Single `VpnEndpoint` with an explicit unavailable-endpoint fallback (`Discard` for fail-closed, or `ByPass` for fail-open).
  2. **Priority / Failover Group**: Ordered list of `VpnEndpoint`s; selects the first session whose state is `TunnelState::Running`, falling back down the list and finally to the configured fallback action if all are down.
  3. **Lowest-RTT Group (Future)**: Selects the active endpoint with the lowest `VpnTrafficStats::RttMs` (with hysteresis to avoid flapping).
  4. **Sticky / Hash Load-Balancing (Future)**: Consistent hash on `DstIp` (or `(DstIp, DstPort)`) across healthy endpoints in a group so multi-connection sessions to the same destination stay on one exit IP.

---

## 3. Performance, Indexing & Lifecycle

- **Per-flow evaluation only**: Rules run only on `ConnectionTracker` misses (`RoutingMode::SelectOutput`), never per packet. Active flows continue hitting `_OutputTable` / `_InputTable` directly.
- **Compiled immutable rule sets**:
  - Compile user-facing rule definitions into a read-optimized `CompiledPolicy` (`std::shared_ptr<const CompiledPolicy>`) shared across processes and subtrees.
  - Index large CIDR / `IpSet` collections using IPv4/IPv6 radix tries (prefix trees) or sorted intervals for $O(\text{prefix})$ lookups instead of linear scans.
  - Evaluate cheap checks first (protocol, port) before CIDR trie or IP-set lookups.
- **Lock-free single-threaded execution**:
  - Fits the existing Boost.Asio single-threaded executor model in `src/windows/policy/DESIGN.md`. Heavy compilation of large IP sets can happen off-thread, then swap into `PolicyRegistry` / `ProcessTreeTracker` via `boost::asio::post`.
- **Dynamic updates & conntrack invalidation**:
  - When a rule, named `IpSet`, or endpoint health state changes, existing connections either drain naturally or get re-evaluated via `ConnectionMark::Validate()` (e.g., by tagging `Mark` with a monotonic policy generation/epoch when immediate re-routing is requested).
- **Observability**:
  - Include the matched rule ID/name (and selected endpoint) in `ConnectionMark::GetDescription()` / `TrackedConnectionInfo` so UIs and diagnostics can explain *why* a flow was routed to a given target.

---

## 4. Cross-Platform & API Design Considerations

- **Shared public types in `src/interface/`**:
  - Define the rule/matcher/selector types as zero-dependency C++23 value types (`std::variant` / structs) in `src/interface/InterfaceCommonTypes.hpp`.
  - Keep `PolicyEvaluator` platform-agnostic (e.g., in `src/application/` or a dedicated `src/policy/` module) so both Windows (`PolicySelector`) and Android (`FlowPolicyResolver` / future Android policy engine) can share the exact same evaluation engine.
- **Backward compatibility**:
  - Preserve simple flat `PolicyRule` construction (`ByPassRoute`, `DiscardRoute`, `EndpointRoute`, `VpnSplitRoute`, `DnsForwardRoute`) alongside complex rule chains so existing callers and tests do not break.

---

## 5. Open Design Questions

1. **Subtree inheritance vs. child overrides**: Under the current *Policy Non-Collision Constraint* (`src/windows/policy/README.md`), a `ProcessSubtree` policy dominates all descendants. With complex rules, should a child process rule be able to *prepend* to or *override* an inherited subtree policy (e.g., `code.exe` subtree routes via VPN, but child `git.exe` has a custom rule)?
2. **Domain matching ownership**: Should IP-to-domain resolution caches live inside the C++ engine (automatically updated by `DnsForwarder`) or be pushed by the upper application as dynamic named `IpSet`s?
3. **Live policy reload semantics**: When a process's rule chain or an `IpSet` changes while flows are active, should existing conntrack entries keep their original mark (graceful drain) or be invalidated immediately (per-rule or global epoch)?
4. **Programmatic vs. declarative split rules**: Should `VpnSplitRoute` remain as a low-level hook for dynamic runtime ports (`UdpDynMux` / `DnsUpstream`), while `dnscache` migrates to a declarative rule chain?

---

## 6. Suggested Incremental Migration Path

1. **Core AST & Evaluator**: Add matcher, `IpSet` (with IPv4/IPv6 prefix trie), decision, and `PolicyEvaluator` in a platform-agnostic library with thorough unit tests (combinators, CIDR matching, port ranges, precedence).
2. **Interface & Windows Integration**: Expose rule-chain policies in `src/interface/InterfaceCommonTypes.hpp` and integrate `PolicyEvaluator` into `PolicyRegistry`, `ProcessTreeTracker`, and `PolicySelector`.
3. **Named & Dynamic IP Sets**: Add `AddIpSet` / `UpdateIpSet` / `RemoveIpSet` APIs and wire built-in dynamic sets (e.g., `@same-subnet` from `InterfaceMonitor`).
4. **Endpoint Selection Strategies**: Implement `EndpointSelector` (Direct with fail-closed/fail-open, Priority/Failover, and optional RTT/hash modes) integrated with `VpnClientSession` state.
5. **Diagnostics & Cleanup**: Expose matched rule metadata in `GetConnections()`, and optionally migrate `dnscache` routing onto declarative per-process rules.


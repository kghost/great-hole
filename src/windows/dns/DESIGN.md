# Windows WinDivert DNS Glue Internal Design (`src/windows/dns`)

This document describes the internal architecture and design decisions of `gh::windows::dns::WinDivertDnsBridge` in `src/windows/dns`.

---

## 1. Purpose & Separation of Concerns

`src/windows/dns` isolates all Windows WinDivert-specific DNS interception policy from cross-platform `src/dns` (`omni-dns`) and `src/windows/policy`:

- `src/dns` (`DnsForwarder`, `DnsEndpointListener`) remains a pure transport/routing DNS forwarder without Windows `dnscache`, `DohAction`, or system-DNS logic.
- `src/windows/policy` (`ProcessTreeTracker`, `PolicySelector`) stores and propagates `Interface::ProcessPolicy` (including `DnsPolicy`) without inspecting ports or DNS server sets.
- `src/windows/network` (`InterfaceMonitor` / `WindowsSystemDnsMonitor`) provides lock-free $O(\log N)$ on-the-fly `IsSystemDnsServer()` queries on the Boost.Asio fiber thread.
- `src/windows/dns` (`WinDivertDnsBridge`) glues these components together for both `dnscache` hijacking and per-process `FullNat` DNS redirection.

---

## 2. Lifecycle (`ServiceBase`)

1. **`DoStart()`**:
   - Validates `ForwarderConfig.Listeners`: allows 0 entries (injects `DnsEndpointListenerConfiguration{}`) or 1 `DnsEndpointListenerConfiguration{}`; rejects any other configuration with `std::errc::invalid_argument`.
   - Constructs and starts `gh::dns::DnsForwarder` (passing `_VpnSplitRule` so upstream bound local ports are routed properly).
   - Registers `*this` as a `SplitRule::Callback` on `_DnsCacheSplitRule`.
   - Calls `DnsCacheServiceMonitor::TryFlushWindowsDnsCache(_Executor)` asynchronously off the event loop to evict stale OS DNS cache entries.
2. **`DoWork()`**:
   - Suspends on `_Service.value()._Stop.GetFiberCancelEvent()`.
3. **`DoGracefulStop()`**:
   - Unregisters `*this` from `_DnsCacheSplitRule` (also guarded in `~WinDivertDnsBridge()`).
   - Stops and resets `_DnsForwarder` (invalidating any cached `DnsForwardRoute` weak pointers in `ConnectionTracker`).
   - Calls `DnsCacheServiceMonitor::TryFlushWindowsDnsCache(_Executor)` to restore clean OS DNS resolution.

---

## 3. Packet-Level Routing Rules

### 3.1 Scenario 1 — `dnscache` (`Resolve`)

Evaluated when `PolicySelector` resolves `SplitRoute{DnsCacheSplitRule}`:
- First checks `_SystemDnsMonitor.IsSystemDnsServer(RemoteAddress)`. Any non-system destination immediately returns `std::nullopt` (`ByPassRoute`).
- For system DNS destinations:
  - `Ip4UdpKey` / `Ip6UdpKey` with `RemotePort == 53` → `Interface::DnsForwardRoute{_DnsForwarder->GetEndpointListener()}`.
  - `Ip4TcpKey` / `Ip6TcpKey` with `RemotePort == 53` → `Interface::DiscardRoute{}`.
  - `Ip4TcpKey` / `Ip6TcpKey` (`443`, `853`) and `Ip4UdpKey` / `Ip6UdpKey` (`443`) → `_Config.DohAction`.

### 3.2 Scenario 2 — Per-Process DNS Policy (`SelectProcessDnsAction`)

Evaluated by `RoutingModeWinDivert::SelectOutput` before `ProcessPolicy::Action` whenever `policy.DnsPolicy.has_value()`:
- Matches only `Ip4UdpKey`, `Ip4TcpKey`, `Ip6UdpKey`, and `Ip6TcpKey` with `RemotePort == 53` and `_SystemDnsMonitor.IsSystemDnsServer(RemoteAddress)`.
- **IPv4**: If `Ip4DnsServers` is non-empty, locks `dnsPolicy.Endpoint` and requires `tunIp4`. Returns `Action(Mark::RouteVia{session}, FullNat4{.LocalAddress = *tunIp4, .RemoteAddress = Ip4DnsServers[0]})` (preserving port `53` via `RemotePort = std::nullopt`), or `Mark::Discard` if the endpoint expired or `tunIp4` is missing.
- **IPv6**: If `Ip6DnsServers` is non-empty, performs the symmetric `FullNat6` rewrite. If `Ip6DnsServers` is empty while `Ip4DnsServers` is non-empty, returns `Mark::Discard` so dual-stack resolvers immediately fall back to IPv4 `:53`.
- Non-matching flows return `std::nullopt`, allowing `RoutingModeWinDivert` to apply `ProcessPolicy::Action` normally.

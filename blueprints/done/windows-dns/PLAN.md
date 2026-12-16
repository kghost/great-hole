# DONE: Windows WinDivert DNS Glue Module (`src/windows/dns`) & Tunnel DNS Full-NAT Plan

Create a dedicated Windows DNS glue module at `src/windows/dns` (`namespace gh::windows::dns`, CMake target `great-hole-windows-dns`) that bridges WinDivert packet routing (`RoutingModeWinDivert`) with `DnsForwarder` (`src/dns`) and per-process DNS policy (`ProcessPolicy::Dns`), querying system DNS server addresses **on the fly** from `InterfaceMonitor`.

This plan merges and supersedes `blueprints/tunnel-dns-fullnat/PLAN.md`.

---

## Motivation & Module Boundaries

Currently, Windows-specific DNS hijacking concerns are split across `src/dns` and `src/windows`:
- `DnsEndpointListener` (in cross-platform `src/dns`) implements `SplitRule::Callback` with hardcoded Windows `dnscache` port rules (`UDP:53`, `TCP/UDP:443`, `TCP:853`) and does not check whether the destination is a system DNS server or handle `TCP:53`.
- `RoutingModeWinDivert` directly constructs/starts `DnsForwarder` and flushes the Windows `Dnscache` resolver cache.
- `DohAction` lives on cross-platform `DnsForwarderConfiguration` even though it is Windows WinDivert-specific.
- Per-process DNS redirection (`FullNat4` / `FullNat6`) also needs to identify system DNS destinations on `UDP:53` / `TCP:53` without leaking Windows DNS logic into `PolicySelector`, `VpnClient`, or Android.

Introducing `src/windows/dns` establishes clean boundaries:
- **`src/dns` (`omni-dns`)**: Pure cross-platform DNS forwarding engine (`DnsForwarder`, `DnsRouter`, `DnsUpstream`, `DnsListener`, and a transport-only `DnsEndpointListener` without `Dnscache` policy, `SplitRule::Callback`, or `DohAction`).
- **`src/windows/network` (`great-hole-windows-network`)**: Exposes `WindowsSystemDnsMonitor` (implemented by `InterfaceMonitor`) for $O(\log N)$ on-the-fly system DNS server checks.
- **`src/windows/policy` (`great-hole-windows-policy`)**: Stores and resolves `Interface::ProcessPolicy` (including optional `ProcessPolicy::Dns`) with **zero DNS-specific logic**.
- **`src/windows/dns` (`great-hole-windows-dns`)**: All Windows WinDivert ↔ DNS glue for both scenarios (`dnscache` `SplitRoute` and per-process `ProcessPolicy::Dns` `FullNat`), plus `DnsForwarder` lifecycle and `Dnscache` cache flushing.
- **`src/windows` (`great-hole-windows`)**: `RoutingModeWinDivert` delegates DNS lifecycle and per-connection DNS routing decisions to `src/windows/dns`.

---

## Two Core Scenarios & Architecture Overview

```mermaid
flowchart TD
    subgraph Monitor ["src/windows/network"]
        IFMon["InterfaceMonitor<br/>(implements WindowsLocalAddressMonitor<br/>& WindowsSystemDnsMonitor)"]
    end

    subgraph WinDns ["src/windows/dns (great-hole-windows-dns)"]
        Bridge["WinDivertDnsBridge<br/>(ServiceBase + SplitRule::Callback)"]
        Bridge -->|"IsSystemDnsServer(ip)"| IFMon
    end

    subgraph Scenario1 ["Scenario 1: dnscache Service (SplitRoute)"]
        DnsCache["dnscache Process<br/>(PolicyEngine -> SplitRoute{DnsCacheSplitRule})"]
        DnsCache -->|"Resolve(key)"| Bridge
        Bridge -->|"UDP:53 -> SystemDNS"| DnsFwdRoute["DnsForwardRoute{DnsEndpointListener}<br/>-> DnsForwarder -> DnsRouter -> DnsUpstream"]
        Bridge -->|"TCP:53 -> SystemDNS"| TcpDiscard["DiscardRoute"]
        Bridge -->|"TCP/UDP:443, TCP:853 -> SystemDNS"| DohAct["DohAction<br/>(ByPass / Discard / EndpointRoute)"]
        Bridge -->|"Other / Non-SystemDNS"| S1Bypass["ByPassRoute"]
    end

    subgraph Scenario2 ["Scenario 2: Per-Process DNS Policy (ProcessPolicy::Dns)"]
        App["Chrome / Electron / Policy App<br/>(ProcessPolicy{Action, Scope, DnsPolicy})"]
        RMWD["RoutingModeWinDivert::SelectOutput"]
        CT["ConnectionTracker<br/>(Output: FullNat4/6 | Input: Reverse FullNat)"]
        Tunnel["DnsPolicy.Endpoint<br/>(VpnClientSession)"]

        App -->|"HostIP:SrcPort -> SystemDNS:53<br/>(UDP or TCP)"| RMWD
        RMWD -->|"SelectProcessDnsAction(key, dnsPolicy, tunIps)"| Bridge
        Bridge -->|"UDP/TCP:53 to SystemDNS<br/>& DnsPolicy has matching server"| CT
        CT -->|"TunIP:NatPort -> DnsPolicy.Server:Port"| Tunnel
        Bridge -->|"Non-SystemDNS or Non-53"| NormalAction["Normal ProcessPolicy::Action<br/>(Snat4/6, Bypass, etc.)"]
    end
```

### Scenario 1: `dnscache` Service (`DnsCacheSplitRule`)

1. `PolicyEngine` + `DnsCacheServiceMonitor` already binds `SplitRoute{DnsCacheSplitRule}` (`PolicyScope::SingleProcess`) to the Windows `Dnscache` service process and tracks restarts automatically.
2. `WinDivertDnsBridge` registers itself as a `SplitRule::Callback` on `DnsCacheSplitRule` in `DoStart()` and unregisters in `DoGracefulStop()`.
3. In `Resolve(const ConnectionTracker::ConnectionKey& key)`:
   - First checks `_SystemDnsMonitor.IsSystemDnsServer(RemoteAddress)`. If `false`, returns `std::nullopt` (`ByPassRoute`).
   - **`UDP:53` to a system DNS server**: returns `Interface::DnsForwardRoute{dnsEndpointListener}`. Packets flow through `TunPipeline` → `DnsEndpointListener` → `DnsRouter` → `DnsUpstream`, and replies are synthesized back through `ConnectionTracker` → `EndpointWinDivert`.
   - **`TCP:53` to a system DNS server**: returns `Interface::DiscardRoute{}` (prevents out-of-band `TCP:53` fallback leaks; full upstream TCP retry / EDNS0 clamping is tracked separately in `blueprints/problems/dns-edns0-and-tcp53-fallback/README.md`).
   - **DoH (`TCP/UDP:443`) and DoT (`TCP:853`) to a system DNS server**: returns configured `WinDivertDnsConfiguration::DohAction` (`ByPassRoute`, `DiscardRoute`, or `EndpointRoute`).
   - **All other flows** (mDNS `:5353`, LLMNR `:5355`, non-DNS ports, or non-system DNS IPs): returns `std::nullopt` (falls back to `ByPassRoute`).

### Scenario 2: Per-Process DNS Policy (`ProcessPolicy::Dns` + `FullNat4` / `FullNat6`)

For any process whose resolved `ProcessPolicy` has `DnsPolicy` set (`std::optional<ProcessPolicy::Dns>`), redirect its direct `UDP:53` and `TCP:53` queries **targeting system-configured DNS servers** (e.g. Chrome/Electron's built-in async DNS client) via **`FullNat4` / `FullNat6`** (SNAT + DNAT) in `ConnectionTracker` to `DnsPolicy->Ip4DnsServers` / `DnsPolicy->Ip6DnsServers` through `DnsPolicy->Endpoint`:

```mermaid
flowchart LR
    App["Chrome / Electron<br/>(ProcessPolicy with DnsPolicy)"]
    CT_Out["ConnectionTracker<br/>(Output: FullNat4 / FullNat6)"]
    Tunnel["DnsPolicy.Endpoint<br/>(VpnClientSession)"]
    PresetDNS["DnsPolicy Target DNS<br/>(e.g. 1.1.1.1:53)"]
    CT_In["ConnectionTracker<br/>(Input: Reverse FullNat)"]

    App -->|"HostIP:SrcPort -> SystemDNS:53<br/>(UDP or TCP)"| CT_Out
    CT_Out -->|"TunIP:NatPort -> PresetDNS:53"| Tunnel
    Tunnel --> PresetDNS
    PresetDNS -->|"PresetDNS:53 -> TunIP:NatPort"| Tunnel
    Tunnel --> CT_In
    CT_In -->|"SystemDNS:53 -> HostIP:SrcPort"| App
```

Key properties:
1. **Per-process `ProcessPolicy::Dns` (instead of per-`VpnEndpoint`)**:
   - Defined in `src/interface/InterfaceWin32.hpp`:
     ```cpp
     struct ProcessPolicy {
       enum class PolicyScope : std::uint8_t { SingleProcess, ProcessSubtree };

       struct Dns {
         std::vector<Ip4Address> Ip4DnsServers;
         std::vector<Ip6Address> Ip6DnsServers;
         VpnEndpoint Endpoint;
       };

       RoutingAction Action;
       PolicyScope Scope = PolicyScope::SingleProcess;
       std::optional<Dns> DnsPolicy;
     };
     ```
   - Keeps `PlatformInterface::AddEndpoint`, `VpnClient`, `VpnClientSession`, and Android completely untouched.
   - Allows per-process flexibility (e.g. different DNS servers or even a different DNS tunnel endpoint per process/subtree, and automatic inheritance across `ProcessSubtree` via `ProcessTreeTracker`).
2. **Dedicated `Selector::Action::FullNat4` / `FullNat6`**:
   - Keeps `Snat4` / `Snat6` unchanged for standard tunnel traffic.
   - Because `ConnectionNatEntry` already stores full `Key` and `NatKey` 4-tuples, `_InputTable` lookup and ephemeral port collision resolution (`49152–65535`) automatically handle multiple system DNS servers collapsing onto one target DNS server.
3. **Hijack only system-set DNS servers (on the fly)**:
   - `WinDivertDnsBridge::SelectProcessDnsAction(key, dnsPolicy, tunIp4, tunIp6)` checks `RemotePort == 53` (UDP or TCP) **and** `_SystemDnsMonitor.IsSystemDnsServer(RemoteAddress)`.
   - Explicit queries to non-system DNS servers (e.g. `dig @8.8.8.8`, `nslookup example.com 1.1.1.1`) are **not** DNAT'd and fall through to the process's normal `ProcessPolicy::Action` (e.g. `Snat4` / `Snat6` via `EndpointRoute`).
4. **IPv6 fallback & expired endpoint safety**:
   - If `dnsPolicy.Endpoint` has expired (`lock() == nullptr`) or the required tunnel IP family is missing: return `Mark::Discard{}`.
   - If a system IPv6 DNS server is targeted on `:53` and `dnsPolicy.Ip6DnsServers` is empty while `dnsPolicy.Ip4DnsServers` is non-empty: return `Mark::Discard{}` so dual-stack clients (Chrome/Electron) immediately fall back to IPv4 `:53`.
   - If `dnsPolicy` has no server for the packet's family (and no IPv4 fallback): return `std::nullopt` (fall through to `ProcessPolicy::Action`).
5. **Both `UDP:53` and `TCP:53` handled at L3/L4**:
   - Truncated responses (`TC=1`) retrying over `TCP:53` work automatically with zero userspace TCP stack changes.

---

## On-the-Fly System DNS Query Interface (`InterfaceMonitor`)

Instead of passing a static `SystemDnsServers` list from the upper application, `InterfaceMonitor` exposes a live, hot-path-safe query interface:

### New Pure Virtual Interface (`src/windows/network/WindowsSystemDnsMonitor.hpp`)

```cpp
namespace gh {

class WindowsSystemDnsMonitor {
public:
  explicit WindowsSystemDnsMonitor() = default;
  virtual ~WindowsSystemDnsMonitor() = default;

  WindowsSystemDnsMonitor(const WindowsSystemDnsMonitor&) = delete;
  WindowsSystemDnsMonitor(WindowsSystemDnsMonitor&&) = delete;
  auto operator=(const WindowsSystemDnsMonitor&) -> WindowsSystemDnsMonitor& = delete;
  auto operator=(WindowsSystemDnsMonitor&&) -> WindowsSystemDnsMonitor& = delete;

  [[nodiscard]] virtual auto IsSystemDnsServer(const boost::asio::ip::address_v4& address) const -> bool = 0;
  [[nodiscard]] virtual auto IsSystemDnsServer(const boost::asio::ip::address_v6& address) const -> bool = 0;
};

} // namespace gh
```

### `InterfaceMonitor` Implementation Details

- `InterfaceMonitor` inherits from `WindowsSystemDnsMonitor` alongside `ServiceBase` and `WindowsLocalAddressMonitor`.
- Maintains cached lookup sets:
  ```cpp
  std::set<boost::asio::ip::address_v4> _SystemDnsServers4;
  std::set<boost::asio::ip::address_v6> _SystemDnsServers6;
  ```
- **Population & Refresh**:
  - Updated inside `QueryAddresses()` from `pCurr->FirstDnsServerAddress` (and rebuilt whenever `Refresh()` runs).
  - Skip loopback DNS addresses (`127.0.0.0/8`, `::1`) and skip disconnected/down adapters (`OperStatus != IfOperStatusUp`) so stale offline-adapter DNS servers are not falsely matched.
  - Because Windows IP Helper has no `NotifyDnsServerChange` callback, `HandleInterfaceChangeEvent` (on add/delete/connected-state change) and `HandleAddressChangeEvent` (on add/delete) trigger a lightweight `RefreshDnsServers()` pass so Wi-Fi/Ethernet switches and DHCP renewals update `_SystemDnsServers4` / `_SystemDnsServers6` automatically.
- **Hot-path performance**: `IsSystemDnsServer()` is an in-memory $O(\log N)$ lookup on the single-threaded Boost.Asio fiber loop with zero OS API calls per packet.
- **Testability**: Unit tests in `src/windows/dns/tests` and `src/windows/tests` can inject a trivial `StubSystemDnsMonitor` without touching Windows IP Helper APIs.

---

## Upper-Application Configuration Audit

All configuration changes are scoped cleanly to `src/interface/InterfaceWin32.hpp` (plus removing the Win32-only `DohAction` field from `src/interface/InterfaceCommonTypes.hpp`):

```cpp
// src/interface/InterfaceWin32.hpp
struct WinDivertDnsConfiguration {
  DnsForwarderConfiguration ForwarderConfig;
  RoutingAction DohAction = ByPassRoute{};
};
```

| Config Item | API / Struct | Change | Notes |
| :--- | :--- | :--- | :--- |
| **`ProcessPolicy::Dns`** (`Ip4DnsServers`, `Ip6DnsServers`, `Endpoint`) | `ProcessPolicy::DnsPolicy` (`InterfaceWin32.hpp`) | **Add** | Needed for **Scenario 2**. Passed via existing `AddPathPolicy`, `AddProcessPolicy`, and `LaunchWithPolicy` APIs (defaults to `std::nullopt`). |
| **`WinDivertDnsConfiguration`** (`ForwarderConfig`, `DohAction`) | `PlatformInterfaceWin32::StartVpnWinDivert(...)` | **Add / Replace** | Wraps pure `DnsForwarderConfiguration` (`Upstreams`, `DefaultRoute`, `Routes`) + Windows-only `DohAction` (default `ByPassRoute{}`). Replaces `const DnsForwarderConfiguration&` parameter on `StartVpnWinDivert`. |
| **`DohAction`** on `DnsForwarderConfiguration` | `InterfaceCommonTypes.hpp` | **Remove** | Moved into `WinDivertDnsConfiguration` in `InterfaceWin32.hpp` so `DnsForwarderConfiguration` stays cross-platform. |
| **`DnsForwarderCallbacks&`** | `StartVpnWinDivert(...)` | **Keep** | Needed for `OnDnsQueryResult(upstream, domain, results)` notifications. |
| **`PlatformInterface::AddEndpoint(...)`** | `Interface.hpp` | **Unchanged** | No DNS parameters needed on endpoints. |
| **`SystemDnsServers`** | ~~`StartVpnWinDivert` / `DnsForwarderConfiguration`~~ | **NOT Needed** | Queried dynamically on the fly from `InterfaceMonitor` (`WindowsSystemDnsMonitor`). |
| **`Listeners`** | `WinDivertDnsConfiguration::ForwarderConfig.Listeners` | **Empty on Windows** | Upper app leaves `Listeners` empty on Windows; `WinDivertDnsBridge` automatically injects `DnsEndpointListenerConfiguration{}`. |
| **`Dnscache` `TCP:53` action** | Internal (`WinDivertDnsBridge`) | **NOT Needed** | Always `DiscardRoute{}` when targeting a system DNS server. |
| **`Dnscache` PID / `SplitRule`** | Internal (`PlatformContext` + `PolicyEngine`) | **NOT Needed** | Already tracked internally by `DnsCacheServiceMonitor` and `PolicyEngine`. |

---

## Step-by-Step Implementation Plan

Each step is independently buildable, unit-tested, and reviewable before proceeding to the next.

### Step 1: Add `Selector::Action::FullNat4` / `FullNat6` in `ConnectionTracker` (`src/application`)

- [x] **`src/application/ConnectionTracker.hpp`**:
  - Keep `Snat4` and `Snat6` unchanged, and add `FullNat4` / `FullNat6`:
    ```cpp
    struct FullNat4 {
      boost::asio::ip::address_v4 LocalAddress;
      std::optional<uint16_t> LocalPort;
      boost::asio::ip::address_v4 RemoteAddress;
      std::optional<uint16_t> RemotePort;
    };

    struct FullNat6 {
      boost::asio::ip::address_v6 LocalAddress;
      std::optional<uint16_t> LocalPort;
      boost::asio::ip::address_v6 RemoteAddress;
      std::optional<uint16_t> RemotePort;
    };
    ```
  - Update `Action::Nat` to `std::variant<std::monostate, Snat4, Snat6, FullNat4, FullNat6>` and add `Action` constructors for `FullNat4` / `FullNat6`.
  - Add `bool IsFullNat = false;` (or `enum class NatMode : uint8_t { Snat, FullNat }`) to `ConnectionNatEntry` so pure-SNAT packets avoid touching `DestIp`/`DestPort` without doubling `TrackedConnectionEntry` variant alternatives.
  - Add `ApplyFullNat` (or extend `ApplyNat` dispatching on `IsFullNat`).
- [x] **`src/application/ConnectionTracker.cpp`**:
  - **`BuildNatKey`**:
    - For `FullNat4` / `FullNat6` (`if constexpr (requires { nat.RemoteAddress; })`):
      - Set `result.RemoteAddress = nat.RemoteAddress`.
      - For TCP/UDP keys (`requires { result.RemotePort; }`), set `result.RemotePort = nat.RemotePort.value_or(orig.RemotePort)`.
    - Existing `_InputTable.contains(result)` check + ephemeral `LocalPort` fallback (`49152–65535`) automatically prevents collisions.
  - **`ApplyFullNat`** (for `Ip4TcpKey`, `Ip4UdpKey`, `Ip6TcpKey`, `Ip6UdpKey`):
    - **Output (`ConnectionDirectionOutput`)**: rewrite `SrcIp:SrcPort` → `nat.LocalAddress:LocalPort` **and** `DestIp:DestPort` → `nat.RemoteAddress:RemotePort`, updating IPv4 header checksum and TCP/UDP pseudo-header checksums with combined deltas.
    - **Input (`ConnectionDirectionInput`)**: rewrite `DestIp:DestPort` → `entry.Key.LocalAddress:LocalPort` **and** `SrcIp:SrcPort` → `entry.Key.RemoteAddress:RemotePort`, updating checksums identically.
    - Guard IPv4 UDP optional zero checksum (`if (udp->Checksum != 0)`) and handle RFC 768 `0x0000 -> 0xFFFF` if needed.
  - Update `LookupAndUpdate` `std::visit` on `action.Nat` to handle `FullNat4` / `FullNat6` and set `IsFullNat = true` on `ConnectionNatEntry`.
- [x] **Verify**: Extend `src/application/tests/TestConnectionTracker.cpp` with `FullNat4` / `FullNat6` round-trip tests (IPv4/IPv6 UDP & TCP, custom remote port, checksum validation, and `_InputTable` port-collision auto-remapping).

---

### Step 2: Public Interface & Policy Plumbing (`src/interface`, `src/windows/policy`)

- [x] **`src/interface/InterfaceCommonTypes.hpp`**:
  - Remove `RoutingAction DohAction = ByPassRoute{};` from `DnsForwarderConfiguration`.
- [x] **`src/interface/InterfaceWin32.hpp`**:
  - Add `ProcessPolicy::Dns` and `std::optional<Dns> DnsPolicy;` to `ProcessPolicy`.
  - Add `struct WinDivertDnsConfiguration { DnsForwarderConfiguration ForwarderConfig; RoutingAction DohAction = ByPassRoute{}; };`.
  - Update `PlatformInterfaceWin32::StartVpnWinDivert` to take `const WinDivertDnsConfiguration& dnsConfig`.
- [x] **`src/windows/policy/ProcessTreeTracker.hpp` / `.cpp` & `PolicySelector.hpp` / `.cpp`**:
  - Add `GetPolicy(Interface::ProcessId process) -> std::optional<Interface::ProcessPolicy>` on `ProcessTreeTracker` (returning the full resolved `ProcessPolicy`, including `DnsPolicy`, while keeping `GetAction` as a thin wrapper if needed).
  - Add a Windows policy resolver interface (e.g. `WindowsPolicyResolverCallback` in `src/windows/policy/` or method `ResolveProcessPolicy(const ConnectionTracker::ConnectionKey& key) -> std::optional<Interface::ProcessPolicy>` on `PolicySelector` alongside `VpnPolicyResolverCallback::ResolvePolicy`) that resolves `SplitRoute` inside `Action` and preserves `DnsPolicy` without adding any DNS logic to `PolicySelector`.
- [x] **Verify**: Extend `src/windows/policy/tests/` to verify `ProcessPolicy::Dns` is preserved on direct policies and inherited across `ProcessSubtree`.

---

### Step 3: On-the-Fly System DNS Query Interface in `InterfaceMonitor` (`src/windows/network`)

- [x] **`src/windows/network/WindowsSystemDnsMonitor.hpp`**:
  - Define pure virtual `gh::WindowsSystemDnsMonitor` with `IsSystemDnsServer(const address_v4&)` and `IsSystemDnsServer(const address_v6&)`.
- [x] **`src/windows/network/InterfaceMonitor.hpp` / `.cpp`**:
  - Inherit `InterfaceMonitor` from `WindowsSystemDnsMonitor`.
  - Maintain `_SystemDnsServers4` and `_SystemDnsServers6` populated in `QueryAddresses()` (excluding loopback addresses and down adapters).
  - Add a lightweight `RefreshDnsServers()` helper invoked on interface/address change events (`HandleInterfaceChangeEvent`, `HandleAddressChangeEvent`) so system DNS sets stay up-to-date across network transitions.
  - Implement `IsSystemDnsServer(const address_v4&)` and `IsSystemDnsServer(const address_v6&)`.
- [x] **Verify**: Add/extend unit tests in `src/windows/network/tests` covering `IsSystemDnsServer` lookup and filtering.

---

### Step 4: Decouple `DnsEndpointListener` & `DnsForwarder` from Windows `dnscache` Policy (`src/dns`)

- [x] **`src/dns/DnsEndpointListener.hpp` / `.cpp`**:
  - Remove `SplitRule::Callback` inheritance, `_DnsCacheSplitRule`, `_DohAction`, and `Resolve()`.
  - Keep `DnsEndpointListener` as a pure packet-level `DnsPacketEndpoint` + `DnsListenerBase` bridging `Packet` I/O (`_QueryPipe` / `_ResponsePipe`) with `DnsRouter`.
- [x] **`src/dns/DnsForwarder.hpp` / `.cpp`**:
  - Remove `dnsCacheSplitRule` constructor parameter and `_DohAction` (keep `_VpnSplitRule` for `DnsUpstream` bound-port routing).
  - Expose `[[nodiscard]] auto GetEndpointListener() const -> std::weak_ptr<DnsPacketEndpoint>` so `src/windows/dns` can construct `Interface::DnsForwardRoute` for `dnscache` queries.
- [x] **Verify**: Update `src/dns/tests/DnsForwarderTest.cpp` (moving `dnscache` `SplitRule::Callback` tests to `src/windows/dns/tests`).

---

### Step 5: Create `src/windows/dns` Module (`great-hole-windows-dns`)

- [x] **`src/windows/dns/CMakeLists.txt`**:
  - Define static library targets `great-hole-windows-dns` and `great-hole-windows-dns-asan` (linking `omni-dns`, `great-hole-application`, `great-hole-windows-network`, `great-hole-interface`, `omni-fiber`, `Boost::log`).
  - Register `add_subdirectory(dns)` in `src/windows/CMakeLists.txt` and link `great-hole-windows-dns${suffix}` into `great-hole-windows${suffix}`.
- [x] **`src/windows/dns/WinDivertDnsBridge.hpp` / `.cpp`** (in `namespace gh::windows::dns`):
  - Inherits `ServiceBase` and `SplitRule::Callback`.
  - Constructor dependencies: `executor`, `WindowsSystemDnsMonitor&`, `vpnSplitRule`, `dnsCacheSplitRule`, `Interface::WinDivertDnsConfiguration`, `Interface::DnsForwarderCallbacks&`.
  - **Lifecycle (`DoStart` / `DoGracefulStop`)**:
    - Validates `ForwarderConfig.Listeners` (0 entries → injects `DnsEndpointListenerConfiguration{}`; 1 `DnsEndpointListenerConfiguration{}` → preserved; anything else → `std::errc::invalid_argument`).
    - Creates and starts `gh::dns::DnsForwarder`.
    - Registers `*this` on `_DnsCacheSplitRule` in `DoStart()` (unregisters in `DoGracefulStop()`).
    - Calls `DnsCacheServiceMonitor::TryFlushWindowsDnsCache(_Executor)` on start and stop.
  - **Scenario 1 (`Resolve(const ConnectionTracker::ConnectionKey&)`)**:
    - Checks `_SystemDnsMonitor.IsSystemDnsServer(RemoteAddress)` first; if `false`, returns `std::nullopt` (`ByPassRoute`).
    - `Ip4UdpKey` / `Ip6UdpKey` with `RemotePort == 53` → `Interface::DnsForwardRoute{_DnsForwarder->GetEndpointListener()}`.
    - `Ip4TcpKey` / `Ip6TcpKey` with `RemotePort == 53` → `Interface::DiscardRoute{}`.
    - `Ip4TcpKey` / `Ip6TcpKey` (`RemotePort == 443 || RemotePort == 853`) and `Ip4UdpKey` / `Ip6UdpKey` (`RemotePort == 443`) → `_DohAction`.
    - Everything else → `std::nullopt` (`ByPassRoute`).
  - **Scenario 2 (`SelectProcessDnsAction(key, dnsPolicy, tunIp4, tunIp6)`)**:
    - For `Ip4UdpKey` / `Ip4TcpKey` with `RemotePort == 53 && _SystemDnsMonitor.IsSystemDnsServer(RemoteAddress)`:
      - If `!dnsPolicy.Ip4DnsServers.empty()`: lock `dnsPolicy.Endpoint` and check `tunIp4`; if valid, return `Action(Mark::RouteVia{session}, Action::FullNat4{.LocalAddress = *tunIp4, .LocalPort = std::nullopt, .RemoteAddress = make_address_v4(dnsPolicy.Ip4DnsServers.front().Bytes), .RemotePort = std::nullopt})` (keeping port `53`); else return `Action(Mark::Discard{})`.
      - Else: return `std::nullopt` (caller falls back to `ProcessPolicy::Action`).
    - For `Ip6UdpKey` / `Ip6TcpKey` with `RemotePort == 53 && _SystemDnsMonitor.IsSystemDnsServer(RemoteAddress)`:
      - If `!dnsPolicy.Ip6DnsServers.empty()`: lock `dnsPolicy.Endpoint` and check `tunIp6`; if valid, return `Action(Mark::RouteVia{session}, Action::FullNat6{.LocalAddress = *tunIp6, .LocalPort = std::nullopt, .RemoteAddress = make_address_v6(dnsPolicy.Ip6DnsServers.front().Bytes), .RemotePort = std::nullopt})`; else return `Action(Mark::Discard{})`.
      - Else if `!dnsPolicy.Ip4DnsServers.empty()`: return `Action(Mark::Discard{})` to trigger instant IPv4 DNS fallback.
      - Else: return `std::nullopt` (caller falls back to `ProcessPolicy::Action`).
    - Non-53 or non-system DNS: returns `std::nullopt`.
  - **`GetDnsForwarderConfiguration()`**: returns `_DnsForwarder->GetConfiguration()`.
- [x] **Verify**: Add `src/windows/dns/tests/TestWinDivertDnsBridge.cpp` covering:
  - Scenario 1: `dnscache` `UDP:53` → `DnsForwardRoute`, `TCP:53` → `DiscardRoute`, DoH/DoT `443`/`853` → `DohAction` **only** for system DNS servers; non-system DNS IPs return `std::nullopt`; `DnsForwarder` start/stop rollback; live `WindowsSystemDnsMonitor` updates.
  - Scenario 2: `FullNat4` / `FullNat6` on `UDP:53` and `TCP:53` **only** when targeting a system DNS server; distinct `ProcessPolicy::Dns` configs across processes; non-system DNS (`8.8.8.8:53`) returning `std::nullopt`; IPv6 `:53` discard fallback when only an IPv4 server is configured; expired `dnsPolicy.Endpoint` returning `Discard`; non-53 traffic unaffected.

---

### Step 6: Wire `src/windows/dns` into `RoutingModeWinDivert` & `PlatformImpl` (`src/windows`)

- [x] **`src/windows/RoutingModeWinDivert.hpp` / `.cpp`**:
  - Replace direct `_DnsForwarder` / `DnsForwarderOptions` ownership with `std::shared_ptr<windows::dns::WinDivertDnsBridge>` (constructed with `WindowsSystemDnsMonitor&` and `WinDivertDnsConfiguration`).
  - `Start()` / `Stop()` delegate directly to `_DnsBridge->Start()` / `_DnsBridge->Stop()`.
  - `SelectOutput(key)`:
    - Resolves `std::optional<Interface::ProcessPolicy>` via `WindowsPolicyResolverCallback` (falling back to `ByPassRoute{}` if absent).
    - If `policy->DnsPolicy.has_value()` and `_DnsBridge` is present: calls `_DnsBridge->SelectProcessDnsAction(key, *policy->DnsPolicy, tunIp4, tunIp6)`; if an `Action` is returned, return it immediately.
    - Otherwise proceed with existing `policy->Action` routing (`ByPassRoute`, `DiscardRoute`, `DnsForwardRoute`, `EndpointRoute` + `Snat4` / `Snat6`).
- [x] **`src/windows/Interface.cpp`**:
  - Update `StartVpnWinDivert` signature to `const WinDivertDnsConfiguration& dnsConfig`.
  - Pass `*context.InterfaceMonitor` as both `WindowsLocalAddressMonitor&` and `WindowsSystemDnsMonitor&` when constructing `RoutingModeWinDivert`.
- [x] **Verify**: Extend `src/windows/tests/TestRoutingModeWinDivert.cpp` to verify Scenario 1 (`DnsForwardRoute`, `TCP:53` discard, DoH system-DNS gating) and Scenario 2 (`ProcessPolicy::Dns` → `FullNat4` / `FullNat6` / IPv6 discard fallback) integration through `RoutingModeWinDivert::SelectOutput`.

---

### Step 7: Documentation & Manual Windows Integration Verification

- [x] Create `src/windows/dns/README.md` and `src/windows/dns/DESIGN.md` and append them to `.agents/rules/project-architecture-dev-guideline.md`.
- [x] Update `README.md` / `DESIGN.md` in `src/windows/network`, `src/windows/policy`, `src/dns`, `src/application`, `src/interface`, and `src/windows`.
- [x] Manual Windows integration verification:
  1. Start VPN + `DnsForwarder` without modifying adapter DNS settings; verify `dnscache` `UDP:53` queries to the adapter's LAN DNS IP are routed via `DnsForwarder` (`OnDnsQueryResult` fires), `TCP:53` to system DNS is discarded, and DoH (`443`/`853`) to system DNS follows `DohAction`.
  2. Configure a `ProcessPolicy` with `DnsPolicy` (`Ip4DnsServers` / `Ip6DnsServers` + `Endpoint`) for Chrome/Electron; verify `UDP:53` and `TCP:53` queries to the system LAN DNS IP are `FullNat`'d to `DnsPolicy.Ip4DnsServers[0]` / `Ip6DnsServers[0]` via `DnsPolicy.Endpoint` and replies are reverse-NAT'd back to the LAN DNS IP.
  3. Run `nslookup example.com 8.8.8.8` under the same `ProcessPolicy` and verify it is not DNAT'd (follows normal `ProcessPolicy::Action`).
  4. Switch network adapter / DHCP DNS server while running and verify `InterfaceMonitor` updates its system DNS set automatically without restarting the VPN.

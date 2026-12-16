# GreatHole Windows WinDivert DNS Glue (`src/windows/dns`)

The `src/windows/dns` module (`namespace gh::windows::dns`) bridges Windows WinDivert packet routing (`RoutingModeWinDivert`) with `gh::dns::DnsForwarder` (`src/dns`) and per-process DNS policies (`Interface::ProcessPolicy::Dns`), querying system DNS server addresses on the fly from `WindowsSystemDnsMonitor` (`InterfaceMonitor`).

---

## 1. CMake Targets

- `great-hole-windows-dns`: Standard static library build.
- `great-hole-windows-dns-asan`: AddressSanitizer static library build (omitted when `SKIP_ASAN=ON`).

```cmake
target_link_libraries(your_target PRIVATE great-hole-windows-dns)
```

---

## 2. Public API (`WinDivertDnsBridge`)

`WinDivertDnsBridge` inherits from `gh::ServiceBase` and `gh::SplitRule::Callback`:

```cpp
#include "WinDivertDnsBridge.hpp"

auto bridge = std::make_shared<gh::windows::dns::WinDivertDnsBridge>(
    executor,
    systemDnsMonitor,   // gh::WindowsSystemDnsMonitor& (e.g. InterfaceMonitor)
    vpnSplitRule,       // std::weak_ptr<gh::SplitRule> ("Vpn")
    dnsCacheSplitRule,  // std::weak_ptr<gh::SplitRule> ("DnsCache")
    winDivertDnsConfig, // gh::Interface::WinDivertDnsConfiguration
    dnsCallbacks);      // gh::Interface::DnsForwarderCallbacks&

auto err = co_await bridge->Start();
auto activeConfig = bridge->GetDnsForwarderConfiguration();
co_await bridge->Stop();
```

### Supported Scenarios

1. **`dnscache` Service (`SplitRule::Callback::Resolve`)**:
   - Automatically registers on `dnsCacheSplitRule` on `Start()` and unregisters on `Stop()`.
   - Matches only connections whose `RemoteAddress` is currently reported by `WindowsSystemDnsMonitor::IsSystemDnsServer(...)`:
     - `UDP:53` → `Interface::DnsForwardRoute` targeting the active `DnsEndpointListener`.
     - `TCP:53` → `Interface::DiscardRoute` (prevents out-of-band `TCP:53` leaks).
     - `TCP/UDP:443` and `TCP:853` → configured `WinDivertDnsConfiguration::DohAction`.
     - All other flows → `std::nullopt` (falls back to `ByPassRoute`).
2. **Per-Process DNS Policy (`SelectProcessDnsAction`)**:
   - Called by `RoutingModeWinDivert::SelectOutput` when a process's `Interface::ProcessPolicy` has `DnsPolicy` set (`Ip4DnsServers`, `Ip6DnsServers`, `Endpoint`).
   - Redirects `UDP:53` and `TCP:53` targeting system DNS servers via `ConnectionTracker::Selector::Action::FullNat4` / `FullNat6` to the configured IPv4/IPv6 DNS server through `DnsPolicy.Endpoint`.
   - Returns `Mark::Discard` for IPv6 `:53` to a system IPv6 DNS server when only `Ip4DnsServers` is configured (triggering instant IPv4 DNS fallback on dual-stack clients).
   - Returns `std::nullopt` for non-53 traffic or non-system DNS servers so the caller falls through to `ProcessPolicy::Action`.

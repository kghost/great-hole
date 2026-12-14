# Tunnel-Policy DNS Full-NAT Plan (`EndpointRoute` UDP/TCP:53)

For processes with an installed tunnel policy (`PolicyRule::EndpointRoute`), redirect their direct `UDP:53` and `TCP:53` queries **targeting system-configured DNS servers** (e.g. from Chrome/Electron's built-in async DNS client) via **`FullNat4` / `FullNat6`** (SNAT + DNAT) in `ConnectionTracker` to that tunnel's preset IPv4/IPv6 DNS server, and forward the connection through the process's assigned `VpnClientSession`.

---

## Architecture Overview

```mermaid
flowchart LR
    App["Chrome / Electron<br/>(Policy: EndpointRoute -> Session A)"]
    CT_Out["ConnectionTracker<br/>(Output: FullNat4 / FullNat6)"]
    Tunnel["VpnClientSession A<br/>(Tunnel's Preset DNS)"]
    PresetDNS["Session A Preset DNS<br/>(e.g. 1.1.1.1:53)"]
    CT_In["ConnectionTracker<br/>(Input: Reverse FullNat)"]

    App -->|"HostIP:SrcPort -> SystemDNS:53<br/>(UDP or TCP)"| CT_Out
    CT_Out -->|"TunIP:NatPort -> PresetDNS:53"| Tunnel
    Tunnel --> PresetDNS
    PresetDNS -->|"PresetDNS:53 -> TunIP:NatPort"| Tunnel
    Tunnel --> CT_In
    CT_In -->|"SystemDNS:53 -> HostIP:SrcPort"| App
```

### Key Design Properties

1. **Dedicated `Selector::Action::FullNat4` / `FullNat6`**:
   - Keep `Snat4` / `Snat6` unchanged for standard tunnel traffic.
   - Add `FullNat4` and `FullNat6` to `ConnectionTracker::Selector::Action` for simultaneous SNAT + DNAT.
   - Because `ConnectionNatEntry` already stores full `Key` and `NatKey` 4-tuples, `_InputTable` lookup and ephemeral port collision resolution (`49152–65535`) already work automatically when multiple system DNS servers collapse onto one preset DNS server.
2. **Hijack only system-set DNS servers**:
   - The start API (`StartVpnWinDivert`) receives the list of **system DNS server IPs** in configuration (stored as IPv4/IPv6 lookup sets in `RoutingModeWinDivert`).
   - `RoutingModeWinDivert::SelectOutput` only applies `FullNat4` / `FullNat6` when:
     - `RemotePort == 53` (UDP or TCP), **and**
     - `RemoteAddress` is in the configured system DNS server set.
   - Explicit queries to non-system DNS servers (e.g. `dig @8.8.8.8`, `nslookup example.com 1.1.1.1`) are **not** DNAT'd and pass through the tunnel with normal `Snat4` / `Snat6`.
3. **Per-tunnel preset DNS servers**:
   - Each `VpnClientSession` stores its own optional IPv4 and IPv6 preset DNS server (`DnsServer4`, `DnsServer6`), configured when adding the endpoint (`AddEndpoint`).
   - Different tunnels can use different DNS servers (or none, in which case `Snat4` / `Snat6` is used).
   - If a system IPv6 DNS server is targeted on `:53` and the tunnel has `DnsServer4` configured but no `DnsServer6`, discard the IPv6 `:53` packet so dual-stack clients (Chrome/Electron) immediately fall back to IPv4 `:53`.
4. **Both `UDP:53` and `TCP:53` handled at L3/L4**:
   - Truncated responses (`TC=1`) retrying over `TCP:53` work automatically with zero userspace TCP stack or `DnsEndpointListener` changes.
5. **Zero impact on `ByPassRoute` or `Dnscache`**:
   - `Dnscache` continues using `DnsForwardRoute` -> `DnsEndpointListener` -> `DnsRouter`.
   - `ByPassRoute` processes remain unaffected.

---

## Step-by-Step Implementation Plan

Each step is designed to be independently buildable, unit-tested, and reviewed before moving to the next.

### Step 1: Add `Selector::Action::FullNat4` / `FullNat6` in `ConnectionTracker` (`src/application`)

- [ ] **`src/application/ConnectionTracker.hpp`**:
  - Keep `Snat4` and `Snat6` as-is, and add `FullNat4` / `FullNat6`:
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
- [ ] **`src/application/ConnectionTracker.cpp`**:
  - **`BuildNatKey`**:
    - For `FullNat4` / `FullNat6` (`if constexpr (requires { nat.RemoteAddress; })`):
      - Set `result.RemoteAddress = nat.RemoteAddress`.
      - For TCP/UDP keys (`requires { result.RemotePort; }`), set `result.RemotePort = nat.RemotePort.value_or(orig.RemotePort)`.
    - Existing `_InputTable.contains(result)` check + ephemeral `LocalPort` fallback (`49152–65535`) automatically prevents collisions.
  - **`ApplyFullNat`** (for `Ip4TcpKey`, `Ip4UdpKey`, `Ip6TcpKey`, `Ip6UdpKey`):
    - **Output (`ConnectionDirectionOutput`)**: rewrite `SrcIp:SrcPort` -> `nat.LocalAddress:LocalPort` **and** `DestIp:DestPort` -> `nat.RemoteAddress:RemotePort`, updating IPv4 header checksum and TCP/UDP pseudo-header checksums with combined deltas.
    - **Input (`ConnectionDirectionInput`)**: rewrite `DestIp:DestPort` -> `entry.Key.LocalAddress:LocalPort` **and** `SrcIp:SrcPort` -> `entry.Key.RemoteAddress:RemotePort`, updating checksums identically.
    - Guard IPv4 UDP optional zero checksum (`if (udp->Checksum != 0)`) and handle RFC 768 `0x0000 -> 0xFFFF` if needed.
  - Update `LookupAndUpdate` `std::visit` on `action.Nat` to handle `FullNat4` / `FullNat6` and set `IsFullNat = true` on `ConnectionNatEntry`.
- [ ] **Verify**: Extend `src/application/tests/TestConnectionTracker.cpp` with `FullNat4` / `FullNat6` round-trip tests (IPv4/IPv6 UDP & TCP, custom remote port, checksum validation, and `_InputTable` port-collision auto-remapping).

---

### Step 2: Per-Tunnel Preset DNS on `VpnClientSession` (`src/interface`, `src/application`, `src/windows`, `src/android`)

- [ ] **`src/application/VpnClient.hpp` / `.cpp`**:
  - Add optional per-session preset DNS fields to `VpnClientSession`:
    ```cpp
    std::optional<std::pair<boost::asio::ip::address_v4, uint16_t>> DnsServer4;
    std::optional<std::pair<boost::asio::ip::address_v6, uint16_t>> DnsServer6;
    ```
  - Extend `VpnClient::AddEndpoint(const UdpDynMux::PskType& psk, const std::string& address, std::span<const Interface::DnsEndpoint> dnsServers = {})` to parse and store the first IPv4 and first IPv6 `DnsEndpoint` on the created `VpnClientSession` (defaulting `Port == 0` -> `53`).
- [ ] **`src/interface/Interface.hpp`**:
  - Extend `PlatformInterface::AddEndpoint(const PskType& psk, const std::string& address, std::span<const DnsEndpoint> dnsServers = {}) -> VpnEndpoint`.
- [ ] **`src/windows/Interface.cpp` & `src/android/Interface.cpp`**:
  - Update `PlatformImpl::AddEndpoint` overrides to forward `dnsServers` (copied into a `std::vector<DnsEndpoint>` for the async bridge task) to `context.Client->AddEndpoint(...)`.

---

### Step 3: System DNS Server Config & `FullNat` Selection in `RoutingModeWinDivert` (`src/interface`, `src/application`, `src/windows`)

- [ ] **`src/interface/InterfaceCommonTypes.hpp` / `src/interface/InterfaceWin32.hpp`**:
  - Pass system DNS servers in the start API configuration (e.g. `std::span<const IpAddress> systemDnsServers` on `StartVpnWinDivert`, or `std::vector<IpAddress> SystemDnsServers` on `DnsForwarderConfiguration`).
- [ ] **`src/application/RoutingModeWinDivert.hpp`**:
  - Add system DNS lookup sets to `NatContext`:
    ```cpp
    std::set<boost::asio::ip::address_v4> SystemDnsServers4;
    std::set<boost::asio::ip::address_v6> SystemDnsServers6;
    ```
  - Update `Configure(std::span<const Interface::IpAddress> addresses, int32_t mtu, std::span<const Interface::IpAddress> systemDnsServers = {})`.
- [ ] **`src/application/RoutingModeWinDivert.cpp`**:
  - In `SelectOutput(key)` under `Interface::PolicyRule::EndpointRoute`:
    - For `Ip4UdpKey` / `Ip4TcpKey`:
      - If `concreteKey.RemotePort == 53 && _NatContext.SystemDnsServers4.contains(concreteKey.RemoteAddress) && session->DnsServer4.has_value()`:
        return `Action(Mark::RouteVia{session}, Action::FullNat4{.LocalAddress = _NatContext.Ip4Addresses[0], .LocalPort = std::nullopt, .RemoteAddress = session->DnsServer4->first, .RemotePort = session->DnsServer4->second})`.
      - Otherwise: existing `Action::Snat4`.
    - For `Ip6UdpKey` / `Ip6TcpKey`:
      - If `concreteKey.RemotePort == 53 && _NatContext.SystemDnsServers6.contains(concreteKey.RemoteAddress)`:
        - If `session->DnsServer6.has_value()`: return `Action(Mark::RouteVia{session}, Action::FullNat6{...})`.
        - Else if `session->DnsServer4.has_value()`: return `Action(Mark::Discard{})` to trigger instant IPv4 DNS fallback.
      - Otherwise: existing `Action::Snat6`.
- [ ] **`src/windows/Interface.cpp`**:
  - In `PlatformImpl::StartVpnWinDivert`, forward the configured system DNS servers into `context.RoutingMode->get().Configure(addresses, mtu, systemDnsServers)`.
- [ ] **Verify**: Extend `src/application/tests/TestRoutingMode.cpp` to verify:
  - `FullNat4` / `FullNat6` applied on `UDP:53` and `TCP:53` **only** when `RemoteAddress` is in `SystemDnsServers` and the session has a preset DNS server.
  - Different preset DNS servers for two different `VpnClientSession` tunnels.
  - `:53` traffic to non-system DNS IPs (e.g. `8.8.8.8:53`) stays pure `Snat4` / `Snat6`.
  - Non-53 traffic and `ByPassRoute` remain untouched.
  - IPv6 `:53` to a system IPv6 DNS server is discarded when the session only has an IPv4 preset DNS server.

---

### Step 4: Documentation & Manual Integration Verification

- [ ] Update `src/application/DESIGN.md` and `src/interface/README.md`.
- [ ] Manual Windows integration verification:
  1. Configure `SystemDnsServers` with the Windows adapter's LAN DNS IPs and add two tunnels with distinct preset DNS servers.
  2. Launch Chrome/Electron with `EndpointRoute` to Tunnel A; verify `UDP:53` and `TCP:53` queries to the LAN DNS IP are DNAT'd to Tunnel A's preset DNS server and replies are reverse-NAT'd back to the LAN DNS IP.
  3. Run `nslookup example.com 8.8.8.8` under the same policy and verify it goes to `8.8.8.8:53` without DNAT.

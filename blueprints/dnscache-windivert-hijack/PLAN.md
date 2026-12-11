# WinDivert-Based `dnscache` DNS Policy & `Endpoint`-Based Listener Plan

Replace Windows adapter DNS overriding (`SetInterfaceDnsSettings`) with a dedicated **`dnscache` process policy** installed by the upper application into `ProcessTreeTracker`, paired with a **`DnsEndpointListener` deriving from `gh::Endpoint`** unified with `DnsListener` behind `DnsListenerBase`. Because `DnsEndpointListener` speaks the standard `gh::Endpoint` `Read`/`Write` interface, it plugs directly into `VpnClient`'s existing `TunSideEndpoint` + `TunPipeline` — requiring **zero changes to `EndpointWinDivert`** and **zero custom glue interfaces**.

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph PolicyLayer ["Policy Layer (ProcessTreeTracker + PolicySelector)"]
        DnsCacheProc["dnscache ProcessSequence<br/>(Policy installed by upper application)"]
        DnsSplitRule["DnsCacheSplitRule (VpnSplitRule instance)"]
        DnsEp["DnsEndpointListener<br/>(gh::Endpoint + DnsListenerBase + VpnSplitRule::Callback)<br/>Owned in DnsForwarder::_Listeners"]
        DnsCacheProc -->|"PolicyRule::VpnSplitRoute"| DnsSplitRule
        DnsSplitRule --> DnsEp
        DnsEp -->|"UDP:53"| ActHijack["PolicyRule::DnsForwardRoute{weak_ptr<DnsEndpointListener>}"]
        DnsEp -->|"TCP/UDP:443, TCP:853"| ActDoh["DohAction:<br/>ByPassRoute | DiscardRoute | EndpointRoute"]
        DnsEp -->|"Other"| ActBypass["ByPassRoute"]
    end

    subgraph DataPlane ["Existing VpnClient + TunPipeline + Single EndpointWinDivert (Unchanged)"]
        WinDivert["EndpointWinDivert (Read / Write)<br/>UNMODIFIED"]
        RoutingMode["RoutingModeWinDivert::WinDivertRouteOutbound<br/>(Only non-host, loopback, multicast bypassed)"]
        TunSide["VpnClient::TunSideEndpoint<br/>(Write -> Mark::DnsForward -> dnsEp->Write)<br/>(Reader Fiber: dnsEp->Read -> PushIncoming)"]
        WinDivert -->|"Result::Normal (Mark::DnsForward)"| RoutingMode
        RoutingMode -->|"TunPipeline (Outbound)"| TunSide
        TunSide -->|"dnsEp->Write(queryPacket)"| DnsEp
        DnsEp -->|"dnsEp->Read(respPacket)"| TunSide
        TunSide -->|"TunPipeline (Inbound) -> WinDivertRouteInbound"| WinDivert
    end

    subgraph DnsInternals ["Inside DnsEndpointListener (gh::Endpoint)"]
        QueryPipe["_QueryPipe (Omni::Fiber::Pipe<Packet>)"]
        WorkFiber["DoWork() Fiber<br/>UdpPacketCodec::ExtractUdpPayload -> DnsRouter -> DnsUpstream"]
        RespPipe["_ResponsePipe (Omni::Fiber::Pipe<Packet>)"]
        QueryPipe --> WorkFiber
        WorkFiber -->|"UdpPacketCodec::BuildUdpReplyPacket (Swap IP/Port + Checksums)"| RespPipe
    end
```

### Key Design Properties

1. **Zero changes to `EndpointWinDivert` (`src/core/windows/`)**:
   - Outbound `dnscache` `UDP:53` packets return `WinDivertRouteCallback::Result::Normal` with `Mark::DnsForward` and flow through `TunPipeline` -> `TunSideEndpoint::Write()`.
   - Synthesized inbound DNS response packets flow back through `TunSideEndpoint::PushIncoming()` -> `ConnectionTracker` (matching the existing `_InputTable` entry) -> `TunPipeline` -> `EndpointWinDivert::Write()`, which resolves the host `InterfaceIndex` via `WinDivertRouteInbound()` and injects with `Outbound = 0, Impostor = 1` with no `_WriteEvent` race and automatic PCAPNG capture.
2. **Unified Listener Interface (`DnsListenerBase`)**:
   - Both UDP socket listeners (`DnsListener`) and packet-endpoint listeners (`DnsEndpointListener`) implement `DnsListenerBase` (pure interface exposing `StartListener()`, `StopListener()`, and `GetListenerConfiguration()`, avoiding any `ServiceBase` diamond with `gh::Endpoint`).
   - `DnsForwarder` manages all listeners uniformly in a single `std::vector<std::shared_ptr<DnsListenerBase>> _Listeners`.
3. **Generic IP/UDP Packet Codec (`UdpPacketCodec`)**:
   - Works for **any** IPv4/IPv6 UDP packet (not DNS-specific): extracts `(UdpPacketMeta, payload)` and builds swapped inbound IPv4/IPv6 + UDP reply packets with pure-C++ RFC 1071 IPv4 header and IPv4/IPv6 UDP pseudo-header checksums.
4. **Simplified `RoutingModeWinDivert`**:
   - Removes the `is_link_local()` and `InSameSubnet()` early bypass checks for now (local/link-local routing can be reintroduced cleanly at the policy level later). Only non-host `SrcIp`, `is_loopback()`, and `is_multicast()` remain on the early bypass path.
5. **Zero DNS logic in `PolicySelector` or `ProcessTreeTracker`**:
   - The upper application resolves `dnscache`'s PID (via `QueryService("Dnscache")`) and installs the `PolicyRule::VpnSplitRoute{dnsCacheSplitRule}` policy on its `ProcessSequence` (automatic `dnscache` restart/PID-change tracking is deferred — see `../todo/dnscache-restart-tracking/README.md`).
   - `VpnClient::Mark::DnsForward` holds `std::weak_ptr<Endpoint>` and `Mark::Validate()` checks `!endpoint.expired()`.

---

## Step-by-Step Implementation Plan

Each step is designed to be independently buildable, unit-tested, and reviewed before moving to the next.

### Step 1: Windows Service PID & DNS Cache Utils (`src/interface`, `src/windows/utils`)

- [x] **`src/interface/InterfaceWin32.hpp`**: Add `std::optional<ProcessId> ProcessId;` to `WindowsServiceInfo`.
- [x] **`src/windows/utils/WindowsService.cpp`**: Update `QueryWindowsService()` to use `QueryServiceStatusEx(service.Get(), SC_STATUS_PROCESS_INFO, ...)` and populate `WindowsServiceInfo::ProcessId` when `dwProcessId != 0`.
- [x] **`src/windows/utils/DnsCacheUtils.hpp` / `.cpp`**: Add `FlushWindowsDnsCache() -> std::expected<void, std::error_code>` dynamically resolving `DnsFlushResolverCache` from `dnsapi.dll`. Register in `src/windows/utils/CMakeLists.txt`.
- [x] **Verify**: Extend `src/windows/utils/tests/TestWindowsService.cpp` to verify `QueryWindowsService(L"Dnscache")` returns `ServiceState::Running` and a valid non-zero `ProcessId`.

---

### Step 2: Generic `UdpPacketCodec` (`src/application`)

- [x] **`src/application/UdpPacketCodec.hpp` / `.cpp`**: Implement general-purpose pure C++ IPv4/IPv6 + UDP packet extractor and reply builder (no DNS or `WinDivert.dll` dependency):
  - `ExtractUdpPayload(std::span<const uint8_t> ipPacket) -> std::optional<ExtractedUdpPacket>`: parses any non-fragmented IPv4/IPv6 UDP packet into `UdpPacketMeta` (`SrcIp`, `DstIp`, `SrcPort`, `DstPort`) and raw UDP payload `std::vector<uint8_t>`.
  - `BuildUdpReplyPacket(const UdpPacketMeta& meta, std::span<const uint8_t> payload) -> std::optional<Packet>`: builds a swapped IPv4 (`TTL=64`) or IPv6 (`HopLimit=64`) + UDP `Packet` with pure-C++ RFC 1071 IPv4 header checksum and IPv4/IPv6 UDP pseudo-header checksum, checking `Packet::kMaxSize`.
- [x] **Verify**: Add `src/application/tests/TestUdpPacketCodec.cpp` covering IPv4/IPv6 payload extraction, swapped reply synthesis, checksum verification, and non-UDP/fragmented/malformed/oversized rejection.

---

### Step 3: Public Policy Types (`src/interface`, `src/windows/policy`)

- [x] **`src/interface/InterfaceCommonTypes.hpp`**:
  - Forward-declare `class DnsEndpointListener;` in `namespace gh::dns`.
  - Add `struct DnsForwardRoute { std::weak_ptr<dns::DnsEndpointListener> Listener; };` to `PolicyRule` and `PolicyRule::RoutingAction`.
  - Add `PolicyRule::RoutingAction DohAction = PolicyRule::ByPassRoute{};` to `DnsForwarderConfiguration`.
- [x] **Upper-application policy installation**:
  - Expect the upper application to query `QueryService("Dnscache")` (for `ProcessId`) and install the `dnscache` policy on the corresponding `ProcessSequence` (no hardcoded `Dnscache` lookup or restart tracking in `ProcessTreeTracker`; restart tracking is deferred to `../todo/dnscache-restart-tracking/README.md`).
  - _(No changes needed in `PolicySelector::ResolvePolicy` — it already resolves `PolicyRule::VpnSplitRoute`!)_
- [x] **Verify**: Extend `TestPolicySelector` to verify that a process registered with `VpnSplitRoute{dnsCacheSplitRule}` resolves `UDP:53` -> `DnsForwardRoute` and DoH ports -> configured `DohAction`.

---

### Step 4: Transport-Agnostic `DnsRouter`, Unified `DnsListenerBase`, & `DnsEndpointListener` (`src/dns`)

- [x] **`src/dns/DnsRouter.hpp` / `.cpp`**:
  - Add `using ResponseCallback = std::function<Omni::Fiber::Coroutine<void>(std::vector<uint8_t>)>;` and `HandleRequest(std::vector<uint8_t> data, ResponseCallback responder)`.
  - Keep `HandleRequest(DnsListener&, endpoint, data)` as a thin wrapper calling the callback overload.
- [x] **`src/dns/DnsListenerBase.hpp`**:
  - Define pure interface (`StartListener()`, `StopListener()`, `GetListenerConfiguration()`).
- [x] **`src/dns/DnsListener.hpp` / `.cpp`**:
  - Inherit `DnsListenerBase` alongside `ServiceBase`.
- [x] **`src/dns/DnsEndpointListener.hpp` / `.cpp`**:
  - Derive from `gh::Endpoint`, `DnsListenerBase`, `gh::VpnSplitRule::Callback`, and `std::enable_shared_from_this<DnsEndpointListener>`.
  - Own `_QueryPipe` and `_ResponsePipe` (`Omni::Fiber::Pipe<Packet>`).
  - `Write()` pushes outbound query packets into `_QueryPipe`; `Read()` pops synthesized inbound reply packets from `_ResponsePipe`.
  - `DoWork()` fiber pops from `_QueryPipe` -> `UdpPacketCodec::ExtractUdpPayload` -> `_Router.HandleRequest` -> `UdpPacketCodec::BuildUdpReplyPacket` -> pushes to `_ResponsePipe`.
  - `Resolve(key)` (registered on `_DnsCacheSplitRule` in `DoStart()`, unregistered in `DoGracefulStop()`):
    - `UDP:53` -> `PolicyRule::DnsForwardRoute{weak_from_this()}`.
    - `TCP/UDP:443` or `TCP:853` -> `_DohAction`.
    - Otherwise -> `std::nullopt` (`ByPassRoute`).
- [x] **`src/dns/DnsForwarder.hpp` / `.cpp`**:
  - Configure both UDP (`DnsListenerConfiguration`) and packet-endpoint (`DnsEndpointListenerConfiguration`, carrying `DnsCacheSplitRule` and `DohAction`) listeners uniformly via `DnsForwarderConfiguration::Listeners` (`std::vector<std::variant<DnsListenerConfiguration, DnsEndpointListenerConfiguration>>`).
  - Store all listeners uniformly in `std::vector<std::shared_ptr<DnsListenerBase>> _Listeners` and return their configurations in `GetConfiguration()`.
- [x] **Verify**: Extend `src/dns/tests/DnsForwarderTest.cpp` to test `DnsEndpointListener` (`Endpoint::Write` -> `DnsRouter` -> `DnsUpstream` -> `Endpoint::Read` for IPv4 & IPv6, empty UDP `Listeners`, and `Resolve()` for `UDP:53` and DoH actions).

---

### Step 5: `VpnClient::Mark::DnsForward` & `RoutingModeWinDivert` / `RoutingModeTun` (`src/application`)

- [x] **`src/application/VpnClient.hpp` / `.cpp`**:
  - Add `struct DnsForward { std::weak_ptr<DnsPacketEndpoint> Listener; };` to `VpnClient::Mark::ValueType`, with `Validate()` checking `!Listener.expired()` and `GetDescription()` returning the listener's name.
  - Extend `ChannelSideEndpoint` with a non-session constructor and lazily create a `ChannelSideEndpoint` + filterless `Pipeline` (`ChannelSideEndpoint` ↔ `listener`) in `VpnClient::RunningContext::DnsPipelines` via `GetOrCreateDnsChannelSide()` (started on `VpnClient`'s fiber via `ChannelCall`, stopped in `DoGracefulStop()`).
  - In `TunSideEndpoint::RouteByMark`: handle `Mark::DnsForward{weakListener}` by calling `channelSide->PushOutgoing(std::move(packet))` (exact same forwarding path as `Mark::RouteVia`).
- [x] **`src/application/RoutingModeWinDivert.cpp`**:
  - Remove early `is_link_local()` and `InSameSubnet()` bypass checks in `WinDivertRouteOutbound()`.
  - Map `DnsForwardRoute{listener}` -> `Mark::DnsForward{listener}` (no SNAT) in `SelectOutput(key)`.
  - Return `WinDivertRouteCallback::Result::Normal` with `packet.SetMark(mark)` for `Mark::DnsForward`.
- [x] **`src/application/RoutingModeTun.cpp`**:
  - Handle `DnsForwardRoute{listener}` -> `Mark::DnsForward{listener}` (or `Bypass` if expired).
- [x] **Verify**: Extend `TestRoutingMode` and `TestVpnClient` to verify end-to-end `Mark::DnsForward` round-trip, `DnsForwarder` stop invalidation (`Validate() == false`), `DnsUpstream` loop-freedom, and DoH `ByPassRoute`/`DiscardRoute`/`EndpointRoute`.

---

### Step 6: Windows Platform Wiring (`src/windows`)

- [x] **`src/windows/Interface.cpp`**:
  - Add `std::shared_ptr<gh::VpnSplitRule> DnsCacheSplitRule;` to `PlatformContext` (created in `StartEngine()` and reset in `StopEngineContext()`).
  - Resolve the `Dnscache` service PID (`QueryWindowsService(L"Dnscache")`) and `ProcessSequence` (`GetProcessSequence`) in `StartVpn()` and bind `PolicyRule::VpnSplitRoute{context.DnsCacheSplitRule}` (`PolicyScope::SingleProcess`) directly in `PolicyEngine` (zero new methods required on `PlatformInterfaceWin32`).
  - Assert `config.Listeners.empty()` in Windows `PlatformImpl::StartDnsForwarder()` and insert `DnsEndpointListenerConfiguration{.DnsCacheSplitRule = context.DnsCacheSplitRule}` so Windows uses WinDivert `DnsEndpointListener` only.
  - Call `FlushWindowsDnsCache()` on `StartDnsForwarder()`, `StopDnsForwarder()`, `StartVpn()`, `StopVpn()`, and `StopEngineContext()`.

---

### Step 7: Documentation Updates & Manual Integration Verification

- [x] Update `DESIGN.md` (and `README.md` for public API additions) in `src/interface`, `src/windows/utils`, `src/windows/policy`, `src/dns`, `src/application`, and `src/windows`.
- [ ] Manual Windows integration verification:
  1. Start VPN + `DnsForwarder` **without** calling `OverrideDnsServers`; confirm `ipconfig /all` keeps original adapter DNS servers.
  2. Run `Resolve-DnsName` for routed & default domains (testing both LAN router IPv4 DNS and IPv6 DNS); verify `OnDnsQueryResult` fires and responses arrive via `DnsUpstream`.
  3. Force-kill the process (`Stop-Process -Force`); verify DNS immediately keeps working with zero OS cleanup.
  4. Enable Windows DoH (e.g., `1.1.1.1` automatic DoH) and verify `ByPassRoute`, `DiscardRoute`, and `EndpointRoute`.

# GreatHole Application Module - Design & Architecture

This document describes the internal implementation details of the application module, with a focus on the `ConnectionTracker`.

## ConnectionTracker Architecture

`ConnectionTracker` maps network packets to `ConnectionMark` instances. This mapping is stored in specialized lookup tables for different protocols and IP versions.

### Data Structures

Connections are categorized by keys derived from their protocol and address details (`ConnectionKey = std::variant<Ip4TcpKey, Ip6TcpKey, Ip4UdpKey, Ip6UdpKey, IcmpKey, Icmp6Key>`):

- **`Ip4TcpKey` / `Ip6TcpKey`**: Local & Remote IP address, Local & Remote Port.
- **`Ip4UdpKey` / `Ip6UdpKey`**: Local & Remote IP address, Local & Remote Port.
- **`IcmpKey` / `Icmp6Key`**: Local & Remote IP address, ICMP Identifier.

Each tracked connection is stored as a `ConnectionEntryPtr` (`std::shared_ptr<TrackedConnectionEntry>`), where `TrackedConnectionEntry` is a `std::variant` over:

- **`ConnectionEntry<Key>`** (`IsNat = false`): Holds the original `Key` and `State` (`GetOriginalKey()` and `GetReverseKey()` both return `Key`).
- **`ConnectionNatEntry<Key>`** (`IsNat = true`): Holds both the original outbound `Key`, the NAT-translated `NatKey` (`GetOriginalKey()` returns `Key`; `GetReverseKey()` returns `NatKey`), and `IsFullNat` (`false` for SNAT-only, `true` for simultaneous SNAT + DNAT via `FullNat4` / `FullNat6`).

Every active entry is dual-indexed across two `std::set` tables using transparent comparators:

- **`_OutputTable`** (`CompareByOutputKey`): Indexed by `GetOutputKey(*entry)` (`GetOriginalKey()`), used for `ConnectionDirectionOutput` lookups.
- **`_InputTable`** (`CompareByInputKey`): Indexed by `GetInputKey(*entry)` (`GetReverseKey()`), used for `ConnectionDirectionInput` lookups (matching reverse/reply packets against `NatKey` when SNAT is active).

#### Transparent Comparators

`CompareByOutputKey` and `CompareByInputKey` define `using is_transparent = void`, allowing lookups directly by `ConnectionKey` without allocating a `TrackedConnectionEntry`.

---

### Lookup, SNAT Translation, and Expiration Logic

To prevent memory leaks and handle dead connections, entries are timed out and pruned.

#### Background Pruner Loop

`DoWork()` runs a loop that periodically (every 5 seconds) prunes expired entries from both tables. Each entry tracks its `LastActive` time.

#### Idle Timeouts

- **TCP**:
  - `SynSent`: 60 seconds.
  - `Established`: 1200 seconds.
  - `FinWait`/`Closed`: 30 seconds.
- **UDP / ICMP**: 30 seconds.

##### TCP Bidirectional State Resolution

`TcpEntry` tracks state independently for `OutputDirection` and `InputDirection`:

- If either direction is closing or closed (`kFinSent`, `kFinAcked`, or `kClosed` via RST), the connection timeout resolves to `FinTimeout` (30s).
- Otherwise, if either direction is established (`kSynAcked`), the connection timeout resolves to `EstablishedTimeout` (1200s).
- Otherwise, the connection defaults to `SynTimeout` (60s).
- Receiving RST (`kRst`) in either direction transitions the state to `kClosed`.

#### Lookup-Time Validation & SNAT

When `LookupAndUpdate<Direction>(packet, selector)` is called:

1. It parses the packet into a concrete key and selects `ThisDirectionTable` (`_OutputTable` for output, `_InputTable` for input) and `ThatDirectionTable` (the opposite table).
2. For normal packets (`PacketType::kRealPacket`):
   - If found in `ThisDirectionTable`, it checks `entry.State.IsExpired(now)` and `entry.State.ConnectionEntryMark->Validate()`.
   - **Expired or invalid entries** are immediately erased from both `_OutputTable` and `_InputTable`, and the packet falls through to be re-evaluated as a new connection.
   - **Active valid entries** refresh `LastActive = now`, update protocol state (`UpdateEntryState<Direction>`), apply NAT if `entry.IsNat` (`Key -> NatKey` on output, `NatKey -> Key` on input via `ApplySnat` or `ApplyFullNat` when `entry.IsFullNat`), and return `ConnectionEntryMark`.
   - **Misses (or re-evaluated entries)** call `selector.Select(connKey)` to obtain `std::optional<Selector::Action>`:
     - If `std::nullopt` is returned, **no entry is inserted** into either table and `LookupAndUpdate` returns `std::unexpected(Error(AppMinorErrorCategory::kPacketDropped))`.
     - Otherwise, `Action` provides `Mark` plus optional `Snat4`/`Snat6` or `FullNat4`/`FullNat6` (NAT is only valid on `ConnectionDirectionOutput`). If NAT is configured and `BuildNatKey` succeeds, a `ConnectionNatEntry` is created (with `IsFullNat = true` for `FullNat4`/`FullNat6`); otherwise a `ConnectionEntry` is created. The new entry is inserted into both tables, NAT is applied if applicable, and `action.Mark` is returned.
3. For embedded ICMP error payloads (`PacketType::kIcmpInnerPacket`), it looks up the inverted key in `ThisDirectionTable` and returns `ConnectionEntryMark` if `entry.State.Validate(now)` succeeds (otherwise `kUnsupportedPacket`).
4. If key parsing fails (e.g. invalid packet), `LookupAndUpdate` returns `std::unexpected` containing the error code.

#### Connection Introspection (`GetConnections`)

`ConnectionTracker::GetConnections()` iterates `_OutputTable` and returns `std::vector<TrackedEntry>`, where each `TrackedEntry` contains only the original outbound key (`GetOutputKey(*entryPtr)`) and the mark description string (`ConnectionEntryMark->GetDescription()`). Translated `NatKey` / SNAT info is not included in `TrackedEntry` or exposed through `VpnClient::GetConnections()` (`gh::Interface::TrackedConnectionInfo`).

---

### ICMP Association / Error Handling & Lambda-based Parsing

`ConnectionTracker` associates incoming ICMP error messages (such as Destination Unreachable) with their corresponding active UDP or TCP connections.

#### Lambda-based Key Parsing

`ParseConnectionKey` is a template method parameterized by `KeyDirection` and a generic callback `function`:

```cpp
template <typename KeyDirection>
static auto ParseConnectionKey(std::span<uint8_t> packet, PacketType type, auto&& function) -> Result;
```

Rather than returning a variant (which requires runtime overhead and `std::visit` dispatching), it constructs the concrete key statically (e.g. `Ip4TcpKey`) and invokes `function(parsedKey, packetType, keyExtra)` directly. This avoids variant wrapping/unwrapping and provides compile-time specialization. Returning `Result` (`std::expected<std::shared_ptr<ConnectionMark>, ErrorCode>`) propagates parsing failures cleanly across recursive boundaries (such as ICMP Destination Unreachable payload recursion).

#### ICMP Key Parsing Workflow

1. `ParseConnectionKey` inspects the ICMP payload.
2. If the ICMP packet is a destination unreachable / error response containing the header of the original packet, the parser extracts the inner payload to resolve the connection key.
3. The lookup direction is inverted (using `KeyDirection::OppositeDirection`), allowing `LookupAndUpdate` to match the ICMP packet with the correct original session.
4. The parser recursively invokes itself with `KeyDirection::OppositeDirection` to process the inner packet.
5. The resolved key is passed to the lambda to execute table lookup, validation, and update.

---

## VpnClient & RoutingMode Architecture

`VpnClient` (`VpnClient.hpp/.cpp`) is a single platform-agnostic data-plane engine inheriting from `ServiceBase`, `UdpDynMux::ChannelNotification`, and `SplitRule::Callback`. It owns a `ConnectionTracker` (`_ConnectionTracker`) and a persistent set of `VpnClientSession` instances (`_Sessions`), while taking ownership of a polymorphic `std::unique_ptr<RoutingMode>` per active run inside `_RunningContext`.

### `RoutingMode` Architecture (`RoutingMode.hpp`, `RoutingModeTun.hpp/.cpp`, `tests/RoutingModeForTests.hpp`)

`RoutingMode` encapsulates all platform-specific lifecycle, endpoint creation, NAT configuration, and direction-aware packet selection:

- **Lifecycle & Factory Hooks**:
  - `AttachConnectionTracker(ConnectionTracker& tracker)`: called in `VpnClient::Start(...)` so modes that inspect conntrack directly (such as `RoutingModeWinDivert`) receive a reference without exposing `ConnectionTracker` to platform callers.
  - `Start() -> Omni::Fiber::Coroutine<ErrorCode>` and `Stop() -> Omni::Fiber::Coroutine<ErrorCode>`: optional async lifecycle hooks called at the start of `VpnClient::DoStart()` (and rolled back on startup failure) and at the end of `VpnClient::DoGracefulStop()`.
  - `CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint>`: pure virtual; creates the per-run or migrated TUN/WinDivert/mock endpoint.
  - `CreateUdpDynMux(boost::asio::any_io_executor executor) -> std::shared_ptr<UdpDynMux>`: virtual with default `std::make_shared<UdpDynMux>(executor)`.
  - `CreateFilters(std::vector<char> encryptionKey) -> std::vector<std::shared_ptr<Filter>>`: virtual with default `{std::make_shared<FilterXor>(encryptionKey)}`.
- **Zero-Allocation Direction-Aware Selection**:
  - `SelectOutput(const ConnectionTracker::ConnectionKey& key) -> std::optional<ConnectionTracker::Selector::Action>`
  - `SelectInput(const ConnectionTracker::ConnectionKey& key, const std::weak_ptr<VpnClientSession>& session) -> std::optional<ConnectionTracker::Selector::Action>`
  - Stack-allocated `RoutingMode::OutputSelector` and `RoutingMode::InputSelector` adapters implement `ConnectionTracker::Selector` without heap allocation.
- **`RoutingModeTun` (Direct TUN Routing Base)**:
  - `SelectOutput`: Resolves `VpnPolicyResolverCallback` (and `SplitRule`) into `Bypass`, `Discard`, `RouteVia{session}`, or `DnsForward{listener}` with no NAT (`std::monostate{}`).
  - `SelectInput`: Returns `RouteVia{session}` (no NAT) for valid sessions (or `std::nullopt` if expired) so unsolicited inbound flows bind to the originating session and outbound replies route back through it.
  - Leaves `CreateEndpoint(executor)` pure virtual so platform subclasses (such as `RoutingModeAndroid` in `src/android/RoutingModeAndroid.hpp/.cpp`) own OS-specific TUN endpoint creation.
- **`RoutingModeAndroid` (`src/android/RoutingModeAndroid.hpp/.cpp`)**:
  - Inherits `RoutingModeTun` and manages Android's `VpnService` TUN file descriptor via `SetTunFd(int)` / `DiscardPendingTunFd()` (closing unconsumed FDs automatically) and `CreateEndpoint(executor)` (`EndpointTun`).
- **`RoutingModeWinDivert` (`src/windows/RoutingModeWinDivert.hpp/.cpp`)**:
  - Lives in `src/windows/` alongside `PlatformImpl` (mirroring `RoutingModeAndroid` in `src/android/`), owns the Windows WinDivert + SNAT/FullNAT context, and delegates `dnscache` `SplitRoute` / `DnsForwarder` lifecycle and per-process `ProcessPolicy::Dns` `FullNat` resolution to `WinDivertDnsBridge` (`src/windows/dns`, see `src/windows/DESIGN.md` and `src/windows/dns/DESIGN.md`).
- **`RoutingModeForTests` (`src/application/tests/RoutingModeForTests.hpp`)**:
  - Injects mock `Endpoint`s (`PushEndpoint`), `UdpDynMux` instances (`PushUdpDynMux`), `Filter` lists (`SetFilters`), and custom `SelectOutput`/`SelectInput` callbacks so `TestVpnClient.cpp` exercises the full `VpnClient` without OS-level TUN or WinDivert dependencies.

### Multi-Run Service Lifecycle (`Start` / `Stop`)

- **Construction**: `VpnClient(executor, callbacks)` initializes `_ConnectionTracker` and the persistent session registry (`_Sessions`).
- **`RunningContext` (`std::optional<RunningContext> _RunningContext`)**: Groups all objects whose lifecycle is bounded by a single `Start()` / `Stop()` run (`Mode` (`std::unique_ptr<RoutingMode>`), `Tun`, `UdpDynMux`, `Filters`, `VpnSplitRule`, `TunSide`, `TunPipeline`, and `ChannelCall`). `GetRoutingMode()` returns `std::optional<std::reference_wrapper<RoutingMode>>` while active.
- **`Start(routingMode, encryptionKey, vpnSplitRule)`**: Emits `OnVpnStateChanged(Starting)`, attaches `_ConnectionTracker` to `routingMode`, creates `Tun`, `UdpDynMux`, and `Filters` via `routingMode`, emplaces `_RunningContext` (with `vpnSplitRule`), runs `ServiceBase::Start()` (starting `Mode`, `_ConnectionTracker`, `Tun`, `UdpDynMux`, `TunSide`, and `TunPipeline`, rolling back `Mode->Stop()` and resetting `_RunningContext` on failure, and registering itself as a `SplitRule::Callback` with `_RunningContext->VpnSplitRule` at the end of `DoStart()` so `Resolve(...)` maps UDP connections on `GetLocalPort()` to `ByPassRoute{}`), and emits `OnVpnStateChanged(Running)` (or `Failed` on error).
- **`Stop()` & `DoGracefulStop()`**: Emits `OnVpnStateChanged(Stopping)` and calls `ServiceBase::Stop()`, which unregisters its callback from `_RunningContext->VpnSplitRule`, stops `TunPipeline`, stops `TunSide` (closing its `_Pipe` so any in-flight `PushIncoming` calls fail fast instead of deadlocking), stops all active sessions in `_Sessions` via `StopEndpoint(session)` (transitioning every session back to `State::kNone`) and tears down `DnsPipelines`, stops `UdpDynMux`, `Tun`, `_ConnectionTracker`, and `Mode`, closes `ChannelCall`, resets `_RunningContext` (destroying `Mode` and releasing `VpnSplitRule`), and emits `OnVpnStateChanged(Stopped)`. Crucially, `_Sessions` is **not** cleared on `Stop()`, so registered `VpnClientSession` instances and external `std::weak_ptr<VpnClientSession>` (`VpnEndpoint`) handles remain valid across `Start()` / `Stop()` cycles.

### Session Lifecycle & State Machine

Sessions are represented by `VpnClientSession`, which manages its state via an explicit `StateMachine` (`State::kNone`, `State::kStarting`, `State::kStartInterrupted`, `State::kRunning`, `State::kStopping`):

#### 1. Registration (`AddEndpoint`)

- Can be called at any time (before `Start()`, while running, or after `Stop()`).
- Creates a new `VpnClientSession` in state `State::kNone` and inserts the `std::shared_ptr` into `_Sessions` (a `std::set` using `std::owner_less`).

#### 2. Endpoint Start (`StartEndpoint`)

- Requires `VpnClient` to be in `State::kRunning`.
- Transitions session state `kNone` -> `kStarting` via `ActionStart` and notifies `DataPlaneCallbacks` via `OnEndpointStateChanged` (`Starting`).
- Creates a `UdpDynMux::Channel` targeting the remote endpoint. If channel creation fails, `OnEndpointStateChanged` (`Failed`) is emitted.

#### 3. Channel Establishment (`OnChannelEstablished`)

- When underlying channel negotiation completes, `OnChannelEstablished` transitions state `kStarting` -> `kRunning` via `ActionStarted`.
- Initializes `ChannelSideEndpoint` and `SessionPipeline`, then notifies `DataPlaneCallbacks` via `OnEndpointStateChanged` (`Running`).

#### 4. Unexpected Disconnect (`OnChannelClosed` when `kRunning`)

- If the network channel drops while in `kRunning`, `OnChannelClosed` tears down the pipeline and transitions state back to `kStarting` via `ActionStopped`, notifying `DataPlaneCallbacks` via `OnEndpointStateChanged` (`Starting`) to trigger auto-reconnection.

#### 5. Stop & Unregister (`StopEndpoint` / `RemoveEndpoint`)

- `StopEndpoint` transitions state `kRunning` -> `kStopping` via `ActionStop` (or `kStarting` -> `kStartInterrupted` -> `kNone`), notifying `DataPlaneCallbacks` via `OnEndpointStateChanged` (`Stopping`).
- Erases the channel from `UdpDynMux`, triggering `OnChannelClosed` which transitions `kStopping` -> `kNone` via `ActionStopped` and notifies `DataPlaneCallbacks` via `OnEndpointStateChanged` (`Stopped`).
- `RemoveEndpoint` requires state `kNone` and erases the session from `_Sessions` (can be called before `Start()`, while running after `StopEndpoint`, or after `Stop()`).

#### 6. Endpoint Traffic Stats (`VpnClient::GetTrafficStats`)

`VpnClient::GetTrafficStats(weak)` returns `std::nullopt` **only** when `weak.lock()` fails (the session has been removed or destroyed). For any live session, it returns `Interface::VpnTrafficStats` mapped strictly from `VpnClientSession::State`:

| `VpnClientSession::State` | `TunnelState` | Counters | `RttMs` |
| :--- | :--- | :--- | :--- |
| `kNone` (not started / stopped) | `Stopped` | `AccumulatedStats` | `0` |
| `kStarting` (connecting / reconnecting / peer unreachable) | `Starting` | `AccumulatedStats` | `0` |
| `kStartInterrupted` (stopping before established) | `Stopping` | `AccumulatedStats` | `0` |
| `kRunning` (channel established) | `Running` | `AccumulatedStats + SessionPipeline->GetTrafficStats()` | `Channel->GetRoundTripTime().count()` |
| `kStopping` (stopping active channel) | `Stopping` | `AccumulatedStats + SessionPipeline->GetTrafficStats()` | `Channel->GetRoundTripTime().count()` |

### Input & Output Packet Routing (`TunSideEndpoint`)

- **Output Path (`TunSideEndpoint::Write`)**: Looks up outgoing packets in `ConnectionTracker::LookupAndUpdate<ConnectionDirectionOutput>` using a stack-allocated `RoutingMode::OutputSelector(_RoutingMode)`. On failure or drop, the packet is dropped; on success, it is routed via the returned `Mark`:
  - `Mark::RouteVia{session}`: Pushes packet to the session's `ChannelSideEndpoint`.
  - `Mark::DnsForward{listener}` (`std::weak_ptr<DnsPacketEndpoint>`): Lazily creates a `ChannelSideEndpoint` + filterless `Pipeline` (`ChannelSideEndpoint` ↔ `listener`) owned in `VpnClient::RunningContext::DnsPipelines` (started on `VpnClient`'s fiber via `ChannelCall` and torn down in `DoGracefulStop()`), and forwards the query via `channelSide->PushOutgoing()`. `Mark::Validate()` checks `!listener.expired()`.
  - `Mark::Discard` / `Mark::Bypass`: Dropped or bypassed as appropriate.
- **Input Path (`TunSideEndpoint::Read`)**: Loops on `_Pipe` and looks up packets received from a VPN session via `ConnectionTracker::LookupAndUpdate<ConnectionDirectionInput>` using a stack-allocated `RoutingMode::InputSelector(_RoutingMode, session)`:
  - If `LookupAndUpdate` returns an error (including `kPacketDropped` when `SelectInput` returns `std::nullopt`) or a `Mark::Discard`, the packet is **dropped** and `Read` loops to await the next packet without forwarding it to the TUN/WinDivert endpoint.
  - Otherwise, the packet (reverse-SNATed if matched against a `ConnectionNatEntry`) is delivered to the TUN/WinDivert endpoint.

---

## Generic IP/UDP Packet Codec (`UdpPacketCodec`)

`UdpPacketCodec` (`UdpPacketCodec.hpp/.cpp`) provides a pure-C++, platform-agnostic IPv4/IPv6 + UDP packet extractor and reply builder (no WinDivert or DNS-specific dependencies):

- **`ExtractUdpPayload(std::span<const uint8_t>)`**: Parses non-fragmented IPv4 (checking `IHL`, `TotalLength`, and `MF`/fragment offset bits) and IPv6 (walking standard non-fragment extension headers `HopByHop`, `IPv6Route`, `IPv6Opts`) UDP packets into `UdpPacketMeta` (`SrcAddress`, `DstAddress`, `SrcPort`, `DstPort`) and raw `Payload` bytes.
- **`BuildUdpReplyPacket(const UdpPacketMeta&, std::span<const uint8_t>)`**: Builds a `Packet` with swapped source/destination addresses and ports, `TTL`/`HopLimit = 64`, pure-C++ RFC 1071 IPv4 header checksum, and IPv4/IPv6 UDP pseudo-header checksum (encoding `0x0000` as `0xFFFF` per RFC 768/8200), enforcing `Packet::kCapacity`.

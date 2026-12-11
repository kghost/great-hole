# DNS Forwarder Internal Design (`src/dns`)

This document describes the internal architecture, design decisions, component interactions, concurrency model, and state machines for the `DnsForwarder` module in `src/dns`.

---

## 1. Architectural Principles & Requirements

The `DnsForwarder` module provides a multi-upstream DNS forwarding service designed around the following architectural principles:

1. **Standard Inbound DNS Interface**:
   - Listens on configurable local UDP endpoints (e.g. `127.0.0.1:53` or `[::1]:53`) via dedicated listener services (`DnsListener`).
   - Parses RFC 1035 wire-format DNS packets, routes queries based on the requested domain name (QNAME), and replies with standard DNS response datagrams.

2. **Isolated Multi-Upstream Architecture**:
   - Maintains isolated `DnsUpstream` service instances.
   - Each upstream operates with a configured list of target upstream server endpoints (e.g. primary and secondary DNS resolvers) with automatic failover.
   - Each upstream binds to an **ephemeral local source port** on construction that remains **fixed throughout the lifetime of the upstream instance**. This ensures consistent network-level identification (e.g., for WinDivert packet filtering, TUN interfaces, or firewall policies).

3. **Domain-Based Request Routing**:
   - Evaluates incoming queries using `DnsRouter`.
   - Supports exact domain matching, longest-matching domain suffixes (subdomains), and a default fallback upstream.
   - Automatically handles weak reference tracking to ensure clean lifecycle separation between router rules and upstream objects.

4. **OmniFiber Concurrency & Structured Concurrency**:
   - Built on `OmniFiber` coroutines and `gh::ServiceBase`.
   - Immutable service topology established at construction time, avoiding runtime lock contention or complex mutation state machines.
   - Concurrently processes incoming client queries by spawning managed child fibers per request.

---

## 2. Component Architecture & End-to-End Query Flow

### 2.1 Component Topology

```
                                  ┌───────────────────────────────┐
                                  │         DnsForwarder          │
                                  │   (gh::ServiceBase composite) │
                                  └───────────────┬───────────────┘
                                                  │
                ┌─────────────────────────────────┼─────────────────────────────────┐
                ▼                                 ▼                                 ▼
      ┌───────────────────┐             ┌───────────────────┐             ┌───────────────────┐
      │   DnsListener 1   │             │     DnsRouter     │             │    DnsUpstream    │
      │    (UDP:53053)    │             │ (Pattern Matcher) │             │ (LocalPort:52134) │
      │ ┌───────────────┐ │             │ RPC: _Rpc         │             │ ┌───────────────┐ │
      │ │  async_rx     │ │             └─────────┬─────────┘             │ │  async_rx     │ │
      │ └───────┬───────┘ │                       │                       │ └───────┬───────┘ │
      └─────────┼─────────┘                       │                       └─────────┼─────────┘
                │                                 │                                 │
                │ 1. Recv packet                  │                                 │
                ├────────────────────────────────►│                                 │
                │    HandleRequest(...)           │                                 │
                │                                 │ 2. Spawn DnsRequest-<id>        │
                │                                 │    Route(QNAME) -> Upstream     │
                │                                 │ 3. Resolve(wire, cancel)        │
                │                                 ├────────────────────────────────►│
                │                                 │                                 │ 4. async_send_to
                │                                 │                                 │    Await Event
                │                                 │                                 │ 5. async_rx
                │                                 │                                 │    Fire Event
                │                                 │ 6. Return raw response wire     │
                │                                 │◄────────────────────────────────┘
                │ 7. SendResponse(...)            │
                │◄────────────────────────────────┘
                │
                ▼
        [ DNS Client Socket ]
```

### 2.2 End-to-End Resolution Lifecycle

1. **Client Query Ingestion**:
   - A client sends a DNS query datagram to a local listening endpoint.
   - `DnsListener::DoWork()` receives the datagram via `_Socket.async_receive_from()`.
   - The raw byte buffer and sender endpoint are forwarded to `DnsRouter::HandleRequest(*this, senderEp, std::move(rxBuffer))`.

2. **Request Scheduling & Dispatch**:
   - `DnsRouter::HandleRequest()` calls `_Rpc.Call()`, queueing the request into the router's fiber event loop.
   - The router creates a `Cancel` token and spawns a dedicated child fiber: `currentFiber.Spawn("DnsRequest-" + std::to_string(reqId), ...)`.
   - The child fiber handle and cancellation token are stored in `_RequestFibers`.

3. **Packet Parsing & Routing**:
   - The child fiber parses the raw datagram using `DnsPacket::Parse()`. If parsing fails, the packet is dropped.
   - The primary QNAME is extracted via `parseResult->GetPrimaryQName()`.
   - `DnsRouter::Route(qname)` performs normalized domain suffix matching against the routing table (`_Routes`), falling back to `_DefaultRoute` if no specific suffix matches.

4. **Upstream Forwarding & Transaction Multiplexing (Raw Wire Passthrough)**:
   - If an upstream is found, the child fiber executes `co_await routeTarget->Resolve(std::move(data), *cancelToken)`, passing the **original raw wire datagram** untouched rather than re-serializing the parsed `DnsPacket`.
   - `DnsUpstream::Resolve()` reads the client's original 2-byte transaction ID from `requestWire[0..1]`, generates a unique upstream transaction ID via `GenerateTxId()`, creates an `Omni::Fiber::Event`, stores it in `_PendingQueries`, patches `requestWire[0..1]` in-place, and transmits it via `_Socket.async_send_to()` to target upstream servers sequentially until one succeeds.
   - The coroutine suspends awaiting the upstream `Event`.

5. **Upstream Ingestion & Demultiplexing**:
   - When the remote DNS server replies, `DnsUpstream::ReceiveLoop()` receives the datagram via `_Socket.async_receive_from()`.
   - It validates the minimum 12-byte DNS header length, reads the 2-byte transaction ID directly from `rxBuffer[0..1]`, locates the matching `PendingQuery` entry in `_PendingQueries`, copies the received bytes into `responseWire`, patches `responseWire[0..1]` back to the client's original transaction ID, and fires the `Event`.
   - Suspended query fibers wake up with the raw upstream response bytes (preserving all DNS name compression pointers, EDNS0/OPT records, and unknown RR types).

6. **Error Synthesis & Response Delivery**:
   - On upstream success, `DnsRouter` forwards the raw upstream response bytes as-is and performs a read-only `DnsPacket::Parse()` solely to extract `A`/`AAAA` answers for callbacks (if parsing fails on an exotic packet, the raw response is still forwarded untouched).
   - If upstream resolution fails, `DnsRouter` generates a synthetic `DnsRCode::ServFail` error response using `DnsPacket::MakeErrorResponse(queryId, ServFail)`.
   - If no route matches the domain, `DnsRouter` generates a synthetic `DnsRCode::Refused` error response.
   - The child fiber invokes `co_await listener.SendResponse(sender, std::move(txBuffer))` which transmits the response to the client via `_Socket.async_send_to()`.

7. **A/AAAA Query & Result Notification**:
   - For every question in the incoming query packet where `QType` is `A` or `AAAA`, `DnsRouter` extracts the resolved IP addresses from the answer section (IPv4 `std::span<const Interface::Ip4Address>` for A, IPv6 `std::span<const Interface::Ip6Address>` for AAAA).
   - If the query was unrouted or resolution failed, an empty span of the corresponding IP type is passed.
   - Invokes `_Callbacks.OnDnsQueryResult(upstreamName, question.QName, results)` using a `DnsQueryResult` variant distinguishing A from AAAA queries by type.
   - When the child fiber exits, `DnsRouter::DoWork()` reaps completed fiber handles using `currentFiber.TryWait()`.

---

## 3. Subsystem Detailed Specifications

### 3.1 DNS Wire Parser (`DnsPacket`)

`DnsPacket` provides lightweight read-only parsing (over `std::span<const uint8_t>`) for standard DNS wire messages conforming to RFC 1035, plus a minimalist 12-byte error response builder (`MakeErrorResponse`). Forwarded queries and responses are never re-serialized; they pass through as raw wire buffers with only the 2-byte Transaction ID patched in-place.

#### Header Structure & Flags (`DnsHeader`)

- **Fixed Size**: Exactly 12 bytes (`kDnsHeaderSize = 12`).
- **Fields**:
  - `Id` (16-bit): Transaction Identifier.
  - `Flags` (16-bit): Bitfield encoding QR, Opcode, AA, TC, RD, RA, Z, and RCODE.
  - `QdCount` (16-bit): Number of entries in Question section.
  - `AnCount` (16-bit): Number of Resource Records in Answer section.
  - `NsCount` (16-bit): Number of Name Server records in Authority section.
  - `ArCount` (16-bit): Number of Resource Records in Additional records section.
- **Bitwise Helpers**:
  - `kDnsFlagQrMask = 0x8000`: Bit 15 determines Query (0) vs Response (1).
  - `kDnsFlagRCodeMask = 0x000F`: Lower 4 bits determine Response Code (`DnsRCode`).
  - `kDnsFlagRCodeClearMask = 0xFFF0`: Mask for clearing RCODE prior to updating.
  - `IsQuery()`, `IsResponse()`, `SetResponse(bool)`.
  - `GetRCode()`, `SetRCode(DnsRCode)`.

#### Supported Enums

- **`DnsType`**:
  - `A = 1`, `NS = 2`, `CNAME = 5`, `SOA = 6`, `PTR = 12`, `MX = 15`, `TXT = 16`, `AAAA = 28`, `SRV = 33`, `ANY = 255`.
- **`DnsRCode`**:
  - `NoError = 0`: Successful resolution.
  - `FormErr = 1`: Format error in request.
  - `ServFail = 2`: Server failed to complete resolution.
  - `NXDomain = 3`: Non-existent domain.
  - `NotImp = 4`: Query type/operation not implemented.
  - `Refused = 5`: Query rejected due to policy / no matching route.

#### Record Representations

- **`DnsQuestion`**: `QName` (`std::string`), `QType` (`uint16_t`, default `A`), `QClass` (`uint16_t`, default `1` / `IN`).
- **`DnsResourceRecord`**: `Name` (`std::string`), `Type` (`uint16_t`), `RClass` (`uint16_t`), `Ttl` (`uint32_t`, default `300`), `RData` (`std::vector<uint8_t>`).

#### Label Compression & Parsing Security

- **Domain Decompression (`ParseDomainName`)**:
  - Handles pointer compression offsets indicated by `(len & 0xC0) == 0xC0`.
  - Enforces `kMaxPointerDepth = 16` recursion/jump limit. Exceeding this limit returns `SysError(ELOOP)` to prevent infinite recursion on malformed cyclic packets.
  - Validates buffer bounds on every pointer offset and label length, returning `SysError(EINVAL)` on truncations.
  - Tracks `nextOffset` before the initial pointer jump so parsing resumes at the correct byte offset after reading a compressed domain name.
- **Error Response Generator (`MakeErrorResponse`)**:
  - `DnsPacket::MakeErrorResponse(uint16_t queryId, DnsRCode rcode) -> std::vector<uint8_t>` directly builds a 12-byte wire-format DNS error response header with the specified transaction ID, QR flag set to 1, target RCODE, and zero section counts.

---

### 3.2 Inbound Listener Interface & UDP Service (`DnsListenerBase`, `DnsListener`)

- **`DnsListenerBase`** (`DnsListenerBase.hpp`): Pure interface (`StartListener()`, `StopListener()`, `GetListenerConfiguration()`) unifying all DNS listener implementations inside `DnsForwarder::_Listeners` without introducing a `ServiceBase` diamond when combined with `gh::Endpoint`.
- **`DnsListener`**: A `gh::ServiceBase` and `DnsListenerBase` subclass responsible for managing a single local listening UDP socket.

- **Socket Binding (`DoStart`)**:
  - Binds a `boost::asio::ip::udp::socket` to the specified `boost::asio::ip::udp::endpoint` (IPv4 or IPv6).
  - Configures socket reuse and opens according to the endpoint protocol.
- **Inbound Ingestion Loop (`DoWork`)**:
  - Allocates a 2048-byte receive buffer.
  - Calls `_Socket.async_receive_from(..., _Stop.AsioSlot()())`.
  - Resizes the buffer to match `bytesRecv` and dispatches to `_Router.HandleRequest(*this, senderEp, std::move(rxBuffer))`.
- **Client Response Transmission (`SendResponse`)**:
  - Sends outgoing serialized DNS responses directly to the client's UDP endpoint via `_Socket.async_send_to(boost::asio::buffer(data), sender, Omni::Fiber::AsioUseFiber)`.
- **Graceful Shutdown (`DoGracefulStop`)**:
  - Closes `_Socket`, canceling pending asynchronous receive operations.

#### Packet-Endpoint Listener (`DnsEndpointListener`)
- Inherits `gh::Endpoint`, `DnsListenerBase`, `gh::VpnSplitRule::Callback`, and `std::enable_shared_from_this<DnsEndpointListener>`.
- Owns two internal `Omni::Fiber::Pipe<Packet>` queues (`_QueryPipe` and `_ResponsePipe`):
  - `Endpoint::Write(packet, cancel)` pushes outbound IPv4/IPv6 + UDP DNS query packets into `_QueryPipe`.
  - `Endpoint::Read(packet, cancel)` pops synthesized inbound IPv4/IPv6 + UDP DNS reply packets from `_ResponsePipe` (returning `kEndOfStream` on shutdown).
  - `DoWork()` awaits `_QueryPipe`, extracts the UDP payload via `UdpPacketCodec::ExtractUdpPayload()`, dispatches to `DnsRouter::HandleRequest(payload, responder)`, and inside `responder` builds a swapped inbound reply via `UdpPacketCodec::BuildUdpReplyPacket()` and pushes it into `_ResponsePipe`.
- Registers itself on `_DnsCacheSplitRule` in `DoStart()` (and unregisters in `DoGracefulStop()`):
  - `Ip4UdpKey`/`Ip6UdpKey` with `RemotePort == 53` -> `PolicyRule::DnsForwardRoute{weak_from_this()}`.
  - `Ip4TcpKey`/`Ip6TcpKey` with `RemotePort == 443 || RemotePort == 853`, or `Ip4UdpKey`/`Ip6UdpKey` with `RemotePort == 443` -> configured `DohAction` (`ByPassRoute`, `DiscardRoute`, or `EndpointRoute`).
  - All other flows -> `std::nullopt` (falls back to `ByPassRoute`).

---

### 3.3 Routing & Request Execution Engine (`DnsRouter`)

`DnsRouter` is a `gh::ServiceBase` subclass that coordinates domain matching, request queueing, and concurrent query fiber execution.

- **Construction-Time Configuration (`DnsRouter::Configuration`)**:
  - Receives `Configuration` containing `DefaultRoute` (`std::optional<std::weak_ptr<DnsUpstream>>`) and `Routes` (`std::unordered_map<std::string, std::weak_ptr<DnsUpstream>>`).
  - Receives a mandatory reference `DnsForwarderCallbacks& callbacks` stored as `_Callbacks`.
  - Normalizes domain keys upon construction and stores them immutably; mutation functions are omitted to guarantee thread-safe and race-free routing.
- **Domain Normalization (`NormalizeDomain`)**:
  - Converts all characters to lowercase (`std::tolower`).
  - Strips trailing dots (e.g., `"example.com."` -> `"example.com"`).
- **Routing Table Storage**:
  - `_Routes`: `std::unordered_map<std::string, std::weak_ptr<DnsUpstream>>`.
  - `_DefaultRoute`: `std::optional<std::weak_ptr<DnsUpstream>>`.
  - Using `std::weak_ptr` prevents reference loops and dangling references when upstreams are destroyed.
- **Route Resolution Algorithm (`Route`)**:
  1. Normalizes the query domain.
  2. If the domain is empty, attempts to lock and return `_DefaultRoute`.
  3. Checks `_Routes` for an exact normalized match. If present and lock succeeds, returns the upstream.
  4. Suffix walk: Scans dots from left to right (`norm.find('.', dotPos)`), extracting suffixes (e.g., for `a.b.c.com`, tests `b.c.com`, then `c.com`, then `com`). The leftmost dot corresponds to the longest matching suffix, guaranteeing that the most specific rule takes precedence.
  5. Fallback: If no suffix rule matches or matched upstreams have expired, attempts to lock and return `_DefaultRoute`.
  6. Returns `std::nullopt` if no valid upstream is found.
- **Concurrent Request Pipeline (`HandleRequest`)**:
  - Transport-agnostic overload `HandleRequest(std::vector<uint8_t> data, ResponseCallback responder)` decouples `DnsRouter` from `DnsListener` (`HandleRequest(DnsListener&, endpoint, data)` is a thin wrapper forwarding to `listener.SendResponse`).
  - Uses `Omni::Fiber::RemoteCall _Rpc` to safely submit requests into the router's fiber event loop.
  - Spawns a child fiber named `"DnsRequest-" + std::to_string(reqId)`.
  - Registers the child fiber in `_RequestFibers` alongside a dedicated `Cancel` token.
  - The child fiber executes:
    1. `DnsPacket::Parse()`: Read-only parse to extract QNAME, Questions, and Header ID; drops packet if malformed.
    2. Extracts QNAME via `parseResult->GetPrimaryQName()`.
    3. Queries `Route(qname)`:
       - On match: calls `routeTarget->Resolve(std::move(data), *cancelToken)` with the original raw wire datagram.
         - On success: keeps the returned raw upstream wire bytes as `txBuffer` (only bytes `0..1` patched with the client's TxID), and runs a read-only `DnsPacket::Parse()` for `A`/`AAAA` callback extraction.
         - On failure: logs error and generates `ServFail` response.
       - On no match: logs error and generates `Refused` response.
    4. If not canceled, calls `co_await listener.SendResponse(sender, std::move(txBuffer))`.
    5. A/AAAA Query & Result Notification:
       - Iterates over all questions in the parsed request packet.
       - For questions matching `DnsType::A` or `DnsType::AAAA`, parses matching answer IP addresses (`std::span<const Interface::Ip4Address>` for A, `std::span<const Interface::Ip6Address>` for AAAA). If unrouted or resolution failed, passes an empty result span of the respective type and empty upstream string.
       - Calls `_Callbacks.OnDnsQueryResult(upstreamName, question.QName, results)`.
- **Fiber Event Loop & Child Fiber Reaping (`DoWork`)**:
  - Uses `Omni::Fiber::Select` to monitor three events:
    - Stop signal: `_Service.value()._Stop.GetFiberCancelEvent()`.
    - RPC requests: `_Rpc.GetServiceAwaitor()`.
    - Child fiber termination: `currentFiber.ChildAwaitor()`.
  - Periodically cleans up completed child fibers using `currentFiber.TryWait()` and `std::erase_if(_RequestFibers, ...)`.
  - On shutdown, triggers all `CancelToken`s and waits for all child fibers to finish via `currentFiber.WaitAll()`.
- **Graceful Shutdown (`DoGracefulStop`)**:
  - Discards and closes `_Rpc`.
  - Triggers all cancellation tokens in `_RequestFibers`.
  - Joins all remaining child fibers sequentially via `currentFiber.Join(ctx.FiberHandle)`.

---

### 3.4 Upstream Client (`DnsUpstream`)

`DnsUpstream` is a `gh::ServiceBase` subclass that encapsulates outbound communication with target upstream DNS servers.

- **Fixed Ephemeral Source Port Dual-Stack Socket**:
  - `DoStart()` opens a dual-stack IPv6 UDP socket (`boost::asio::ip::udp::v6()` with `v6_only(false)`) and binds to `[::]:0`.
  - Reads the OS-assigned ephemeral port: `_LocalPort = _Socket.local_endpoint().port()`.
  - The socket remains open with this exact local port for the entire lifetime of the `DnsUpstream` instance, serving both IPv4 (via IPv4-mapped `::ffff:a.b.c.d` addressing in `Resolve()`) and native IPv6 upstream DNS servers while preserving original address types in `GetUpstreamServers()`.
  - Exposes `GetLocalPort() const -> uint16_t` for external inspection and packet-filtering rules.
- **Transaction Multiplexing**:
  - `_PendingQueries`: Hash map `std::unordered_map<uint16_t, PendingQuery>`:
    ```cpp
    struct PendingQuery {
      uint16_t OriginalTxId{0};
      std::shared_ptr<Omni::Fiber::Event<std::expected<std::vector<uint8_t>, ErrorCode>>> Event;
    };
    ```
  - `_NextTxId`: Monotonically increasing 16-bit counter (initialized to 1, skips 0 on overflow).
  - `GenerateTxId()`: Allocates collision-free transaction IDs for outbound upstream datagrams.
- **Outbound Resolution (`Resolve`)**:
  - Verifies service state is `kRunning`, `_UpstreamServers` is non-empty (`SysError(ENETUNREACH)` otherwise), and `requestWire.size() >= 12` (`SysError(EINVAL)` otherwise).
  - Reads `OriginalTxId` from `requestWire[0..1]` and stores it with an `Event` in `_PendingQueries[clientTxId]`.
  - Patches `requestWire[0..1]` in-place with `clientTxId` without re-encoding the rest of the DNS message.
  - Iterates through `_UpstreamServers`, calling `_Socket.async_send_to(..., cancel.AsioSlot()())`. Breaks on first successful send.
  - If all target servers fail, removes the pending entry and returns `SysError(EHOSTUNREACH)`.
  - Suspends on `co_await *event`.
  - Cleans up `_PendingQueries[clientTxId]` and returns the result.
- **Inbound Response Demultiplexing (`ReceiveLoop`)**:
  - Receives datagrams in a 2048-byte buffer via `_Socket.async_receive_from(..., _Stop.AsioSlot()())`.
  - Validates `bytesRecv >= 12` and reads the 2-byte transaction ID directly from `rxBuffer[0..1]` without parsing or re-serializing the packet.
  - Looks up `txId` in `_PendingQueries`.
  - If matched, copies the received bytes, restores `origTxId` in `responseWire[0..1]`, erases the entry from `_PendingQueries`, and fires `eventToNotify->Fire(std::move(responseWire))`.
- **Graceful Shutdown (`DoGracefulStop`)**:
  - Closes `_Socket`.
  - Iterates through `_PendingQueries` and fires each pending `Event` with `SysError(ECANCELED)`.
  - Clears `_PendingQueries`.

---

### 3.5 Composite Service & Construction-Time Configuration (`DnsForwarder`)

`DnsForwarder` is the top-level composite `gh::ServiceBase` subclass (and `gh::VpnSplitRule::Callback` implementation) that coordinates all subordinate components. It is configured deterministically upon construction via `gh::Interface::DnsForwarderConfiguration` (and an optional `std::weak_ptr<VpnSplitRule>`) and remains immutable during execution.

- **Component Ownership**:
  - `_Router`: `std::shared_ptr<DnsRouter>`.
  - `_Listeners`: `std::vector<std::shared_ptr<DnsListenerBase>>`.
  - `_Upstreams`: `std::vector<std::shared_ptr<DnsUpstream>>`.
  - `_VpnSplitRule`: `std::weak_ptr<VpnSplitRule>`.
- **Construction Initialization**:
  - Instantiates `DnsUpstream` instances for each key-value pair in `config.Upstreams`, forwarding `upstreamConfig.Action` (`PolicyRule::RoutingAction`).
  - Builds `DnsRouter::Configuration` resolving upstream names to `std::weak_ptr<DnsUpstream>` for the default route (`config.DefaultRoute`) and domain suffix rules (`config.Routes`).
  - Instantiates `DnsRouter` with the prepared configuration and forwarded `callbacks` reference (`DnsForwarderCallbacks&`).
  - Instantiates `DnsListener` (for `DnsListenerConfiguration`) or `DnsEndpointListener` (for `DnsEndpointListenerConfiguration`, carrying `DnsCacheSplitRule` and `DohAction`) for each entry in `config.Listeners`, connecting each listener to `_Router`.
- **`VpnSplitRule::Callback` Integration**:
  - Implements `Resolve(const ConnectionTracker::ConnectionKey& key)` to match UDP `LocalPort` (`Ip4UdpKey` / `Ip6UdpKey`) against each `DnsUpstream::GetLocalPort()` and return `upstream->GetAction()`.
  - Registers `*this` with `_VpnSplitRule` via `AddCallback` in `DoStart()` after all upstreams have bound their sockets, and unregisters via `RemoveCallback` in `DoGracefulStop()`.
- **Configuration Exposure (`GetConfiguration`)**:
  - Returns `gh::Interface::DnsForwarderConfiguration` containing:
    - Active listener local endpoints.
    - Upstream server endpoints alongside actual OS-assigned ephemeral source ports (`upstream->GetLocalPort()`) and configured routing actions (`upstream->GetAction()`).
    - Default route and domain suffix routes.
- **Service Lifecycle Coordination**:
  - `DoStart()`:
    1. Starts all registered `DnsUpstream` instances (rolling back on failure).
    2. Starts `_Router` (rolling back on failure).
    3. Starts all registered `DnsListener` instances (rolling back on failure).
  - `DoWork()`:
    - Suspends awaiting `_Stop.GetFiberCancelEvent()`.
  - `DoGracefulStop()`:
    1. Stops all `DnsListener` instances.
    2. Stops all `DnsUpstream` instances.
    3. Stops `_Router`.

---

## 4. Concurrency Model & Structured Lifecycle

```
DnsForwarder Fiber (ServiceBase)
├── DnsRouter Fiber (ServiceBase)
│   ├── _Rpc Queue (Inbound Requests)
│   └── Child Request Fibers [DnsRequest-1, DnsRequest-2, ...]
│       ├── Parse Packet
│       ├── Route & Resolve
│       └── Send Response to Listener
├── DnsListener Fibers (ServiceBase per Endpoint)
│   └── async_receive_from loop -> dispatches to Router
└── DnsUpstream Fibers (ServiceBase per Upstream)
    └── async_receive_from loop -> demuxes to PendingQuery Events
```

1. **Lock-Free Concurrency & Deterministic Topology**:
   - The topology is fully configured upon construction, eliminating runtime mutation locks and race conditions.
   - Inbound DNS query processing is dispatched through `DnsRouter`'s `_Rpc` and executed concurrently across isolated child coroutine fibers.

2. **Transaction Demultiplexing via Fiber Events**:
   - `Omni::Fiber::Event<std::expected<std::vector<uint8_t>, ErrorCode>>` acts as a one-shot async channel between the upstream `ReceiveLoop` and waiting `Resolve` coroutines.
   - Avoids thread contention and ensures zero-overhead fiber resumption.

3. **Cascading Cancellation & Graceful Teardown**:
   - All asynchronous I/O calls register cancellation slots (`cancel.AsioSlot()()` or `_Stop.AsioSlot()()`).
   - When `DnsForwarder::Stop()` is invoked:
     - Listeners close sockets immediately, stopping new inbound traffic.
     - Router cancels all in-flight request fibers and joins them.
     - Upstreams close sockets and fire `ECANCELED` on all pending query events, waking up any remaining fibers immediately.
     - Zero socket leaks or stranded fiber coroutines.

---

## 5. File Structure in `src/dns`

```
src/dns/
├── CMakeLists.txt         # CMake build configuration for gh_dns library
├── README.md              # Public API, configuration, and external usage guide
├── DESIGN.md              # Internal design specifications (this document)
├── DnsPacket.hpp          # DNS header, types, and wire-format packet parser/builder
├── DnsPacket.cpp
├── DnsRouter.hpp          # Domain normalization, routing table, and request dispatcher
├── DnsRouter.cpp
├── DnsListenerBase.hpp    # Pure listener lifecycle/config interface unifying UDP & Endpoint listeners
├── DnsListener.hpp        # Inbound UDP socket listener service (ServiceBase)
├── DnsListener.cpp
├── DnsEndpointListener.hpp # Packet-level gh::Endpoint DNS listener & dnscache VpnSplitRule callback
├── DnsEndpointListener.cpp
├── DnsUpstream.hpp        # Dual-stack upstream client service with fixed ephemeral port (ServiceBase)
├── DnsUpstream.cpp
├── DnsForwarder.hpp       # Composite DNS forwarder service manager (ServiceBase)
├── DnsForwarder.cpp
├── tests/                 # Unit and integration test suite
│   ├── CMakeLists.txt
│   └── DnsForwarderTest.cpp
└── tools/                 # Standalone tools
    ├── CMakeLists.txt
    ├── README.md              # Standalone tool usage, configuration, and build guide
    ├── DnsForwarderToolConfig.hpp # Native C++ declarative configuration
    └── DnsForwarderTool.cpp       # Standalone CLI executable
```

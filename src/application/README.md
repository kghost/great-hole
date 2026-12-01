# GreatHole Application Module

The `great-hole-application` module provides high-level application components for managing VPN servers, multi-channel VPN clients, and connection tracking.

## Components

### 1. ConnectionTracker
`ConnectionTracker` tracks active network connections (TCP, UDP, ICMP) to map them to specific `ConnectionMark` instances (e.g., VPN sessions). This enables routing reply traffic and associating related control/error messages (like ICMP Destination Unreachable) back to their originating channel.

#### Public API

*   **`LookupAndUpdate`**:
    Looks up an existing tracking entry or registers/selects a new one.
    ```cpp
    template <typename Direction>
    std::expected<std::shared_ptr<ConnectionMark>, ErrorCode>
    LookupAndUpdate(const Packet& packet, Selector& selector);
    ```
    *   `Direction`: Specifies if the packet is `ConnectionDirectionOutput` (outgoing) or `ConnectionDirectionInput` (incoming).
    *   `selector`: A reference to a `Selector` interface used to select a new mark when no tracked entry exists or the existing entry is invalid.
    *   Returns the matched or registered `ConnectionMark` shared pointer, or an `ErrorCode` if parsing or tracking failed.

*   **`Selector`**:
    An interface used to define how new or invalid connections are routed and optionally SNATed:
    ```cpp
    class Selector {
    public:
      struct Action {
        struct Snat4 { boost::asio::ip::address_v4 LocalAddress; std::optional<uint16_t> LocalPort; };
        struct Snat6 { boost::asio::ip::address_v6 LocalAddress; std::optional<uint16_t> LocalPort; };
        std::shared_ptr<ConnectionMark> Mark;
        std::variant<std::monostate, Snat4, Snat6> Nat;
      };
      virtual auto Select(const ConnectionKey& key) -> std::optional<Action> = 0;
    };
    ```
    Returning `std::nullopt` drops the packet with `AppMinorErrorCategory::kPacketDropped` without inserting a conntrack entry. `ConnectionKey` is a `std::variant` containing one of the protocol-specific keys (`Ip4TcpKey`, `Ip6TcpKey`, `Ip4UdpKey`, `Ip6UdpKey`, `IcmpKey`, `Icmp6Key`).

*   **`GetConnections`**:
    Returns a snapshot of active tracked connections (`std::vector<TrackedEntry>`), where each `TrackedEntry` contains the original outbound `ConnectionKey Key` and `std::string Mark` description (NAT translation keys are not reported).
    ```cpp
    [[nodiscard]] auto GetConnections() const -> std::vector<TrackedEntry>;
    ```

*   **`Clear`**:
    Clears both tracking tables (`_OutputTable` and `_InputTable`).
    ```cpp
    void Clear();
    ```

### 2. RoutingMode, VpnClientMultiChannel & TunnelDataPlane
`RoutingMode` (`TunRoutingMode` for Android/Linux direct TUN mode, `WinDivertRoutingMode` for Windows WinDivert + SNAT mode) encapsulates direction-aware packet selection (`SelectOutput` / `SelectInput`), NAT configuration, and platform endpoint creation. `VpnClientMultiChannel` manages multi-channel client connections, dynamically multiplexing/demultiplexing traffic across multiple UDP tunnels using a `RoutingMode`, while `TunnelDataPlane` orchestrates `ConnectionTracker`, `RoutingMode`, and `VpnClientMultiChannel`.

*   `VpnClientMultiChannel` is constructed once when `TunnelDataPlane` is initialized, allowing `RegisterChannel` / `UnregisterChannel` (`TunnelDataPlane::AddEndpoint` / `RemoveEndpoint`) to be called before `Start(...)` and persisting `_Sessions` across `Start(...)` / `Stop()` cycles.
*   `VpnClientMultiChannel::Start(tun, udpDynMux, filters)` attaches the per-run TUN endpoint, `UdpDynMux`, and packet filters and starts the data plane pipelines.
*   `TunnelDataPlane` implements `VpnSplitRule::Callback` to register the tunnel's `UdpDynMux` local UDP port (`_Client->GetLocalPort()`) with `VpnSplitRule` on `Start(...)` (resolving tunnel transport packets to `PolicyRule::ByPassRoute{}`) and unregisters it on `Stop()`.
*   Integrates with `ConnectionTracker` to trace incoming/outgoing packets and supports runtime TUN migration (`MigrateTun`).

---

## Integration Guidelines

To use `ConnectionTracker` in your pipelines:
1. Create a `Selector` subclass that returns a default/desired `ConnectionMark` when an unknown connection is initiated.
2. Initialize `ConnectionTracker` with an executor and a reference to your `Selector`.
3. Call `Start()` to run background connection pruning tasks.
4. Pass packets to `LookupAndUpdate` inside read/write pipelines to associate them with the appropriate channels.

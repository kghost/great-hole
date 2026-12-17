# GreatHole Interface Module

This directory defines the public C++23 platform abstraction, shared data types, callback interfaces, and version reporting for GreatHole (`gh::Interface`). It has **zero third-party dependencies** and serves as the stable contract between external hosts (such as UI applications or platform wrappers) and GreatHole's internal engine, VPN data plane, DNS forwarder, and routing policy modules.

---

## 1. CMake Integration

Link against the static library target exposed by `src/interface/CMakeLists.txt`:

- `great-hole-interface`: Standard build.
- `great-hole-interface-asan`: AddressSanitizer build (omitted when `SKIP_ASAN=ON`).

```cmake
target_link_libraries(your_target PRIVATE great-hole-interface)
```

### Windows DLL Symbol Visibility

On Windows (`_WIN32`), `Interface.hpp` controls symbol visibility for `CreatePlatform` and `PlatformInterface::GetVersion` via `GREAT_HOLE_INTERFACE_API`:
- Consumers linking against the platform DLL include `Interface.hpp` normally (imports `CreatePlatform` and `PlatformInterface::GetVersion` via `__declspec(dllimport)`).
- The platform DLL implementation target (e.g., `great-hole-windows`) defines `GREAT_HOLE_WINDOWS_BUILD_DLL` as a private compile definition to export `CreatePlatform` and `PlatformInterface::GetVersion` via `__declspec(dllexport)`.

---

## 2. Public Headers

| Header | Contents |
| :--- | :--- |
| `Interface.hpp` | `PlatformInterface` abstract class, `GREAT_HOLE_INTERFACE_API` macro, and `CreatePlatform()` factory declaration. Automatically includes `InterfaceWin32.hpp` on `_WIN32` and `InterfaceAndroid.hpp` on `__ANDROID__`. |
| `InterfaceCommonTypes.hpp` | Cross-platform primitives: IP address types, enums (`LogLevel`, `TunnelState`), traffic stats, `VpnEndpoint`, `RoutingAction` (and route variants), `DataPlaneCallbacks`, DNS forwarder configuration, and `DnsForwarderCallbacks`. |
| `InterfaceWin32.hpp` | Windows-only `PlatformInterfaceWin32` extension interface, `AddressTypes` / `InterfaceAddress`, `ProcessPolicy` (with nested `PolicyScope`), and Windows network/process/flow introspection structs. |
| `InterfaceAndroid.hpp` | Android-only `PlatformInterfaceAndroid` extension interface and `FlowPolicyResolver` callback interface for TUN fd lifecycle and per-flow routing. |

---

## 3. Core Platform API (`PlatformInterface`)

### Factory & Version

```cpp
namespace gh::Interface {
  auto CreatePlatform() -> std::shared_ptr<PlatformInterface>;
}
```

- **`CreatePlatform()`**: Instantiates the platform-specific implementation.
- **`static GetVersion() -> std::string`**: Returns the build-time version string captured from `git describe --tags` (or `"unknown"` if Git metadata was unavailable at configure time). Can be called without instantiating `PlatformInterface`.

### Engine & VPN Lifecycle

- **`StartEngine(DataPlaneCallbacks& callbacks) -> std::error_code`**: Initializes core backend services (event loop, policy engine, interface monitor, and data plane context). The caller must ensure `callbacks` remains valid until `StopEngine()` completes (or the `PlatformInterface` is destroyed).
- **`StopEngine() -> std::error_code`**: Tears down all backend services and releases engine-lifetime resources.
- **`StopVpn() -> std::error_code`**: Stops the active VPN data plane (and DNS forwarder on Windows) while preserving registered endpoints for subsequent VPN starts.

### VPN Endpoint Management

- **`static constexpr size_t kPskSize = 16`** and **`using PskType = std::array<uint8_t, kPskSize>`**.
- **`AddEndpoint(const PskType& psk, const std::string& address) -> VpnEndpoint`**: Registers a remote VPN server endpoint with its 16-byte pre-shared key and returns an opaque handle (`VpnEndpoint`).
- **`RemoveEndpoint(VpnEndpoint endpoint)`**: Unregisters and destroys a previously added endpoint.
- **`StartEndpoint(VpnEndpoint endpoint)`** / **`StopEndpoint(VpnEndpoint endpoint)`**: Starts or stops traffic on a registered endpoint.
- **`GetTrafficStats(VpnEndpoint endpoint) -> std::optional<VpnTrafficStats>`**: Returns current byte/packet counters, endpoint `TunnelState`, and RTT (in ms) for any valid registered endpoint, or `std::nullopt` **only** if the handle is expired (removed via `RemoveEndpoint` or destroyed by `StopEngine`).
  - `TunnelState::Stopped`: Endpoint is **not started** (`StartEndpoint` has not been called, or `StopEndpoint` has completed). Returns accumulated stats from prior runs and `RttMs == 0`.
  - `TunnelState::Starting`: Endpoint is **started and connecting or reconnecting** (including when the peer is unreachable or after an unexpected disconnect). Returns accumulated stats and `RttMs == 0`.
  - `TunnelState::Running`: Channel is established and active. Returns accumulated + current pipeline stats and live `RttMs`.
  - `TunnelState::Stopping`: `StopEndpoint` is in progress. Returns accumulated (+ current pipeline if previously running) stats and live `RttMs` (or `0` if interrupted while starting).
  - `TunnelState::Failed`: Only emitted as an event via `DataPlaneCallbacks::OnEndpointStateChanged` on startup/channel errors; it is not returned as a steady state by `GetTrafficStats`.

### Logging

- **`SetLogLevel(LogLevel level)`**: Sets the global logging verbosity (`Trace`, `Debug`, `Info`, `Warning`, `Error`, `Fatal`, `Off`).

---

## 4. Windows Platform Extension (`PlatformInterfaceWin32`)

On `_WIN32`, `PlatformInterface` inherits from `PlatformInterfaceWin32`, adding WinDivert VPN startup with integrated DNS forwarding, process-aware routing policy control, and runtime introspection APIs.

### WinDivert VPN & DNS Forwarder

- **`StartVpnWinDivert(std::span<IpAddress> addresses, std::span<uint8_t> encryptionKey, const WinDivertDnsConfiguration& dnsConfig, DnsForwarderCallbacks& dnsCallbacks) -> std::error_code`**: Starts the Windows WinDivert DNS bridge (`WinDivertDnsBridge` / `DnsForwarder`) and the WinDivert-backed VPN tunnel data plane with the assigned local IP addresses and symmetric encryption key. `dnsCallbacks` must remain valid until `StopVpn()` (or `StopEngine()`) returns.
  - `dnsConfig` (`WinDivertDnsConfiguration`) wraps `DnsForwarderConfiguration ForwarderConfig` and `RoutingAction DohAction` (default `ByPassRoute{}`, applied to `dnscache` DoH/DoT flows targeting system DNS servers). `ForwarderConfig.Listeners` must contain either **0** entries (auto-injects `DnsEndpointListenerConfiguration{}`) or **1** `DnsEndpointListenerConfiguration{}` tag; passing `DnsListenerConfiguration` or more than one listener returns `std::errc::invalid_argument`.
- **`GetDnsForwarderConfiguration() -> DnsForwarderConfiguration`**: Retrieves the currently active DNS forwarder configuration.

### Routing Policy Control

- **`AddPathPolicy(const ProcessPolicy& policy) -> std::expected<void, std::string>`**: Associates a routing policy with an executable path (`policy.Origin` must hold `ProcessPolicy::PathRuleOrigin`) and re-evaluates running processes.
- **`GetPathPolicies() -> std::vector<std::shared_ptr<const ProcessPolicy>>`**: Returns all path policies currently registered in the policy registry.
- **`RemovePolicy(const ProcessPolicy::PolicyOrigin& origin) -> std::expected<void, std::string>`**: Unified removal API. Removes a path policy (`PathRuleOrigin`) or revokes an explicit per-process policy (`ExplicitOrigin`, including orphaned descendants of an exited parent) and re-evaluates affected processes. Rejects `SystemOrigin` and `LaunchOrigin`.
- **`AddProcessPolicy(const ProcessPolicy& policy) -> std::expected<void, std::string>`**: Assigns an explicit routing policy to a running process (`policy.Origin` must hold `ProcessPolicy::ExplicitOrigin`), overriding any derived path or ancestor subtree policy.
- **`LaunchWithPolicy(const ProcessPolicy& policy) -> std::expected<ProcessSequence, std::string>`**: Launches a new process with a routing policy attached from startup (`policy.Origin` must hold `ProcessPolicy::LaunchOrigin{ImagePath, CommandLine}`), replacing `Origin` with `ExplicitOrigin{newSeq}` on bind and returning its `ProcessSequence`.

Unmatched flows and processes always fall back to `ByPassRoute`. Policy removal affects newly established flows only; already-tracked connections drain naturally.

### Runtime Introspection

- **`GetFlows() -> std::vector<FlowInfo>`**: Returns currently tracked socket-to-PID flow mappings.
- **`GetConnections() -> std::vector<TrackedConnectionInfo>`**: Returns active tracked connections and their policy marks. Each `TrackedConnectionInfo` contains only `FlowConnection Connection` (`Protocol`, `LocalAddress`, `RemoteAddress`, `LocalPort`, `RemotePort` of the original outbound connection) and `std::string Mark`; it does not include NAT/SNAT translation details.
- **`GetProcessTree() -> std::vector<ProcessInfo>`**: Returns the tracked process tree with parent relationships and attached policies.
- **`GetInterfaces(bool refresh) -> std::vector<InterfaceInfo>`**: Returns Windows network adapter information (LUID, index, name, IPv4/IPv6 addresses, MTU, metric, and configured DNS servers). Pass `refresh = true` to force a live OS query.

### Component Logging

- **`SetProcessTreeTrackerLogLevel(LogLevel level)`** / **`SetFlowTrackerLogLevel(LogLevel level)`** / **`SetPolicySelectorLogLevel(LogLevel level)`**: Sets fine-grained log levels for individual Windows policy engine components.

---

## 4b. Android Platform Extension (`PlatformInterfaceAndroid`)

On `__ANDROID__`, `PlatformInterface` inherits from `PlatformInterfaceAndroid`, adding TUN file-descriptor management and a per-flow policy callback:

- **`SetFlowPolicyResolver(FlowPolicyResolver& resolver)`**: Registers the callback invoked by the data plane to resolve per-flow routing actions (`ResolveFlow(protocol, localAddress, localPort, remoteAddress, remotePort)`). The caller must ensure `resolver` outlives the active engine.
- **`StartVpnWithFd(int tunFd, int32_t mtu, std::span<uint8_t> encryptionKey) -> std::error_code`**: Starts the VPN tunnel data plane using an existing Android `VpnService` TUN file descriptor (taking ownership of `tunFd`).
- **`MigrateTun(int tunFd) -> std::error_code`**: Migrates an active tunnel session to a new TUN file descriptor (taking ownership of `tunFd` and closing the previous one).

---

## 5. Key Shared Types & Callbacks

### Network Addresses
- `Ip4Address` (`std::array<uint8_t, 4> Bytes`), `Ip6Address` (`std::array<uint8_t, 16> Bytes`), and `IpAddress = std::variant<Ip4Address, Ip6Address>`.
- On Windows (`InterfaceWin32.hpp`), the `AddressTypes` concept constrains templates to `Ip4Address` or `Ip6Address`, and `InterfaceAddress<AddressType>` pairs an `Address` with a CIDR `PrefixLength`.

### Routing Actions & Policies (`RoutingAction`, `ProcessPolicy`)
A `RoutingAction` variant models per-flow routing decisions (and on Windows, `ProcessPolicy` in `InterfaceWin32.hpp` pairs a `RoutingAction` with a `ProcessPolicy::PolicyScope` of `SingleProcess` or `ProcessSubtree`, an optional `ProcessPolicy::Dns DnsPolicy` carrying `Ip4DnsServers`, `Ip6DnsServers`, and a `VpnEndpoint` for per-process system-DNS `FullNat` redirection, and a non-optional `ProcessPolicy::PolicyOrigin Origin` variant of `SystemOrigin`, `ExplicitOrigin`, `LaunchOrigin`, or `PathRuleOrigin`):
- `ByPassRoute`: Send traffic directly, bypassing the VPN.
- `DiscardRoute`: Drop matching traffic.
- `EndpointRoute`: Route traffic through a specific `VpnEndpoint`.
- `SplitRoute`: Route using named internal per-port split rules (`std::weak_ptr<gh::SplitRule> Rules`).
- `DnsForwardRoute`: Forward matching DNS packets to a `gh::DnsPacketEndpoint` (`std::weak_ptr<gh::DnsPacketEndpoint>`, implemented by `gh::dns::DnsEndpointListener`).

### Traffic Statistics
- `TrafficStats`: Tracks `ForwardBytes`, `BackwardBytes`, `ForwardPackets`, `BackwardPackets`, with helper mutators `OnForward(uint64_t bytes)` and `OnBackword(uint64_t bytes)` (and `+` / `+=` operators).
  - **Forward** (`ForwardBytes`, `ForwardPackets`): Outbound traffic from this client to the `VpnEndpoint` (upload / TX).
  - **Backward** (`BackwardBytes`, `BackwardPackets`): Inbound traffic from the `VpnEndpoint` to this client (download / RX).
- `VpnTrafficStats`: Extends `TrafficStats` with `TunnelState State` and `int64_t RttMs`.

### Callback Interfaces
Both callback interfaces are non-copyable and non-movable abstract classes:
- **`DataPlaneCallbacks`**:
  - `OnVpnStateChanged(TunnelState state, const std::string& message)`
  - `OnEndpointStateChanged(VpnEndpoint endpoint, TunnelState state, const std::string& error)`
- **`DnsForwarderCallbacks`**:
  - `OnDnsQueryResult(const std::string& upstream, const std::string& domain, DnsQueryResult results)` where `DnsQueryResult` is `std::variant<std::span<const Ip4Address>, std::span<const Ip6Address>>`.

---

## 6. Minimal Usage Example

```cpp
#include "Interface.hpp"

class MyCallbacks : public gh::Interface::DataPlaneCallbacks {
public:
  void OnVpnStateChanged(gh::Interface::TunnelState state, const std::string& message) override {
    // Handle VPN state transitions
  }
  void OnEndpointStateChanged(gh::Interface::VpnEndpoint endpoint, gh::Interface::TunnelState state,
                              const std::string& error) override {
    // Handle per-endpoint state transitions
  }
};

void RunExample() {
  MyCallbacks callbacks;
  auto platform = gh::Interface::CreatePlatform();

  platform->SetLogLevel(gh::Interface::LogLevel::Info);
  if (auto ec = platform->StartEngine(callbacks); ec) {
    return;
  }

  gh::Interface::PlatformInterface::PskType psk{ /* 16-byte key */ };
  auto endpoint = platform->AddEndpoint(psk, "203.0.113.10:51820");

  std::array<gh::Interface::IpAddress, 1> addrs = {
      gh::Interface::Ip4Address{{10, 0, 0, 2}}
  };
  std::array<uint8_t, 32> key{ /* encryption key */ };

  gh::Interface::WinDivertDnsConfiguration dnsConfig{
      .ForwarderConfig = { /* upstream pools & routes */ },
      .DohAction = gh::Interface::ByPassRoute{},
  };
  MyDnsCallbacks dnsCallbacks;
  if (auto ec = platform->StartVpnWinDivert(addrs, key, dnsConfig, dnsCallbacks); !ec) {
    platform->StartEndpoint(endpoint);
    // ... active session ...
    platform->StopEndpoint(endpoint);
    platform->StopVpn();
  }

  platform->RemoveEndpoint(endpoint);
  platform->StopEngine();
}
```

# GreatHole Windows Platform Interface - Internal Design

This document details the internal design, architecture, thread boundaries, and event queue marshaling of the **GreatHole Windows Platform Interface**.

---

## 1. System Architecture & Threading Model

The GreatHole Windows platform module coordinates interactions between the public platform interface and the underlying async components:
- **Client Application Thread (Caller)**: Invokes the synchronous control methods of `PlatformInterface` / `PlatformInterfaceWin32` (e.g. `StartEngine`, `StartVpnWinDivert`, `StopEngine`, `StopVpn`, `AddEndpoint`).
- **C++ Backend (Boost.Asio)**: Intercepts packets, tracks connections, routes VPN packets, and listens for ETW process events. Execution runs sequentially on a single-threaded Boost.Asio event loop to achieve lock-free safety for trackers.

To prevent race conditions, deadlocks, and thread safety violations on core C++ structures, **all platform operations that modify backend state must be executed on the Boost.Asio executor thread.**

To bridge these threads, `PlatformImpl` uses a queue-based marshaling model:
1. The calling thread creates a `std::promise` and gets its `std::future`.
2. A task containing the async operation is pushed onto the thread-safe `Omni::Fiber::EventQueue`.
3. The calling thread blocks by calling `future.get()` (or `future.wait()` in the destructor).
4. The Boost.Asio thread pops the task and runs it as a fiber coroutine. When completed, it sets the promise's value or exception.
5. The calling thread unblocks and returns the result (or throws the exception).

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client Thread
    participant Impl as PlatformImpl
    participant Queue as TaskQueue (EventQueue)
    participant Asio as Boost.Asio Thread (Fibers)
    participant DP as gh::VpnClient
    participant PE as gh::policy::PolicyEngine

    Note over Client, Asio: Stage 1: Starting the Engine
    Client->>Impl: StartEngine()
    Impl->>Queue: Push(lambda task)
    Client->>Client: future.get() (Blocks)
    
    Asio->>Queue: co_await Task
    Queue-->>Asio: Pop Task
    Asio->>PE: Start()
    Asio->>DP: Construct VpnClient
    Asio->>Client: promise.set_value() (Unblocks)
    Client-->>Client: Returns std::error_code

    Note over Client, Asio: Stage 2: Registering Endpoints (Anytime after StartEngine)
    Client->>Impl: AddEndpoint(psk, address)
    Impl->>Queue: Push(lambda task)
    Asio->>DP: AddEndpoint(psk, address)
    DP-->>Client: Returns VpnEndpoint (weak_ptr<VpnClientSession>)

    Note over Client, Asio: Stage 3: Starting the VPN Data Plane
    Client->>Impl: StartVpnWinDivert(addresses, key, dnsConfig, dnsCallbacks)
    Impl->>Queue: Push(lambda task)
    Client->>Client: future.get() (Blocks)
    
    Asio->>Queue: co_await Task
    Queue-->>Asio: Pop Task
    Asio->>DP: Construct RoutingModeWinDivert & Start(mode, key, vpnSplitRule)
    Asio->>Client: promise.set_value() (Unblocks)
    Client-->>Client: Returns std::error_code
```

---

## 2. Interface and Class Structure

### 2.1. `PlatformInterface`
Located in `src/interface/Interface.hpp`, this is a pure virtual C++ interface. It keeps the public boundary clean and independent of platform-specific structures or headers.

### 2.2. `PlatformImpl`
Located in `src/windows/Interface.cpp`, this is the concrete Windows implementation. It inherits from `gh::Interface::PlatformInterface`.
- It implements the virtual interface functions.
- It instantiates and owns the `boost::asio::io_context` and runs the dedicated Asio runner thread.
- `StartEngine()` creates `context.VpnSplitRule` (`std::shared_ptr<gh::VpnSplitRule>`), initializes and starts `PolicyEngine` (passing `context.VpnSplitRule` so `_CurrentProcess` is registered with `PolicyRule::VpnSplitRoute`) and `InterfaceMonitor`, and constructs `context.Client` (`gh::VpnClient`) once for the engine's lifetime.
- `StartVpnWinDivert()` constructs a per-run `gh::RoutingModeWinDivert` (`src/windows/RoutingModeWinDivert.hpp/.cpp`) with the tunnel IP addresses and `DnsForwarderOptions`, then hands ownership to `context.Client->Start(std::move(routingMode), std::move(key), context.VpnSplitRule)`.
  - Inside `RoutingModeWinDivert::Start()`, it validates `dnsConfig.Listeners` (allowing 0 or 1 `DnsEndpointListenerConfiguration`, inserting a default `DnsEndpointListenerConfiguration{}` when empty), creates `_DnsCacheSplitRule` and `_DnsForwarder` (`gh::dns::DnsForwarder`), starts `_DnsForwarder`, starts `_DnsCacheMonitor` (`gh::windows::network::DnsCacheMonitor`, falling back to a one-time `QueryWindowsService(L"Dnscache")` query if SCM monitoring cannot start), resolves the `Dnscache` service `ProcessSequence` (`GetProcessSequence`), binds `PolicyRule::VpnSplitRoute{.Rules = _DnsCacheSplitRule}` (`PolicyScope::SingleProcess`) in `PolicyEngine`, and calls `FlushWindowsDnsCache()`. Whenever `_DnsCacheMonitor` reports a new `Dnscache` PID on the executor thread, `RoutingModeWinDivert::OnDnsCachePidChanged()` rebinds the `VpnSplitRoute` policy to the new `ProcessSequence` and flushes the Windows DNS cache.
  - `RoutingModeWinDivert::Stop()` (invoked on `StopVpn()`, `VpnClient::DoStart()` failure rollback, and `StopEngineContext()`) stops and resets `_DnsCacheMonitor`, `_DnsForwarder`, and `_DnsCacheSplitRule`, and calls `FlushWindowsDnsCache()`.
  - `GetDnsForwarderConfiguration()` queries the active `RoutingModeWinDivert` via `context.Client->GetRoutingMode()`.
- `StopVpn()` stops `context.Client` without destroying it (preserving registered `VpnEndpoint` sessions across `StartVpnWinDivert()` / `StopVpn()` cycles while stopping and destroying the active `RoutingModeWinDivert` / `DnsForwarder` / `DnsCacheSplitRule`).
- `StopEngine()` (and `JoinThread()` in `~PlatformImpl()` if the engine was not already stopped) stops `Client` (which stops any active `RoutingModeWinDivert` / `DnsForwarder`), `InterfaceMonitor`, and `PolicyEngine`, resets `VpnSplitRule`, and then calls `gh::UnloadWinDivertDriver()` once all WinDivert handles (`EndpointWinDivert` and `WinDivertFlowSniffer`) are closed so `WinDivert64.sys` is unloaded from kernel memory and unlocked on disk (skipping unload if the service belongs to another binary path or if another process still has an open WinDivert handle). Partial `StartEngine()` failures after `PolicyEngine->Start()` also invoke `gh::UnloadWinDivertDriver()` during rollback.

### 2.3. Network Interface Querying via LUID
`PlatformImpl` exposes interface querying (`GetInterfaces`) to the client thread using the persistent 64-bit `InterfaceLuid` as the interface identifier. Calls are marshaled through `Omni::Fiber::ExternalQueue` to execute inside the fiber runtime on `context.InterfaceMonitor`, ensuring synchronization with IP Helper event loops.

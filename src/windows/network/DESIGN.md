# Windows Network Interface & IP Address Monitor Design Specification (`src/windows/network`)

## 1. Architecture Overview

The `InterfaceMonitor` module provides non-blocking, event-driven network interface and IP address monitoring on Windows hosts.

```
+-------------------------------------------------------------------+
|                        Windows OS Kernel                          |
|   (IP Helper / netioapi: NotifyIpInterfaceChange / AddressChange)  |
+-------------------------------------------------------------------+
                                  |
                                  v  (OS ThreadPool Callback)
+-------------------------------------------------------------------+
|              OnInterfaceOrAddressChangedCallback                  |
+-------------------------------------------------------------------+
                                  |
                   Pushes task into ExternalQueue
                                  |
                                  v
+-------------------------------------------------------------------+
|                     InterfaceMonitor (ServiceBase)                |
|  - Fiber event loop in DoWork()                                   |
|  - Queries GetAdaptersAddresses                                   |
|  - Compares interface state diffs                                 |
|  - Invokes InterfaceMonitorCallback::OnInterfacesChanged          |
+-------------------------------------------------------------------+
```

---

## 2. Windows IP Helper Integration

### 2.1 Interface & Address Discovery (`GetAdaptersAddresses`)

- Uses `GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_ALL_INTERFACES, ...)` to retrieve IPv4 and IPv6 adapters.
- Friendly names and descriptions are provided in wide strings (`PWCHAR`) and safely converted to UTF-8 using `gh::ToString`.
- Unicast IP addresses are enumerated via `FirstUnicastAddress`. Sockaddr pointers (`sockaddr_in` / `sockaddr_in6`) are converted directly to `boost::asio::ip::address_v4` and `boost::asio::ip::address_v6`. `OnLinkPrefixLength` provides the subnet prefix length.

### 2.2 Event Notifications (`netioapi.h`)

- `NotifyIpInterfaceChange` registers interest in interface state changes (e.g. adapter connect/disconnect, link up/down, MTU or metric updates). `OnIpInterfaceChangedCallback` receives `PMIB_IPINTERFACE_ROW` and pushes an `InterfaceChangeEvent` into `_TaskQueue`.
- `NotifyUnicastIpAddressChange` registers interest in IPv4/IPv6 address assignments, dynamic DHCP changes, or IPv6 SLAAC address updates. `OnUnicastIpAddressChangedCallback` receives `PMIB_UNICASTIPADDRESS_ROW` and pushes an `AddressChangeEvent` into `_TaskQueue`.
- Notifications arrive on Windows ThreadPool threads. The callbacks push notification tasks into `Omni::Fiber::ExternalQueue<Task>`, avoiding raw thread synchronization issues and safely waking up `InterfaceMonitor::DoWork()` inside the fiber context.

### 2.3 IP Address Synchronization in `IpInterfaceInfo`

- **Interface Keying by LUID**: `InterfaceMonitor` indexes `_Interfaces` by persistent 64-bit `InterfaceLuid` (`NET_LUID::Value`). Because both IPv4 and IPv6 network layers on Windows share the exact same adapter LUID, this keying reliably merges dual-stack configurations into a single unified `InterfaceInfo` record containing both `V4Info` and `V6Info`.
- **Initial Query (`QueryAddresses`)**: Iterates all unicast IP addresses returned by `GetAdaptersAddresses`. Beyond populating `_Addresses`, `QueryAddresses` populates the `Addresses` set (`std::set<InterfaceAddress<AddressType>>`) within `_Interfaces[luid].V4Info` (IPv4) and `_Interfaces[luid].V6Info` (IPv6). `InterfaceAddress` provides a defaulted `operator<=>` for ordered set storage.
- **Event-Driven Synchronization (`HandleAddressChangeEvent`)**: On `MibAddInstance`, `MibDeleteInstance`, or `MibParameterNotification` events, `HandleAddressChangeEvent` dynamically updates both `_Addresses` and the corresponding `Addresses` set in `_Interfaces[luid].V4Info` or `_Interfaces[luid].V6Info`. Address movement between interfaces or prefix length updates are handled by converting the event or row interface information to LUID and removing stale entries before inserting new ones.
- **Live System DNS Server Cache (`WindowsSystemDnsMonitor`)**: `_SystemDnsServers4` and `_SystemDnsServers6` (`std::set<address_v4>` / `std::set<address_v6>`) are populated in `QueryAddresses()` from `FirstDnsServerAddress` on `IfOperStatusUp` adapters (excluding loopback and unspecified addresses) and refreshed via `RefreshDnsServers()` whenever interface or address change events occur, enabling zero-syscall $O(\log N)$ `IsSystemDnsServer()` lookups on the packet hot path.

---

## 3. Concurrency & Fiber Synchronization

1. **State Protection**: Interface entries (`_Interfaces`) and IP address mappings (`_Addresses`) are managed within the service. `GetInterfaces()` returns `_Interfaces` and `GetAddressInfo()` returns `_Addresses`.
2. **Fiber Integration**: The worker fiber in `DoWork()` awaits on both service cancellation (`_Stop.GetFiberCancelEvent()`) and `_TaskQueue` using `Omni::Fiber::Select`.
3. **Event Processing**: Queue events (`AddressChangeEvent` / `InterfaceChangeEvent`) are processed inside `DoWork()` using `std::visit`, extracting updated row attributes (`GetIpInterfaceEntry` / `GetUnicastIpAddressEntry`) and maintaining cached snapshots while logging changes.

---

## 4. Windows `Dnscache` Service Monitor (`DnsCacheServiceMonitor`)

`DnsCacheServiceMonitor` (`DnsCacheServiceMonitor.hpp` / `DnsCacheServiceMonitor.cpp`) monitors a Windows service (default `L"Dnscache"`) for PID changes without blocking the Boost.Asio / OmniFiber event loop.

### 4.1 SCM Notification Architecture

- `NotifyServiceStatusChangeW` delivers status notifications as user-mode APCs to the thread that registered the notification during an alertable wait (`WaitForSingleObjectEx(..., TRUE)`).
- Because Boost.Asio's IOCP loop does not perform alertable waits, `DnsCacheServiceMonitor` owns a dedicated background thread (`_MonitorThread`) that loops on `NotifyServiceStatusChangeW` + `WaitForSingleObjectEx(_StopEvent, INFINITE, TRUE)`.
- In `DoStart()`, the monitor creates a manual-reset `_StopEvent`, opens SCM (`SC_MANAGER_CONNECT`) and the target service (`SERVICE_QUERY_STATUS`), queries the initial status/PID synchronously via `QueryServiceStatusEx(..., SC_STATUS_PROCESS_INFO, ...)`, and transfers ownership of the SCM/service handles to `_MonitorThread`.
- When the APC fires (`WAIT_IO_COMPLETION`), `_MonitorThread` pushes a `ServiceStatusEvent{State, ProcessId}` into `Omni::Fiber::ExternalQueue<ServiceStatusEvent>`.
- `DoWork()` selects on `_Stop.GetFiberCancelEvent()` and `_TaskQueue`. On each event, `co_await HandleStatusEvent(event)` updates `_CurrentState` and deduplicates against `_CurrentPid`; only when `event.ProcessId != _CurrentPid` does it update `_CurrentPid` and `co_await _OnPidChanged(_CurrentPid)` on the fiber thread.
- `TryFlushWindowsDnsCache(executor)` is a coroutine that offloads `FlushWindowsDnsCache()` (`LoadLibraryW` + `DnsFlushResolverCache` RPC) onto a background thread via `gh::RunBlocking`, preventing `Dnscache` RPC stalls from blocking the Boost.Asio event loop.

### 4.2 Shutdown, Resilience & Known Trade-Offs

- **Safe Shutdown**: `DoGracefulStop()` (and `~DnsCacheServiceMonitor()` as a fallback) signals `_StopEvent` and joins `_MonitorThread`. Inside `MonitorThreadProc`, `ApcContext` and `SERVICE_NOTIFYW` are declared before the RAII `AutoServiceHandle` objects so `CloseServiceHandle` cancels any pending SCM notification before the notify buffer leaves scope.
- **Lag & Transient Error Recovery**: If `NotifyServiceStatusChangeW` returns `ERROR_SERVICE_NOTIFY_CLIENT_LAGGING`, the worker closes and reopens both SCM and service handles, pushes a fresh `QueryServiceStatusEx` snapshot, and resumes notifications. Other transient failures trigger an interruptible 1 s backoff wait on `_StopEvent` before reopening.
- **First-Packet Race After `Dnscache` Restart**: Because `NotifyServiceStatusChangeW` delivers notifications asynchronously (SCM APC → `_MonitorThread` → `_TaskQueue` → Boost.Asio fiber thread), there is a narrow theoretical race window if a restarted `Dnscache` process emits its very first DNS packet *before* the SCM `SERVICE_START_PENDING` / `SERVICE_RUNNING` notification is processed on the Asio thread. In that window, `ProcessTreeTracker` has not yet bound `_DnsCacheProcess`, so that first flow defaults to `ByPassRoute{}`. In practice, SCM emits `SERVICE_START_PENDING` with the new `dwProcessId` before `Dnscache` finishes initializing its resolver, and `PolicyEngine::UpdateDnsCachePid()` calls `DnsCacheServiceMonitor::TryFlushWindowsDnsCache()` immediately after binding the new `ProcessSequence` so any response cached during that window is evicted. This trade-off is accepted to keep the packet hot path (`ProcessTreeTracker::GetAction`) completely free of synchronous SCM RPCs.

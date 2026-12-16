# Windows Network Interface & IP Address Monitor (`src/windows/network`)

The `src/windows/network` module provides an event-driven service (`InterfaceMonitor`) to query and continuously monitor Windows network interfaces and their assigned IPv4/IPv6 addresses.

---

## 1. Overview & Public API

The module is housed in namespace `gh::windows::network`.

### Data Structures

- **`IpAddressInfo`**:
  - `boost::asio::ip::address Address`: IPv4 or IPv6 address.
  - `uint8_t PrefixLength`: Network prefix length (subnet mask bits).
  - `bool IsUnicast`: True for unicast addresses.
- **`InterfaceAddress<AddressType>`**:
  - `AddressType Address`: `boost::asio::ip::address_v4` or `address_v6`.
  - `uint8_t PrefixLength`: Network prefix length (subnet mask bits).
  - `operator<=>`: Defaulted three-way comparison operator.
- **`DnsInfo<AddressType>`**:
  - `std::vector<AddressType> Servers`: Configured DNS server IP addresses.
  - `bool IsDhcp`: True if DNS servers are automatically assigned via DHCP / RDNSS.
- **`IpInterfaceCommon`**:
  - `uint32_t NlMtu`: Network layer MTU.
  - `uint32_t Metric`: Interface route metric.
  - `bool Connected`: Operational link status.
  - `bool ForwardingEnabled`: IPv4 or IPv6 packet forwarding enabled status.
- **`IpInterfaceInfo<AddressType>`**:
  - `IpInterfaceCommon Common`: Interface properties common to IP address family.
  - `std::set<InterfaceAddress<AddressType>> Addresses`: Assigned IPv4 or IPv6 unicast addresses and prefix lengths.
  - `DnsInfo<AddressType> DnsServers`: Configured DNS server IP addresses and DHCP state.
- **`InterfaceInfo`**:
  - `uint32_t InterfaceIndex`: Windows interface index (`NET_IFINDEX`).
  - `InterfaceLuid InterfaceLuid`: Persistent 64-bit interface LUID (`NET_LUID::Value`).
  - `std::optional<std::string> InterfaceName`: Interface alias name.
  - `std::optional<IpInterfaceInfo<boost::asio::ip::address_v4>> V4Info`: IPv4 configuration and assigned addresses.
  - `std::optional<IpInterfaceInfo<boost::asio::ip::address_v6>> V6Info`: IPv6 configuration and assigned addresses.

### Observer Callback Interface

Components implement `InterfaceMonitorCallback` to receive asynchronous coroutine notifications whenever interface or address changes occur:

```cpp
class InterfaceMonitorCallback {
public:
  virtual auto OnInterfacesChanged(const std::vector<InterfaceInfo>& interfaces) -> Omni::Fiber::Coroutine<void> = 0;
};
```

### `InterfaceMonitor` Service

`InterfaceMonitor` inherits from `gh::ServiceBase`, `gh::WindowsLocalAddressMonitor`, and `gh::WindowsSystemDnsMonitor`, managing background Windows IP Helper notifications. Interfaces are indexed by persistent 64-bit `InterfaceLuid` (`InterfaceKey = uint64_t`).

- **`IsSystemDnsServer(address_v4 / address_v6) const -> bool`** (`WindowsSystemDnsMonitor`): $O(\log N)$ on-the-fly check of whether an IP address is currently configured as a non-loopback DNS server on an active (`IfOperStatusUp`) Windows adapter.

```cpp
#include "InterfaceMonitor.hpp"

// Instantiation
auto monitor = std::make_shared<gh::windows::network::InterfaceMonitor>(ioContext.get_executor(), callback);

// Lifecycle management
co_await monitor->Start();

// Query active cached snapshot (keyed by InterfaceLuid)
const auto& interfaces = monitor->GetInterfaces(false);

// Re-query interfaces and addresses
monitor->Refresh();

// Stop service
co_await monitor->Stop();
```

---

### `DnsCacheServiceMonitor` Service

`DnsCacheServiceMonitor` inherits from `gh::ServiceBase` and monitors a Windows service (default: `L"Dnscache"`) via Service Control Manager notifications (`NotifyServiceStatusChangeW`), invoking a callback on the Boost.Asio / OmniFiber executor thread whenever the service's running process ID changes.

```cpp
#include "DnsCacheServiceMonitor.hpp"

auto monitor = std::make_shared<gh::windows::network::DnsCacheServiceMonitor>(
    ioContext.get_executor(),
    [](std::optional<gh::Interface::ProcessId> pid) -> Omni::Fiber::Coroutine<void> {
      // Called on the executor thread whenever the service PID changes (or becomes std::nullopt on stop)
      co_return;
    });

// Start monitoring (queries initial PID synchronously in DoStart)
auto err = co_await monitor->Start();
auto initialPid = monitor->GetProcessId();
auto state = monitor->GetServiceState();

// Flush the Windows Dnscache resolver cache off the event loop via gh::RunBlocking (logs a warning on failure)
co_await gh::windows::network::DnsCacheServiceMonitor::TryFlushWindowsDnsCache(ioContext.get_executor());

// Stop monitoring and join the SCM notification thread
co_await monitor->Stop();
```

---

## 2. Command Line Tool (`net-interface-dump`)

A built-in command line utility is provided under `tools/`:

```powershell
# Display current network interfaces snapshot
./net-interface-dump.exe

# Continuously watch and report real-time interface and IP address changes
./net-interface-dump.exe --watch
```

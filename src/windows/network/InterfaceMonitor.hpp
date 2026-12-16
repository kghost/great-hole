#pragma once

#include <map>
#include <optional>
#include <set>
#include <string>
#include <variant>

#include <boost/asio.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/address_v4.hpp>

#include <windows.h>

#include <winsock2.h>

#include <iphlpapi.h>
#include <netioapi.h>
#include <ws2tcpip.h>

#include "ExternalQueue.hpp"
#include "InterfaceWin32.hpp"
#include "Logger.hpp"
#include "ServiceBase.hpp"
#include "WindowsLocalAddressMonitor.hpp"
#include "WindowsSystemDnsMonitor.hpp"

namespace gh::windows::network {

class InterfaceMonitor : public ServiceBase, public WindowsLocalAddressMonitor, public WindowsSystemDnsMonitor {
public:
  template <Interface::AddressTypes AddressType> using InterfaceAddress = Interface::InterfaceAddress<AddressType>;
  template <Interface::AddressTypes AddressType> using IpInterfaceInfo = Interface::IpInterfaceInfo<AddressType>;

  explicit InterfaceMonitor(boost::asio::any_io_executor executor);
  ~InterfaceMonitor() override = default;

  InterfaceMonitor(const InterfaceMonitor&) = delete;
  auto operator=(const InterfaceMonitor&) -> InterfaceMonitor& = delete;
  InterfaceMonitor(InterfaceMonitor&&) = delete;
  auto operator=(InterfaceMonitor&&) -> InterfaceMonitor& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return "InterfaceMonitor"; }

  // Retrieves the current cached snapshot of Windows network interfaces and their IP addresses.
  [[nodiscard]] auto GetInterfaces(bool refresh) -> const std::map<Interface::InterfaceLuid, Interface::InterfaceInfo>&;
  [[nodiscard]] auto GetAddressInfo(const Address& address) const -> std::optional<IpAddressInfo> override;
  [[nodiscard]] auto IsSystemDnsServer(const boost::asio::ip::address_v4& address) const -> bool override;
  [[nodiscard]] auto IsSystemDnsServer(const boost::asio::ip::address_v6& address) const -> bool override;

  // Refreshes cached snapshots of IP interfaces and addresses.
  void Refresh();

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  struct AddressChangeEvent {
    MIB_NOTIFICATION_TYPE NotificationType;
    MIB_UNICASTIPADDRESS_ROW Row;
  };

  struct InterfaceChangeEvent {
    MIB_NOTIFICATION_TYPE NotificationType;
    MIB_IPINTERFACE_ROW Row;
  };

  using MonitorEvent = std::variant<AddressChangeEvent, InterfaceChangeEvent>;

  auto QueryAddresses() -> std::map<Address, IpAddressInfo>;
  auto QueryIpInterfaces() -> std::map<Interface::InterfaceLuid, Interface::InterfaceInfo>;
  void RefreshDnsServers();
  static auto ConvertSockaddrInet(const SOCKADDR_INET& addr) -> std::optional<Address>;
  auto HandleAddressChangeEvent(AddressChangeEvent& event) -> bool;
  void HandleInterfaceChangeEvent(InterfaceChangeEvent& event);
  static void WINAPI OnUnicastIpAddressChangedCallback(PVOID context, PMIB_UNICASTIPADDRESS_ROW row,
                                                       MIB_NOTIFICATION_TYPE notificationType);
  static void WINAPI OnIpInterfaceChangedCallback(PVOID context, PMIB_IPINTERFACE_ROW row,
                                                  MIB_NOTIFICATION_TYPE notificationType);

  std::map<Address, IpAddressInfo> _Addresses;
  std::map<Interface::InterfaceLuid, Interface::InterfaceInfo> _Interfaces;
  std::set<boost::asio::ip::address_v4> _SystemDnsServers4;
  std::set<boost::asio::ip::address_v6> _SystemDnsServers6;
  Omni::Fiber::ExternalQueue<MonitorEvent> _TaskQueue;
  mutable base::ComponentLogger _Logger{boost::log::keywords::channel = "InterfaceMonitor"};
};

} // namespace gh::windows::network

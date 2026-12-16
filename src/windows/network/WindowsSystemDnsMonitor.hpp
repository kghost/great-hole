#pragma once

#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>

namespace gh {

class WindowsSystemDnsMonitor {
public:
  explicit WindowsSystemDnsMonitor() = default;
  virtual ~WindowsSystemDnsMonitor() = default;

  WindowsSystemDnsMonitor(const WindowsSystemDnsMonitor&) = delete;
  WindowsSystemDnsMonitor(WindowsSystemDnsMonitor&&) = delete;
  auto operator=(const WindowsSystemDnsMonitor&) -> WindowsSystemDnsMonitor& = delete;
  auto operator=(WindowsSystemDnsMonitor&&) -> WindowsSystemDnsMonitor& = delete;

  [[nodiscard]] virtual auto IsSystemDnsServer(const boost::asio::ip::address_v4& address) const -> bool = 0;
  [[nodiscard]] virtual auto IsSystemDnsServer(const boost::asio::ip::address_v6& address) const -> bool = 0;
};

} // namespace gh

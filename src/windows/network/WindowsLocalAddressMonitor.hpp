#pragma once

#include <cstdint>
#include <optional>
#include <variant>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>

#include "EndpointWinDivert.hpp"

namespace gh {

class WindowsLocalAddressMonitor {
public:
  explicit WindowsLocalAddressMonitor() = default;
  virtual ~WindowsLocalAddressMonitor() = default;

  WindowsLocalAddressMonitor(const WindowsLocalAddressMonitor&) = delete;
  WindowsLocalAddressMonitor(WindowsLocalAddressMonitor&&) = delete;
  auto operator=(const WindowsLocalAddressMonitor&) -> WindowsLocalAddressMonitor& = delete;
  auto operator=(WindowsLocalAddressMonitor&&) -> WindowsLocalAddressMonitor& = delete;

  using Address = std::variant<boost::asio::ip::address_v4, boost::asio::ip::address_v6>;
  struct IpAddressInfo {
    uint8_t PrefixLength;
    WinDivertRouteCallback::InterfaceIndex InterfaceIndex;
  };

  [[nodiscard]] virtual auto GetAddressInfo(const Address& address) const -> std::optional<IpAddressInfo> = 0;
};

} // namespace gh

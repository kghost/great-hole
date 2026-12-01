#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <variant>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>

#include "ConnectionTracker.hpp"
#include "Endpoint.hpp"
#include "EndpointWinDivert.hpp"
#include "InterfaceCommonTypes.hpp"
#include "RoutingMode.hpp"
#include "VpnSplitRule.hpp"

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

class WinDivertRoutingMode : public RoutingMode, public WinDivertRouteCallback {
public:
  WinDivertRoutingMode(TunnelDataPlanePolicyResolverCallback& policyResolver, std::weak_ptr<VpnSplitRule> vpnSplitRule,
                       WindowsLocalAddressMonitor& windowsLocalAddressMonitor, ConnectionTracker& connectionTracker);
  ~WinDivertRoutingMode() override = default;

  WinDivertRoutingMode(const WinDivertRoutingMode&) = delete;
  auto operator=(const WinDivertRoutingMode&) -> WinDivertRoutingMode& = delete;
  WinDivertRoutingMode(WinDivertRoutingMode&&) = delete;
  auto operator=(WinDivertRoutingMode&&) -> WinDivertRoutingMode& = delete;

  void Configure(std::span<const Interface::IpAddress> addresses, int32_t mtu);
  auto CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint>;

  auto SelectOutput(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<ConnectionTracker::Selector::Action> override;
  auto SelectInput(const ConnectionTracker::ConnectionKey& key,
                   const std::weak_ptr<VpnClientMultiChannelSession>& session)
      -> std::optional<ConnectionTracker::Selector::Action> override;

  auto WinDivertRouteOutbound(Packet& packet) -> WinDivertRouteCallback::Result override;
  auto WinDivertRouteInbound(Packet& packet) -> std::optional<WinDivertRouteCallback::InterfaceIndex> override;

private:
  struct NatContext {
    std::vector<boost::asio::ip::address_v4> Ip4Addresses;
    std::vector<boost::asio::ip::address_v6> Ip6Addresses;
    int32_t Mtu{0};
  };

  TunnelDataPlanePolicyResolverCallback& _PolicyResolver;
  std::weak_ptr<VpnSplitRule> _VpnSplitRule;
  WindowsLocalAddressMonitor& _WindowsLocalAddressMonitor;
  ConnectionTracker& _ConnectionTracker;
  NatContext _NatContext;
};

} // namespace gh

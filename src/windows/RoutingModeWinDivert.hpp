#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>

#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "DnsForwarder.hpp"
#include "Endpoint.hpp"
#include "EndpointWinDivert.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"
#include "PolicyEngine.hpp"
#include "RoutingMode.hpp"
#include "VpnSplitRule.hpp"
#include "WindowsLocalAddressMonitor.hpp"

namespace gh {

class RoutingModeWinDivert : public RoutingMode, public WinDivertRouteCallback {
public:
  struct DnsForwarderOptions {
    boost::asio::any_io_executor Executor;
    Interface::DnsForwarderConfiguration Config;
    Interface::DnsForwarderCallbacks& Callbacks;
    policy::PolicyEngine& PolicyEngine;
  };

  RoutingModeWinDivert(VpnPolicyResolverCallback& policyResolver, std::weak_ptr<VpnSplitRule> vpnSplitRule,
                       WindowsLocalAddressMonitor& windowsLocalAddressMonitor,
                       std::span<const Interface::IpAddress> addresses,
                       std::optional<DnsForwarderOptions> dnsOptions = std::nullopt);
  ~RoutingModeWinDivert() override = default;

  RoutingModeWinDivert(const RoutingModeWinDivert&) = delete;
  auto operator=(const RoutingModeWinDivert&) -> RoutingModeWinDivert& = delete;
  RoutingModeWinDivert(RoutingModeWinDivert&&) = delete;
  auto operator=(RoutingModeWinDivert&&) -> RoutingModeWinDivert& = delete;

  void AttachConnectionTracker(ConnectionTracker& tracker) override;
  auto Start() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Stop() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint> override;

  [[nodiscard]] auto GetDnsForwarderConfiguration() const -> Interface::DnsForwarderConfiguration;

  auto SelectOutput(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<ConnectionTracker::Selector::Action> override;
  auto SelectInput(const ConnectionTracker::ConnectionKey& key, const std::weak_ptr<VpnClientSession>& session)
      -> std::optional<ConnectionTracker::Selector::Action> override;

  auto WinDivertRouteOutbound(Packet& packet) -> WinDivertRouteCallback::Result override;
  auto WinDivertRouteInbound(Packet& packet) -> std::optional<WinDivertRouteCallback::InterfaceIndex> override;

private:
  struct NatContext {
    std::vector<boost::asio::ip::address_v4> Ip4Addresses;
    std::vector<boost::asio::ip::address_v6> Ip6Addresses;
  };

  static void TryFlushWindowsDnsCache();
  void TryBindDnsCacheProcessPolicy();

  VpnPolicyResolverCallback& _PolicyResolver;
  std::weak_ptr<VpnSplitRule> _VpnSplitRule;
  WindowsLocalAddressMonitor& _WindowsLocalAddressMonitor;
  std::optional<std::reference_wrapper<ConnectionTracker>> _ConnectionTracker;
  NatContext _NatContext;
  std::optional<DnsForwarderOptions> _DnsOptions;
  std::shared_ptr<VpnSplitRule> _DnsCacheSplitRule;
  std::shared_ptr<dns::DnsForwarder> _DnsForwarder;
};

} // namespace gh

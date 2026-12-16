#include "WinDivertDnsBridge.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <variant>

#include "DnsCacheServiceMonitor.hpp"
#include "Utils/Overload.hpp"
#include "VpnClient.hpp"

namespace gh::windows::dns {

namespace {

constexpr uint16_t kDnsPort = 53;
constexpr uint16_t kDohPort = 443;
constexpr uint16_t kDotPort = 853;

} // namespace

WinDivertDnsBridge::WinDivertDnsBridge(boost::asio::any_io_executor executor, WindowsSystemDnsMonitor& systemDnsMonitor,
                                       std::weak_ptr<SplitRule> vpnSplitRule, std::weak_ptr<SplitRule> dnsCacheSplitRule,
                                       Interface::WinDivertDnsConfiguration config,
                                       Interface::DnsForwarderCallbacks& callbacks)
    : _Executor(std::move(executor)), _SystemDnsMonitor(systemDnsMonitor), _VpnSplitRule(std::move(vpnSplitRule)),
      _DnsCacheSplitRule(std::move(dnsCacheSplitRule)), _Config(std::move(config)), _Callbacks(callbacks) {}

WinDivertDnsBridge::~WinDivertDnsBridge() {
  if (auto splitRule = _DnsCacheSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }
}

auto WinDivertDnsBridge::GetDnsForwarderConfiguration() const -> Interface::DnsForwarderConfiguration {
  if (!_DnsForwarder) {
    return Interface::DnsForwarderConfiguration{};
  }
  return _DnsForwarder->GetConfiguration();
}

auto WinDivertDnsBridge::Resolve(const ConnectionTracker::ConnectionKey& key) const
    -> std::optional<Interface::RoutingAction> {
  auto resolveUdp = [this](const auto& remoteAddress, uint16_t remotePort) -> std::optional<Interface::RoutingAction> {
    if (!_SystemDnsMonitor.IsSystemDnsServer(remoteAddress)) {
      return std::nullopt;
    }
    if (remotePort == kDnsPort) {
      if (_DnsForwarder) {
        return Interface::DnsForwardRoute{.Listener = _DnsForwarder->GetEndpointListener()};
      }
      return std::nullopt;
    }
    if (remotePort == kDohPort) {
      return _Config.DohAction;
    }
    return std::nullopt;
  };

  auto resolveTcp = [this](const auto& remoteAddress, uint16_t remotePort) -> std::optional<Interface::RoutingAction> {
    if (!_SystemDnsMonitor.IsSystemDnsServer(remoteAddress)) {
      return std::nullopt;
    }
    if (remotePort == kDnsPort) {
      return Interface::DiscardRoute{};
    }
    if (remotePort == kDohPort || remotePort == kDotPort) {
      return _Config.DohAction;
    }
    return std::nullopt;
  };

  return std::visit(
      Overload{
          [&](const ConnectionTracker::Ip4UdpKey& udp) -> std::optional<Interface::RoutingAction> {
            return resolveUdp(udp.RemoteAddress, udp.RemotePort);
          },
          [&](const ConnectionTracker::Ip6UdpKey& udp) -> std::optional<Interface::RoutingAction> {
            return resolveUdp(udp.RemoteAddress, udp.RemotePort);
          },
          [&](const ConnectionTracker::Ip4TcpKey& tcp) -> std::optional<Interface::RoutingAction> {
            return resolveTcp(tcp.RemoteAddress, tcp.RemotePort);
          },
          [&](const ConnectionTracker::Ip6TcpKey& tcp) -> std::optional<Interface::RoutingAction> {
            return resolveTcp(tcp.RemoteAddress, tcp.RemotePort);
          },
          [](const auto&) -> std::optional<Interface::RoutingAction> { return std::nullopt; },
      },
      key);
}

auto WinDivertDnsBridge::SelectProcessDnsAction(const ConnectionTracker::ConnectionKey& key,
                                                const Interface::ProcessPolicy::Dns& dnsPolicy,
                                                std::optional<boost::asio::ip::address_v4> tunIp4,
                                                std::optional<boost::asio::ip::address_v6> tunIp6) const
    -> std::optional<ConnectionTracker::Selector::Action> {
  using Action = ConnectionTracker::Selector::Action;

  auto handleV4 = [&](const boost::asio::ip::address_v4& remoteAddress, uint16_t remotePort) -> std::optional<Action> {
    if (remotePort != kDnsPort || !_SystemDnsMonitor.IsSystemDnsServer(remoteAddress)) {
      return std::nullopt;
    }
    if (dnsPolicy.Ip4DnsServers.empty()) {
      return std::nullopt;
    }
    auto session = dnsPolicy.Endpoint.lock();
    if (!session || !tunIp4.has_value()) {
      return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
    }
    return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{std::move(session)}),
                  Action::FullNat4{
                      .LocalAddress = *tunIp4,
                      .LocalPort = std::nullopt,
                      .RemoteAddress = boost::asio::ip::make_address_v4(dnsPolicy.Ip4DnsServers.front().Bytes),
                      .RemotePort = std::nullopt,
                  });
  };

  auto handleV6 = [&](const boost::asio::ip::address_v6& remoteAddress, uint16_t remotePort) -> std::optional<Action> {
    if (remotePort != kDnsPort || !_SystemDnsMonitor.IsSystemDnsServer(remoteAddress)) {
      return std::nullopt;
    }
    if (!dnsPolicy.Ip6DnsServers.empty()) {
      auto session = dnsPolicy.Endpoint.lock();
      if (!session || !tunIp6.has_value()) {
        return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
      }
      return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{std::move(session)}),
                    Action::FullNat6{
                        .LocalAddress = *tunIp6,
                        .LocalPort = std::nullopt,
                        .RemoteAddress = boost::asio::ip::make_address_v6(dnsPolicy.Ip6DnsServers.front().Bytes),
                        .RemotePort = std::nullopt,
                    });
    }
    if (!dnsPolicy.Ip4DnsServers.empty()) {
      return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
    }
    return std::nullopt;
  };

  return std::visit(
      Overload{
          [&](const ConnectionTracker::Ip4UdpKey& udp) -> std::optional<Action> {
            return handleV4(udp.RemoteAddress, udp.RemotePort);
          },
          [&](const ConnectionTracker::Ip4TcpKey& tcp) -> std::optional<Action> {
            return handleV4(tcp.RemoteAddress, tcp.RemotePort);
          },
          [&](const ConnectionTracker::Ip6UdpKey& udp) -> std::optional<Action> {
            return handleV6(udp.RemoteAddress, udp.RemotePort);
          },
          [&](const ConnectionTracker::Ip6TcpKey& tcp) -> std::optional<Action> {
            return handleV6(tcp.RemoteAddress, tcp.RemotePort);
          },
          [](const auto&) -> std::optional<Action> { return std::nullopt; },
      },
      key);
}

auto WinDivertDnsBridge::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  auto resolvedConfig = _Config.ForwarderConfig;
  if (resolvedConfig.Listeners.empty()) {
    resolvedConfig.Listeners.emplace_back(Interface::DnsEndpointListenerConfiguration{});
  } else if (resolvedConfig.Listeners.size() == 1 &&
             std::holds_alternative<Interface::DnsEndpointListenerConfiguration>(resolvedConfig.Listeners.front())) {
    // Preserve single DnsEndpointListenerConfiguration tag.
  } else {
    co_return std::make_error_code(std::errc::invalid_argument);
  }

  _DnsForwarder =
      std::make_shared<gh::dns::DnsForwarder>(_Executor, std::move(resolvedConfig), _Callbacks, _VpnSplitRule);
  auto errDns = co_await _DnsForwarder->Start();
  if (errDns) {
    _DnsForwarder.reset();
    co_return errDns;
  }

  if (auto splitRule = _DnsCacheSplitRule.lock()) {
    splitRule->AddCallback(*this);
  }

  co_await windows::network::DnsCacheServiceMonitor::TryFlushWindowsDnsCache(_Executor);
  co_return ErrorCode{};
}

auto WinDivertDnsBridge::DoWork() -> Omni::Fiber::Coroutine<void> {
  co_await _Service.value()._Stop.GetFiberCancelEvent();
}

auto WinDivertDnsBridge::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (auto splitRule = _DnsCacheSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }

  ErrorCode errDns;
  if (_DnsForwarder) {
    errDns = co_await _DnsForwarder->Stop();
    _DnsForwarder.reset();
  }

  co_await windows::network::DnsCacheServiceMonitor::TryFlushWindowsDnsCache(_Executor);
  co_return errDns;
}

} // namespace gh::windows::dns

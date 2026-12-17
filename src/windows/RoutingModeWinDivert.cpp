#include "RoutingModeWinDivert.hpp"

#include <cassert>
#include <concepts>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>

#include <boost/log/trivial.hpp>

#include "EndpointWinDivert.hpp"
#include "ErrorCode.hpp"
#include "PacketHeader.hpp"
#include "Utils/Overload.hpp"
#include "VpnClient.hpp"

namespace gh {

namespace {

struct PacketAddressV4 {
  using NetworkType = boost::asio::ip::network_v4;
  boost::asio::ip::address_v4 Src;
  boost::asio::ip::address_v4 Dest;
};

struct PacketAddressV6 {
  using NetworkType = boost::asio::ip::network_v6;
  boost::asio::ip::address_v6 Src;
  boost::asio::ip::address_v6 Dest;
};

template <typename T>
concept PacketAddressTypes = (std::same_as<T, PacketAddressV4> || std::same_as<T, PacketAddressV6>);

auto GetPacketIpAddress(Packet& packet) -> std::variant<std::monostate, PacketAddressV4, PacketAddressV6> {
  using Result = std::variant<std::monostate, PacketAddressV4, PacketAddressV6>;
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  return reinterpret_cast<IPHeader*>(packet.Data().data())
      ->As(packet.Data(), false,
           Overload{[](std::span<uint8_t> /*ip4span*/, IPv4Header* ip4) -> Result {
                      return PacketAddressV4{.Src = boost::asio::ip::make_address_v4(ip4->GetSrcIp()),
                                             .Dest = boost::asio::ip::make_address_v4(ip4->GetDestIp())};
                    },
                    [](std::span<uint8_t> /*ip6span*/, IPv6Header* ip6) -> Result {
                      return PacketAddressV6{.Src = boost::asio::ip::make_address_v6(ip6->SrcIp),
                                             .Dest = boost::asio::ip::make_address_v6(ip6->DestIp)};
                    },
                    [](std::span<uint8_t> /*span*/, std::string err) -> Result {
                      BOOST_LOG_TRIVIAL(info) << "GetPacketIpAddress: " << err;
                      return std::monostate{};
                    }});
}

} // namespace

RoutingModeWinDivert::RoutingModeWinDivert(policy::WindowsPolicyResolverCallback& policyResolver,
                                           std::weak_ptr<SplitRule> vpnSplitRule,
                                           WindowsLocalAddressMonitor& windowsLocalAddressMonitor,
                                           std::span<const Interface::IpAddress> addresses,
                                           std::shared_ptr<windows::dns::WinDivertDnsBridge> dnsBridge)
    : _PolicyResolver(policyResolver), _VpnSplitRule(std::move(vpnSplitRule)),
      _WindowsLocalAddressMonitor(windowsLocalAddressMonitor), _DnsBridge(std::move(dnsBridge)) {
  for (const auto& address : addresses) {
    std::visit(
        Overload{
            [this](const Interface::Ip4Address& addr) -> void { _NatContext.Ip4Addresses.emplace_back(addr.Bytes); },
            [this](const Interface::Ip6Address& addr) -> void { _NatContext.Ip6Addresses.emplace_back(addr.Bytes); }},
        address);
  }
}

void RoutingModeWinDivert::AttachConnectionTracker(ConnectionTracker& tracker) { _ConnectionTracker = tracker; }

auto RoutingModeWinDivert::Start() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!_DnsBridge) {
    co_return ErrorCode{};
  }
  co_return co_await _DnsBridge->Start();
}

auto RoutingModeWinDivert::Stop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!_DnsBridge) {
    co_return ErrorCode{};
  }
  co_return co_await _DnsBridge->Stop();
}

auto RoutingModeWinDivert::CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint> {
  return std::make_shared<WinDivert>(std::move(executor), "WinDivert", *this);
}

auto RoutingModeWinDivert::GetDnsForwarderConfiguration() const -> Interface::DnsForwarderConfiguration {
  if (!_DnsBridge) {
    return Interface::DnsForwarderConfiguration{};
  }
  return _DnsBridge->GetDnsForwarderConfiguration();
}

auto RoutingModeWinDivert::SelectOutput(const ConnectionTracker::ConnectionKey& key)
    -> std::optional<ConnectionTracker::Selector::Action> {
  using Action = ConnectionTracker::Selector::Action;
  auto policy = _PolicyResolver.ResolveProcessPolicy(key);
  if (!policy.has_value()) {
    return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Bypass{}));
  }
  if ((*policy)->DnsPolicy.has_value() && _DnsBridge) {
    auto tunIp4 =
        _NatContext.Ip4Addresses.empty() ? std::nullopt : std::optional<boost::asio::ip::address_v4>{_NatContext.Ip4Addresses[0]};
    auto tunIp6 =
        _NatContext.Ip6Addresses.empty() ? std::nullopt : std::optional<boost::asio::ip::address_v6>{_NatContext.Ip6Addresses[0]};
    if (auto dnsAction = _DnsBridge->SelectProcessDnsAction(key, *(*policy)->DnsPolicy, tunIp4, tunIp6);
        dnsAction.has_value()) {
      return dnsAction;
    }
  }
  auto action = (*policy)->Action;
  if (const auto* splitRoute = std::get_if<Interface::SplitRoute>(&action)) {
    action = SplitRule::ResolveRoute(*splitRoute, key);
  }
  return std::visit(
      Overload{[](const Interface::ByPassRoute&) -> std::optional<Action> {
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Bypass{}));
               },
               [](const Interface::DiscardRoute&) -> std::optional<Action> {
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
               },
               [](const Interface::SplitRoute&) -> std::optional<Action> {
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Bypass{}));
               },
               [](const Interface::DnsForwardRoute& route) -> std::optional<Action> {
                 if (auto listener = route.Listener.lock()) {
                   return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::DnsForward{listener}));
                 }
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Bypass{}));
               },
               [&](const Interface::EndpointRoute& route) -> std::optional<Action> {
                 if (auto session = route.Endpoint.lock()) {
                   return std::visit(
                       Overload{[&](const auto& concreteKey) -> std::optional<Action> {
                         using KeyType = std::decay_t<decltype(concreteKey)>;
                         if constexpr (std::is_same_v<KeyType, ConnectionTracker::Ip4TcpKey> ||
                                       std::is_same_v<KeyType, ConnectionTracker::Ip4UdpKey> ||
                                       std::is_same_v<KeyType, ConnectionTracker::IcmpKey>) {
                           if (_NatContext.Ip4Addresses.empty()) {
                             return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
                           }
                           return Action(
                               std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{session}),
                               Action::Snat4{.LocalAddress = _NatContext.Ip4Addresses[0], .LocalPort = std::nullopt});
                         } else if constexpr (std::is_same_v<KeyType, ConnectionTracker::Ip6TcpKey> ||
                                              std::is_same_v<KeyType, ConnectionTracker::Ip6UdpKey> ||
                                              std::is_same_v<KeyType, ConnectionTracker::Icmp6Key>) {
                           if (_NatContext.Ip6Addresses.empty()) {
                             return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
                           }
                           return Action(
                               std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{session}),
                               Action::Snat6{.LocalAddress = _NatContext.Ip6Addresses[0], .LocalPort = std::nullopt});
                         } else {
                           static_assert(false);
                           std::unreachable();
                         }
                       }},
                       key);
                 }
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
               }},
      action);
}

auto RoutingModeWinDivert::SelectInput(const ConnectionTracker::ConnectionKey& /*key*/,
                                       const std::weak_ptr<VpnClientSession>& /*session*/)
    -> std::optional<ConnectionTracker::Selector::Action> {
  // Under WinDivert + SNAT, unsolicited inbound packets targeting the virtual tunnel IP
  // have no matching SNAT entry to reverse-translate; drop without polluting conntrack.
  return std::nullopt;
}

auto RoutingModeWinDivert::WinDivertRouteOutbound(Packet& packet) -> WinDivertRouteCallback::Result {
  auto pass = std::visit(Overload{
                             [](std::monostate /*unused*/) -> bool { return true; },
                             [&]<PacketAddressTypes T>(const T& address) -> bool {
                               auto addressInfo = _WindowsLocalAddressMonitor.GetAddressInfo(address.Src);
                               if (!addressInfo.has_value()) {
                                 return true; // Bypass packet which is not originating from our host
                               }

                               if (address.Dest.is_loopback()) {
                                 return true; // Bypass packets to loopback addresses
                               }

                               if (address.Dest.is_multicast()) {
                                 return true; // Bypass packets to multicast addresses
                               }

                               return false;
                             },
                         },
                         GetPacketIpAddress(packet));
  if (pass) {
    return WinDivertRouteCallback::Result::Bypass;
  }

  assert(_ConnectionTracker.has_value());
  RoutingMode::OutputSelector outputSelector{*this};
  auto result =
      _ConnectionTracker->get().LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(packet, outputSelector);
  if (result.has_value()) {
    auto mark = std::dynamic_pointer_cast<VpnClient::Mark>(result.value());
    return std::visit(
        Overload{
            [](VpnClient::Mark::ToBeSelected) -> gh::WinDivertRouteCallback::Result {
              assert(false && "should not reach here");
              std::unreachable();
            },
            [](VpnClient::Mark::Bypass) -> gh::WinDivertRouteCallback::Result {
              return WinDivertRouteCallback::Result::Bypass;
            },
            [](VpnClient::Mark::Discard) -> gh::WinDivertRouteCallback::Result {
              return WinDivertRouteCallback::Result::Discard;
            },
            [&packet, &mark](const VpnClient::Mark::RouteVia& /*routeVia*/) -> gh::WinDivertRouteCallback::Result {
              packet.SetMark(mark);
              return WinDivertRouteCallback::Result::Normal;
            },
            [&packet, &mark](const VpnClient::Mark::DnsForward& /*dnsForward*/) -> gh::WinDivertRouteCallback::Result {
              packet.SetMark(mark);
              return WinDivertRouteCallback::Result::Normal;
            },
        },
        mark->GetValue());
  }
  if (result.error() == Error(AppMinorErrorCategory::kPacketDropped)) {
    return WinDivertRouteCallback::Result::Discard;
  }
  BOOST_LOG_TRIVIAL(debug) << "WinDivert: LookupAndUpdate unsupported packet, bypassing: " << result.error().message();
  return WinDivertRouteCallback::Result::Bypass;
}

auto RoutingModeWinDivert::WinDivertRouteInbound(Packet& packet) -> std::optional<InterfaceIndex> {
  return std::visit(Overload{
                        [](std::monostate /*unused*/) -> std::optional<InterfaceIndex> { return std::nullopt; },
                        [&]<PacketAddressTypes T>(const T& address) -> std::optional<InterfaceIndex> {
                          return _WindowsLocalAddressMonitor.GetAddressInfo(address.Dest)
                              .transform([](const auto& info) -> InterfaceIndex { return info.InterfaceIndex; });
                        },
                    },
                    GetPacketIpAddress(packet));
}

} // namespace gh

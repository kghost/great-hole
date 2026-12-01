#include "RoutingModeWinDivert.hpp"

#include <cassert>
#include <concepts>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>

#include <boost/asio/ip/network_v4.hpp>
#include <boost/asio/ip/network_v6.hpp>
#include <boost/log/trivial.hpp>

#include "EndpointWinDivert.hpp"
#include "ErrorCode.hpp"
#include "PacketHeader.hpp"
#include "Utils/Overload.hpp"
#include "VpnClientMultiChannel.hpp"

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

template <PacketAddressTypes AddressType> auto InSameSubnet(const AddressType& address, int prefix) -> bool {
  using NetworkType = typename AddressType::NetworkType;
  return NetworkType(address.Src, prefix).canonical().address() ==
         NetworkType(address.Dest, prefix).canonical().address();
}

} // namespace

WinDivertRoutingMode::WinDivertRoutingMode(TunnelDataPlanePolicyResolverCallback& policyResolver,
                                           std::weak_ptr<VpnSplitRule> vpnSplitRule,
                                           WindowsLocalAddressMonitor& windowsLocalAddressMonitor,
                                           ConnectionTracker& connectionTracker)
    : _PolicyResolver(policyResolver), _VpnSplitRule(std::move(vpnSplitRule)),
      _WindowsLocalAddressMonitor(windowsLocalAddressMonitor), _ConnectionTracker(connectionTracker) {}

void WinDivertRoutingMode::Configure(std::span<const Interface::IpAddress> addresses, int32_t mtu) {
  _NatContext.Ip4Addresses.clear();
  _NatContext.Ip6Addresses.clear();
  for (const auto& address : addresses) {
    std::visit(Overload{[this](const Interface::Ip4Address& addr) -> void {
                          _NatContext.Ip4Addresses.emplace_back(addr.Bytes);
                        },
                        [this](const Interface::Ip6Address& addr) -> void {
                          _NatContext.Ip6Addresses.emplace_back(addr.Bytes);
                        }},
               address);
  }
  _NatContext.Mtu = mtu;
}

auto WinDivertRoutingMode::CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint> {
  return std::make_shared<WinDivert>(std::move(executor), "WinDivert", *this);
}

auto WinDivertRoutingMode::SelectOutput(const ConnectionTracker::ConnectionKey& key)
    -> std::optional<ConnectionTracker::Selector::Action> {
  using Action = ConnectionTracker::Selector::Action;
  auto action = ResolvePolicyAction(_PolicyResolver, key);
  return std::visit(
      Overload{[](const Interface::PolicyRule::ByPassRoute&) -> std::optional<Action> {
                 return Action(std::make_unique<VpnClientMultiChannel::Mark>(VpnClientMultiChannel::Mark::Bypass{}));
               },
               [](const Interface::PolicyRule::DiscardRoute&) -> std::optional<Action> {
                 return Action(std::make_unique<VpnClientMultiChannel::Mark>(VpnClientMultiChannel::Mark::Discard{}));
               },
               [](const Interface::PolicyRule::VpnSplitRoute&) -> std::optional<Action> {
                 return Action(std::make_unique<VpnClientMultiChannel::Mark>(VpnClientMultiChannel::Mark::Bypass{}));
               },
               [&](const Interface::PolicyRule::EndpointRoute& route) -> std::optional<Action> {
                 if (auto session = route.Endpoint.lock()) {
                   return std::visit(
                       Overload{[&](const auto& concreteKey) -> std::optional<Action> {
                         using KeyType = std::decay_t<decltype(concreteKey)>;
                         if constexpr (std::is_same_v<KeyType, ConnectionTracker::Ip4TcpKey> ||
                                       std::is_same_v<KeyType, ConnectionTracker::Ip4UdpKey> ||
                                       std::is_same_v<KeyType, ConnectionTracker::IcmpKey>) {
                           if (_NatContext.Ip4Addresses.empty()) {
                             return Action(
                                 std::make_unique<VpnClientMultiChannel::Mark>(VpnClientMultiChannel::Mark::Discard{}));
                           }
                           return Action(std::make_unique<VpnClientMultiChannel::Mark>(
                                             VpnClientMultiChannel::Mark::RouteVia{session}),
                                         Action::Snat4{.LocalAddress = _NatContext.Ip4Addresses[0],
                                                       .LocalPort = std::nullopt});
                         } else if constexpr (std::is_same_v<KeyType, ConnectionTracker::Ip6TcpKey> ||
                                              std::is_same_v<KeyType, ConnectionTracker::Ip6UdpKey> ||
                                              std::is_same_v<KeyType, ConnectionTracker::Icmp6Key>) {
                           if (_NatContext.Ip6Addresses.empty()) {
                             return Action(
                                 std::make_unique<VpnClientMultiChannel::Mark>(VpnClientMultiChannel::Mark::Discard{}));
                           }
                           return Action(std::make_unique<VpnClientMultiChannel::Mark>(
                                             VpnClientMultiChannel::Mark::RouteVia{session}),
                                         Action::Snat6{.LocalAddress = _NatContext.Ip6Addresses[0],
                                                       .LocalPort = std::nullopt});
                         } else {
                           static_assert(false);
                           std::unreachable();
                         }
                       }},
                       key);
                 }
                 return Action(std::make_unique<VpnClientMultiChannel::Mark>(VpnClientMultiChannel::Mark::Discard{}));
               }},
      action);
}

auto WinDivertRoutingMode::SelectInput(const ConnectionTracker::ConnectionKey& /*key*/,
                                       const std::weak_ptr<VpnClientMultiChannelSession>& /*session*/)
    -> std::optional<ConnectionTracker::Selector::Action> {
  // Under WinDivert + SNAT, unsolicited inbound packets targeting the virtual tunnel IP
  // have no matching SNAT entry to reverse-translate; drop without polluting conntrack.
  return std::nullopt;
}

auto WinDivertRoutingMode::WinDivertRouteOutbound(Packet& packet) -> WinDivertRouteCallback::Result {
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

                               if constexpr (std::is_same_v<T, PacketAddressV6>) {
                                 if (address.Dest.is_link_local()) {
                                   return true; // Bypass packets to link local addresses
                                 }
                               }

                               if (InSameSubnet(address, addressInfo.value().PrefixLength)) {
                                 // TODO: may exclude DNS
                                 return true; // Bypass packets to local network
                               }

                               return false;
                             },
                         },
                         GetPacketIpAddress(packet));
  if (pass) {
    return WinDivertRouteCallback::Result::Bypass;
  }

  RoutingMode::OutputSelector outputSelector{*this};
  auto result =
      _ConnectionTracker.LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(packet, outputSelector);
  if (result.has_value()) {
    auto mark = std::dynamic_pointer_cast<VpnClientMultiChannel::Mark>(result.value());
    return std::visit(Overload{
                          [](VpnClientMultiChannel::Mark::ToBeSelected) -> gh::WinDivertRouteCallback::Result {
                            assert(false && "should not reach here");
                            std::unreachable();
                          },
                          [](VpnClientMultiChannel::Mark::Bypass) -> gh::WinDivertRouteCallback::Result {
                            return WinDivertRouteCallback::Result::Bypass;
                          },
                          [](VpnClientMultiChannel::Mark::Discard) -> gh::WinDivertRouteCallback::Result {
                            return WinDivertRouteCallback::Result::Discard;
                          },
                          [&packet, &mark](const VpnClientMultiChannel::Mark::RouteVia& /*routeVia*/)
                              -> gh::WinDivertRouteCallback::Result {
                            packet.SetMark(mark);
                            return WinDivertRouteCallback::Result::Normal;
                          },
                      },
                      mark->GetValue());
  }
  if (result.error() == Error(AppMinorErrorCategory::kPacketDropped)) {
    return WinDivertRouteCallback::Result::Discard;
  }
  BOOST_LOG_TRIVIAL(warning) << "WinDivert: LookupAndUpdate bypass failed: " << result.error().message();
  return WinDivertRouteCallback::Result::Normal;
}

auto WinDivertRoutingMode::WinDivertRouteInbound(Packet& packet) -> std::optional<InterfaceIndex> {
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

#include "RoutingModeAndroid.hpp"

#include <memory>
#include <unistd.h>
#include <utility>
#include <variant>

#include <boost/asio/ip/address.hpp>

#include "EndpointTun.hpp"
#include "Utils/Overload.hpp"

namespace gh {

namespace {

auto ToInterfaceAddress(const boost::asio::ip::address& addr) -> Interface::IpAddress {
  if (addr.is_v4()) {
    return Interface::Ip4Address{.Bytes = addr.to_v4().to_bytes()};
  }
  return Interface::Ip6Address{.Bytes = addr.to_v6().to_bytes()};
}

} // namespace

RoutingModeAndroid::RoutingModeAndroid(
    const std::optional<std::reference_wrapper<Interface::FlowPolicyResolver>>& policyResolver,
    std::weak_ptr<SplitRule> vpnSplitRule)
    : RoutingModeTun(std::move(vpnSplitRule)), _PolicyResolver(policyResolver) {}

RoutingModeAndroid::~RoutingModeAndroid() { DiscardPendingTunFd(); }

void RoutingModeAndroid::SetTunFd(int tunFd) {
  DiscardPendingTunFd();
  _PendingTunFd = tunFd;
}

void RoutingModeAndroid::DiscardPendingTunFd() {
  if (_PendingTunFd >= 0) {
    ::close(_PendingTunFd);
    _PendingTunFd = -1;
  }
}

auto RoutingModeAndroid::CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint> {
  if (_PendingTunFd < 0) {
    return nullptr;
  }
  int fd = std::exchange(_PendingTunFd, -1);
  return std::make_shared<Tun>(std::move(executor), "AndroidTun", fd);
}

auto RoutingModeAndroid::ResolvePolicy(const ConnectionTracker::ConnectionKey& key) -> Interface::RoutingAction {
  if (!_PolicyResolver.has_value()) {
    return Interface::DiscardRoute{};
  }
  auto& resolver = _PolicyResolver->get();
  return std::visit(Overload{[&resolver](const ConnectionTracker::Ip4TcpKey& k) -> Interface::RoutingAction {
                               return resolver.ResolveFlow(6, ToInterfaceAddress(k.LocalAddress), k.LocalPort,
                                                           ToInterfaceAddress(k.RemoteAddress), k.RemotePort);
                             },
                             [&resolver](const ConnectionTracker::Ip6TcpKey& k) -> Interface::RoutingAction {
                               return resolver.ResolveFlow(6, ToInterfaceAddress(k.LocalAddress), k.LocalPort,
                                                           ToInterfaceAddress(k.RemoteAddress), k.RemotePort);
                             },
                             [&resolver](const ConnectionTracker::Ip4UdpKey& k) -> Interface::RoutingAction {
                               return resolver.ResolveFlow(17, ToInterfaceAddress(k.LocalAddress), k.LocalPort,
                                                           ToInterfaceAddress(k.RemoteAddress), k.RemotePort);
                             },
                             [&resolver](const ConnectionTracker::Ip6UdpKey& k) -> Interface::RoutingAction {
                               return resolver.ResolveFlow(17, ToInterfaceAddress(k.LocalAddress), k.LocalPort,
                                                           ToInterfaceAddress(k.RemoteAddress), k.RemotePort);
                             },
                             [&resolver](const ConnectionTracker::IcmpKey& k) -> Interface::RoutingAction {
                               return resolver.ResolveFlow(1, ToInterfaceAddress(k.LocalAddress), k.Id,
                                                           ToInterfaceAddress(k.RemoteAddress), 0);
                             },
                             [&resolver](const ConnectionTracker::Icmp6Key& k) -> Interface::RoutingAction {
                               return resolver.ResolveFlow(58, ToInterfaceAddress(k.LocalAddress), k.Id,
                                                           ToInterfaceAddress(k.RemoteAddress), 0);
                             }},
                    key);
}

} // namespace gh

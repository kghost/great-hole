#include "RoutingModeTun.hpp"

#include <memory>
#include <optional>
#include <utility>
#include <variant>

#include "Utils/Overload.hpp"
#include "VpnClientMultiChannel.hpp"

#ifndef _WIN32
#include "EndpointTun.hpp"
#endif

namespace gh {

TunRoutingMode::TunRoutingMode(TunnelDataPlanePolicyResolverCallback& policyResolver,
                               std::weak_ptr<VpnSplitRule> vpnSplitRule)
    : _PolicyResolver(policyResolver), _VpnSplitRule(std::move(vpnSplitRule)) {}

#ifndef _WIN32
auto TunRoutingMode::CreateEndpoint(boost::asio::any_io_executor executor, int tunFd) -> std::shared_ptr<Endpoint> {
  return std::make_shared<Tun>(std::move(executor), "AndroidTun", tunFd);
}
#endif

auto TunRoutingMode::SelectOutput(const ConnectionTracker::ConnectionKey& key)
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
               [](const Interface::PolicyRule::EndpointRoute& route) -> std::optional<Action> {
                 if (auto session = route.Endpoint.lock()) {
                   return Action(
                       std::make_unique<VpnClientMultiChannel::Mark>(VpnClientMultiChannel::Mark::RouteVia{session}));
                 }
                 return Action(std::make_unique<VpnClientMultiChannel::Mark>(VpnClientMultiChannel::Mark::Discard{}));
               }},
      action);
}

auto TunRoutingMode::SelectInput(const ConnectionTracker::ConnectionKey& /*key*/,
                                 const std::weak_ptr<VpnClientMultiChannelSession>& session)
    -> std::optional<ConnectionTracker::Selector::Action> {
  if (session.expired()) {
    return std::nullopt;
  }
  return ConnectionTracker::Selector::Action(
      std::make_unique<VpnClientMultiChannel::Mark>(VpnClientMultiChannel::Mark::RouteVia{session}));
}

} // namespace gh

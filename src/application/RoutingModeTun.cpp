#include "RoutingModeTun.hpp"

#include <memory>
#include <optional>
#include <utility>
#include <variant>

#include "Utils/Overload.hpp"
#include "VpnClient.hpp"

namespace gh {

RoutingModeTun::RoutingModeTun(std::weak_ptr<SplitRule> vpnSplitRule) : _VpnSplitRule(std::move(vpnSplitRule)) {}

auto RoutingModeTun::SelectOutput(const ConnectionTracker::ConnectionKey& key)
    -> std::optional<ConnectionTracker::Selector::Action> {
  using Action = ConnectionTracker::Selector::Action;
  auto action = ResolvePolicy(key);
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
               [](const Interface::EndpointRoute& route) -> std::optional<Action> {
                 if (auto session = route.Endpoint.lock()) {
                   return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{session}));
                 }
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
               }},
      action);
}

auto RoutingModeTun::SelectInput(const ConnectionTracker::ConnectionKey& /*key*/,
                                 const std::weak_ptr<VpnClientSession>& session)
    -> std::optional<ConnectionTracker::Selector::Action> {
  if (session.expired()) {
    return std::nullopt;
  }
  return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{session}));
}

} // namespace gh

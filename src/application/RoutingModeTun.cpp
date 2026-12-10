#include "RoutingModeTun.hpp"

#include <memory>
#include <optional>
#include <utility>
#include <variant>

#include "Utils/Overload.hpp"
#include "VpnClient.hpp"

namespace gh {

RoutingModeTun::RoutingModeTun(VpnPolicyResolverCallback& policyResolver, std::weak_ptr<VpnSplitRule> vpnSplitRule)
    : _PolicyResolver(policyResolver), _VpnSplitRule(std::move(vpnSplitRule)) {}

auto RoutingModeTun::SelectOutput(const ConnectionTracker::ConnectionKey& key)
    -> std::optional<ConnectionTracker::Selector::Action> {
  using Action = ConnectionTracker::Selector::Action;
  auto action = ResolvePolicyAction(_PolicyResolver, key);
  return std::visit(
      Overload{[](const Interface::PolicyRule::ByPassRoute&) -> std::optional<Action> {
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Bypass{}));
               },
               [](const Interface::PolicyRule::DiscardRoute&) -> std::optional<Action> {
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
               },
               [](const Interface::PolicyRule::VpnSplitRoute&) -> std::optional<Action> {
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Bypass{}));
               },
               [](const Interface::PolicyRule::DnsForwardRoute& route) -> std::optional<Action> {
                 if (auto listener = route.Listener.lock()) {
                   return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::DnsForward{listener}));
                 }
                 return Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Bypass{}));
               },
               [](const Interface::PolicyRule::EndpointRoute& route) -> std::optional<Action> {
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

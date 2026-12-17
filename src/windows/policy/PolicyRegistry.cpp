#include "PolicyRegistry.hpp"

#include <format>
#include <memory>
#include <variant>

#include "SplitRule.hpp"
#include "Utils/Overload.hpp"
#include "VpnClient.hpp"

namespace gh::policy {

void PolicyRegistry::Clear() { _PathRules.clear(); }

auto PolicyRegistry::AddPathRule(const Interface::ProcessPolicy& rule) -> std::expected<void, std::string> {
  const auto* pathOrigin = std::get_if<Interface::ProcessPolicy::PathRuleOrigin>(&rule.Origin);
  if (pathOrigin == nullptr) {
    return std::unexpected("Path policy requires PathRuleOrigin");
  }
  _PathRules[pathOrigin->SourcePath] = std::make_shared<const Interface::ProcessPolicy>(rule);
  return {};
}

void PolicyRegistry::RemovePathRule(const std::string& pathPattern) { _PathRules.erase(pathPattern); }

auto PolicyRegistry::GetRuleForPath(const std::string& path) const
    -> std::optional<std::shared_ptr<const Interface::ProcessPolicy>> {
  auto iterator = _PathRules.find(path);
  if (iterator != _PathRules.end()) {
    return iterator->second;
  }

  return std::nullopt;
}

auto PolicyRegistry::GetPathRules() const -> std::vector<std::shared_ptr<const Interface::ProcessPolicy>> {
  std::vector<std::shared_ptr<const Interface::ProcessPolicy>> rules;
  rules.reserve(_PathRules.size());
  for (const auto& [path, policy] : _PathRules) {
    rules.push_back(policy);
  }
  return rules;
}

auto PolicyOriginToString(const Interface::ProcessPolicy::PolicyOrigin& origin) -> std::string {
  return std::visit(Overload{
                        [](const Interface::ProcessPolicy::SystemOrigin& sys) -> std::string {
                          return std::format("System[{}]", sys.SourceProcess);
                        },
                        [](const Interface::ProcessPolicy::ExplicitOrigin& exp) -> std::string {
                          return std::format("Explicit[{}]", exp.SourceProcess);
                        },
                        [](const Interface::ProcessPolicy::LaunchOrigin& launch) -> std::string {
                          return std::format("Launch[{}]", launch.ImagePath);
                        },
                        [](const Interface::ProcessPolicy::PathRuleOrigin& path) -> std::string {
                          return std::format("Path[{}]", path.SourcePath);
                        },
                    },
                    origin);
}

auto PolicyRuleToString(const Interface::ProcessPolicy& rule) -> std::string {
  std::string scopeStr;
  switch (rule.Scope) {
  case Interface::ProcessPolicy::PolicyScope::SingleProcess:
    scopeStr = "SingleProcess";
    break;
  case Interface::ProcessPolicy::PolicyScope::ProcessSubtree:
    scopeStr = "ProcessSubtree";
    break;
  default:
    scopeStr = "Unknown";
    break;
  }
  return std::format("Rule(Action={}, Scope={}, Origin={})", PolicyActionToString(rule.Action), scopeStr,
                     PolicyOriginToString(rule.Origin));
}

auto PolicyActionToString(const Interface::RoutingAction& action) -> std::string {
  return std::visit(Overload{
                        [](Interface::ByPassRoute) -> std::string { return "ByPass"; },
                        [](Interface::DiscardRoute) -> std::string { return "Discard"; },
                        [](const Interface::EndpointRoute& route) -> std::string {
                          if (auto session = route.Endpoint.lock()) {
                            return std::format("Endpoint[{}]", session->GetDescription());
                          } else {
                            return "Endpoint[Invalid]";
                          }
                        },
                        [](const Interface::SplitRoute& route) -> std::string {
                          if (auto rules = route.Rules.lock()) {
                            if (rules->GetName().empty()) {
                              return "Split";
                            }
                            return std::format("Split[{}]", rules->GetName());
                          } else {
                            return "Split[Invalid]";
                          }
                        },
                        [](const Interface::DnsForwardRoute& route) -> std::string {
                          if (route.Listener.lock()) {
                            return "DnsForward";
                          } else {
                            return "DnsForward[Invalid]";
                          }
                        },
                    },
                    action);
}

} // namespace gh::policy

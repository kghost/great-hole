#include "PolicyRegistry.hpp"

#include <format>

#include "SplitRule.hpp"
#include "Utils/Overload.hpp"
#include "VpnClient.hpp"

namespace gh::policy {

void PolicyRegistry::Clear() { _PathRules.clear(); }

void PolicyRegistry::AddPathRule(const std::string& pathPattern, const PolicyRule& rule) {
  _PathRules[pathPattern] = rule;
}

void PolicyRegistry::RemovePathRule(const std::string& pathPattern) { _PathRules.erase(pathPattern); }

auto PolicyRegistry::GetRuleForPath(const std::string& path) const -> std::optional<PolicyRule> {
  // Try exact match first
  auto iterator = _PathRules.find(path);
  if (iterator != _PathRules.end()) {
    return iterator->second;
  }

  return std::nullopt;
}

auto PolicyRegistry::GetAllPolicies() const -> const std::unordered_map<std::string, PolicyRule>& { return _PathRules; }

auto PolicyRuleToString(const PolicyRule& rule) -> std::string {
  std::string scopeStr;
  switch (rule.Scope) {
  case PolicyScope::SingleProcess:
    scopeStr = "SingleProcess";
    break;
  case PolicyScope::ProcessSubtree:
    scopeStr = "ProcessSubtree";
    break;
  default:
    scopeStr = "Unknown";
    break;
  }
  return std::format("Rule(Action={}, Scope={})", PolicyActionToString(rule.Action), scopeStr);
}

auto PolicyActionToString(const PolicyRule::RoutingAction& action) -> std::string {
  return std::visit(Overload{
                        [](PolicyRule::ByPassRoute) -> std::string { return "ByPass"; },
                        [](PolicyRule::DiscardRoute) -> std::string { return "Discard"; },
                        [](const PolicyRule::EndpointRoute& route) -> std::string {
                          if (auto session = route.Endpoint.lock()) {
                            return std::format("Endpoint[{}]", session->GetDescription());
                          } else {
                            return "Endpoint[Invalid]";
                          }
                        },
                        [](const PolicyRule::SplitRoute& route) -> std::string {
                          if (auto rules = route.Rules.lock()) {
                            if (rules->GetName().empty()) {
                              return "Split";
                            }
                            return std::format("Split[{}]", rules->GetName());
                          } else {
                            return "Split[Invalid]";
                          }
                        },
                        [](const PolicyRule::DnsForwardRoute& route) -> std::string {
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

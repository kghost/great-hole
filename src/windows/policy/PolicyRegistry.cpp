#include "PolicyRegistry.hpp"

#include <format>

#include "SplitRule.hpp"
#include "Utils/Overload.hpp"
#include "VpnClient.hpp"

namespace gh::policy {

void PolicyRegistry::Clear() { _PathRules.clear(); }

void PolicyRegistry::AddPathRule(const std::string& pathPattern, const Interface::ProcessPolicy& rule) {
  _PathRules[pathPattern] = rule;
}

void PolicyRegistry::RemovePathRule(const std::string& pathPattern) { _PathRules.erase(pathPattern); }

auto PolicyRegistry::GetRuleForPath(const std::string& path) const -> std::optional<Interface::ProcessPolicy> {
  // Try exact match first
  auto iterator = _PathRules.find(path);
  if (iterator != _PathRules.end()) {
    return iterator->second;
  }

  return std::nullopt;
}

auto PolicyRegistry::GetAllPolicies() const -> const std::unordered_map<std::string, Interface::ProcessPolicy>& { return _PathRules; }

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
  return std::format("Rule(Action={}, Scope={})", PolicyActionToString(rule.Action), scopeStr);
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

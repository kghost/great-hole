#pragma once

#include <optional>
#include <string>
#include <unordered_map>

#include "InterfaceWin32.hpp"

namespace gh::policy {

class PolicyRegistry {
public:
  explicit PolicyRegistry() = default;
  ~PolicyRegistry() = default;

  PolicyRegistry(const PolicyRegistry&) = delete;
  auto operator=(const PolicyRegistry&) -> PolicyRegistry& = delete;
  PolicyRegistry(PolicyRegistry&&) = delete;
  auto operator=(PolicyRegistry&&) -> PolicyRegistry& = delete;

  void Clear();

  void AddPathRule(const std::string& pathPattern, const Interface::ProcessPolicy& rule);
  void RemovePathRule(const std::string& pathPattern);
  [[nodiscard]] auto GetRuleForPath(const std::string& path) const -> std::optional<Interface::ProcessPolicy>;
  [[nodiscard]] auto GetAllPolicies() const -> const std::unordered_map<std::string, Interface::ProcessPolicy>&;

private:
  std::unordered_map<std::string, Interface::ProcessPolicy> _PathRules;
};

auto PolicyRuleToString(const Interface::ProcessPolicy& rule) -> std::string;
auto PolicyActionToString(const Interface::RoutingAction& action) -> std::string;

} // namespace gh::policy

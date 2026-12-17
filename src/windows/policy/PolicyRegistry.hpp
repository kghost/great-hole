#pragma once

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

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

  auto AddPathRule(const Interface::ProcessPolicy& rule) -> std::expected<void, std::string>;
  void RemovePathRule(const std::string& pathPattern);
  [[nodiscard]] auto GetRuleForPath(const std::string& path) const
      -> std::optional<std::shared_ptr<const Interface::ProcessPolicy>>;
  [[nodiscard]] auto GetPathRules() const -> std::vector<std::shared_ptr<const Interface::ProcessPolicy>>;

private:
  std::unordered_map<std::string, std::shared_ptr<const Interface::ProcessPolicy>> _PathRules;
};

auto PolicyRuleToString(const Interface::ProcessPolicy& rule) -> std::string;
auto PolicyActionToString(const Interface::RoutingAction& action) -> std::string;
auto PolicyOriginToString(const Interface::ProcessPolicy::PolicyOrigin& origin) -> std::string;

} // namespace gh::policy

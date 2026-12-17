#pragma once

#include <memory>
#include <optional>

#include "ConnectionTracker.hpp"
#include "FlowTracker.hpp"
#include "Logger.hpp"
#include "ProcessTreeTracker.hpp"
#include "SplitRule.hpp"

namespace gh::policy {

class WindowsPolicyResolverCallback {
public:
  explicit WindowsPolicyResolverCallback() = default;
  virtual ~WindowsPolicyResolverCallback() = default;

  WindowsPolicyResolverCallback(const WindowsPolicyResolverCallback&) = delete;
  auto operator=(const WindowsPolicyResolverCallback&) -> WindowsPolicyResolverCallback& = delete;
  WindowsPolicyResolverCallback(WindowsPolicyResolverCallback&&) = delete;
  auto operator=(WindowsPolicyResolverCallback&&) -> WindowsPolicyResolverCallback& = delete;

  [[nodiscard]] virtual auto ResolveProcessPolicy(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<std::shared_ptr<const Interface::ProcessPolicy>> = 0;
};

class PolicySelector : public WindowsPolicyResolverCallback {
public:
  explicit PolicySelector(boost::asio::any_io_executor& executor, const PolicyRegistry& registry,
                          std::weak_ptr<SplitRule> vpnSplitRule,
                          std::weak_ptr<SplitRule> dnsCacheSplitRule = {});
  ~PolicySelector() override = default;

  PolicySelector(const PolicySelector&) = delete;
  auto operator=(const PolicySelector&) -> PolicySelector& = delete;
  PolicySelector(PolicySelector&&) = delete;
  auto operator=(PolicySelector&&) -> PolicySelector& = delete;

  auto GetProcessTreeTracker() -> ProcessTreeTracker& { return *_TreeTracker; }
  auto GetFlowTracker() -> FlowTracker& { return _FlowTracker; }

  [[nodiscard]] auto ResolveProcessPolicy(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<std::shared_ptr<const Interface::ProcessPolicy>> override;

private:
  FlowTracker _FlowTracker;
  std::shared_ptr<ProcessTreeTracker> _TreeTracker;
  gh::base::ComponentLogger _Logger{boost::log::keywords::channel = "PolicySelector"};
};

} // namespace gh::policy

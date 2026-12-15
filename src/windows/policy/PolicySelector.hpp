#pragma once

#include <memory>

#include "ConnectionTracker.hpp"
#include "FlowTracker.hpp"
#include "Logger.hpp"
#include "ProcessTreeTracker.hpp"
#include "RoutingMode.hpp"
#include "VpnSplitRule.hpp"

namespace gh::policy {

class PolicySelector : public VpnPolicyResolverCallback {
public:
  explicit PolicySelector(boost::asio::any_io_executor& executor, const PolicyRegistry& registry,
                          std::weak_ptr<VpnSplitRule> vpnSplitRule,
                          std::weak_ptr<VpnSplitRule> dnsCacheSplitRule = {});
  ~PolicySelector() override = default;

  PolicySelector(const PolicySelector&) = delete;
  auto operator=(const PolicySelector&) -> PolicySelector& = delete;
  PolicySelector(PolicySelector&&) = delete;
  auto operator=(PolicySelector&&) -> PolicySelector& = delete;

  auto GetProcessTreeTracker() -> ProcessTreeTracker& { return *_TreeTracker; }
  auto GetFlowTracker() -> FlowTracker& { return _FlowTracker; }

  [[nodiscard]] auto ResolvePolicy(const ConnectionTracker::ConnectionKey& key)
      -> Interface::PolicyRule::RoutingAction override;

private:
  FlowTracker _FlowTracker;
  std::shared_ptr<ProcessTreeTracker> _TreeTracker;
  gh::base::ComponentLogger _Logger{boost::log::keywords::channel = "PolicySelector"};
};

} // namespace gh::policy

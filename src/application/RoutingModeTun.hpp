#pragma once

#include <memory>
#include <optional>

#include "ConnectionTracker.hpp"
#include "RoutingMode.hpp"
#include "VpnSplitRule.hpp"

namespace gh {

class RoutingModeTun : public RoutingMode {
public:
  explicit RoutingModeTun(VpnPolicyResolverCallback& policyResolver, std::weak_ptr<VpnSplitRule> vpnSplitRule);
  ~RoutingModeTun() override = default;

  RoutingModeTun(const RoutingModeTun&) = delete;
  auto operator=(const RoutingModeTun&) -> RoutingModeTun& = delete;
  RoutingModeTun(RoutingModeTun&&) = delete;
  auto operator=(RoutingModeTun&&) -> RoutingModeTun& = delete;

  auto SelectOutput(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<ConnectionTracker::Selector::Action> override;
  auto SelectInput(const ConnectionTracker::ConnectionKey& key,
                   const std::weak_ptr<VpnClientSession>& session)
      -> std::optional<ConnectionTracker::Selector::Action> override;

private:
  VpnPolicyResolverCallback& _PolicyResolver;
  std::weak_ptr<VpnSplitRule> _VpnSplitRule;
};

} // namespace gh

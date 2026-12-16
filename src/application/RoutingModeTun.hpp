#pragma once

#include <memory>
#include <optional>

#include "ConnectionTracker.hpp"
#include "InterfaceCommonTypes.hpp"
#include "RoutingMode.hpp"
#include "SplitRule.hpp"

namespace gh {

class RoutingModeTun : public RoutingMode {
public:
  explicit RoutingModeTun(std::weak_ptr<SplitRule> vpnSplitRule);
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

protected:
  [[nodiscard]] virtual auto ResolvePolicy(const ConnectionTracker::ConnectionKey& key) -> Interface::RoutingAction = 0;

private:
  std::weak_ptr<SplitRule> _VpnSplitRule;
};

} // namespace gh

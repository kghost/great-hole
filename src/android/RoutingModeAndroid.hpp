#pragma once

#include <functional>
#include <memory>
#include <optional>

#include <boost/asio/any_io_executor.hpp>

#include "Endpoint.hpp"
#include "InterfaceAndroid.hpp"
#include "RoutingModeTun.hpp"
#include "SplitRule.hpp"

namespace gh {

class RoutingModeAndroid : public RoutingModeTun {
public:
  explicit RoutingModeAndroid(const std::optional<std::reference_wrapper<Interface::FlowPolicyResolver>>& policyResolver,
                              std::weak_ptr<SplitRule> vpnSplitRule);
  ~RoutingModeAndroid() override;

  RoutingModeAndroid(const RoutingModeAndroid&) = delete;
  auto operator=(const RoutingModeAndroid&) -> RoutingModeAndroid& = delete;
  RoutingModeAndroid(RoutingModeAndroid&&) = delete;
  auto operator=(RoutingModeAndroid&&) -> RoutingModeAndroid& = delete;

  void SetTunFd(int tunFd);
  void DiscardPendingTunFd();

  auto CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint> override;

protected:
  [[nodiscard]] auto ResolvePolicy(const ConnectionTracker::ConnectionKey& key) -> Interface::RoutingAction override;

private:
  const std::optional<std::reference_wrapper<Interface::FlowPolicyResolver>>& _PolicyResolver;
  int _PendingTunFd = -1;
};

} // namespace gh

#pragma once

#include <memory>
#include <optional>

#include <boost/asio/any_io_executor.hpp>

#include "ConnectionTracker.hpp"
#include "Endpoint.hpp"
#include "RoutingMode.hpp"
#include "VpnSplitRule.hpp"

namespace gh {

class TunRoutingMode : public RoutingMode {
public:
  explicit TunRoutingMode(TunnelDataPlanePolicyResolverCallback& policyResolver,
                          std::weak_ptr<VpnSplitRule> vpnSplitRule);
  ~TunRoutingMode() override = default;

  TunRoutingMode(const TunRoutingMode&) = delete;
  auto operator=(const TunRoutingMode&) -> TunRoutingMode& = delete;
  TunRoutingMode(TunRoutingMode&&) = delete;
  auto operator=(TunRoutingMode&&) -> TunRoutingMode& = delete;

#ifndef _WIN32
  static auto CreateEndpoint(boost::asio::any_io_executor executor, int tunFd) -> std::shared_ptr<Endpoint>;
#endif

  auto SelectOutput(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<ConnectionTracker::Selector::Action> override;
  auto SelectInput(const ConnectionTracker::ConnectionKey& key,
                   const std::weak_ptr<VpnClientMultiChannelSession>& session)
      -> std::optional<ConnectionTracker::Selector::Action> override;

private:
  TunnelDataPlanePolicyResolverCallback& _PolicyResolver;
  std::weak_ptr<VpnSplitRule> _VpnSplitRule;
};

} // namespace gh

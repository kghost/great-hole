#pragma once

#include <memory>

#include <boost/asio/any_io_executor.hpp>

#include "Endpoint.hpp"
#include "RoutingModeTun.hpp"
#include "VpnSplitRule.hpp"

namespace gh {

class RoutingModeAndroid : public RoutingModeTun {
public:
  explicit RoutingModeAndroid(VpnPolicyResolverCallback& policyResolver, std::weak_ptr<VpnSplitRule> vpnSplitRule);
  ~RoutingModeAndroid() override;

  RoutingModeAndroid(const RoutingModeAndroid&) = delete;
  auto operator=(const RoutingModeAndroid&) -> RoutingModeAndroid& = delete;
  RoutingModeAndroid(RoutingModeAndroid&&) = delete;
  auto operator=(RoutingModeAndroid&&) -> RoutingModeAndroid& = delete;

  void SetTunFd(int tunFd);
  void DiscardPendingTunFd();

  auto CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint> override;

private:
  int _PendingTunFd = -1;
};

} // namespace gh

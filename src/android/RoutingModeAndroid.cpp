#include "RoutingModeAndroid.hpp"

#include <memory>
#include <unistd.h>
#include <utility>

#include "EndpointTun.hpp"

namespace gh {

RoutingModeAndroid::RoutingModeAndroid(VpnPolicyResolverCallback& policyResolver,
                                       std::weak_ptr<VpnSplitRule> vpnSplitRule)
    : RoutingModeTun(policyResolver, std::move(vpnSplitRule)) {}

RoutingModeAndroid::~RoutingModeAndroid() { DiscardPendingTunFd(); }

void RoutingModeAndroid::SetTunFd(int tunFd) {
  DiscardPendingTunFd();
  _PendingTunFd = tunFd;
}

void RoutingModeAndroid::DiscardPendingTunFd() {
  if (_PendingTunFd >= 0) {
    ::close(_PendingTunFd);
    _PendingTunFd = -1;
  }
}

auto RoutingModeAndroid::CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint> {
  if (_PendingTunFd < 0) {
    return nullptr;
  }
  int fd = std::exchange(_PendingTunFd, -1);
  return std::make_shared<Tun>(std::move(executor), "AndroidTun", fd);
}

} // namespace gh

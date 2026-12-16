#pragma once

#include <memory>
#include <string>
#include <vector>

#include <boost/asio.hpp>

#include "Coroutine.hpp"
#include "DnsListener.hpp"
#include "DnsListenerBase.hpp"
#include "DnsPacketEndpoint.hpp"
#include "DnsRouter.hpp"
#include "DnsUpstream.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"
#include "ServiceBase.hpp"
#include "SplitRule.hpp"

namespace gh::dns {

class DnsForwarder : public ServiceBase, public SplitRule::Callback {
public:
  explicit DnsForwarder(boost::asio::any_io_executor executor, Interface::DnsForwarderConfiguration config,
                        Interface::DnsForwarderCallbacks& callbacks, std::weak_ptr<SplitRule> vpnSplitRule);
  ~DnsForwarder() override;

  DnsForwarder(const DnsForwarder&) = delete;
  auto operator=(const DnsForwarder&) -> DnsForwarder& = delete;
  DnsForwarder(DnsForwarder&&) = delete;
  auto operator=(DnsForwarder&&) -> DnsForwarder& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return "DnsForwarder"; }

  [[nodiscard]] auto GetConfiguration() const -> Interface::DnsForwarderConfiguration;
  [[nodiscard]] auto GetEndpointListener() const -> std::weak_ptr<DnsPacketEndpoint> { return _EndpointListener; }
  [[nodiscard]] auto Resolve(const ConnectionTracker::ConnectionKey& key) const
      -> std::optional<Interface::RoutingAction> override;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  boost::asio::any_io_executor _Executor;
  std::weak_ptr<SplitRule> _VpnSplitRule;

  std::shared_ptr<DnsRouter> _Router;
  std::vector<std::shared_ptr<DnsListenerBase>> _Listeners;
  std::weak_ptr<DnsPacketEndpoint> _EndpointListener;
  std::vector<std::shared_ptr<DnsUpstream>> _Upstreams;
};

} // namespace gh::dns

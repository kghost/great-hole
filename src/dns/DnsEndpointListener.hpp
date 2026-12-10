#pragma once

#include <memory>
#include <optional>
#include <string>

#include "Cancel.hpp"
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "DnsListenerBase.hpp"
#include "DnsPacketEndpoint.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"
#include "Packet.hpp"
#include "Pipe.hpp"
#include "VpnSplitRule.hpp"

namespace gh::dns {

class DnsRouter;

class DnsEndpointListener : public DnsPacketEndpoint,
                            public DnsListenerBase,
                            public VpnSplitRule::Callback,
                            public std::enable_shared_from_this<DnsEndpointListener> {
public:
  explicit DnsEndpointListener(DnsRouter& router, std::weak_ptr<VpnSplitRule> dnsCacheSplitRule,
                               Interface::PolicyRule::RoutingAction dohAction = Interface::PolicyRule::ByPassRoute{});
  ~DnsEndpointListener() override;

  DnsEndpointListener(const DnsEndpointListener&) = delete;
  auto operator=(const DnsEndpointListener&) -> DnsEndpointListener& = delete;
  DnsEndpointListener(DnsEndpointListener&&) = delete;
  auto operator=(DnsEndpointListener&&) -> DnsEndpointListener& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return "DnsEndpointListener"; }

  [[nodiscard]] auto StartListener() -> Omni::Fiber::Coroutine<ErrorCode> override { return Start(); }
  [[nodiscard]] auto StopListener() -> Omni::Fiber::Coroutine<ErrorCode> override { return Stop(); }
  [[nodiscard]] auto GetListenerConfiguration() const -> ListenerConfiguration override {
    return Interface::DnsEndpointListenerConfiguration{
        .DnsCacheSplitRule = _DnsCacheSplitRule,
        .DohAction = _DohAction,
    };
  }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  [[nodiscard]] auto Resolve(const ConnectionTracker::ConnectionKey& key) const
      -> std::optional<Interface::PolicyRule::RoutingAction> override;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  DnsRouter& _Router;
  std::weak_ptr<VpnSplitRule> _DnsCacheSplitRule;
  Interface::PolicyRule::RoutingAction _DohAction;
  Omni::Fiber::Pipe<Packet> _QueryPipe;
  Omni::Fiber::Pipe<Packet> _ResponsePipe;
};

} // namespace gh::dns

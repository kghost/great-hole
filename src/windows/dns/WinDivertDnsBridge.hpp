#pragma once

#include <memory>
#include <optional>
#include <string>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>

#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "DnsForwarder.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"
#include "InterfaceWin32.hpp"
#include "ServiceBase.hpp"
#include "SplitRule.hpp"
#include "WindowsSystemDnsMonitor.hpp"

namespace gh::windows::dns {

class WinDivertDnsBridge : public ServiceBase, public SplitRule::Callback {
public:
  WinDivertDnsBridge(boost::asio::any_io_executor executor, WindowsSystemDnsMonitor& systemDnsMonitor,
                     std::weak_ptr<SplitRule> vpnSplitRule, std::weak_ptr<SplitRule> dnsCacheSplitRule,
                     Interface::WinDivertDnsConfiguration config, Interface::DnsForwarderCallbacks& callbacks);
  ~WinDivertDnsBridge() override;

  WinDivertDnsBridge(const WinDivertDnsBridge&) = delete;
  auto operator=(const WinDivertDnsBridge&) -> WinDivertDnsBridge& = delete;
  WinDivertDnsBridge(WinDivertDnsBridge&&) = delete;
  auto operator=(WinDivertDnsBridge&&) -> WinDivertDnsBridge& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return "WinDivertDnsBridge"; }

  [[nodiscard]] auto GetDnsForwarderConfiguration() const -> Interface::DnsForwarderConfiguration;

  // Scenario 1 (dnscache SplitRule::Callback):
  // - UDP:53 to system DNS -> DnsForwardRoute{DnsEndpointListener}
  // - TCP:53 to system DNS -> DiscardRoute
  // - TCP/UDP:443 or TCP:853 to system DNS -> DohAction
  // - All other flows -> std::nullopt (ByPassRoute)
  [[nodiscard]] auto Resolve(const ConnectionTracker::ConnectionKey& key) const
      -> std::optional<Interface::RoutingAction> override;

  // Scenario 2 (per-process ProcessPolicy::Dns):
  // Redirects UDP:53 and TCP:53 targeting system DNS servers via FullNat4/FullNat6 to
  // dnsPolicy.Ip4DnsServers / dnsPolicy.Ip6DnsServers through dnsPolicy.Endpoint.
  // Returns std::nullopt when the connection is not a matching system-DNS query so the caller
  // falls through to ProcessPolicy::Action.
  [[nodiscard]] auto SelectProcessDnsAction(const ConnectionTracker::ConnectionKey& key,
                                            const Interface::ProcessPolicy::Dns& dnsPolicy,
                                            std::optional<boost::asio::ip::address_v4> tunIp4,
                                            std::optional<boost::asio::ip::address_v6> tunIp6) const
      -> std::optional<ConnectionTracker::Selector::Action>;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  boost::asio::any_io_executor _Executor;
  WindowsSystemDnsMonitor& _SystemDnsMonitor;
  std::weak_ptr<SplitRule> _VpnSplitRule;
  std::weak_ptr<SplitRule> _DnsCacheSplitRule;
  Interface::WinDivertDnsConfiguration _Config;
  Interface::DnsForwarderCallbacks& _Callbacks;
  std::shared_ptr<gh::dns::DnsForwarder> _DnsForwarder;
};

} // namespace gh::windows::dns

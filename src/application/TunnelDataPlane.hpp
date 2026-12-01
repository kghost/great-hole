#pragma once

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <boost/asio/any_io_executor.hpp>

#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"
#include "VpnClientMultiChannel.hpp"
#include "VpnSplitRule.hpp"

#ifdef _WIN32
#include "InterfaceWin32.hpp"
#include "RoutingModeWinDivert.hpp"
#else
#include "RoutingModeTun.hpp"
#endif

namespace gh {

class TunnelDataPlane : public VpnSplitRule::Callback {
public:
#ifdef _WIN32
  TunnelDataPlane(boost::asio::any_io_executor executor, TunnelDataPlanePolicyResolverCallback& policyResolver,
                  Interface::DataPlaneCallbacks& callbacks, WindowsLocalAddressMonitor& windowsLocalAddressMonitor,
                  std::weak_ptr<VpnSplitRule> vpnSplitRule);
#else
  TunnelDataPlane(boost::asio::any_io_executor executor, TunnelDataPlanePolicyResolverCallback& policyResolver,
                  Interface::DataPlaneCallbacks& callbacks, std::weak_ptr<VpnSplitRule> vpnSplitRule);
#endif
  ~TunnelDataPlane() override;

  TunnelDataPlane(const TunnelDataPlane&) = delete;
  auto operator=(const TunnelDataPlane&) -> TunnelDataPlane& = delete;
  TunnelDataPlane(TunnelDataPlane&&) = delete;
  auto operator=(TunnelDataPlane&&) -> TunnelDataPlane& = delete;

#ifdef _WIN32
  auto Start(std::span<Interface::IpAddress> addresses, int32_t mtu, std::vector<char> encryptionKey)
      -> Omni::Fiber::Coroutine<ErrorCode>;
#else
  auto Start(int tunFd, int mtu, std::vector<char> encryptionKey) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto MigrateTun(int tunFd) -> Omni::Fiber::Coroutine<void>;
#endif
  auto Stop() -> Omni::Fiber::Coroutine<ErrorCode>;
  auto AddEndpoint(const UdpDynMux::PskType& psk, const std::string& address)
      -> std::weak_ptr<VpnClientMultiChannelSession>;
  void RemoveEndpoint(const std::weak_ptr<VpnClientMultiChannelSession>& weak);

  auto StartEndpoint(const std::weak_ptr<VpnClientMultiChannelSession>& weak) -> Omni::Fiber::Coroutine<void>;
  auto StopEndpoint(const std::weak_ptr<VpnClientMultiChannelSession>& weak) -> Omni::Fiber::Coroutine<void>;

  [[nodiscard]] auto Resolve(const ConnectionTracker::ConnectionKey& key) const
      -> std::optional<Interface::PolicyRule::RoutingAction> override;
#ifdef _WIN32
  [[nodiscard]] auto GetConnections() const -> std::vector<Interface::TrackedConnectionInfo>;
#endif

  static auto GetTrafficStats(const std::weak_ptr<VpnClientMultiChannelSession>& weak)
      -> std::optional<Interface::VpnTrafficStats>;

private:
  boost::asio::any_io_executor _Executor;
  Interface::DataPlaneCallbacks& _Callbacks;
  std::shared_ptr<ConnectionTracker> _ConnectionTracker;
#ifdef _WIN32
  std::unique_ptr<WinDivertRoutingMode> _RoutingMode;
#else
  std::unique_ptr<TunRoutingMode> _RoutingMode;
#endif
  std::shared_ptr<VpnClientMultiChannel> _Client;
  std::weak_ptr<VpnSplitRule> _VpnSplitRule;
  bool _Running = false;
};

} // namespace gh

#include "TunnelDataPlane.hpp"

#include <cassert>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <boost/log/trivial.hpp>

#ifndef _WIN32
#include <unistd.h>
#endif

#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "FilterXor.hpp"
#include "Utils/Overload.hpp"
#include "VpnClientMultiChannel.hpp"

namespace gh {

using TunnelState = Interface::TunnelState;

#ifdef _WIN32
TunnelDataPlane::TunnelDataPlane(boost::asio::any_io_executor executor,
                                 TunnelDataPlanePolicyResolverCallback& policyResolver,
                                 Interface::DataPlaneCallbacks& callbacks,
                                 WindowsLocalAddressMonitor& windowsLocalAddressMonitor,
                                 std::weak_ptr<VpnSplitRule> vpnSplitRule)
    : _Executor(std::move(executor)), _Callbacks(callbacks),
      _ConnectionTracker(std::make_shared<ConnectionTracker>(_Executor)),
      _RoutingMode(std::make_unique<WinDivertRoutingMode>(policyResolver, vpnSplitRule, windowsLocalAddressMonitor,
                                                          *_ConnectionTracker)),
      _Client(std::make_shared<VpnClientMultiChannel>(_Executor, _Callbacks, _ConnectionTracker, *_RoutingMode)),
      _VpnSplitRule(std::move(vpnSplitRule)) {}
#else
TunnelDataPlane::TunnelDataPlane(boost::asio::any_io_executor executor,
                                 TunnelDataPlanePolicyResolverCallback& policyResolver,
                                 Interface::DataPlaneCallbacks& callbacks, std::weak_ptr<VpnSplitRule> vpnSplitRule)
    : _Executor(std::move(executor)), _Callbacks(callbacks),
      _ConnectionTracker(std::make_shared<ConnectionTracker>(_Executor)),
      _RoutingMode(std::make_unique<TunRoutingMode>(policyResolver, vpnSplitRule)),
      _Client(std::make_shared<VpnClientMultiChannel>(_Executor, _Callbacks, _ConnectionTracker, *_RoutingMode)),
      _VpnSplitRule(std::move(vpnSplitRule)) {}
#endif

TunnelDataPlane::~TunnelDataPlane() {
  assert(!_Running);
  if (auto splitRule = _VpnSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }
}

#ifndef _WIN32
auto TunnelDataPlane::Start(int tunFd, int /*mtu*/, std::vector<char> encryptionKey)
    -> Omni::Fiber::Coroutine<ErrorCode>
#else
auto TunnelDataPlane::Start(std::span<Interface::IpAddress> addresses, int32_t mtu, std::vector<char> encryptionKey)
    -> Omni::Fiber::Coroutine<ErrorCode>
#endif
{
  if (_Running) {
    co_return ErrorCode{};
  }
  _Running = true;
  _Callbacks.OnVpnStateChanged(TunnelState::Starting, "VPN starting");

#ifdef _WIN32
  _RoutingMode->Configure(addresses, mtu);
  auto tun = _RoutingMode->CreateEndpoint(_Executor);
#else
  auto tun = _RoutingMode->CreateEndpoint(_Executor, tunFd);
#endif

  auto udpDynMux = std::make_shared<UdpDynMux>(_Executor);
  auto filter = std::make_shared<FilterXor>(std::move(encryptionKey));
  auto err = co_await _Client->Start(tun, udpDynMux, std::vector<std::shared_ptr<Filter>>{filter});
  if (err) {
    BOOST_LOG_TRIVIAL(error) << "Failed to start VpnClientMultiChannel: " << err.message();
    _Callbacks.OnVpnStateChanged(TunnelState::Failed, err.message());
    _Running = false;
    co_return err;
  }

  if (auto splitRule = _VpnSplitRule.lock()) {
    splitRule->AddCallback(*this);
  }

  _Callbacks.OnVpnStateChanged(TunnelState::Running, "VPN tunnel established");
  co_return ErrorCode{};
}

#ifndef _WIN32
auto TunnelDataPlane::MigrateTun(int tunFd) -> Omni::Fiber::Coroutine<void> {
  if (_Running) {
    auto newTun = _RoutingMode->CreateEndpoint(_Executor, tunFd);
    auto err = co_await _Client->MigrateTun(newTun);
    if (err) {
      BOOST_LOG_TRIVIAL(error) << "Failed to migrate Tun in VpnClientMultiChannel: " << err.message();
      co_return;
    }
  } else {
    ::close(tunFd);
  }
  co_return;
}
#endif

auto TunnelDataPlane::Stop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!_Running) {
    co_return ErrorCode{};
  }
  _Running = false;
  _Callbacks.OnVpnStateChanged(TunnelState::Stopping, "VPN stopping");

  if (auto splitRule = _VpnSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }

  auto err = co_await _Client->Stop();
  if (err) {
    co_return err;
  }

  _Callbacks.OnVpnStateChanged(TunnelState::Stopped, "VPN tunnel stopped");
  co_return ErrorCode{};
}

auto TunnelDataPlane::AddEndpoint(const UdpDynMux::PskType& psk, const std::string& address)
    -> std::weak_ptr<VpnClientMultiChannelSession> {
  return _Client->RegisterChannel(psk, address);
}

void TunnelDataPlane::RemoveEndpoint(const std::weak_ptr<VpnClientMultiChannelSession>& weak) {
  _Client->UnregisterChannel(weak);
}

auto TunnelDataPlane::StartEndpoint(const std::weak_ptr<VpnClientMultiChannelSession>& weak)
    -> Omni::Fiber::Coroutine<void> {
  co_return co_await _Client->StartChannel(weak);
}

auto TunnelDataPlane::StopEndpoint(const std::weak_ptr<VpnClientMultiChannelSession>& weak)
    -> Omni::Fiber::Coroutine<void> {
  co_return co_await _Client->StopChannel(weak);
}

auto TunnelDataPlane::GetTrafficStats(const std::weak_ptr<VpnClientMultiChannelSession>& weak)
    -> std::optional<Interface::VpnTrafficStats> {
  return VpnClientMultiChannel::GetStats(weak);
}

auto TunnelDataPlane::Resolve(const ConnectionTracker::ConnectionKey& key) const
    -> std::optional<Interface::PolicyRule::RoutingAction> {
  if (!_Client) {
    return std::nullopt;
  }
  auto tunnelPort = _Client->GetLocalPort();
  if (!tunnelPort.has_value()) {
    return std::nullopt;
  }
  return std::visit(
      Overload{
          [&](const ConnectionTracker::Ip4UdpKey& udpKey) -> std::optional<Interface::PolicyRule::RoutingAction> {
            if (udpKey.LocalPort == tunnelPort.value()) {
              return Interface::PolicyRule::ByPassRoute{};
            }
            return std::nullopt;
          },
          [&](const ConnectionTracker::Ip6UdpKey& udpKey) -> std::optional<Interface::PolicyRule::RoutingAction> {
            if (udpKey.LocalPort == tunnelPort.value()) {
              return Interface::PolicyRule::ByPassRoute{};
            }
            return std::nullopt;
          },
          [](const auto&) -> std::optional<Interface::PolicyRule::RoutingAction> { return std::nullopt; },
      },
      key);
}

#ifdef _WIN32
namespace {
auto ToFlowConnection(const ConnectionTracker::ConnectionKey& key) -> Interface::FlowConnection {
  return std::visit(Overload{
                        [](const ConnectionTracker::Ip4TcpKey& key) -> Interface::FlowConnection {
                          return {.Protocol = "TCPv4",
                                  .LocalAddress = key.LocalAddress.to_string(),
                                  .RemoteAddress = key.RemoteAddress.to_string(),
                                  .LocalPort = key.LocalPort,
                                  .RemotePort = key.RemotePort};
                        },
                        [](const ConnectionTracker::Ip6TcpKey& key) -> Interface::FlowConnection {
                          return {.Protocol = "TCPv6",
                                  .LocalAddress = key.LocalAddress.to_string(),
                                  .RemoteAddress = key.RemoteAddress.to_string(),
                                  .LocalPort = key.LocalPort,
                                  .RemotePort = key.RemotePort};
                        },
                        [](const ConnectionTracker::Ip4UdpKey& key) -> Interface::FlowConnection {
                          return {.Protocol = "UDPv4",
                                  .LocalAddress = key.LocalAddress.to_string(),
                                  .RemoteAddress = key.RemoteAddress.to_string(),
                                  .LocalPort = key.LocalPort,
                                  .RemotePort = key.RemotePort};
                        },
                        [](const ConnectionTracker::Ip6UdpKey& key) -> Interface::FlowConnection {
                          return {.Protocol = "UDPv6",
                                  .LocalAddress = key.LocalAddress.to_string(),
                                  .RemoteAddress = key.RemoteAddress.to_string(),
                                  .LocalPort = key.LocalPort,
                                  .RemotePort = key.RemotePort};
                        },
                        [](const ConnectionTracker::IcmpKey& key) -> Interface::FlowConnection {
                          return {.Protocol = "ICMPv4",
                                  .LocalAddress = key.LocalAddress.to_string(),
                                  .RemoteAddress = key.RemoteAddress.to_string(),
                                  .LocalPort = key.Id,
                                  .RemotePort = 0};
                        },
                        [](const ConnectionTracker::Icmp6Key& key) -> Interface::FlowConnection {
                          return {.Protocol = "ICMPv6",
                                  .LocalAddress = key.LocalAddress.to_string(),
                                  .RemoteAddress = key.RemoteAddress.to_string(),
                                  .LocalPort = key.Id,
                                  .RemotePort = 0};
                        },
                    },
                    key);
}
} // namespace

auto TunnelDataPlane::GetConnections() const -> std::vector<Interface::TrackedConnectionInfo> {
  if (!_ConnectionTracker) {
    return {};
  }
  auto entries = _ConnectionTracker->GetConnections();
  std::vector<Interface::TrackedConnectionInfo> result;
  result.reserve(entries.size());
  for (const auto& entry : entries) {
    result.push_back({.Connection = ToFlowConnection(entry.Key), .Mark = entry.Mark});
  }
  return result;
}
#endif

} // namespace gh

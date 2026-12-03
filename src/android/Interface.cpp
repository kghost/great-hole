#include "Interface.hpp"

#include <cassert>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/trivial.hpp>

#include "Asio.hpp"
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "ExternalQueue.hpp"
#include "Logger.hpp"
#include "Manager.hpp"
#include "RoutingModeAndroid.hpp"
#include "Utils/Overload.hpp"
#include "VpnClient.hpp"
#include "VpnSplitRule.hpp"

namespace gh::Interface {

namespace {

auto ToInterfaceAddress(const boost::asio::ip::address& addr) -> IpAddress {
  if (addr.is_v4()) {
    return Ip4Address{.Bytes = addr.to_v4().to_bytes()};
  }
  return Ip6Address{.Bytes = addr.to_v6().to_bytes()};
}

class PolicyResolverAdapter : public VpnPolicyResolverCallback {
public:
  void SetResolver(std::optional<std::reference_wrapper<FlowPolicyResolver>> resolver) { _Resolver = resolver; }

  auto ResolvePolicy(const ConnectionTracker::ConnectionKey& key) -> PolicyRule::RoutingAction override {
    if (!_Resolver.has_value()) {
      return PolicyRule::DiscardRoute{};
    }
    auto& resolver = _Resolver->get();
    return std::visit(Overload{[&resolver](const ConnectionTracker::Ip4TcpKey& k) -> PolicyRule::RoutingAction {
                                 return resolver.ResolveFlow(6, ToInterfaceAddress(k.LocalAddress), k.LocalPort,
                                                             ToInterfaceAddress(k.RemoteAddress), k.RemotePort);
                               },
                               [&resolver](const ConnectionTracker::Ip6TcpKey& k) -> PolicyRule::RoutingAction {
                                 return resolver.ResolveFlow(6, ToInterfaceAddress(k.LocalAddress), k.LocalPort,
                                                             ToInterfaceAddress(k.RemoteAddress), k.RemotePort);
                               },
                               [&resolver](const ConnectionTracker::Ip4UdpKey& k) -> PolicyRule::RoutingAction {
                                 return resolver.ResolveFlow(17, ToInterfaceAddress(k.LocalAddress), k.LocalPort,
                                                             ToInterfaceAddress(k.RemoteAddress), k.RemotePort);
                               },
                               [&resolver](const ConnectionTracker::Ip6UdpKey& k) -> PolicyRule::RoutingAction {
                                 return resolver.ResolveFlow(17, ToInterfaceAddress(k.LocalAddress), k.LocalPort,
                                                             ToInterfaceAddress(k.RemoteAddress), k.RemotePort);
                               },
                               [&resolver](const ConnectionTracker::IcmpKey& k) -> PolicyRule::RoutingAction {
                                 return resolver.ResolveFlow(1, ToInterfaceAddress(k.LocalAddress), k.Id,
                                                             ToInterfaceAddress(k.RemoteAddress), 0);
                               },
                               [&resolver](const ConnectionTracker::Icmp6Key& k) -> PolicyRule::RoutingAction {
                                 return resolver.ResolveFlow(58, ToInterfaceAddress(k.LocalAddress), k.Id,
                                                             ToInterfaceAddress(k.RemoteAddress), 0);
                               }},
                      key);
  }

private:
  std::optional<std::reference_wrapper<FlowPolicyResolver>> _Resolver;
};

} // namespace

class PlatformImpl : public PlatformInterface {
public:
  explicit PlatformImpl(DataPlaneCallbacks& callbacks);
  ~PlatformImpl() override;

  PlatformImpl(const PlatformImpl&) = delete;
  auto operator=(const PlatformImpl&) -> PlatformImpl& = delete;
  PlatformImpl(PlatformImpl&&) = delete;
  auto operator=(PlatformImpl&&) -> PlatformImpl& = delete;

  auto StartEngine() -> std::error_code override;
  auto StopEngine() -> std::error_code override;

  auto StartVpn(std::span<IpAddress> addresses, int32_t mtu, std::span<uint8_t> encryption_key)
      -> std::error_code override;
  auto StopVpn() -> std::error_code override;

  auto AddEndpoint(const PskType& psk, const std::string& address) -> VpnEndpoint override;
  void RemoveEndpoint(VpnEndpoint endpoint) override;

  void StartEndpoint(VpnEndpoint endpoint) override;
  void StopEndpoint(VpnEndpoint endpoint) override;
  auto GetTrafficStats(VpnEndpoint endpoint) -> std::optional<VpnTrafficStats> override;

  auto StartDnsForwarder(const DnsForwarderConfiguration& config, DnsForwarderCallbacks& callbacks)
      -> std::error_code override;
  auto StopDnsForwarder() -> std::error_code override;
  auto GetDnsForwarderConfiguration() -> DnsForwarderConfiguration override;

  void SetLogLevel(LogLevel level) override;

  // PlatformInterfaceAndroid
  void SetFlowPolicyResolver(FlowPolicyResolver& resolver) override;
  auto StartVpnWithFd(int tunFd, int32_t mtu, std::span<uint8_t> encryptionKey) -> std::error_code override;
  auto MigrateTun(int tunFd) -> std::error_code override;

private:
  struct PlatformContext {
    PolicyResolverAdapter PolicyResolver;
    std::optional<std::reference_wrapper<gh::RoutingModeAndroid>> RoutingMode;
    std::unique_ptr<gh::VpnClient> Client;
    gh::base::LogConfiguration LogConfig;
    bool Running = true;
  };

  static auto StopEngineContext(PlatformContext& context) -> Omni::Fiber::Coroutine<void>;

  void StartThread();
  void JoinThread();

  using BridgeTask = std::function<Omni::Fiber::Coroutine<void>(PlatformContext&)>;

  DataPlaneCallbacks& _Callbacks;
  boost::asio::io_context _IoContext;
  std::thread _AsioThread;
  Omni::Fiber::ExternalQueue<BridgeTask> _TaskQueue;
};

PlatformImpl::PlatformImpl(DataPlaneCallbacks& callbacks)
    : _Callbacks(callbacks), _TaskQueue(_IoContext.get_executor()) {
  StartThread();
}

PlatformImpl::~PlatformImpl() { JoinThread(); }

void PlatformImpl::StartThread() {
  if (_AsioThread.joinable()) {
    return;
  }
  _IoContext.restart();

  _AsioThread = std::thread([this]() -> void {
    auto ioExecutor = _IoContext.get_executor();
    Omni::Fiber::AsioExecutor executor(ioExecutor);
    Omni::Fiber::Manager manager(executor);

    manager.SpawnRoot("bridge_task_processor", [this, ioExecutor]() -> Omni::Fiber::Coroutine<void> {
      auto guard = boost::asio::make_work_guard(ioExecutor);
      PlatformContext context;
      while (context.Running) {
        co_await _TaskQueue;
        while (!_TaskQueue.IsEmpty()) {
          auto task = _TaskQueue.PopFront();
          if (task) {
            co_await task(context);
          }
        }
      }
      guard.reset();
      co_return;
    });

    _IoContext.run();
  });
}

auto PlatformImpl::StopEngineContext(PlatformContext& context) -> Omni::Fiber::Coroutine<void> {
  if (context.Client) {
    auto errDp = co_await context.Client->Stop();
    if (errDp) {
      BOOST_LOG_TRIVIAL(error) << "Failed to stop VPN client: " << errDp.message();
    }
    context.RoutingMode.reset();
    context.Client.reset();
  }
  co_return;
}

void PlatformImpl::JoinThread() {
  if (!_AsioThread.joinable()) {
    return;
  }
  _TaskQueue.Push([](auto& context) -> Omni::Fiber::Coroutine<void> {
    co_await StopEngineContext(context);
    context.Running = false;
    co_return;
  });
  _AsioThread.join();
}

auto PlatformImpl::StartEngine() -> std::error_code {
  std::promise<ErrorCode> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([this, &promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    assert(!context.Client);
    auto routingMode =
        std::make_unique<gh::RoutingModeAndroid>(context.PolicyResolver, std::weak_ptr<gh::VpnSplitRule>{});
    context.RoutingMode = *routingMode;
    context.Client = std::make_unique<gh::VpnClient>(_IoContext.get_executor(), _Callbacks, std::move(routingMode),
                                                     std::weak_ptr<gh::VpnSplitRule>{});
    promise.set_value(ErrorCode{});
    co_return;
  });
  return future.get();
}

auto PlatformImpl::StopEngine() -> std::error_code {
  std::promise<ErrorCode> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    co_await StopEngineContext(context);
    promise.set_value(ErrorCode{});
    co_return;
  });
  return future.get();
}

auto PlatformImpl::StartVpn(std::span<IpAddress> /*addresses*/, int32_t /*mtu*/, std::span<uint8_t> /*encryption_key*/)
    -> std::error_code {
  return std::make_error_code(std::errc::not_supported);
}

auto PlatformImpl::StartVpnWithFd(int tunFd, int32_t /*mtu*/, std::span<uint8_t> encryptionKey) -> std::error_code {
  std::promise<ErrorCode> promise;
  auto future = promise.get_future();
  std::vector<char> key(encryptionKey.begin(), encryptionKey.end());
  _TaskQueue.Push([&promise, tunFd, key = std::move(key)](auto& context) mutable -> Omni::Fiber::Coroutine<void> {
    if (!context.Client || !context.RoutingMode.has_value()) {
      ::close(tunFd);
      promise.set_value(std::make_error_code(std::errc::operation_not_permitted));
      co_return;
    }
    context.RoutingMode->get().SetTunFd(tunFd);
    auto err = co_await context.Client->Start(std::move(key));
    if (err) {
      context.RoutingMode->get().DiscardPendingTunFd();
    }
    promise.set_value(err);
    co_return;
  });
  return future.get();
}

auto PlatformImpl::MigrateTun(int tunFd) -> std::error_code {
  std::promise<ErrorCode> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, tunFd](auto& context) -> Omni::Fiber::Coroutine<void> {
    if (!context.Client || !context.RoutingMode.has_value()) {
      ::close(tunFd);
      promise.set_value(std::make_error_code(std::errc::operation_not_permitted));
      co_return;
    }
    context.RoutingMode->get().SetTunFd(tunFd);
    auto err = co_await context.Client->MigrateTun();
    if (err) {
      context.RoutingMode->get().DiscardPendingTunFd();
    }
    promise.set_value(ErrorCode{});
    co_return;
  });
  return future.get();
}

auto PlatformImpl::StopVpn() -> std::error_code {
  std::promise<ErrorCode> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    if (!context.Client) {
      promise.set_value(ErrorCode{});
      co_return;
    }
    auto err = co_await context.Client->Stop();
    promise.set_value(err);
    co_return;
  });
  return future.get();
}

auto PlatformImpl::AddEndpoint(const PskType& psk, const std::string& address) -> VpnEndpoint {
  std::promise<VpnEndpoint> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, psk, address](auto& context) -> Omni::Fiber::Coroutine<void> {
    assert(context.Client);
    promise.set_value(context.Client->AddEndpoint(psk, address));
    co_return;
  });
  return future.get();
}

void PlatformImpl::RemoveEndpoint(VpnEndpoint endpoint) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, endpoint](auto& context) -> Omni::Fiber::Coroutine<void> {
    if (context.Client) {
      context.Client->RemoveEndpoint(endpoint);
    }
    promise.set_value();
    co_return;
  });
  future.get();
}

void PlatformImpl::StartEndpoint(VpnEndpoint endpoint) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, endpoint](auto& context) -> Omni::Fiber::Coroutine<void> {
    if (context.Client) {
      co_await context.Client->StartEndpoint(endpoint);
    }
    promise.set_value();
    co_return;
  });
  future.get();
}

void PlatformImpl::StopEndpoint(VpnEndpoint endpoint) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, endpoint](auto& context) -> Omni::Fiber::Coroutine<void> {
    if (context.Client) {
      co_await context.Client->StopEndpoint(endpoint);
    }
    promise.set_value();
    co_return;
  });
  future.get();
}

auto PlatformImpl::GetTrafficStats(VpnEndpoint endpoint) -> std::optional<VpnTrafficStats> {
  std::promise<std::optional<VpnTrafficStats>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, endpoint](auto& context) -> Omni::Fiber::Coroutine<void> {
    if (!context.Client) {
      promise.set_value(std::nullopt);
      co_return;
    }
    promise.set_value(gh::VpnClient::GetTrafficStats(endpoint));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::StartDnsForwarder(const DnsForwarderConfiguration& /*config*/, DnsForwarderCallbacks& /*callbacks*/)
    -> std::error_code {
  return std::make_error_code(std::errc::not_supported);
}

auto PlatformImpl::StopDnsForwarder() -> std::error_code { return std::make_error_code(std::errc::not_supported); }

auto PlatformImpl::GetDnsForwarderConfiguration() -> DnsForwarderConfiguration { return {}; }

void PlatformImpl::SetLogLevel(LogLevel level) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, level](auto& context) -> Omni::Fiber::Coroutine<void> {
    context.LogConfig.SetLogLevel(level);
    promise.set_value();
    co_return;
  });
  future.get();
}

void PlatformImpl::SetFlowPolicyResolver(FlowPolicyResolver& resolver) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, &resolver](auto& context) -> Omni::Fiber::Coroutine<void> {
    context.PolicyResolver.SetResolver(std::ref(resolver));
    promise.set_value();
    co_return;
  });
  future.get();
}

auto CreatePlatform(DataPlaneCallbacks& callbacks) -> std::shared_ptr<PlatformInterface> {
  return std::make_shared<PlatformImpl>(callbacks);
}

} // namespace gh::Interface

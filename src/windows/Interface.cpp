#include "Interface.hpp"

#include <boost/log/trivial.hpp>
#include <future>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include <boost/asio.hpp>

#include "Asio.hpp"
#include "BlockingCall.hpp"
#include "Coroutine.hpp"
#include "DnsCacheUtils.hpp"
#include "DnsForwarder.hpp"
#include "ErrorCode.hpp"
#include "ExternalQueue.hpp"
#include "Fiber.hpp"
#include "InterfaceMonitor.hpp"
#include "Logger.hpp"
#include "Manager.hpp"
#include "PolicyEngine.hpp"
#include "Process.hpp"
#include "RoutingModeWinDivert.hpp"
#include "Strings.hpp"
#include "VpnClient.hpp"
#include "VpnSplitRule.hpp"
#include "WfpInspector.hpp"
#include "WinDivertDriver.hpp"
#include "WindowsService.hpp"

namespace gh::Interface {

class PlatformImpl : public PlatformInterface {
public:
  explicit PlatformImpl(DataPlaneCallbacks& callbacks);
  ~PlatformImpl() override;

  PlatformImpl(const PlatformImpl&) = delete;
  auto operator=(const PlatformImpl&) -> PlatformImpl& = delete;
  PlatformImpl(PlatformImpl&&) = delete;
  auto operator=(PlatformImpl&&) -> PlatformImpl& = delete;

  auto StartEngine() -> std::error_code override;
  auto StartVpn(std::span<IpAddress> addresses, int32_t mtu, std::span<uint8_t> encryption_key)
      -> std::error_code override;
  auto StopEngine() -> std::error_code override;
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

  // Policy Interface
  void ClearPathRegistry() override;
  void AddPathPolicy(const std::string& path, const PolicyRule& policy) override;
  void RemovePathPolicy(const std::string& path) override;
  auto GetAllPolicies() -> std::unordered_map<std::string, PolicyRule> override;
  auto AddProcessPolicy(ProcessSequence process, const PolicyRule& policy) -> std::expected<void, std::string> override;
  auto LaunchWithPolicy(const std::string& imagePath, const std::optional<std::string>& commandLine,
                        const PolicyRule& policy) -> std::expected<ProcessSequence, std::string> override;
  auto GetFlows() -> std::vector<FlowInfo> override;
  auto GetConnections() -> std::vector<TrackedConnectionInfo> override;
  auto GetProcessTree() -> std::vector<ProcessInfo> override;
  auto GetInterfaces(bool refresh) -> std::vector<InterfaceInfo> override;
  auto OverrideDnsServers(InterfaceLuid interfaceLuid, const std::vector<IpAddress>& dnsServers)
      -> std::expected<void, std::string> override;
  auto RestoreDnsServers(InterfaceLuid interfaceLuid) -> std::expected<void, std::string> override;

  // WFP Diagnostics & Service Control
  auto GetWfpCallouts(bool includeAll) -> std::expected<std::vector<WfpCalloutInfo>, std::string> override;
  auto QueryService(const std::string& serviceName) -> std::expected<WindowsServiceInfo, std::string> override;
  auto StopService(const std::string& serviceName) -> std::expected<void, std::string> override;

  // Logging Interface
  void SetLogLevel(LogLevel level) override;
  void SetProcessTreeTrackerLogLevel(LogLevel level) override;
  void SetFlowTrackerLogLevel(LogLevel level) override;
  void SetPolicySelectorLogLevel(LogLevel level) override;

private:
  struct PlatformContext {
    std::shared_ptr<gh::VpnSplitRule> VpnSplitRule;
    std::shared_ptr<gh::VpnSplitRule> DnsCacheSplitRule;
    std::shared_ptr<gh::policy::PolicyEngine> PolicyEngine;
    std::shared_ptr<gh::windows::network::InterfaceMonitor> InterfaceMonitor;
    std::shared_ptr<gh::dns::DnsForwarder> DnsForwarder;
    std::optional<std::reference_wrapper<gh::RoutingModeWinDivert>> RoutingMode;
    std::unique_ptr<gh::VpnClient> Client;
    gh::base::LogConfiguration LogConfig;
    bool Running = true;
  };

  static auto StopEngineContext(PlatformContext& context) -> Omni::Fiber::Coroutine<void>;
  static void TryUnloadWinDivertDriver();
  static void TryFlushWindowsDnsCache();
  static void TryBindDnsCacheProcessPolicy(PlatformContext& context);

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

void PlatformImpl::TryUnloadWinDivertDriver() {
  auto unloadResult = gh::UnloadWinDivertDriver();
  if (!unloadResult) {
    BOOST_LOG_TRIVIAL(warning) << "Failed to unload WinDivert driver: " << unloadResult.error().message();
    return;
  }
  switch (*unloadResult) {
  case gh::WinDivertUnloadStatus::Unloaded:
    BOOST_LOG_TRIVIAL(info) << "WinDivert driver unloaded";
    break;
  case gh::WinDivertUnloadStatus::SkippedNotOwned:
    BOOST_LOG_TRIVIAL(info) << "Skipped unloading WinDivert driver: service is owned by another binary path";
    break;
  case gh::WinDivertUnloadStatus::SkippedInUse:
    BOOST_LOG_TRIVIAL(info) << "Skipped unloading WinDivert driver: active handles still open";
    break;
  }
}

void PlatformImpl::TryFlushWindowsDnsCache() {
  auto flushResult = gh::FlushWindowsDnsCache();
  if (!flushResult) {
    BOOST_LOG_TRIVIAL(warning) << "Failed to flush Windows DNS cache: " << flushResult.error().message();
  }
}

void PlatformImpl::TryBindDnsCacheProcessPolicy(PlatformContext& context) {
  if (!context.PolicyEngine || !context.DnsCacheSplitRule) {
    return;
  }
  auto svc = gh::QueryWindowsService(L"Dnscache");
  if (!svc || !svc->ProcessId.has_value()) {
    BOOST_LOG_TRIVIAL(warning) << "Dnscache service PID unavailable; skipping DNS hijack policy binding";
    return;
  }
  auto seq = gh::GetProcessSequence(*svc->ProcessId);
  if (!seq.has_value()) {
    BOOST_LOG_TRIVIAL(warning) << "Failed to resolve ProcessSequence for Dnscache PID " << *svc->ProcessId;
    return;
  }
  PolicyRule rule{
      .Action = PolicyRule::VpnSplitRoute{.Rules = context.DnsCacheSplitRule},
      .Scope = PolicyScope::SingleProcess,
  };
  if (auto res = context.PolicyEngine->AddProcessPolicy(*seq, rule); !res) {
    BOOST_LOG_TRIVIAL(warning) << "Failed to bind Dnscache policy for PID " << *svc->ProcessId << ": " << res.error();
  } else {
    BOOST_LOG_TRIVIAL(info) << "Bound Dnscache DNS hijack policy to PID " << *svc->ProcessId << " (seq=" << *seq << ")";
  }
}

auto PlatformImpl::StopEngineContext(PlatformContext& context) -> Omni::Fiber::Coroutine<void> {
  const bool hadWinDivertUsers = context.Client != nullptr || context.PolicyEngine != nullptr;
  if (context.DnsForwarder) {
    auto errDns = co_await context.DnsForwarder->Stop();
    if (errDns) {
      BOOST_LOG_TRIVIAL(error) << "Failed to stop dns forwarder: " << errDns.message();
    }
    context.DnsForwarder.reset();
    TryFlushWindowsDnsCache();
  }
  if (context.Client) {
    auto errDp = co_await context.Client->Stop();
    if (errDp) {
      BOOST_LOG_TRIVIAL(error) << "Failed to stop VPN client: " << errDp.message();
    }
    context.RoutingMode.reset();
    context.Client.reset();
  }
  if (context.InterfaceMonitor) {
    auto err = co_await context.InterfaceMonitor->Stop();
    if (err) {
      BOOST_LOG_TRIVIAL(error) << "Failed to stop interface monitor: " << err.message();
    }
    context.InterfaceMonitor.reset();
  }
  if (context.PolicyEngine) {
    auto err = co_await context.PolicyEngine->Stop();
    if (err) {
      BOOST_LOG_TRIVIAL(error) << "Failed to stop policy engine: " << err.message();
    }
    context.PolicyEngine.reset();
  }
  context.DnsCacheSplitRule.reset();
  context.VpnSplitRule.reset();

  if (hadWinDivertUsers) {
    TryUnloadWinDivertDriver();
  }
  co_return;
}

void PlatformImpl::JoinThread() {
  _TaskQueue.Push([](auto& context) -> Omni::Fiber::Coroutine<void> {
    co_await StopEngineContext(context);
    context.Running = false;
    co_return;
  });
  _AsioThread.join();
}

auto PlatformImpl::StartEngine() -> std::error_code {
  BOOST_LOG_TRIVIAL(info) << "Starting GreatHole engine, version: " << GetVersion();
  std::promise<ErrorCode> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([this, &promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    assert(!context.VpnSplitRule);
    assert(!context.DnsCacheSplitRule);
    assert(!context.PolicyEngine);
    assert(!context.InterfaceMonitor);
    assert(!context.Client);
    context.VpnSplitRule = std::make_shared<gh::VpnSplitRule>();
    context.DnsCacheSplitRule = std::make_shared<gh::VpnSplitRule>();
    context.PolicyEngine = std::make_shared<gh::policy::PolicyEngine>(_IoContext.get_executor(), context.VpnSplitRule);
    context.InterfaceMonitor = std::make_shared<gh::windows::network::InterfaceMonitor>(_IoContext.get_executor());
    auto err = co_await context.PolicyEngine->Start();
    if (err) {
      context.PolicyEngine.reset();
      context.InterfaceMonitor.reset();
      context.DnsCacheSplitRule.reset();
      context.VpnSplitRule.reset();
      promise.set_value(err);
      co_return;
    }
    err = co_await context.InterfaceMonitor->Start();
    if (err) {
      co_await context.PolicyEngine->Stop();
      context.PolicyEngine.reset();
      context.InterfaceMonitor.reset();
      context.DnsCacheSplitRule.reset();
      context.VpnSplitRule.reset();
      TryUnloadWinDivertDriver();
      promise.set_value(err);
      co_return;
    }
    auto routingMode = std::make_unique<gh::RoutingModeWinDivert>(
        context.PolicyEngine->GetPolicySelector(), context.VpnSplitRule, *context.InterfaceMonitor);
    context.RoutingMode = *routingMode;
    context.Client = std::make_unique<gh::VpnClient>(_IoContext.get_executor(), _Callbacks, std::move(routingMode),
                                                     context.VpnSplitRule);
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

auto PlatformImpl::StartVpn(std::span<IpAddress> addresses, int32_t mtu, std::span<uint8_t> encryption_key)
    -> std::error_code {
  std::promise<ErrorCode> promise;
  auto future = promise.get_future();
  std::vector<char> key(encryption_key.begin(), encryption_key.end());
  _TaskQueue.Push(
      [&promise, key = std::move(key), addresses, mtu](auto& context) mutable -> Omni::Fiber::Coroutine<void> {
        context.RoutingMode->get().Configure(addresses, mtu);
        TryBindDnsCacheProcessPolicy(context);
        auto err = co_await context.Client->Start(std::move(key));
        if (err) {
          promise.set_value(err);
          co_return;
        }
        if (context.DnsForwarder) {
          TryFlushWindowsDnsCache();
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
    auto err = co_await context.Client->Stop();
    if (err) {
      promise.set_value(err);
      co_return;
    }
    if (context.DnsForwarder) {
      TryFlushWindowsDnsCache();
    }
    promise.set_value(ErrorCode{});
    co_return;
  });
  return future.get();
}

auto PlatformImpl::AddEndpoint(const PskType& psk, const std::string& address) -> VpnEndpoint {
  std::promise<std::weak_ptr<gh::VpnClientSession>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, psk, address](auto& context) -> Omni::Fiber::Coroutine<void> {
    promise.set_value(context.Client->AddEndpoint(psk, address));
    co_return;
  });
  return VpnEndpoint{future.get()};
}

void PlatformImpl::RemoveEndpoint(VpnEndpoint endpoint) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, endpoint](auto& context) -> Omni::Fiber::Coroutine<void> {
    context.Client->RemoveEndpoint(endpoint);
    promise.set_value();
    co_return;
  });
  future.get();
}

void PlatformImpl::StartEndpoint(VpnEndpoint endpoint) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, endpoint](auto& context) -> Omni::Fiber::Coroutine<void> {
    co_await context.Client->StartEndpoint(endpoint);
    promise.set_value();
    co_return;
  });
  future.get();
}

void PlatformImpl::StopEndpoint(VpnEndpoint endpoint) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, endpoint](auto& context) -> Omni::Fiber::Coroutine<void> {
    co_await context.Client->StopEndpoint(endpoint);
    promise.set_value();
    co_return;
  });
  future.get();
}

auto PlatformImpl::GetTrafficStats(VpnEndpoint endpoint) -> std::optional<VpnTrafficStats> {
  std::promise<std::optional<VpnTrafficStats>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, endpoint](auto& context) -> Omni::Fiber::Coroutine<void> {
    promise.set_value(context.Client->GetTrafficStats(endpoint));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::StartDnsForwarder(const DnsForwarderConfiguration& config, DnsForwarderCallbacks& callbacks)
    -> std::error_code {
  std::promise<ErrorCode> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([this, &promise, config, &callbacks](auto& context) -> Omni::Fiber::Coroutine<void> {
    if (context.DnsForwarder) {
      promise.set_value(std::make_error_code(std::errc::already_connected));
      co_return;
    }
    auto resolvedConfig = config;
    if (resolvedConfig.Listeners.empty()) {
      resolvedConfig.Listeners.emplace_back(DnsEndpointListenerConfiguration{
          .DnsCacheSplitRule = context.DnsCacheSplitRule,
      });
    } else if (resolvedConfig.Listeners.size() == 1 &&
               std::holds_alternative<DnsEndpointListenerConfiguration>(resolvedConfig.Listeners.front())) {
      std::get<DnsEndpointListenerConfiguration>(resolvedConfig.Listeners.front()).DnsCacheSplitRule =
          context.DnsCacheSplitRule;
    } else {
      promise.set_value(std::make_error_code(std::errc::invalid_argument));
      co_return;
    }
    context.DnsForwarder = std::make_shared<gh::dns::DnsForwarder>(_IoContext.get_executor(), std::move(resolvedConfig),
                                                                   callbacks, context.VpnSplitRule);
    auto err = co_await context.DnsForwarder->Start();
    if (err) {
      context.DnsForwarder.reset();
      promise.set_value(err);
      co_return;
    }
    TryFlushWindowsDnsCache();
    promise.set_value(ErrorCode{});
    co_return;
  });
  return future.get();
}

auto PlatformImpl::StopDnsForwarder() -> std::error_code {
  std::promise<ErrorCode> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    if (!context.DnsForwarder) {
      promise.set_value(ErrorCode{});
      co_return;
    }
    auto err = co_await context.DnsForwarder->Stop();
    context.DnsForwarder.reset();
    TryFlushWindowsDnsCache();
    if (err) {
      promise.set_value(err);
      co_return;
    }
    promise.set_value(ErrorCode{});
    co_return;
  });
  return future.get();
}

auto PlatformImpl::GetDnsForwarderConfiguration() -> DnsForwarderConfiguration {
  std::promise<DnsForwarderConfiguration> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    if (!context.DnsForwarder) {
      promise.set_value(DnsForwarderConfiguration{});
      co_return;
    }
    promise.set_value(context.DnsForwarder->GetConfiguration());
    co_return;
  });
  return future.get();
}

void PlatformImpl::ClearPathRegistry() {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    context.PolicyEngine->ClearPathRegistry();
    promise.set_value();
    co_return;
  });
  future.get();
}

void PlatformImpl::AddPathPolicy(const std::string& path, const PolicyRule& policy) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, path, policy](auto& context) -> Omni::Fiber::Coroutine<void> {
    context.PolicyEngine->AddPathPolicy(path, policy);
    promise.set_value();
    co_return;
  });
  future.get();
}

void PlatformImpl::RemovePathPolicy(const std::string& path) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, path](auto& context) -> Omni::Fiber::Coroutine<void> {
    context.PolicyEngine->RemovePathPolicy(path);
    promise.set_value();
    co_return;
  });
  future.get();
}

auto PlatformImpl::GetAllPolicies() -> std::unordered_map<std::string, PolicyRule> {
  std::promise<std::unordered_map<std::string, PolicyRule>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    promise.set_value(context.PolicyEngine->GetAllPolicies());
    co_return;
  });
  return future.get();
}

auto PlatformImpl::AddProcessPolicy(ProcessSequence process, const PolicyRule& policy)
    -> std::expected<void, std::string> {
  std::promise<std::expected<void, std::string>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, process, policy](auto& context) -> Omni::Fiber::Coroutine<void> {
    promise.set_value(context.PolicyEngine->AddProcessPolicy(process, policy));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::LaunchWithPolicy(const std::string& imagePath, const std::optional<std::string>& commandLine,
                                    const PolicyRule& policy) -> std::expected<ProcessSequence, std::string> {
  std::promise<std::expected<ProcessSequence, std::string>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, imagePath, commandLine, policy](auto& context) -> Omni::Fiber::Coroutine<void> {
    promise.set_value(context.PolicyEngine->LaunchWithPolicy(imagePath, commandLine, policy));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::GetFlows() -> std::vector<FlowInfo> {
  std::promise<std::vector<FlowInfo>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    auto trackedFlows = context.PolicyEngine->GetPolicySelector().GetFlowTracker().GetFlows();
    promise.set_value(std::move(trackedFlows));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::GetConnections() -> std::vector<TrackedConnectionInfo> {
  std::promise<std::vector<TrackedConnectionInfo>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    auto connections = context.Client->GetConnections();
    promise.set_value(std::move(connections));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::GetProcessTree() -> std::vector<ProcessInfo> {
  std::promise<std::vector<ProcessInfo>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise](auto& context) -> Omni::Fiber::Coroutine<void> {
    auto processes = context.PolicyEngine->GetPolicySelector().GetProcessTreeTracker().GetProcessTree();
    promise.set_value(std::move(processes));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::GetInterfaces(bool refresh) -> std::vector<InterfaceInfo> {
  std::promise<std::vector<InterfaceInfo>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, refresh](auto& context) -> Omni::Fiber::Coroutine<void> {
    std::vector<InterfaceInfo> result;
    for (const auto& [key, info] : context.InterfaceMonitor->GetInterfaces(refresh)) {
      result.push_back(info);
    }
    promise.set_value(std::move(result));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::OverrideDnsServers(InterfaceLuid interfaceLuid, const std::vector<IpAddress>& dnsServers)
    -> std::expected<void, std::string> {
  std::promise<std::expected<void, std::string>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, interfaceLuid, dnsServers](auto& context) -> Omni::Fiber::Coroutine<void> {
    promise.set_value(context.InterfaceMonitor->OverrideDnsServers(interfaceLuid, dnsServers));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::RestoreDnsServers(InterfaceLuid interfaceLuid) -> std::expected<void, std::string> {
  std::promise<std::expected<void, std::string>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, interfaceLuid](auto& context) -> Omni::Fiber::Coroutine<void> {
    promise.set_value(context.InterfaceMonitor->RestoreDnsServers(interfaceLuid));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::GetWfpCallouts(bool includeAll) -> std::expected<std::vector<WfpCalloutInfo>, std::string> {
  std::promise<std::expected<std::vector<WfpCalloutInfo>, std::string>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([this, &promise, includeAll](auto& /*context*/) -> Omni::Fiber::Coroutine<void> {
    const auto mode = includeAll ? gh::WfpCalloutQueryMode::All : gh::WfpCalloutQueryMode::PotentialConflictsOnly;
    auto result = co_await gh::RunBlocking(
        _IoContext.get_executor(),
        [mode]() -> auto { return gh::EnumerateWfpCallouts(mode); });
    promise.set_value(std::move(result).transform_error([](const std::error_code& err) -> std::string {
      return err.message();
    }));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::QueryService(const std::string& serviceName) -> std::expected<WindowsServiceInfo, std::string> {
  auto wideName = gh::ToWstring(serviceName);
  if (!wideName.has_value() || wideName->empty()) {
    return std::unexpected("Invalid service name");
  }

  std::promise<std::expected<WindowsServiceInfo, std::string>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([this, &promise, wideName = std::move(*wideName)](auto& /*context*/) -> Omni::Fiber::Coroutine<void> {
    auto result = co_await gh::RunBlocking(
        _IoContext.get_executor(),
        [wideName]() -> auto { return gh::QueryWindowsService(wideName); });
    promise.set_value(std::move(result).transform_error([](const std::error_code& err) -> std::string {
      return err.message();
    }));
    co_return;
  });
  return future.get();
}

auto PlatformImpl::StopService(const std::string& serviceName) -> std::expected<void, std::string> {
  auto wideName = gh::ToWstring(serviceName);
  if (!wideName.has_value() || wideName->empty()) {
    return std::unexpected("Invalid service name");
  }

  std::promise<std::expected<void, std::string>> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([this, &promise, wideName = std::move(*wideName)](auto& /*context*/) -> Omni::Fiber::Coroutine<void> {
    auto result = co_await gh::RunBlocking(
        _IoContext.get_executor(),
        [wideName]() -> auto { return gh::StopWindowsService(wideName); });
    if (!result.has_value()) {
      promise.set_value(std::unexpected(result.error().message()));
      co_return;
    }
    promise.set_value({});
    co_return;
  });
  return future.get();
}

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

void PlatformImpl::SetProcessTreeTrackerLogLevel(LogLevel level) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, level](auto& context) -> Omni::Fiber::Coroutine<void> {
    context.LogConfig.SetComponentLogLevel("ProcessTreeTracker", level);
    promise.set_value();
    co_return;
  });
  future.get();
}

void PlatformImpl::SetPolicySelectorLogLevel(LogLevel level) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, level](auto& context) -> Omni::Fiber::Coroutine<void> {
    context.LogConfig.SetComponentLogLevel("PolicySelector", level);
    promise.set_value();
    co_return;
  });
  future.get();
}

void PlatformImpl::SetFlowTrackerLogLevel(LogLevel level) {
  std::promise<void> promise;
  auto future = promise.get_future();
  _TaskQueue.Push([&promise, level](auto& context) -> Omni::Fiber::Coroutine<void> {
    context.LogConfig.SetComponentLogLevel("FlowTracker", level);
    promise.set_value();
    co_return;
  });
  future.get();
}

auto CreatePlatform(DataPlaneCallbacks& callbacks) -> std::shared_ptr<PlatformInterface> {
  return std::make_shared<PlatformImpl>(callbacks);
}

} // namespace gh::Interface

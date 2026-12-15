#include "PolicyEngine.hpp"

#include <utility>

#include <boost/asio.hpp>
#include <boost/log/trivial.hpp>

#include "InterfaceWin32.hpp"
#include "Process.hpp"
#include "WindowsService.hpp"

namespace gh::policy {

PolicyEngine::PolicyEngine(boost::asio::any_io_executor executor, std::weak_ptr<SplitRule> vpnSplitRule,
                           std::weak_ptr<SplitRule> dnsCacheSplitRule)
    : _Executor(std::move(executor)),
      _Selector(_Executor, _Registry, std::move(vpnSplitRule), std::move(dnsCacheSplitRule)),
      _Sniffer(std::make_shared<gh::WinDivertFlowSniffer>(_Executor, _Selector.GetFlowTracker())),
      _DnsCacheMonitor(std::make_shared<gh::windows::network::DnsCacheServiceMonitor>(
          _Executor, [this](std::optional<Interface::ProcessId> pid) -> Omni::Fiber::Coroutine<void> {
            co_await UpdateDnsCachePid(pid);
          })) {}

PolicyEngine::~PolicyEngine() {
  assert(_State != State::kRunning && "PolicyEngine must be stopped before destruction");
}

auto PolicyEngine::UpdateDnsCachePid(std::optional<Interface::ProcessId> pid) -> Omni::Fiber::Coroutine<void> {
  if (!pid.has_value()) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::info) << "Dnscache service stopped; clearing Dnscache process binding";
    _Selector.GetProcessTreeTracker().SetDnsCacheProcess(std::nullopt);
    co_return;
  }

  auto seq = GetProcessSequence(*pid);
  if (!seq.has_value()) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
        << "Failed to resolve ProcessSequence for Dnscache PID " << *pid;
    co_return;
  }

  BOOST_LOG_SEV(_Logger, boost::log::trivial::info)
      << "Binding Dnscache policy to PID " << *pid << " (seq=" << *seq << ")";
  _Selector.GetProcessTreeTracker().SetDnsCacheProcess(seq);
  co_await gh::windows::network::DnsCacheServiceMonitor::TryFlushWindowsDnsCache(_Executor);
}

auto PolicyEngine::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  auto err1 = co_await _Selector.GetProcessTreeTracker().Start();
  if (err1) {
    co_return err1;
  }

  auto err2 = co_await _Sniffer->Start();
  if (err2) {
    co_await _Selector.GetProcessTreeTracker().Stop();
    co_return err2;
  }

  auto err3 = co_await _DnsCacheMonitor->Start();
  if (err3) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
        << "Failed to start Dnscache service monitor: " << err3.message() << "; falling back to one-time PID query";
    auto svc = QueryWindowsService(L"Dnscache");
    co_await UpdateDnsCachePid(svc ? svc->ProcessId : std::nullopt);
  } else {
    co_await UpdateDnsCachePid(_DnsCacheMonitor->GetProcessId());
  }

  co_return ErrorCode{};
}

auto PolicyEngine::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  auto err0 = co_await _DnsCacheMonitor->Stop();
  auto err1 = co_await _Sniffer->Stop();
  auto err2 = co_await _Selector.GetProcessTreeTracker().Stop();

  if (err0) {
    co_return err0;
  }
  if (err1) {
    co_return err1;
  }
  if (err2) {
    co_return err2;
  }

  co_return ErrorCode{};
}

void PolicyEngine::ClearPathRegistry() { _Registry.Clear(); }

void PolicyEngine::AddPathPolicy(const std::string& path, const Interface::ProcessPolicy& policy) {
  _Registry.AddPathRule(path, policy);
  _Selector.GetProcessTreeTracker().ApplyPathRule(path, policy);
}

void PolicyEngine::RemovePathPolicy(const std::string& path) { _Registry.RemovePathRule(path); }

auto PolicyEngine::GetAllPolicies() const -> std::unordered_map<std::string, Interface::ProcessPolicy> {
  return _Registry.GetAllPolicies();
}

auto PolicyEngine::AddProcessPolicy(Interface::ProcessSequence process, const Interface::ProcessPolicy& policy)
    -> std::expected<void, std::string> {
  return _Selector.GetProcessTreeTracker().RegisterProcessPolicy(process, policy);
}

auto PolicyEngine::LaunchWithPolicy(const std::string& imagePath, const std::optional<std::string>& commandLine,
                                    const Interface::ProcessPolicy& policy)
    -> std::expected<Interface::ProcessSequence, std::string> {
  return _Selector.GetProcessTreeTracker().LaunchWithPolicy(imagePath, commandLine, policy);
}

} // namespace gh::policy

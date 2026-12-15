#pragma once

#include <functional>
#include <optional>
#include <string>
#include <thread>

#include <boost/asio/any_io_executor.hpp>

#include <windows.h>

#include "AutoHandle.hpp"
#include "ExternalQueue.hpp"
#include "InterfaceWin32.hpp"
#include "Logger.hpp"
#include "ServiceBase.hpp"

namespace gh::windows::network {

/// \brief Monitors a Windows service (default: `Dnscache`) via SCM notifications and reports PID changes on the
/// Boost.Asio / OmniFiber executor thread.
class DnsCacheServiceMonitor : public ServiceBase {
public:
  using PidChangedCallback = std::function<Omni::Fiber::Coroutine<void>(std::optional<Interface::ProcessId>)>;

  explicit DnsCacheServiceMonitor(boost::asio::any_io_executor executor, PidChangedCallback onPidChanged = {},
                                  std::wstring serviceName = L"Dnscache");
  ~DnsCacheServiceMonitor() override;

  DnsCacheServiceMonitor(const DnsCacheServiceMonitor&) = delete;
  auto operator=(const DnsCacheServiceMonitor&) -> DnsCacheServiceMonitor& = delete;
  DnsCacheServiceMonitor(DnsCacheServiceMonitor&&) = delete;
  auto operator=(DnsCacheServiceMonitor&&) -> DnsCacheServiceMonitor& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return "DnsCacheServiceMonitor"; }

  /// \brief Returns the last observed process ID of the monitored service, if running.
  [[nodiscard]] auto GetProcessId() const -> std::optional<Interface::ProcessId> { return _CurrentPid; }

  /// \brief Returns the last observed SCM state of the monitored service.
  [[nodiscard]] auto GetServiceState() const -> Interface::ServiceState { return _CurrentState; }

  /// \brief Returns the Windows service name being monitored.
  [[nodiscard]] auto GetServiceName() const -> const std::wstring& { return _ServiceName; }

  /// \brief Offloads flushing the Windows DNS Client (`Dnscache`) resolver cache via `gh::RunBlocking`, logging a
  /// warning on failure without blocking the event loop thread.
  static auto TryFlushWindowsDnsCache(boost::asio::any_io_executor executor) -> Omni::Fiber::Coroutine<void>;

protected:
  struct ServiceStatusEvent {
    Interface::ServiceState State = Interface::ServiceState::Unknown;
    std::optional<Interface::ProcessId> ProcessId;
  };

  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

  /// \brief Applies a status update on the fiber thread and invokes `_OnPidChanged` when the PID changes.
  auto HandleStatusEvent(const ServiceStatusEvent& event) -> Omni::Fiber::Coroutine<void>;

private:
  void MonitorThreadProc(SC_HANDLE scmHandle, SC_HANDLE serviceHandle);
  void StopMonitorThread();

  std::wstring _ServiceName;
  PidChangedCallback _OnPidChanged;
  std::optional<Interface::ProcessId> _CurrentPid;
  Interface::ServiceState _CurrentState = Interface::ServiceState::Unknown;
  AutoHandle _StopEvent;
  std::thread _MonitorThread;
  Omni::Fiber::ExternalQueue<ServiceStatusEvent> _TaskQueue;
  mutable base::ComponentLogger _Logger{boost::log::keywords::channel = "DnsCacheServiceMonitor"};
};

} // namespace gh::windows::network

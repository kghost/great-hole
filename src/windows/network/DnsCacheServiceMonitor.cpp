#include "DnsCacheServiceMonitor.hpp"

#include <chrono>
#include <system_error>
#include <utility>

#include <boost/log/trivial.hpp>

#include "BlockingCall.hpp"
#include "DnsCacheUtils.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "Strings.hpp"

namespace gh::windows::network {

namespace {

constexpr DWORD kServiceNotifyMask = SERVICE_NOTIFY_STOPPED | SERVICE_NOTIFY_START_PENDING |
                                     SERVICE_NOTIFY_STOP_PENDING | SERVICE_NOTIFY_RUNNING |
                                     SERVICE_NOTIFY_CONTINUE_PENDING | SERVICE_NOTIFY_PAUSE_PENDING |
                                     SERVICE_NOTIFY_PAUSED;

constexpr DWORD kReopenRetryDelayMs = 1000;

auto MakeWin32Error(DWORD error) -> ErrorCode { return {static_cast<int>(error), std::system_category()}; }

auto MapServiceState(DWORD currentState) noexcept -> Interface::ServiceState {
  switch (currentState) {
  case SERVICE_STOPPED:
    return Interface::ServiceState::Stopped;
  case SERVICE_START_PENDING:
    return Interface::ServiceState::StartPending;
  case SERVICE_STOP_PENDING:
    return Interface::ServiceState::StopPending;
  case SERVICE_RUNNING:
    return Interface::ServiceState::Running;
  case SERVICE_CONTINUE_PENDING:
    return Interface::ServiceState::ContinuePending;
  case SERVICE_PAUSE_PENDING:
    return Interface::ServiceState::PausePending;
  case SERVICE_PAUSED:
    return Interface::ServiceState::Paused;
  default:
    return Interface::ServiceState::Unknown;
  }
}

auto FormatOptionalPid(std::optional<Interface::ProcessId> pid) -> std::string {
  return pid.has_value() ? std::to_string(*pid) : std::string{"none"};
}

class AutoServiceHandle {
public:
  explicit AutoServiceHandle(SC_HANDLE handle = nullptr) noexcept : _Handle(handle) {}
  ~AutoServiceHandle() noexcept { Reset(); }

  AutoServiceHandle(const AutoServiceHandle&) = delete;
  auto operator=(const AutoServiceHandle&) -> AutoServiceHandle& = delete;

  AutoServiceHandle(AutoServiceHandle&& other) noexcept : _Handle(std::exchange(other._Handle, nullptr)) {}
  auto operator=(AutoServiceHandle&& other) noexcept -> AutoServiceHandle& {
    if (this != &other) {
      Reset(std::exchange(other._Handle, nullptr));
    }
    return *this;
  }

  [[nodiscard]] auto Get() const noexcept -> SC_HANDLE { return _Handle; }
  explicit operator bool() const noexcept { return _Handle != nullptr; }

  [[nodiscard]] auto Release() noexcept -> SC_HANDLE { return std::exchange(_Handle, nullptr); }

  void Reset(SC_HANDLE newHandle = nullptr) noexcept {
    if (_Handle != nullptr) {
      CloseServiceHandle(_Handle);
    }
    _Handle = newHandle;
  }

private:
  SC_HANDLE _Handle = nullptr;
};

struct ApcContext {
  bool Fired = false;
  DWORD NotificationStatus = ERROR_SUCCESS;
  SERVICE_STATUS_PROCESS ServiceStatus{};
};

void CALLBACK OnServiceNotifyApc(PVOID parameter) {
  auto* notify = static_cast<PSERVICE_NOTIFYW>(parameter);
  if (notify == nullptr) {
    return;
  }
  if (notify->pszServiceNames != nullptr) {
    LocalFree(notify->pszServiceNames);
    notify->pszServiceNames = nullptr;
  }
  if (notify->pContext == nullptr) {
    return;
  }
  auto* ctx = static_cast<ApcContext*>(notify->pContext);
  ctx->Fired = true;
  ctx->NotificationStatus = notify->dwNotificationStatus;
  ctx->ServiceStatus = notify->ServiceStatus;
}

auto QueryServiceStatusInfo(SC_HANDLE serviceHandle, Interface::ServiceState& outState,
                            std::optional<Interface::ProcessId>& outPid) -> DWORD {
  SERVICE_STATUS_PROCESS status{};
  DWORD bytesNeeded = 0;
  if (QueryServiceStatusEx(serviceHandle, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status),
                           &bytesNeeded) == FALSE) {
    return GetLastError();
  }
  outState = MapServiceState(status.dwCurrentState);
  outPid = status.dwProcessId != 0 ? std::optional<Interface::ProcessId>{status.dwProcessId} : std::nullopt;
  return ERROR_SUCCESS;
}

} // namespace

DnsCacheServiceMonitor::DnsCacheServiceMonitor(boost::asio::any_io_executor executor, PidChangedCallback onPidChanged,
                                               std::wstring serviceName)
    : _ServiceName(std::move(serviceName)), _OnPidChanged(std::move(onPidChanged)), _TaskQueue(std::move(executor)) {}

DnsCacheServiceMonitor::~DnsCacheServiceMonitor() { StopMonitorThread(); }

auto DnsCacheServiceMonitor::TryFlushWindowsDnsCache(boost::asio::any_io_executor executor)
    -> Omni::Fiber::Coroutine<void> {
  auto flushResult = co_await RunBlocking(std::move(executor), &FlushWindowsDnsCache);
  if (!flushResult) {
    BOOST_LOG_TRIVIAL(warning) << "Failed to flush Windows DNS cache: " << flushResult.error().message();
  }
}

auto DnsCacheServiceMonitor::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_ServiceName.empty()) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }

  _CurrentPid.reset();
  _CurrentState = Interface::ServiceState::Unknown;

  _StopEvent.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!_StopEvent) {
    co_return MakeWin32Error(GetLastError());
  }

  AutoServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!scm) {
    const DWORD err = GetLastError();
    _StopEvent.Close();
    co_return MakeWin32Error(err);
  }

  AutoServiceHandle service(OpenServiceW(scm.Get(), _ServiceName.c_str(), SERVICE_QUERY_STATUS));
  if (!service) {
    const DWORD err = GetLastError();
    _StopEvent.Close();
    co_return MakeWin32Error(err);
  }

  const DWORD queryErr = QueryServiceStatusInfo(service.Get(), _CurrentState, _CurrentPid);
  if (queryErr != ERROR_SUCCESS) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
        << "Initial QueryServiceStatusEx failed for " << ToString(_ServiceName).value_or("service")
        << ": error=" << queryErr;
  } else {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::info)
        << "Monitoring Windows service " << ToString(_ServiceName).value_or("service")
        << " (initial PID=" << FormatOptionalPid(_CurrentPid) << ")";
  }

  SC_HANDLE rawScm = scm.Release();
  SC_HANDLE rawService = service.Release();
  _MonitorThread = std::thread(&DnsCacheServiceMonitor::MonitorThreadProc, this, rawScm, rawService);

  co_return ErrorCode{};
}

auto DnsCacheServiceMonitor::DoWork() -> Omni::Fiber::Coroutine<void> {
  while (true) {
    auto [cancel, hasTask] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(_TaskQueue, [] -> void {}));

    if (hasTask) {
      while (!_TaskQueue.IsEmpty()) {
        auto event = _TaskQueue.PopFront();
        co_await HandleStatusEvent(event);
      }
    }

    if (cancel) {
      break;
    }
  }
}

auto DnsCacheServiceMonitor::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  StopMonitorThread();
  while (!_TaskQueue.IsEmpty()) {
    (void)_TaskQueue.PopFront();
  }
  co_return ErrorCode{};
}

auto DnsCacheServiceMonitor::HandleStatusEvent(const ServiceStatusEvent& event) -> Omni::Fiber::Coroutine<void> {
  _CurrentState = event.State;
  if (event.ProcessId == _CurrentPid) {
    co_return;
  }

  BOOST_LOG_SEV(_Logger, boost::log::trivial::info)
      << "Windows service " << ToString(_ServiceName).value_or("service")
      << " PID changed: " << FormatOptionalPid(_CurrentPid) << " -> " << FormatOptionalPid(event.ProcessId);

  _CurrentPid = event.ProcessId;
  if (_OnPidChanged) {
    co_await _OnPidChanged(_CurrentPid);
  }
}

void DnsCacheServiceMonitor::StopMonitorThread() {
  if (_StopEvent) {
    SetEvent(_StopEvent.Get());
  }
  if (_MonitorThread.joinable()) {
    _MonitorThread.join();
  }
  _StopEvent.Close();
}

void DnsCacheServiceMonitor::MonitorThreadProc(SC_HANDLE scmHandle, SC_HANDLE serviceHandle) {
  // Declare APC context and SERVICE_NOTIFYW before handles so handles are closed first on exit,
  // cancelling any pending SCM notification before the notify buffer goes out of scope.
  ApcContext apcContext{};
  SERVICE_NOTIFYW notify{};

  AutoServiceHandle scm(scmHandle);
  AutoServiceHandle service(serviceHandle);

  auto reopenService = [&]() -> bool {
    service.Reset();
    scm.Reset();

    scm.Reset(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) {
      return false;
    }
    service.Reset(OpenServiceW(scm.Get(), _ServiceName.c_str(), SERVICE_QUERY_STATUS));
    if (!service) {
      scm.Reset();
      return false;
    }

    ServiceStatusEvent snapshot{};
    if (QueryServiceStatusInfo(service.Get(), snapshot.State, snapshot.ProcessId) == ERROR_SUCCESS) {
      _TaskQueue.Push(snapshot);
    }
    return true;
  };

  while (true) {
    if (!service) {
      const DWORD waitRes = WaitForSingleObject(_StopEvent.Get(), kReopenRetryDelayMs);
      if (waitRes == WAIT_OBJECT_0 || waitRes == WAIT_FAILED) {
        break;
      }
      (void)reopenService();
      continue;
    }

    apcContext = ApcContext{};
    notify = SERVICE_NOTIFYW{};
    notify.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
    notify.pfnNotifyCallback = &OnServiceNotifyApc;
    notify.pContext = &apcContext;

    const DWORD notifyErr = NotifyServiceStatusChangeW(service.Get(), kServiceNotifyMask, &notify);
    if (notifyErr == ERROR_SUCCESS) {
      const DWORD waitRes = WaitForSingleObjectEx(_StopEvent.Get(), INFINITE, TRUE);
      if (waitRes == WAIT_OBJECT_0) {
        break;
      }
      if (waitRes == WAIT_IO_COMPLETION) {
        if (apcContext.Fired) {
          if (apcContext.NotificationStatus == ERROR_SUCCESS) {
            const auto pid = apcContext.ServiceStatus.dwProcessId != 0
                                 ? std::optional<Interface::ProcessId>{apcContext.ServiceStatus.dwProcessId}
                                 : std::nullopt;
            _TaskQueue.Push(ServiceStatusEvent{
                .State = MapServiceState(apcContext.ServiceStatus.dwCurrentState),
                .ProcessId = pid,
            });
          } else if (apcContext.NotificationStatus == ERROR_SERVICE_MARKED_FOR_DELETE) {
            BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
                << "Monitored service " << ToString(_ServiceName).value_or("service")
                << " marked for delete; stopping monitor loop";
            break;
          } else {
            BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
                << "Service notification callback returned error " << apcContext.NotificationStatus
                << "; reopening SCM handle";
            service.Reset();
          }
        }
        continue;
      }
      BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
          << "WaitForSingleObjectEx failed in DnsCacheServiceMonitor: error=" << GetLastError();
      break;
    }

    if (notifyErr == ERROR_SERVICE_NOTIFY_CLIENT_LAGGING) {
      BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
          << "NotifyServiceStatusChangeW reported ERROR_SERVICE_NOTIFY_CLIENT_LAGGING; reopening SCM handle";
      (void)reopenService();
      continue;
    }

    if (notifyErr == ERROR_SERVICE_MARKED_FOR_DELETE) {
      BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
          << "Monitored service " << ToString(_ServiceName).value_or("service")
          << " marked for delete; stopping monitor loop";
      break;
    }

    BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
        << "NotifyServiceStatusChangeW failed: error=" << notifyErr << "; retrying after backoff";
    service.Reset();
  }

  service.Reset();
  scm.Reset();
}

} // namespace gh::windows::network

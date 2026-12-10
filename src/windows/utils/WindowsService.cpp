#include "WindowsService.hpp"

#include <cstddef>
#include <string>
#include <thread>
#include <vector>

#include <windows.h>

#include "Strings.hpp"

namespace gh {

namespace {

auto MakeWin32Error(DWORD error) -> std::error_code { return {static_cast<int>(error), std::system_category()}; }

auto ToUtf8(std::wstring_view wstr) -> std::string {
  if (wstr.empty()) {
    return {};
  }
  return ToString(wstr).value_or(std::string{});
}

auto SafeUtf8(const wchar_t* str) -> std::string { return str != nullptr ? ToUtf8(str) : std::string{}; }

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

class AutoServiceHandle {
public:
  explicit AutoServiceHandle(SC_HANDLE handle = nullptr) noexcept : _Handle(handle) {}
  ~AutoServiceHandle() noexcept {
    if (_Handle != nullptr) {
      CloseServiceHandle(_Handle);
    }
  }

  AutoServiceHandle(const AutoServiceHandle&) = delete;
  auto operator=(const AutoServiceHandle&) -> AutoServiceHandle& = delete;
  AutoServiceHandle(AutoServiceHandle&&) = delete;
  auto operator=(AutoServiceHandle&&) -> AutoServiceHandle& = delete;

  [[nodiscard]] auto Get() const noexcept -> SC_HANDLE { return _Handle; }
  explicit operator bool() const noexcept { return _Handle != nullptr; }

private:
  SC_HANDLE _Handle = nullptr;
};

} // namespace

auto QueryWindowsService(std::wstring_view serviceName)
    -> std::expected<Interface::WindowsServiceInfo, std::error_code> {
  if (serviceName.empty()) {
    return std::unexpected(std::make_error_code(std::errc::invalid_argument));
  }

  AutoServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!scm) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  const std::wstring serviceNameOwned{serviceName};
  AutoServiceHandle service(
      OpenServiceW(scm.Get(), serviceNameOwned.c_str(), SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS));
  if (!service) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  Interface::WindowsServiceInfo info{};
  info.ServiceName = ToUtf8(serviceName);

  DWORD bytesNeeded = 0;
  if (QueryServiceConfigW(service.Get(), nullptr, 0, &bytesNeeded) == FALSE &&
      GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytesNeeded > 0) {
    std::vector<std::byte> buffer(bytesNeeded);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
    if (QueryServiceConfigW(service.Get(), config, bytesNeeded, &bytesNeeded) != FALSE) {
      info.DisplayName = SafeUtf8(config->lpDisplayName);
      info.BinaryPath = SafeUtf8(config->lpBinaryPathName);
      info.IsKernelDriver = (config->dwServiceType & (SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER)) != 0;
    }
  }

  SERVICE_STATUS_PROCESS status{};
  DWORD statusBytes = 0;
  if (QueryServiceStatusEx(service.Get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status),
                           &statusBytes) != FALSE) {
    info.State = MapServiceState(status.dwCurrentState);
    if (status.dwProcessId != 0) {
      info.ProcessId = status.dwProcessId;
    }
  }

  return info;
}

auto StopWindowsService(std::wstring_view serviceName, std::chrono::milliseconds stopTimeout)
    -> std::expected<void, std::error_code> {
  if (serviceName.empty()) {
    return std::unexpected(std::make_error_code(std::errc::invalid_argument));
  }

  AutoServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!scm) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  const std::wstring serviceNameOwned{serviceName};
  AutoServiceHandle service(OpenServiceW(scm.Get(), serviceNameOwned.c_str(), SERVICE_STOP | SERVICE_QUERY_STATUS));
  if (!service) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  SERVICE_STATUS_PROCESS status{};
  DWORD bytesNeeded = 0;
  if (QueryServiceStatusEx(service.Get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status),
                           &bytesNeeded) == FALSE) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  if (status.dwCurrentState == SERVICE_STOPPED) {
    return {};
  }

  if (status.dwCurrentState != SERVICE_STOP_PENDING) {
    SERVICE_STATUS stopStatus{};
    if (ControlService(service.Get(), SERVICE_CONTROL_STOP, &stopStatus) == FALSE) {
      const DWORD err = GetLastError();
      if (err != ERROR_SERVICE_NOT_ACTIVE) {
        return std::unexpected(MakeWin32Error(err));
      }
      return {};
    }
  }

  const auto deadline = std::chrono::steady_clock::now() + stopTimeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (QueryServiceStatusEx(service.Get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status),
                             &bytesNeeded) == FALSE) {
      return std::unexpected(MakeWin32Error(GetLastError()));
    }
    if (status.dwCurrentState == SERVICE_STOPPED) {
      return {};
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{50});
  }

  return std::unexpected(std::make_error_code(std::errc::timed_out));
}

} // namespace gh

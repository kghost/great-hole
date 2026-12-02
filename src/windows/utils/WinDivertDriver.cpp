#include "WinDivertDriver.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <windows.h>

namespace gh {

namespace {

constexpr std::wstring_view kWinDivertServiceName = L"WinDivert";

// Minimal WinDivert 2.2 reflect-layer constants/types for dynamic GetProcAddress lookup
// against the already-loaded WinDivert.dll (avoids a hard link dependency on WinDivert.lib).
constexpr int kWinDivertLayerReflect = 4;
constexpr std::uint32_t kWinDivertEventReflectOpen = 8;
constexpr std::uint64_t kWinDivertFlagSniff = 0x0001;
constexpr std::uint64_t kWinDivertFlagRecvOnly = 0x0004;
constexpr std::uint64_t kWinDivertFlagNoInstall = 0x0010;
constexpr int kWinDivertShutdownRecv = 0x1;

struct WinDivertDataReflect {
  std::int64_t Timestamp;
  std::uint32_t ProcessId;
  int Layer;
  std::uint64_t Flags;
  std::int16_t Priority;
};

struct WinDivertAddress {
  std::int64_t Timestamp;
  std::uint32_t Layer : 8;
  std::uint32_t Event : 8;
  std::uint32_t FlagsAndReserved : 16;
  std::uint32_t Reserved2;
  union {
    WinDivertDataReflect Reflect;
    std::array<std::uint8_t, 64> Raw;
  };
};

static_assert(sizeof(WinDivertAddress) == 80, "WinDivertAddress layout must match WinDivert 2.2 ABI");

using WinDivertOpenFn = HANDLE (*)(const char*, int, std::int16_t, std::uint64_t);
using WinDivertShutdownFn = BOOL (*)(HANDLE, int);
using WinDivertRecvFn = BOOL (*)(HANDLE, void*, UINT, UINT*, WinDivertAddress*);
using WinDivertCloseFn = BOOL (*)(HANDLE);

auto MakeWin32Error(DWORD error) -> std::error_code {
  return {static_cast<int>(error), std::system_category()};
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

auto Is64BitWindows() -> bool {
#if defined(_WIN64)
  return true;
#else
  BOOL isWow64 = FALSE;
  return IsWow64Process(GetCurrentProcess(), &isWow64) != FALSE && isWow64 != FALSE;
#endif
}

auto GetModuleFilePath(HMODULE module) -> std::optional<std::wstring> {
  std::wstring buffer(MAX_PATH, L'\0');
  while (true) {
    const DWORD length = GetModuleFileNameW(module, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0) {
      return std::nullopt;
    }
    if (length < buffer.size()) {
      buffer.resize(length);
      return buffer;
    }
    if (buffer.size() >= 32768) {
      return std::nullopt;
    }
    buffer.resize(buffer.size() * 2);
  }
}

auto GetExpectedWinDivertSysPath(HMODULE winDivertModule) -> std::optional<std::wstring> {
  auto dllPath = GetModuleFilePath(winDivertModule);
  if (!dllPath.has_value()) {
    return std::nullopt;
  }
  const auto lastSlash = dllPath->find_last_of(L"\\/");
  if (lastSlash == std::wstring::npos) {
    return std::nullopt;
  }
  std::wstring sysPath = dllPath->substr(0, lastSlash + 1);
  sysPath += Is64BitWindows() ? L"WinDivert64.sys" : L"WinDivert32.sys";
  return sysPath;
}

auto QueryServiceBinaryPath(SC_HANDLE service) -> std::expected<std::wstring, std::error_code> {
  DWORD bytesNeeded = 0;
  if (QueryServiceConfigW(service, nullptr, 0, &bytesNeeded) == FALSE) {
    const auto err = GetLastError();
    if (err != ERROR_INSUFFICIENT_BUFFER) {
      return std::unexpected(MakeWin32Error(err));
    }
  }
  if (bytesNeeded == 0) {
    return std::wstring{};
  }

  std::vector<std::byte> buffer(bytesNeeded);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
  if (QueryServiceConfigW(service, config, bytesNeeded, &bytesNeeded) == FALSE) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }
  if (config->lpBinaryPathName == nullptr) {
    return std::wstring{};
  }
  return std::wstring{config->lpBinaryPathName};
}

/// \brief Uses WinDivert's reflect layer (with WINDIVERT_FLAG_NO_INSTALL) to check whether
/// any WinDivert handles other than our temporary reflect handle are currently open on the system.
///
/// Returns std::nullopt if the check could not be performed safely (caller should avoid stopping).
auto HasOtherOpenWinDivertHandles(HMODULE winDivertModule) -> std::optional<bool> {
  // NOLINTBEGIN(cppcoreguidelines-pro-type-reinterpret-cast)
  auto* openFn = reinterpret_cast<WinDivertOpenFn>(GetProcAddress(winDivertModule, "WinDivertOpen"));
  auto* shutdownFn = reinterpret_cast<WinDivertShutdownFn>(GetProcAddress(winDivertModule, "WinDivertShutdown"));
  auto* recvFn = reinterpret_cast<WinDivertRecvFn>(GetProcAddress(winDivertModule, "WinDivertRecv"));
  auto* closeFn = reinterpret_cast<WinDivertCloseFn>(GetProcAddress(winDivertModule, "WinDivertClose"));
  // NOLINTEND(cppcoreguidelines-pro-type-reinterpret-cast)

  if (openFn == nullptr || shutdownFn == nullptr || recvFn == nullptr || closeFn == nullptr) {
    return std::nullopt;
  }

  HANDLE reflect = openFn("true", kWinDivertLayerReflect, 0,
                          kWinDivertFlagSniff | kWinDivertFlagRecvOnly | kWinDivertFlagNoInstall);
  if (reflect == INVALID_HANDLE_VALUE) {
    const auto err = GetLastError();
    if (err == ERROR_SERVICE_DOES_NOT_EXIST || err == ERROR_FILE_NOT_FOUND) {
      // Driver is not currently running, so no handles are open.
      return false;
    }
    return std::nullopt;
  }

  shutdownFn(reflect, kWinDivertShutdownRecv);

  const DWORD currentPid = GetCurrentProcessId();
  bool hasOtherHandles = false;
  WinDivertAddress addr{};
  while (recvFn(reflect, nullptr, 0, nullptr, &addr) != FALSE) {
    if (addr.Event == kWinDivertEventReflectOpen) {
      // Ignore our own temporary reflect handle; any other handle (from another process,
      // or a non-reflect handle still open in our process) means WinDivert is still in use.
      // NOLINTNEXTLINE(cppcoreguidelines-pro-type-union-access)
      const bool isOwnReflect = (addr.Reflect.ProcessId == currentPid && addr.Reflect.Layer == kWinDivertLayerReflect);
      if (!isOwnReflect) {
        hasOtherHandles = true;
      }
    }
  }

  closeFn(reflect);
  return hasOtherHandles;
}

} // namespace

auto NormalizeDriverBinaryPath(std::wstring_view path) -> std::wstring {
  while (!path.empty() && (path.front() == L' ' || path.front() == L'\t')) {
    path.remove_prefix(1);
  }
  while (!path.empty() && (path.back() == L' ' || path.back() == L'\t')) {
    path.remove_suffix(1);
  }
  if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"') {
    path.remove_prefix(1);
    path.remove_suffix(1);
  }

  std::wstring normalized{path};
  std::ranges::replace(normalized, L'/', L'\\');

  if (normalized.starts_with(L"\\??\\") || normalized.starts_with(L"\\\\?\\")) {
    normalized.erase(0, 4);
  }

  return normalized;
}

auto IsSameDriverBinaryPath(std::wstring_view lhs, std::wstring_view rhs) -> bool {
  const auto normLhs = NormalizeDriverBinaryPath(lhs);
  const auto normRhs = NormalizeDriverBinaryPath(rhs);
  if (normLhs.empty() || normRhs.empty()) {
    return false;
  }
  return CompareStringOrdinal(normLhs.c_str(), static_cast<int>(normLhs.size()), normRhs.c_str(),
                              static_cast<int>(normRhs.size()), TRUE) == CSTR_EQUAL;
}

auto StopAndDeleteService(std::wstring_view serviceName, std::wstring_view expectedBinaryPath,
                          std::chrono::milliseconds stopTimeout)
    -> std::expected<WinDivertUnloadStatus, std::error_code> {
  AutoServiceHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
  if (!scm) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  const DWORD desiredAccess =
      SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE | (expectedBinaryPath.empty() ? 0U : SERVICE_QUERY_CONFIG);
  std::wstring name{serviceName};
  AutoServiceHandle service{OpenServiceW(scm.Get(), name.c_str(), desiredAccess)};
  if (!service) {
    const auto err = GetLastError();
    if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
      return WinDivertUnloadStatus::Unloaded;
    }
    return std::unexpected(MakeWin32Error(err));
  }

  if (!expectedBinaryPath.empty()) {
    auto actualPath = QueryServiceBinaryPath(service.Get());
    if (!actualPath) {
      return std::unexpected(actualPath.error());
    }
    if (!IsSameDriverBinaryPath(*actualPath, expectedBinaryPath)) {
      return WinDivertUnloadStatus::SkippedNotOwned;
    }
  }

  SERVICE_STATUS status{};
  if (ControlService(service.Get(), SERVICE_CONTROL_STOP, &status) == FALSE) {
    const auto err = GetLastError();
    if (err == ERROR_SERVICE_NOT_ACTIVE) {
      status.dwCurrentState = SERVICE_STOPPED;
    } else if (err == ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
      if (QueryServiceStatus(service.Get(), &status) == FALSE) {
        return std::unexpected(MakeWin32Error(GetLastError()));
      }
      if (status.dwCurrentState != SERVICE_STOPPED && status.dwCurrentState != SERVICE_STOP_PENDING) {
        return std::unexpected(MakeWin32Error(err));
      }
    } else {
      return std::unexpected(MakeWin32Error(err));
    }
  }

  if (status.dwCurrentState == SERVICE_STOP_PENDING) {
    constexpr auto kPollInterval = std::chrono::milliseconds{50};
    const auto deadline = std::chrono::steady_clock::now() + stopTimeout;
    while (status.dwCurrentState == SERVICE_STOP_PENDING) {
      if (std::chrono::steady_clock::now() >= deadline) {
        return std::unexpected(MakeWin32Error(ERROR_TIMEOUT));
      }
      std::this_thread::sleep_for(kPollInterval);
      if (QueryServiceStatus(service.Get(), &status) == FALSE) {
        const auto queryErr = GetLastError();
        if (queryErr == ERROR_SERVICE_DOES_NOT_EXIST) {
          return WinDivertUnloadStatus::Unloaded;
        }
        return std::unexpected(MakeWin32Error(queryErr));
      }
    }
  }

  if (status.dwCurrentState != SERVICE_STOPPED) {
    return std::unexpected(MakeWin32Error(ERROR_SERVICE_CANNOT_ACCEPT_CTRL));
  }

  if (DeleteService(service.Get()) == FALSE) {
    const auto err = GetLastError();
    if (err != ERROR_SERVICE_MARKED_FOR_DELETE && err != ERROR_SERVICE_DOES_NOT_EXIST) {
      return std::unexpected(MakeWin32Error(err));
    }
  }

  return WinDivertUnloadStatus::Unloaded;
}

auto UnloadWinDivertDriver(std::chrono::milliseconds stopTimeout)
    -> std::expected<WinDivertUnloadStatus, std::error_code> {
  HMODULE winDivertModule = GetModuleHandleW(L"WinDivert.dll");
  if (winDivertModule == nullptr) {
    // WinDivert.dll is not loaded in this process.
    return WinDivertUnloadStatus::Unloaded;
  }

  auto expectedSysPath = GetExpectedWinDivertSysPath(winDivertModule);
  if (!expectedSysPath.has_value()) {
    return WinDivertUnloadStatus::SkippedNotOwned;
  }

  // First check whether any other process (or open handle) is using WinDivert before
  // touching SCM, so we never put the driver into a stuck SERVICE_STOP_PENDING state.
  auto hasOtherHandles = HasOtherOpenWinDivertHandles(winDivertModule);
  if (!hasOtherHandles.has_value() || *hasOtherHandles) {
    return WinDivertUnloadStatus::SkippedInUse;
  }

  return StopAndDeleteService(kWinDivertServiceName, *expectedSysPath, stopTimeout);
}

} // namespace gh

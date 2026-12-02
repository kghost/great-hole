#pragma once

#include <chrono>
#include <expected>
#include <string>
#include <string_view>
#include <system_error>

namespace gh {

enum class WinDivertUnloadStatus {
  /// \brief The WinDivert driver service was stopped and deleted, or was not installed.
  Unloaded,
  /// \brief Skipped because the installed WinDivert service points to a different driver binary
  /// (pre-installed / owned by another application).
  SkippedNotOwned,
  /// \brief Skipped because another process (or handle) still holds an open WinDivert handle.
  SkippedInUse,
};

/// \brief Normalizes a Windows kernel driver path (strips surrounding quotes and `\??\` / `\\?\`
/// prefixes, normalizes slashes) for ownership comparison.
[[nodiscard]] auto NormalizeDriverBinaryPath(std::wstring_view path) -> std::wstring;

/// \brief Case-insensitive ordinal comparison of two normalized Windows driver paths.
[[nodiscard]] auto IsSameDriverBinaryPath(std::wstring_view lhs, std::wstring_view rhs) -> bool;

/// \brief Stops and deletes a Windows service via the Service Control Manager.
///
/// If \p expectedBinaryPath is non-empty, the service's configured binary path is verified first;
/// if it does not match, the service is left untouched and \c WinDivertUnloadStatus::SkippedNotOwned
/// is returned.
///
/// If the service does not exist, returns \c WinDivertUnloadStatus::Unloaded.
[[nodiscard]] auto StopAndDeleteService(std::wstring_view serviceName, std::wstring_view expectedBinaryPath = {},
                                        std::chrono::milliseconds stopTimeout = std::chrono::milliseconds{3000})
    -> std::expected<WinDivertUnloadStatus, std::error_code>;

/// \brief Unloads the WinDivert kernel driver ("WinDivert" service) so WinDivert64.sys /
/// WinDivert32.sys is released from kernel memory and unlocked on disk.
///
/// Safety checks performed before stopping the service:
/// 1. Verifies the installed `WinDivert` service binary path matches this process's `WinDivert*.sys`
///    (next to the loaded `WinDivert.dll`), avoiding interference with a pre-installed service.
/// 2. Queries `WINDIVERT_LAYER_REFLECT` (with `WINDIVERT_FLAG_NO_INSTALL`) to ensure no other
///    process or handle is actively using WinDivert, avoiding a stuck `SERVICE_STOP_PENDING` state.
///
/// Must be called only after all WinDivert handles in the process have been closed via
/// WinDivertClose().
[[nodiscard]] auto UnloadWinDivertDriver(std::chrono::milliseconds stopTimeout = std::chrono::milliseconds{3000})
    -> std::expected<WinDivertUnloadStatus, std::error_code>;

} // namespace gh

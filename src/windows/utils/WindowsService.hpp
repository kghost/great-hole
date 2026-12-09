#pragma once

#include <chrono>
#include <expected>
#include <string_view>
#include <system_error>

#include "InterfaceWin32.hpp"

namespace gh {

/// \brief Queries a Windows service or kernel driver's configuration and current status via SCM.
[[nodiscard]] auto QueryWindowsService(std::wstring_view serviceName)
    -> std::expected<Interface::WindowsServiceInfo, std::error_code>;

/// \brief Stops a Windows service or kernel driver via the Service Control Manager without deleting it.
///
/// Succeeds immediately if the service is already stopped.
[[nodiscard]] auto StopWindowsService(std::wstring_view serviceName,
                                      std::chrono::milliseconds stopTimeout = std::chrono::milliseconds{5000})
    -> std::expected<void, std::error_code>;

} // namespace gh

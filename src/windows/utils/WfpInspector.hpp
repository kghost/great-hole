#pragma once

#include <expected>
#include <string>
#include <system_error>
#include <vector>

#include <windows.h>

#include "InterfaceWin32.hpp"

namespace gh {

/// \brief Controls which WFP callouts are returned by EnumerateWfpCallouts().
enum class WfpCalloutQueryMode {
  /// \brief Active, non-Microsoft, non-WinDivert callouts with terminating/unknown filter actions on
  /// outbound data-plane layers that can conflict with WinDivert packet capture.
  PotentialConflictsOnly,
  /// \brief All registered WFP callouts.
  All,
};

/// \brief Formats a Windows GUID as an uppercase braced string (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`).
[[nodiscard]] auto FormatGuid(const GUID& guid) -> std::string;

/// \brief Returns a human-readable WFP layer constant name for well-known layers, or the formatted GUID otherwise.
[[nodiscard]] auto GetWfpLayerDisplayName(const GUID& layerKey) -> std::string;

/// \brief Enumerates registered WFP callouts, their owning providers, and active filter counts.
///
/// Requires Administrator privileges (BFE read access) on most systems.
[[nodiscard]] auto EnumerateWfpCallouts(WfpCalloutQueryMode mode = WfpCalloutQueryMode::PotentialConflictsOnly)
    -> std::expected<std::vector<Interface::WfpCalloutInfo>, std::error_code>;

} // namespace gh

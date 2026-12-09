#include <algorithm>
#include <iostream>
#include <string_view>
#include <vector>

#include "WfpInspector.hpp"

namespace {

void PrintUsage() {
  std::cout << "Usage: wfp-list [options]\n"
            << "Lists potentially conflicting outbound WFP callouts (default) or all registered WFP callouts.\n\n"
            << "Options:\n"
            << "  --all      List all registered WFP callouts (including Microsoft, WinDivert, and dormant callouts)\n"
            << "  --help     Show this help message\n";
}

} // namespace

auto main(int argc, char* argv[]) -> int {
  auto mode = gh::WfpCalloutQueryMode::PotentialConflictsOnly;

  for (int i = 1; i < argc; ++i) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    const std::string_view arg = argv[i];
    if (arg == "--all") {
      mode = gh::WfpCalloutQueryMode::All;
    } else if (arg == "--help" || arg == "-h") {
      PrintUsage();
      return 0;
    } else {
      std::cerr << "Unknown option: " << arg << "\n";
      PrintUsage();
      return 1;
    }
  }

  auto result = gh::EnumerateWfpCallouts(mode);
  if (!result.has_value()) {
    std::cerr << "Failed to enumerate WFP callouts: " << result.error().message() << " (code "
              << result.error().value() << ")\n";
    if (result.error().value() == ERROR_ACCESS_DENIED) {
      std::cerr << "Hint: Run this tool from an Administrator terminal.\n";
    }
    return 1;
  }

  std::vector<gh::Interface::WfpCalloutInfo> entries = std::move(*result);
  std::ranges::sort(entries, [](const gh::Interface::WfpCalloutInfo& a, const gh::Interface::WfpCalloutInfo& b) -> bool {
    if (a.LayerName != b.LayerName) {
      return a.LayerName < b.LayerName;
    }
    return a.CalloutName < b.CalloutName;
  });

  if (entries.empty()) {
    std::cout << "No matching WFP callouts found.\n";
    return 0;
  }

  std::cout << "Found " << entries.size() << " WFP callout(s):\n\n";
  for (const auto& entry : entries) {
    std::cout << "Layer:          " << entry.LayerName << "\n"
              << "Active Filters: " << entry.ActiveFilterCount << "\n"
              << "Callout:        " << entry.CalloutName << "\n"
              << "Callout UUID:   " << entry.CalloutKey << "\n";
    if (!entry.CalloutDescription.empty()) {
      std::cout << "  Description:  " << entry.CalloutDescription << "\n";
    }
    if (!entry.ProviderName.empty()) {
      std::cout << "Provider:       " << entry.ProviderName << "\n";
    }
    if (!entry.ProviderKey.empty()) {
      std::cout << "Provider UUID:  " << entry.ProviderKey << "\n";
    }
    if (!entry.ProviderServiceName.empty()) {
      std::cout << "Service Name:   " << entry.ProviderServiceName << "\n";
    }
    if (entry.Service.has_value()) {
      std::cout << "  SCM Type:     " << (entry.Service->IsKernelDriver ? "Kernel Driver" : "User-Mode Service")
                << "\n"
                << "  SCM State:    " << entry.Service->State << "\n"
                << "  Binary Path:  " << entry.Service->BinaryPath << "\n";
    }
    std::cout << "------------------------------------------------------------\n";
  }

  return 0;
}

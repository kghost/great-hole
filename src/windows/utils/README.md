# Windows Utilities Module (`gh::utils`)

The Windows Utilities module provides shared helper classes and utility functions used across GreatHole's Windows sub-modules.

## Features

- **`AutoHandle` (`UniqueHandle`)**: RAII wrapper class for Windows `HANDLE` objects (`CloseHandle` cleanup).
- **Process Utilities (`Process.hpp`)**: Safe wrappers for querying process details, sequence numbers, parent process IDs, and process image paths.
- **String Utilities (`Strings.hpp`)**: Conversion utilities between UTF-8 `std::string` and UTF-16 `std::wstring`.
- **WinDivert Driver Utilities (`WinDivertDriver.hpp`)**: Helpers (`StopAndDeleteService`, `UnloadWinDivertDriver`) to stop and delete the `WinDivert` kernel driver service via the Service Control Manager so `WinDivert64.sys` / `WinDivert32.sys` is unloaded on exit.
- **WFP Inspector (`WfpInspector.hpp`, `tools/WfpListTool.cpp`)**: Enumerates registered Windows Filtering Platform (WFP) callouts (`PotentialConflictsOnly` by default or `All`), owning providers, and active filter counts (`EnumerateWfpCallouts`), plus the standalone `wfp-list` CLI tool.
- **Windows Service Control (`WindowsService.hpp`)**: Helpers (`QueryWindowsService`, `StopWindowsService`) to query (including current running `ProcessId` via `SC_STATUS_PROCESS_INFO`) and stop a Windows service or kernel driver via the Service Control Manager without deleting it.
- **DNS Cache Utilities (`DnsCacheUtils.hpp`)**: Helper (`FlushWindowsDnsCache`) to flush the Windows DNS Client (`Dnscache`) resolver cache via `dnsapi.dll!DnsFlushResolverCache`.

## Usage Example

### `AutoHandle`

```cpp
#include "AutoHandle.hpp"

void ProcessEvent() {
  gh::AutoHandle hEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (hEvent) {
    // Use hEvent.Get()
  } // Automatically calls CloseHandle when exiting scope
}
```

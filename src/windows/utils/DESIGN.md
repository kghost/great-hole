# Windows Utilities Module - Internal Design

This document details the internal design and memory management rules for `src/windows/utils`.

## 1. `AutoHandle` Design

`gh::AutoHandle` enforces single-owner RAII semantics for Win32 native kernel handles (`HANDLE`):

- **Single Ownership**: Copy constructor and copy assignment operators are deleted (`= delete`). Move semantics (`std::move`) transfer handle ownership.
- **Validity Check**: Handles are considered valid if `_Handle != nullptr && _Handle != INVALID_HANDLE_VALUE`.
- **Safe Closing**: `Close()` only executes `CloseHandle` when `IsValid()` returns true, avoiding invalid handle exception codes (`0xC0000008`) and preventing double-close errors.
- **Out Parameter Support**: `Put()` resets any existing handle and returns `HANDLE*`, allowing `AutoHandle` to receive output handles directly from Win32 APIs.

## 2. Process & String Helpers

- `WithProcessHandle`: Wraps process handle opening and scoping with `AutoHandle`.
- `GetProcessSequence` / `GetParentProcessId`: Calls `NtQueryInformationProcess` via `ntdll.dll` dynamic symbol loading.
- `ToString` / `ToWString`: Wide char string conversion functions using `MultiByteToWideChar` / `WideCharToMultiByte`.

## 3. WinDivert Driver Unload (`WinDivertDriver`)

WinDivert 2.2 installs and starts a kernel driver service named `WinDivert` on the first `WinDivertOpen()` call, but `WinDivertClose()` only closes the device handle without stopping the service. As a result, `WinDivert64.sys` / `WinDivert32.sys` remains loaded in kernel memory and locked on disk after process exit unless explicitly unloaded.

To avoid interfering with pre-installed WinDivert services or other applications actively using WinDivert (which would put the kernel driver into a stuck `SERVICE_STOP_PENDING` state), `UnloadWinDivertDriver()` performs two safety checks before touching SCM:

1. **Active-Handle Check (`WINDIVERT_LAYER_REFLECT`)**: Dynamically resolves `WinDivertOpen`, `WinDivertShutdown`, `WinDivertRecv`, and `WinDivertClose` from the already-loaded `WinDivert.dll` (via `GetModuleHandleW` + `GetProcAddress`, avoiding a hard link dependency on `WinDivert.lib`). Opens a reflect-layer handle with `WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY | WINDIVERT_FLAG_NO_INSTALL`, immediately calls `WinDivertShutdown(..., WINDIVERT_SHUTDOWN_RECV)`, and drains the initial `WINDIVERT_EVENT_REFLECT_OPEN` snapshot. If any handle other than the temporary reflect handle itself is open (or if the check cannot be completed), returns `WinDivertUnloadStatus::SkippedInUse` without calling `ControlService`.
2. **Binary Path Ownership Check (`QueryServiceConfigW`)**: Computes the expected `WinDivert64.sys` / `WinDivert32.sys` path next to the loaded `WinDivert.dll` and compares it (after stripping quotes and `\??\` / `\\?\` prefixes, case-insensitively) against the `WinDivert` service's `lpBinaryPathName`. If it does not match, returns `WinDivertUnloadStatus::SkippedNotOwned` without stopping or deleting the service.

If both checks pass, `StopAndDeleteService` runs the SCM sequence using an RAII `AutoServiceHandle` (`CloseServiceHandle`):

1. Connects to SCM via `OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)` and opens `L"WinDivert"` with `SERVICE_QUERY_CONFIG | SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE` (treating `ERROR_SERVICE_DOES_NOT_EXIST` as `Unloaded`).
2. Sends `ControlService(SERVICE_CONTROL_STOP)` (treating `ERROR_SERVICE_NOT_ACTIVE` as already stopped). If `SERVICE_STOP_PENDING`, polls `QueryServiceStatus` every 50 ms up to `stopTimeout` (default 3 s) until `SERVICE_STOPPED`.
3. Calls `DeleteService` (ignoring `ERROR_SERVICE_MARKED_FOR_DELETE` and `ERROR_SERVICE_DOES_NOT_EXIST`) so the service entry is removed from SCM once all handles close.

## 4. Windows Service Queries & DNS Cache Flush (`WindowsService`, `DnsCacheUtils`)

- `QueryWindowsService` queries SCM using `QueryServiceConfigW` and `QueryServiceStatusEx(..., SC_STATUS_PROCESS_INFO, ...)`, populating `WindowsServiceInfo::ProcessId` whenever `SERVICE_STATUS_PROCESS::dwProcessId != 0`.
- `FlushWindowsDnsCache` dynamically loads `dnsapi.dll` via `LoadLibraryW` / `GetProcAddress("DnsFlushResolverCache")` and frees the module handle immediately after invoking the API, avoiding a hard link dependency on `dnsapi.lib`.

# DONE: Automatic `dnscache` Service Restart (PID Change) Tracking

## Problem Statement

When GreatHole installs a special DNS forwarding/DoH policy on Windows' `Dnscache` service process (`svchost.exe`), that policy is bound to the service's current `ProcessSequence` (resolved from its PID via SCM).

If the `Dnscache` service crashes or restarts while GreatHole is running:

1. Its old `ProcessSequence` exits and is removed from `ProcessTreeTracker`.
2. Windows spawns a new `svchost.exe` with a new PID and `ProcessSequence` (or starts `Dnscache` in an existing shared `svchost.exe`).
3. Without automatic re-binding, the new `dnscache` process will no longer have the special DNS policy attached, silently bypassing DNS hijacking and DoH rules.

### Key Constraint: Systems Without `dnscache`

A naive fallback that calls `QueryWindowsService(L"Dnscache")` inside `ProcessTreeTracker::GetAction(pid)` whenever `_DnsCacheProcess` is unset will trigger synchronous SCM RPC calls on **every new flow from any `svchost.exe`** on systems where `dnscache` is disabled or stopped, severely stalling the Boost.Asio data-plane thread.

---

## Implemented Solution (`DnsCacheServiceMonitor` + `PolicyEngine` + `ProcessTreeTracker`)

Instead of polling or querying SCM on ETW `AddProcess` / `GetAction`, GreatHole uses Win32 SCM push notifications (`NotifyServiceStatusChangeW`) via `gh::windows::network::DnsCacheServiceMonitor`:

1. **SCM Service Monitor (`src/windows/network/DnsCacheServiceMonitor.hpp/.cpp`)**:
   - Inherits from `gh::ServiceBase` and monitors `L"Dnscache"` using `NotifyServiceStatusChangeW` on a dedicated alertable-wait background thread (`WaitForSingleObjectEx(_StopEvent, INFINITE, TRUE)`).
   - Queries the initial status/PID synchronously in `DoStart()` via `QueryServiceStatusEx(..., SC_STATUS_PROCESS_INFO, ...)`.
   - Marshals SCM APC status notifications onto the Boost.Asio / OmniFiber executor thread through `Omni::Fiber::ExternalQueue`, deduplicates PID updates in `HandleStatusEvent()`, and invokes `PidChangedCallback(std::optional<Interface::ProcessId>)` only when the PID changes.
   - Handles `ERROR_SERVICE_NOTIFY_CLIENT_LAGGING` and transient SCM failures by reopening handles and pushing a fresh snapshot; cleanly cancels pending notifications before teardown.
   - Hosts `DnsCacheServiceMonitor::TryFlushWindowsDnsCache()` to flush the Windows resolver cache on VPN start/stop and `Dnscache` PID rebinds.

2. **Policy Binding in `PolicyEngine` & `ProcessTreeTracker` (`src/windows/policy/`)**:
   - `PlatformImpl` (`src/windows/Interface.cpp`) owns `DnsCacheSplitRule` alongside `VpnSplitRule` for the engine's lifetime and passes both to `PolicyEngine`.
   - `PolicyEngine` owns and starts `DnsCacheServiceMonitor` (falling back to a one-time `QueryWindowsService(L"Dnscache")` query if SCM monitoring cannot start). On startup and on every PID change callback, `PolicyEngine::UpdateDnsCachePid()` resolves `GetProcessSequence(pid)`, updates `ProcessTreeTracker::SetDnsCacheProcess(seq)`, and calls `DnsCacheServiceMonitor::TryFlushWindowsDnsCache()`.
   - `ProcessTreeTracker` tracks `_DnsCacheProcess` and `_DnsCacheSplitRule` mirroring `_CurrentProcess`:
     - Applies `PolicyRule::VpnSplitRoute{.Rules = _DnsCacheSplitRule}` (`PolicyScope::SingleProcess`) immediately if the process is already in `_ProcessMap`, or in `EvaluatePolicyLocked()` if SCM notifies before ETW `AddProcess`.
     - Protects `_DnsCacheProcess` from being overwritten by path rules (`svchost.exe`), descendant propagation, or non-`VpnSplitRoute` `RegisterProcessPolicy()` calls.

### Performance Characteristics & Trade-Offs

- **Normal uptime (`dnscache` running)**: 0 SCM calls on the packet hot path (`GetAction`) and 0 SCM calls on `AddProcess`; 1 idle OS thread blocked in `WaitForSingleObjectEx`.
- **System without `dnscache` (disabled/stopped)**: 0 SCM calls after startup regardless of how many `svchost.exe` processes spawn.
- **Shared `svchost.exe` hosting**: Handled automatically because SCM reports the service PID regardless of whether `Dnscache` runs in a newly spawned or existing `svchost.exe`.
- **First-packet race after restart**: Because SCM notifications are asynchronous (SCM APC → monitor thread → `ExternalQueue` → Asio fiber thread), if a restarted `Dnscache` emits a DNS packet before `DnsCacheServiceMonitor`'s notification is processed, that initial flow falls back to `ByPassRoute{}`. In practice, SCM emits `SERVICE_START_PENDING` with the new PID before `Dnscache` finishes initializing, and `PolicyEngine::UpdateDnsCachePid()` flushes the Windows DNS cache immediately upon binding to evict any stale response from that window.

### Verification

- `DnsCacheServiceMonitorTest.*` (`src/windows/network/tests/TestDnsCacheServiceMonitor.cpp`)
- `TestProcessTreeTrackerDnsCache.BindBeforeAndAfterAddProcessAndProtectPolicy` (`src/windows/policy/tests/TestProcessTreeTracker.cpp`)
- Full `windows-ninja-debug-asan` workflow (240/240 tests passing).

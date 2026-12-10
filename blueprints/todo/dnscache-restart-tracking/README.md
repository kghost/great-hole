# TODO: Automatic `dnscache` Service Restart (PID Change) Tracking

## Problem Statement

When GreatHole installs a special DNS forwarding/DoH policy on Windows' `Dnscache` service process (`svchost.exe`), that policy is bound to the service's current `ProcessSequence` (resolved from its PID via SCM).

If the `Dnscache` service crashes or restarts while GreatHole is running:

1. Its old `ProcessSequence` exits and is removed from `ProcessTreeTracker`.
2. Windows spawns a new `svchost.exe` with a new PID and `ProcessSequence`.
3. Without automatic re-binding, the new `dnscache` process will no longer have the special DNS policy attached, silently bypassing DNS hijacking and DoH rules.

### Key Constraint: Systems Without `dnscache`

A naive fallback that calls `QueryWindowsService(L"Dnscache")` inside `ProcessTreeTracker::GetAction(pid)` whenever `_DnsCacheProcess` is unset will trigger synchronous SCM RPC calls on **every new flow from any `svchost.exe`** on systems where `dnscache` is disabled or stopped, severely stalling the Boost.Asio data-plane thread.

---

## Potential Solution (Zero-Polling, Zero Hot-Path Overhead)

Track `dnscache` in `ProcessTreeTracker` via its 64-bit `ProcessSequence` (`std::optional<Interface::ProcessSequence> _DnsCacheProcess`) plus a single `bool PendingDnsCacheCheck{false}` flag on `ProcessNode`:

1. **Initial Bind (`DoStart`)**:
   - After `BuildInitialSnapshot()`, call `QueryWindowsService(L"Dnscache")` once.
   - If `Running` with a valid PID → resolve `ProcessSequence` via `GetProcessSequence(pid)`, store `_DnsCacheProcess`, and install `PolicyRule::VpnSplitRoute{_DnsCacheSplitRule}` (`PolicyScope::SingleProcess`).
   - If `Stopped` / missing → `_DnsCacheProcess` stays `std::nullopt`, and all existing snapshot `svchost.exe` nodes keep `PendingDnsCacheCheck = false`.

2. **Detect Exit (`RemoveProcess(seq)`)**:
   - When ETW Process Stop (Event ID 2) removes `seq == _DnsCacheProcess`, clear `_DnsCacheProcess.reset()`.
   - Because tracking is keyed by 64-bit `ProcessSequence`, any recycled PID will never inherit the `dnscache` policy.

3. **Re-Bind on Restart (`AddProcess` + One-Shot `GetAction` Fallback)**:
   - **`AddProcess(seq, ..., path)`** (runs asynchronously off the packet hot path):
     - Only when `!_DnsCacheProcess.has_value()` **and** `path` ends with `svchost.exe` (case-insensitive):
       - Query `QueryWindowsService(L"Dnscache")` once.
       - If `info.ProcessId == pid` → bind `_DnsCacheProcess = seq` and install the policy immediately.
       - If `info.State == ServiceState::StartPending` → set `node.PendingDnsCacheCheck = true` (transient state before SCM publishes the PID).
       - If `info.State == ServiceState::Stopped` (or error) → leave `PendingDnsCacheCheck = false`.
   - **`GetAction(pid)`** (packet hot path):
     - Only queries SCM if `!_DnsCacheProcess.has_value() && node.PendingDnsCacheCheck == true`.
     - Immediately clears `node.PendingDnsCacheCheck = false` afterward so each `svchost.exe` is checked at most **once** in its entire lifetime.

### Performance Characteristics

- **Normal uptime (`dnscache` running)**: 0 SCM calls.
- **System without `dnscache` (disabled/stopped)**: 0 SCM calls on the packet hot path (`GetAction`); at most 1 off-path SCM check when a brand-new `svchost.exe` spawns.
- **On `dnscache` crash/restart**: Re-binds immediately (either in `AddProcess` or on the very first packet emitted by the restarted `svchost.exe`).

### Alternative Consideration

- Windows SCM `NotifyServiceStatusChangeW` provides push notifications for service state transitions, but requires an alertable wait (`SleepEx` / `WaitForSingleObjectEx(..., TRUE)`) on the registering thread, which does not integrate directly with Boost.Asio's IOCP loop without a dedicated wait thread.

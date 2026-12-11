# Problem: Windows `Dnscache` Process Binding Race, Policy Clobbering & Shared `svchost.exe` Collateral

- **Severity**: `Medium`
- **Complexity**: `Medium`
- **Impact**: `Bind Race` · `Policy Clobber` · `Shared-svchost Collateral`
- **Area**: `windows` · `policy`
- **Status**: `Open`

## Problem Statement

Four Windows-specific edge cases affect how `Dnscache` (`svchost.exe`) is bound and evaluated in [src/windows/Interface.cpp](../../../src/windows/Interface.cpp) and [src/windows/policy/ProcessTreeTracker.cpp](../../../src/windows/policy/ProcessTreeTracker.cpp) *(in addition to automatic service restart tracking covered in [dnscache-restart-tracking](../../todo/dnscache-restart-tracking/README.md))*:

### 1. ETW Queue Race in `TryBindDnsCacheProcessPolicy()`
- In `PlatformImpl::StartVpn()`, `TryBindDnsCacheProcessPolicy()` queries SCM for `Dnscache`'s PID, resolves its 64-bit `ProcessSequence` directly from the OS kernel (`GetProcessSequence(pid)`), and calls `PolicyEngine->AddProcessPolicy(*seq, rule)` (`ProcessTreeTracker::RegisterProcessPolicy`).
- Unlike `ProcessTreeTracker::GetAction(pid)`, `RegisterProcessPolicy(seq, rule)` has **no on-demand `OpenProcess` insertion fallback**: if `Dnscache` started or restarted after `BuildInitialSnapshot()` and its ETW Process Start event is still queued in `ProcessTreeTracker::_TaskQueue`, `_ProcessMap.find(*seq)` returns `"Process not found"` and DNS hijacking is silently skipped for the entire VPN session.

### 2. Path & Subtree Policies Overwrite `Dnscache` (and Explicit Process Policies)
- In `ProcessTreeTracker::EvaluatePolicyLocked()` and `ApplyPolicyToDescendantsLocked()`, only `node.ProcessSequence == _CurrentProcess` is exempted from policy overwrites.
- If a user registers a path policy matching `C:\Windows\System32\svchost.exe` (via `AddPathPolicy`) or a `ProcessSubtree` policy on an ancestor (`services.exe`), `ApplyPathRule()` overwrites `Dnscache`'s `DnsCacheSplitRule` policy (as well as any explicit per-process policy set via `AddProcessPolicy` or `LaunchWithPolicy`).

### 3. Shared `svchost.exe` (`netsvcs`) Collateral Damage With `DohAction`
- On Windows systems with `< 3.5 GB` RAM (common in VMs, cloud instances, or hosts with customized `SvcHostSplitThresholdInKB`), Windows groups `Dnscache` into a **shared `svchost.exe` process** alongside other Windows services (such as `NlaSvc` NCSI connectivity checks, `WinHttpAutoProxySvc` WPAD fetches, and `CryptSvc` root-cert/CRL/OCSP updates).
- Because `DnsEndpointListener::Resolve()` matches **any** `TCP:443`, `UDP:443`, or `TCP:853` connection originating from the `Dnscache` PID, setting `DohAction` to `DiscardRoute` or `EndpointRoute` blocks or hijacks all HTTPS (`:443`) traffic from every co-hosted Windows service sharing that `svchost.exe` PID.

### 4. Blocking SCM & DLL Load/Unload Calls on the Boost.Asio Data-Plane Thread
- Unlike `PlatformImpl::QueryService()` (which offloads `QueryWindowsService` via `co_await gh::RunBlocking(...)`), `TryBindDnsCacheProcessPolicy()` and `TryFlushWindowsDnsCache()` run synchronous SCM RPCs and repeated `LoadLibraryW(L"dnsapi.dll")` / `FreeLibrary` calls directly on the single Boost.Asio fiber event-loop thread.

---

## Proposed Design Options

### 1. On-Demand Process Insertion on Policy Bind
- Add `EnsureProcessByPid(ProcessId pid)` (reusing the `WithProcessHandle` + parent chain walk from `GetAction`) in `ProcessTreeTracker` so binding a policy by `(pid, seq)` populates `_ProcessMap` / `_ProcessIdMap` immediately if the ETW event has not been drained yet, verifying `node.ProcessSequence == seq`.

### 2. Pinned Process Policy Precedence
- Distinguish explicitly bound process policies (`RegisterProcessPolicy` / `LaunchWithPolicy`, including `_CurrentProcess` and `Dnscache`) from path/inherited policies on `ProcessNode` (e.g., `bool PolicyPinned{false}` or separate `ExplicitPolicy` vs `EvaluatedPolicy` fields) so `ApplyPathRule()` and parent `ProcessSubtree` propagation never clobber explicit per-process policies.

### 3. Mitigating Shared `svchost.exe` Collateral Damage
- **Option A (Recommended — Destination-IP-Scoped `DohAction` Matching)**:
  - Windows `dnscache` only sends DoH/DoT requests to IP addresses configured as DNS servers on the host's network adapters (or configured upstream DNS servers), never to arbitrary web endpoints like `www.msftconnecttest.com:443`.
  - Scoping `DnsEndpointListener::Resolve()`'s `:443` / `:853` match to known/adapter DNS server IPs (or combining with `EnumServicesStatusExW` detection when `Dnscache` shares a PID) prevents collateral breakage of NCSI, WPAD, and CryptSvc even in a shared `svchost.exe`.
- **Option B (Detect Shared PID & Warn / Auto-Downgrade)**:
  - Keep wildcard `:443` / `:853` port matching on the `Dnscache` PID, check via `EnumServicesStatusExW(SC_ENUM_PROCESS_INFO)` whether other running services share `Dnscache`'s PID, and log a warning (or auto-downgrade `DohAction` to `ByPassRoute`) when shared.

### 4. Non-Blocking Execution & Cached `dnsapi.dll` Resolution
- Cache the `DnsFlushResolverCache` function pointer once (keep `dnsapi.dll` loaded or resolve via `GetModuleHandleW` / static module handle) instead of calling `LoadLibraryW` + `FreeLibrary` on every flush, and invoke `QueryWindowsService` / `FlushWindowsDnsCache` inside `co_await gh::RunBlocking(_IoContext.get_executor(), ...)`.

---

## Open Questions

1. Should explicit `AddProcessPolicy` / `LaunchWithPolicy` rules always take precedence over `AddPathPolicy` and parent `ProcessSubtree` rules (pinned precedence), or only internal system policies (`_CurrentProcess` and `Dnscache`)?
2. For `DohAction` on `Dnscache`, do we prefer scoping `:443`/`:853` to adapter/configured DNS server IPs (**Option A**), or wildcard port matching with a shared-`svchost.exe` check (**Option B**)?

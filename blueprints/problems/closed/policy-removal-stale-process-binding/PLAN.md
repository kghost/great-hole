# PLAN: Policy Removal & Re-Evaluation with Shared `ProcessPolicy` and `PolicyOrigin`

Implement Option A from [README.md](README.md): embed a non-optional `ProcessPolicy::PolicyOrigin` variant inside `gh::Interface::ProcessPolicy`, share immutable `std::shared_ptr<const Interface::ProcessPolicy>` instances across `PolicyRegistry` and `ProcessTreeTracker`, unify removal into `RemovePolicy(const ProcessPolicy::PolicyOrigin&)`, and run deterministic top-down re-evaluation whenever policies change.

---

## Architecture & API Summary

```mermaid
flowchart TD
    subgraph PublicInterface ["src/interface/InterfaceWin32.hpp"]
        Origin["ProcessPolicy::PolicyOrigin<br/>variant(SystemOrigin, ExplicitOrigin, LaunchOrigin, PathRuleOrigin)"]
        AddPath["AddPathPolicy(ProcessPolicy) -> expected"]
        AddProc["AddProcessPolicy(ProcessPolicy) -> expected"]
        Launch["LaunchWithPolicy(ProcessPolicy) -> expected"]
        Remove["RemovePolicy(PolicyOrigin) -> expected"]
        Clear["ClearPathRegistry()"]
    end

    subgraph PolicyModule ["src/windows/policy"]
        Registry["PolicyRegistry<br/>map: SourcePath -> shared_ptr to ProcessPolicy"]
        Tracker["ProcessTreeTracker<br/>ProcessNode::Policy = shared_ptr to ProcessPolicy<br/>ReevaluateAllPolicies() / ReevaluateSubtreeLocked()"]
        Selector["PolicySelector<br/>ResolveProcessPolicy(key) -> shared_ptr (nullable)"]
    end

    subgraph DataPlane ["src/windows/RoutingModeWinDivert.cpp"]
        SelectOut["SelectOutput(key)<br/>nullptr -> Mark::Bypass{}"]
    end

    AddPath --> Registry
    Clear --> Registry
    Remove -->|"PathRuleOrigin"| Registry
    Registry -->|"ReevaluateAllPolicies()"| Tracker
    AddProc -->|"ExplicitOrigin"| Tracker
    Launch -->|"LaunchOrigin -> ExplicitOrigin{newSeq}"| Tracker
    Remove -->|"ExplicitOrigin (live + orphans)"| Tracker
    Tracker --> Selector
    Selector --> SelectOut
```

### Key Invariants

1. **Single `Policy` field on `ProcessNode`**: No separate `ExplicitPolicy` or `EffectivePolicy` struct. Because direct explicit policies (`ExplicitOrigin{node.ProcessSequence}`) outrank all derived policies and protected system nodes (`_CurrentProcess`, `_DnsCacheProcess`) reject user explicit overrides, a node's direct explicit policy is never shadowed.
2. **Non-optional `Origin` on `ProcessPolicy`**: Every stored `ProcessPolicy` has a valid `PolicyOrigin`. `LaunchOrigin{ImagePath, CommandLine}` is input-only for `LaunchWithPolicy()` and is replaced with `ExplicitOrigin{newSeq}` once the suspended process is created.
3. **Zero-copy subtree sharing & nullable resolution**: Subtree inheritance copies `std::shared_ptr<const Interface::ProcessPolicy>`. `ProcessTreeTracker::GetPolicy()` and `PolicySelector::ResolveProcessPolicy()` return `nullptr` when unmatched; `RoutingModeWinDivert::SelectOutput()` maps `nullptr` directly to `VpnClient::Mark::Bypass{}`.
4. **PID-reuse safe**: `ExplicitOrigin::SourceProcess` and `SystemOrigin::SourceProcess` store 64-bit monotonic `ProcessSequence` numbers, never recycled 32-bit PIDs.
5. **New flows only**: Existing `ConnectionTracker` entries are not invalidated on policy removal and drain naturally.

---

## Step-by-Step Implementation Plan

Each step is ordered bottom-up by dependency layer so the build stays clean and testable at every stage.

### Step 1: Public Interface Types & Signatures (`src/interface`)

- [x] **`src/interface/InterfaceWin32.hpp`**:
  - Add `<memory>` and `<variant>` includes (if not already present).
  - Inside `struct ProcessPolicy`, nest:
    - `struct SystemOrigin { ProcessSequence SourceProcess{0}; auto operator<=>(const SystemOrigin&) const = default; };`
    - `struct ExplicitOrigin { ProcessSequence SourceProcess{0}; auto operator<=>(const ExplicitOrigin&) const = default; };`
    - `struct LaunchOrigin { std::string ImagePath; std::optional<std::string> CommandLine; auto operator<=>(const LaunchOrigin&) const = default; };`
    - `struct PathRuleOrigin { std::string SourcePath; auto operator<=>(const PathRuleOrigin&) const = default; };`
    - `using PolicyOrigin = std::variant<SystemOrigin, ExplicitOrigin, LaunchOrigin, PathRuleOrigin>;`
    - Non-optional member `PolicyOrigin Origin;`
  - Update `ProcessInfo::Policy` from `std::optional<ProcessPolicy>` to `std::shared_ptr<const ProcessPolicy>`.
  - Update `PlatformInterfaceWin32` policy methods:
    - `virtual auto AddPathPolicy(const ProcessPolicy& policy) -> std::expected<void, std::string> = 0;`
    - `virtual auto RemovePolicy(const ProcessPolicy::PolicyOrigin& origin) -> std::expected<void, std::string> = 0;` *(replaces `RemovePathPolicy`)*
    - Remove `GetAllPolicies()` *(only returned path policies)*
    - `virtual auto AddProcessPolicy(const ProcessPolicy& policy) -> std::expected<void, std::string> = 0;`
    - `virtual auto LaunchWithPolicy(const ProcessPolicy& policy) -> std::expected<ProcessSequence, std::string> = 0;`

---

### Step 2: `PolicyRegistry` Shared Storage (`src/windows/policy`)

- [x] **`src/windows/policy/PolicyRegistry.hpp` / `.cpp`**:
  - Change `_PathRules` to `std::unordered_map<std::string, std::shared_ptr<const Interface::ProcessPolicy>>`.
  - Update `AddPathRule(const Interface::ProcessPolicy& rule) -> std::expected<void, std::string>`:
    - Verify `const auto* origin = std::get_if<Interface::ProcessPolicy::PathRuleOrigin>(&rule.Origin)`; if `nullptr`, return `std::unexpected("Path rule requires PathRuleOrigin")`.
    - Store `std::make_shared<const Interface::ProcessPolicy>(rule)` under `origin->SourcePath`.
  - Keep `RemovePathRule(const std::string& pathPattern)` and `Clear()`.
  - Update `GetRuleForPath(const std::string& path) const -> std::shared_ptr<const Interface::ProcessPolicy>` (`nullptr` if not found).
  - Remove `GetAllPolicies()`.
  - Update `PolicyRuleToString()` (and add `PolicyOriginToString()`) to include origin info in logs for easier diagnostics.
- [x] **Verify**: Update [src/windows/policy/tests/TestPolicyRegistry.cpp](../../../src/windows/policy/tests/TestPolicyRegistry.cpp) to construct policies with `PathRuleOrigin`, test non-`PathRuleOrigin` rejection, and verify shared pointer retrieval/removal.

---

### Step 3: `ProcessTreeTracker` Provenance & Top-Down Re-Evaluation (`src/windows/policy`)

- [x] **`src/windows/policy/ProcessTreeTracker.hpp` / `.cpp`**:
  - Change `ProcessNode::Policy` to `std::shared_ptr<const Interface::ProcessPolicy>`.
  - Add cached system policy helpers (e.g., `MakeVpnSystemPolicy()` with `SystemOrigin{_CurrentProcess}`, `MakeDnsCacheSystemPolicy()` with `SystemOrigin{*_DnsCacheProcess}`) and helper `IsDirectExplicit(const ProcessNode&)`.
  - Implement top-down evaluation primitives:
    - `ReevaluateNodeLocked(ProcessNode& node)`:
      1. Direct system policy (`_CurrentProcess` / `_DnsCacheProcess`).
      2. Direct explicit policy (`ExplicitOrigin{node.ProcessSequence}` → keep unchanged).
      3. Inherited `ProcessSubtree`:
         - **Live parent** in `_ProcessMap` with `P.Policy && P.Policy->Scope == ProcessSubtree` → `node.Policy = P.Policy`.
         - **Orphaned** (no live parent in `_ProcessMap`) with existing `node.Policy`:
           - `SystemOrigin` / `ExplicitOrigin` → keep `node.Policy`.
           - `PathRuleOrigin{sourcePath}` → look up `_Registry.GetRuleForPath(sourcePath)`; if present with `Scope == ProcessSubtree`, refresh `node.Policy` to the new shared pointer and return; otherwise fall through.
      4. Own path rule: `_Registry.GetRuleForPath(*node.ExecutablePath)` → assign if non-null.
      5. Fallback: `node.Policy.reset()`.
    - `ReevaluateSubtreeLocked(ProcessNode& node)`: calls `ReevaluateNodeLocked(node)` then recursively visits `node.Children`.
    - `ReevaluateAllPolicies()`: iterates all root nodes in `_ProcessMap` (nodes with `!ParentProcessSequence` or parent not in `_ProcessMap`) and calls `ReevaluateSubtreeLocked(root)`.
  - Remove `ApplyPathRule()` and `ApplyPolicyToDescendantsLocked()` / `EvaluatePolicyLocked()` (replaced by `ReevaluateAllPolicies()` and `ReevaluateSubtreeLocked()`).
  - Update `RegisterProcessPolicy(const Interface::ProcessPolicy& rule) -> std::expected<void, std::string>`:
    - Validate `Origin` is `ExplicitOrigin` (or internal `SystemOrigin` during `DoStart()`).
    - Reject `_CurrentProcess` and `_DnsCacheProcess` for user `ExplicitOrigin`.
    - Find node in `_ProcessMap`, assign `node.Policy = std::make_shared<const Interface::ProcessPolicy>(rule)`, and call `ReevaluateSubtreeLocked(node)`.
  - Add `RemoveProcessPolicy(Interface::ProcessSequence process) -> std::expected<void, std::string>`:
    - Reject `_CurrentProcess` and `_DnsCacheProcess`.
    - Track `bool removed = false`.
    - If `process` is in `_ProcessMap`: if `IsDirectExplicit(node)`, reset `node.Policy` and call `ReevaluateSubtreeLocked(node)`; set `removed = true`.
    - Scan all root/orphaned nodes in `_ProcessMap` (no live parent): if `node.Policy` has `ExplicitOrigin{process}`, reset `node.Policy`, call `ReevaluateSubtreeLocked(node)`, and set `removed = true`.
    - Return `{}` if `removed`, else `std::unexpected("Process not found")`.
  - Update `SetDnsCacheProcess(std::optional<Interface::ProcessSequence> process)`:
    - Reset old `_DnsCacheProcess` node's `Policy` (if live) and call `ReevaluateSubtreeLocked(prevNode)`.
    - Bind new `_DnsCacheProcess` node (if live) via `ReevaluateSubtreeLocked(newNode)`.
  - Update `LaunchWithPolicy(const Interface::ProcessPolicy& policy) -> std::expected<Interface::ProcessSequence, std::string>`:
    - Validate `const auto* launchOrigin = std::get_if<Interface::ProcessPolicy::LaunchOrigin>(&policy.Origin)`; if `nullptr`, return error.
    - Spawn suspended using `launchOrigin->ImagePath` and `launchOrigin->CommandLine`.
    - Add process node, create bound copy of `policy` with `Origin = Interface::ProcessPolicy::ExplicitOrigin{node.ProcessSequence}`, register via `RegisterProcessPolicy`, and resume thread.
  - Update `AddProcess()` to call `ReevaluateNodeLocked(node)` (and `ReevaluateSubtreeLocked` if any children already exist).
  - Update `GetPolicy(Interface::ProcessId)` to return `std::shared_ptr<const Interface::ProcessPolicy>` (`nullptr` when unmatched), and `GetAction(Interface::ProcessId)` to return `std::optional<Interface::RoutingAction>`.
  - Update `GetProcessTree()` to populate `ProcessInfo::Policy = node.Policy`.

---

### Step 4: `PolicyEngine`, `PolicySelector`, `RoutingModeWinDivert`, & `PlatformImpl` (`src/windows`)

- [x] **`src/windows/policy/PolicyEngine.hpp` / `.cpp`**:
  - `ClearPathRegistry()`: call `_Registry.Clear()` then `_Selector.GetProcessTreeTracker().ReevaluateAllPolicies()`.
  - `AddPathPolicy(const Interface::ProcessPolicy& policy) -> std::expected<void, std::string>`: call `_Registry.AddPathRule(policy)`, and on success call `_Selector.GetProcessTreeTracker().ReevaluateAllPolicies()`.
  - `RemovePolicy(const Interface::ProcessPolicy::PolicyOrigin& origin) -> std::expected<void, std::string>` *(replaces `RemovePathPolicy`)*:
    - `PathRuleOrigin{sourcePath}` → `_Registry.RemovePathRule(sourcePath)` + `_Selector.GetProcessTreeTracker().ReevaluateAllPolicies()` → `{}`.
    - `ExplicitOrigin{process}` → `_Selector.GetProcessTreeTracker().RemoveProcessPolicy(process)`.
    - `SystemOrigin` → `std::unexpected("Cannot remove system policy")`.
    - `LaunchOrigin` → `std::unexpected("Cannot remove policy by LaunchOrigin; use ExplicitOrigin")`.
  - Remove `GetAllPolicies()`.
  - `AddProcessPolicy(const Interface::ProcessPolicy& policy) -> std::expected<void, std::string>` → forwards to `RegisterProcessPolicy(policy)`.
  - `LaunchWithPolicy(const Interface::ProcessPolicy& policy) -> std::expected<Interface::ProcessSequence, std::string>` → forwards to `ProcessTreeTracker::LaunchWithPolicy(policy)`.
- [x] **`src/windows/policy/PolicySelector.hpp` / `.cpp`**:
  - Change `WindowsPolicyResolverCallback::ResolveProcessPolicy(key)` return type to `std::shared_ptr<const Interface::ProcessPolicy>`.
  - In `PolicySelector::ResolveProcessPolicy(key)`: look up PID via `_FlowTracker`, return `_TreeTracker->GetPolicy(*process)` directly (`nullptr` when no process or policy matches; no synthetic `ByPassRoute{}` and no duplicate `SplitRoute` resolution since `RoutingModeWinDivert::SelectOutput` already resolves `SplitRoute`).
- [x] **`src/windows/RoutingModeWinDivert.cpp`**:
  - In `SelectOutput(key)`: if `!policy`, return `Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Bypass{}))`; otherwise read `policy->DnsPolicy` and `policy->Action`.
- [x] **`src/windows/Interface.cpp`**:
  - Update `PlatformImpl` declarations and definitions for `AddPathPolicy`, `RemovePolicy` (replacing `RemovePathPolicy`), `AddProcessPolicy`, and `LaunchWithPolicy`, and remove `GetAllPolicies`.

---

### Step 5: Unit Tests (`src/windows/policy/tests`, `src/windows/tests`)

- [x] **`src/windows/policy/tests/TestProcessTreeTracker.cpp`**:
  - Update existing tests for `PolicyOrigin` and `shared_ptr<const ProcessPolicy>`.
  - Add targeted tests for:
    1. `RemovePolicy(PathRuleOrigin)` unbinds running `SingleProcess` node and `ProcessSubtree` descendants.
    2. `ClearPathRegistry()` unbinds all path-derived policies while preserving `_CurrentProcess`, `_DnsCacheProcess`, and explicit `RegisterProcessPolicy` bindings.
    3. Updating a path rule from `ProcessSubtree` → `SingleProcess` unbinds descendants.
    4. Updating a path rule's `Action` (`ProcessSubtree`) refreshes both live descendants and orphaned descendants of an exited parent.
    5. Orphaned descendant of an exited `ProcessSubtree` path-policy parent loses its policy on `RemovePolicy(PathRuleOrigin)` and `ClearPathRegistry()`.
    6. Orphaned descendant of an exited `ExplicitOrigin` (`ProcessSubtree`) parent retains its policy across `ClearPathRegistry()`, and loses it on `RemovePolicy(ExplicitOrigin{exitedParentSeq})`.
    7. Explicit per-process policy on a child overrides an ancestor's `ProcessSubtree` policy (including `_CurrentProcess`'s subtree), and `RemovePolicy(ExplicitOrigin{childSeq})` restores inheritance from the ancestor.
    8. Removing a child's path policy restores an ancestor's live `ProcessSubtree` policy if present.
    9. `RemovePolicy` rejects `_CurrentProcess`, `_DnsCacheProcess`, `SystemOrigin`, and `LaunchOrigin`, and returns `"Process not found"` for unknown `ExplicitOrigin`.
- [x] **`src/windows/policy/tests/TestPolicySelector.cpp`**:
  - Update for `std::shared_ptr<const Interface::ProcessPolicy>` return type (`nullptr` on unmatched flow/process) and `PolicyOrigin`.
- [x] **`src/windows/tests/TestRoutingModeWinDivert.cpp`**:
  - Update mock `WindowsPolicyResolverCallback::ResolveProcessPolicy()` to return `std::shared_ptr<const Interface::ProcessPolicy>` (including `nullptr` → `Bypass` test case).
- [x] **Build & run tests** (via CMake preset / `ctest`):
  - Build and run `TestPolicyRegistry`, `TestProcessTreeTracker`, `TestPolicySelector`, `TestRoutingModeWinDivert`, and `TestWinDivertDnsBridge` to confirm all pass with zero warnings.

---

### Step 6: Documentation Updates & Blueprint Closure

- [x] **`src/interface/README.md` / `src/interface/DESIGN.md`**: Document `ProcessPolicy::PolicyOrigin`, nullable `ProcessInfo::Policy`, and updated `PlatformInterfaceWin32` policy method signatures (`AddPathPolicy`, `AddProcessPolicy`, `LaunchWithPolicy`, `RemovePolicy`).
- [x] **`src/windows/policy/README.md`**: Update §5 Integration API (`AddPathPolicy`, `AddProcessPolicy`, `LaunchWithPolicy`, `RemovePolicy(PolicyOrigin)`) and §6 Policy Non-Collision Constraint (explicit per-process policy precedence over derived policies).
- [x] **`src/windows/policy/DESIGN.md`**: Replace the "Policy Mutation Behavior (Current Limitation)" note with the shared `ProcessPolicy` + `PolicyOrigin` provenance model and top-down `ReevaluateAllPolicies()` / `ReevaluateSubtreeLocked()` design.
- [x] **Close blueprint**: Move `blueprints/problems/policy-removal-stale-process-binding/` to `blueprints/problems/closed/` (or mark status `Done` upon completion).

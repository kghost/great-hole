# Problem: Removed or Cleared Policies Remain Effective on Already-Bound Processes

- **Severity**: `High`
- **Complexity**: `Medium`
- **Impact**: `Stale Routing Policy` · `Policy Leak After Removal` · `Orphaned Subtree Retention`
- **Area**: `windows` · `policy`
- **Status**: `Closed`

## Problem Statement

In [src/windows/policy/PolicyEngine.cpp](../../../src/windows/policy/PolicyEngine.cpp) and [src/windows/policy/ProcessTreeTracker.cpp](../../../src/windows/policy/ProcessTreeTracker.cpp), policies are eagerly stamped onto `ProcessNode::Policy` when processes start or when rules are added, **but removing or clearing rules never unbinds or re-evaluates already-running processes**:

### 1. `RemovePathPolicy()` and `ClearPathRegistry()` Never Update `ProcessTreeTracker`
- `PolicyEngine::AddPathPolicy(path, policy)` updates `_Registry` and calls `_Selector.GetProcessTreeTracker().ApplyPathRule(path, policy)`.
- In contrast, `PolicyEngine::RemovePathPolicy(path)` only calls `_Registry.RemovePathRule(path)`, and `PolicyEngine::ClearPathRegistry()` only calls `_Registry.Clear()`.
- Any already-running `ProcessNode` whose `Policy` was bound by that path rule — as well as every descendant that inherited it via `PolicyScope::ProcessSubtree` — keeps the removed policy until the process exits.

### 2. Updating a Path Rule from `ProcessSubtree` to `SingleProcess` Leaves Stale Descendants
- `ProcessTreeTracker::ApplyPathRule(imagePath, rule)` calls `EvaluatePolicyLocked(node)` for matching nodes.
- When a rule's `Scope` is downgraded from `ProcessSubtree` to `SingleProcess`, `node.Policy` is updated to `SingleProcess`, but `node.Children` and their descendants are never cleared or re-evaluated, so descendants continue routing under the old `ProcessSubtree` rule.

### 3. `ProcessNode` Does Not Track Policy Provenance
- `ProcessNode` ([src/windows/policy/ProcessTreeTracker.hpp](../../../src/windows/policy/ProcessTreeTracker.hpp)) stores only a single flat field:
  ```cpp
  std::optional<Interface::ProcessPolicy> Policy;
  ```
- Because provenance is lost once stamped onto a node, `ProcessTreeTracker` cannot distinguish whether `node.Policy` came from:
  1. An **internal system binding** (`_CurrentProcess` VPN `SplitRoute` or `_DnsCacheProcess` `SplitRoute`),
  2. An **explicit per-process policy** (`AddProcessPolicy` / `RegisterProcessPolicy` or `LaunchWithPolicy`),
  3. A **path rule** from `PolicyRegistry`, or
  4. **Subtree inheritance** from an ancestor (which itself may be system, explicit, or path-based — and whose parent process may have already exited).
- Naively resetting `node.Policy` on removal would either clobber explicit per-process policies (related to issue #2 in [dnscache-process-binding-and-shared-svchost](../dnscache-process-binding-and-shared-svchost/README.md)) or fail to restore an applicable ancestor `ProcessSubtree` policy or another surviving rule.

### 4. Orphaned Descendants of Exited `ProcessSubtree` Parents
- When a parent process exits, `ProcessTreeTracker::RemoveProcess()` sets `child.ParentProcessSequence = std::nullopt` while preserving `child.Policy`.
- If that exited parent held a **path-based** `ProcessSubtree` policy and the user later calls `RemovePathPolicy()` or `ClearPathRegistry()`, walking down from currently alive processes matching `path` will miss the orphaned descendants.
- Conversely, if the exited parent was started via `LaunchWithPolicy()` (an **explicit** `ProcessSubtree` stub launcher that exited), `ClearPathRegistry()` must **preserve** the orphaned descendants' explicit policy.

### 5. No Way to Remove an Explicit Per-Process Policy
- `PlatformInterfaceWin32` ([src/interface/InterfaceWin32.hpp](../../../src/interface/InterfaceWin32.hpp)), `PolicyEngine`, and `ProcessTreeTracker` provide `AddProcessPolicy(...)` and `LaunchWithPolicy(...)`, but removal is limited to `RemovePathPolicy(path)` with no way to revoke an explicit per-process binding on a running process and its subtree.

---

## Proposed Design Options

### Option A (Recommended): Shared `ProcessPolicy` with Non-Optional `PolicyOrigin` + Top-Down Re-Evaluation

Instead of duplicating `ProcessPolicy` across every node in a subtree or maintaining separate `ExplicitPolicy` / `EffectivePolicy` fields, store `std::shared_ptr<const Interface::ProcessPolicy>` on `PolicyRegistry` and `ProcessNode`, and embed a non-optional `PolicyOrigin Origin` directly inside `Interface::ProcessPolicy`.

Because **direct explicit policies always outrank derived policies** (and system policies reject user explicit overrides), a node can never have an explicit policy hidden beneath a higher-priority effective policy. As a result, `ProcessNode` only needs a single `std::shared_ptr<const Interface::ProcessPolicy> Policy` field — provenance and direct-vs-inherited status are both derivable directly from `Policy->Origin`:
- **Direct system**: `ProcessPolicy::SystemOrigin{node.ProcessSequence}`
- **Direct explicit**: `ProcessPolicy::ExplicitOrigin{node.ProcessSequence}`
- **Inherited system/explicit**: `ProcessPolicy::SystemOrigin` or `ProcessPolicy::ExplicitOrigin` with `SourceProcess != node.ProcessSequence`
- **Path rule (direct or inherited)**: `ProcessPolicy::PathRuleOrigin{SourcePath}` naming the registry key
- **Launch input**: `ProcessPolicy::LaunchOrigin{}` (input-only marker for `LaunchWithPolicy`, replaced with `ProcessPolicy::ExplicitOrigin{newSeq}` once the suspended process is created)

#### 1. Data Model (`src/interface/InterfaceWin32.hpp` & `src/windows/policy/ProcessTreeTracker.hpp`)

```cpp
// In src/interface/InterfaceWin32.hpp
struct ProcessPolicy {
  enum class PolicyScope : std::uint8_t { SingleProcess, ProcessSubtree };

  struct Dns {
    std::vector<Ip4Address> Ip4DnsServers;
    std::vector<Ip6Address> Ip6DnsServers;
    VpnEndpoint Endpoint;
  };

  struct SystemOrigin {
    ProcessSequence SourceProcess{0}; // _CurrentProcess or _DnsCacheProcess
    auto operator<=>(const SystemOrigin&) const = default;
  };

  struct ExplicitOrigin {
    ProcessSequence SourceProcess{0}; // RegisterProcessPolicy / LaunchWithPolicy target
    auto operator<=>(const ExplicitOrigin&) const = default;
  };

  struct LaunchOrigin {
    std::string ImagePath;
    std::optional<std::string> CommandLine;
    auto operator<=>(const LaunchOrigin&) const = default; // Input-only for LaunchWithPolicy
  };

  struct PathRuleOrigin {
    std::string SourcePath; // Registry key matched in PolicyRegistry
    auto operator<=>(const PathRuleOrigin&) const = default;
  };

  using PolicyOrigin = std::variant<SystemOrigin, ExplicitOrigin, LaunchOrigin, PathRuleOrigin>;

  RoutingAction Action;
  PolicyScope Scope = PolicyScope::SingleProcess;
  std::optional<Dns> DnsPolicy;
  PolicyOrigin Origin;
};

// In src/windows/policy/ProcessTreeTracker.hpp
struct ProcessNode {
  Interface::ProcessSequence ProcessSequence{0};
  std::optional<Interface::ProcessSequence> ParentProcessSequence{0};
  Interface::ProcessId ProcessId{0};
  std::optional<std::string> ExecutablePath;
  std::shared_ptr<const Interface::ProcessPolicy> Policy;
  std::set<Interface::ProcessSequence> Children;
};
```

- `PolicyRegistry` stores `std::unordered_map<std::string, std::shared_ptr<const Interface::ProcessPolicy>> _PathRules`, keyed by `PathRuleOrigin::SourcePath`.
- `ProcessTreeTracker` binds `std::shared_ptr<const Interface::ProcessPolicy>` directly on `ProcessNode::Policy`, holding cached shared policies for `_CurrentProcess` (`SystemOrigin{_CurrentProcess}`) and `_DnsCacheProcess` (`SystemOrigin{*_DnsCacheProcess}`).
- `PolicySelector::ResolveProcessPolicy()` and `ProcessTreeTracker::GetPolicy()` return `std::shared_ptr<const Interface::ProcessPolicy>` (`nullptr` when no process or policy matches) rather than synthesizing an empty `ByPassRoute{}` policy; `RoutingModeWinDivert::SelectOutput()` maps `nullptr` directly to `VpnClient::Mark::Bypass{}`.
- `ProcessInfo::Policy` becomes `std::shared_ptr<const ProcessPolicy>` (nullable), exposing provenance directly to callers/UI.
- Subtree inheritance (`child.Policy = parent.Policy`) becomes a zero-copy `shared_ptr` ref-count increment (avoiding copying `DnsPolicy` IP vectors and future rule chains).

#### 2. Deterministic Top-Down Evaluation Rules (`ReevaluateNodeLocked`)

For any node `N` (assuming its live parent `P`, if any, has already been evaluated):

1. **Direct system policy** (highest priority, protected from user overrides):
   - `N.ProcessSequence == _CurrentProcess` → bind `_VpnSystemPolicy` (`SplitRoute(_VpnSplitRule)`, `Scope = ProcessSubtree`, `Origin = ProcessPolicy::SystemOrigin{_CurrentProcess}`).
   - `_DnsCacheProcess && N.ProcessSequence == *_DnsCacheProcess && !_DnsCacheSplitRule.expired()` → bind `_DnsCacheSystemPolicy` (`SplitRoute(_DnsCacheSplitRule)`, `Scope = SingleProcess`, `Origin = ProcessPolicy::SystemOrigin{*_DnsCacheProcess}`).
2. **Direct explicit per-process policy** (top user priority — overrides any inherited `ProcessSubtree` or path-derived policy, including `_CurrentProcess`'s subtree when spawned via `LaunchWithPolicy`):
   - If `N.Policy` holds `ProcessPolicy::ExplicitOrigin{N.ProcessSequence}` → **keep `N.Policy` unchanged**.
   - *(This also resolves issue #2 in [dnscache-process-binding-and-shared-svchost](../dnscache-process-binding-and-shared-svchost/README.md) via pinned precedence.)*
3. **Inherited `ProcessSubtree` policy**:
   - **3a (Live parent)**: If `N.ParentProcessSequence` resolves to a live parent `P` in `_ProcessMap`:
     - If `P.Policy && P.Policy->Scope == ProcessSubtree` → `N.Policy = P.Policy; return;` (zero-copy `shared_ptr` share).
   - **3b (Orphaned — parent exited / not in `_ProcessMap`)**: Else if `N.Policy`:
     - `ProcessPolicy::SystemOrigin` or `ProcessPolicy::ExplicitOrigin` (necessarily inherited since steps 1–2 did not match) → **keep `N.Policy`** (preserves exited `LaunchWithPolicy` stub-launcher subtrees until explicitly revoked via `RemovePolicy(ExplicitOrigin{...})`).
     - `ProcessPolicy::PathRuleOrigin{SourcePath}` → re-query `_Registry` for `SourcePath`:
       - If still present with `Scope == ProcessSubtree` → **refresh** `N.Policy` to the current `shared_ptr` from `_Registry` and return.
       - Otherwise (removed or downgraded to `SingleProcess`) → fall through to step 4.
4. **Own path rule from `PolicyRegistry`**:
   - If `N.ExecutablePath` matches a rule in `_Registry` → `N.Policy = rulePtr; return;`.
5. **Fallback**:
   - `N.Policy.reset();` (`PolicySelector` returns `nullptr`, and `RoutingModeWinDivert::SelectOutput` falls back to `Bypass{}`).

#### 3. Mutation & Traversal Strategy

```mermaid
flowchart TD
    Mut["Policy Mutation<br/>(Add/Remove/Clear Path, Add/Remove Process)"] --> Reg["Update PolicyRegistry or<br/>ProcessNode::Policy (shared_ptr)"]
    Reg --> Walk["ReevaluateAllPolicies() /<br/>ReevaluateSubtreeLocked(node)"]
    Walk --> Roots["Visit roots (no live parent)<br/>then DFS into Children"]
    Roots --> Eval["ReevaluateNodeLocked(node)<br/>using Policy->Origin & precedence"]
    Eval --> Hot["GetPolicy(pid) remains O(1)<br/>returning shared_ptr to ProcessPolicy"]
```

- **Path mutations (`AddPathPolicy`, `RemovePolicy(PathRuleOrigin)`, `ClearPathRegistry`)**:
  - Update `_Registry`, then call `ProcessTreeTracker::ReevaluateAllPolicies()`.
  - `ReevaluateAllPolicies()` visits every root node (nodes where `!ParentProcessSequence` or parent is not in `_ProcessMap`) and performs a single DFS over `Children`, calling `ReevaluateNodeLocked(node)` once per node ($O(N)$).
  - With a typical Windows workstation process count of ~100–500 nodes, a full top-down pass completes in tens of microseconds on the single Boost.Asio executor thread, while keeping the dataplane `GetPolicy(pid)` strictly $O(1)$ and guaranteeing zero stale or orphaned path bindings.
- **Process mutations (`RegisterProcessPolicy`, `RemovePolicy(ExplicitOrigin)`, `SetDnsCacheProcess`, `LaunchWithPolicy`)**:
  - `RegisterProcessPolicy(policy)`: validates `policy.Origin` holds `ProcessPolicy::ExplicitOrigin{process}` (or `SystemOrigin` internally), wraps in `std::shared_ptr<const Interface::ProcessPolicy>`, assigns `node.Policy`, and calls `ReevaluateSubtreeLocked(node)` to propagate to `node.Children`.
  - `LaunchWithPolicy(policy)`: validates `policy.Origin` holds `ProcessPolicy::LaunchOrigin{imagePath, commandLine}`, spawns suspended using those fields, constructs a bound copy with `Origin = ProcessPolicy::ExplicitOrigin{newSeq}`, and registers it via `RegisterProcessPolicy`.
  - `SetDnsCacheProcess`: clear old `_DnsCacheProcess` node's `Policy` (if still alive) and re-evaluate its subtree, then bind `_DnsCacheSystemPolicy` to the new `_DnsCacheProcess` (if tracked).
  - `RemovePolicy(const ProcessPolicy::PolicyOrigin& origin) -> std::expected<void, std::string>` (replaces `RemovePathPolicy`):
    - `PathRuleOrigin{sourcePath}`: calls `_Registry.RemovePathRule(sourcePath)` and `_TreeTracker.ReevaluateAllPolicies()`.
    - `ExplicitOrigin{process}`: delegates to `ProcessTreeTracker::RemoveProcessPolicy(process)`:
      - Rejects protected system processes (`_CurrentProcess`, `_DnsCacheProcess`).
      - If `process` is still in `_ProcessMap` and holds `ProcessPolicy::ExplicitOrigin{process}`, resets `node.Policy` and runs `ReevaluateSubtreeLocked(node)`.
      - Also scans orphaned root nodes (`!ParentProcessSequence` or parent not in `_ProcessMap`) for any node whose `Policy->Origin` holds `ProcessPolicy::ExplicitOrigin{process}`; resets their `Policy` and runs `ReevaluateSubtreeLocked(orphan)` so exited `LaunchWithPolicy` / `AddProcessPolicy` subtrees are also revoked.
      - Succeeds if `process` was found in `_ProcessMap` or at least one orphaned descendant was revoked; otherwise returns `std::unexpected("Process not found")`.
    - `SystemOrigin`: returns `std::unexpected("Cannot remove system policy")`.
    - `LaunchOrigin`: returns `std::unexpected("Cannot remove policy by LaunchOrigin; use ExplicitOrigin")`.
- **Public API updates** (`PlatformInterfaceWin32` in [src/interface/InterfaceWin32.hpp](../../../src/interface/InterfaceWin32.hpp), `PlatformImpl` in [src/windows/Interface.cpp](../../../src/windows/Interface.cpp), `PolicyEngine`, `ProcessTreeTracker`):
  - `AddPathPolicy(const ProcessPolicy& policy)` — drops the redundant `path` parameter; uses `PathRuleOrigin::SourcePath` (rejecting non-`PathRuleOrigin` inputs).
  - `AddProcessPolicy(const ProcessPolicy& policy) -> std::expected<void, std::string>` — drops the redundant `process` parameter; uses `ExplicitOrigin::SourceProcess` (rejecting non-`ExplicitOrigin` inputs).
  - `LaunchWithPolicy(const ProcessPolicy& policy) -> std::expected<ProcessSequence, std::string>` — drops the separate `imagePath` / `commandLine` parameters; reads them from `LaunchOrigin` and stamps `ExplicitOrigin{newSeq}` after creation.
  - `RemovePolicy(const ProcessPolicy::PolicyOrigin& origin) -> std::expected<void, std::string>` — replaces `RemovePathPolicy(path)` with a unified removal API handling both `PathRuleOrigin` and `ExplicitOrigin` (including orphaned descendants).
  - Remove `GetAllPolicies()` (it only returned path policies; bound policies are visible via `GetProcessTree()`).
  - `WindowsPolicyResolverCallback::ResolveProcessPolicy(key) -> std::shared_ptr<const ProcessPolicy>` — returns `nullptr` when unmatched (handled as `Bypass{}` in `RoutingModeWinDivert::SelectOutput`).

### Option B (Alternative): Lazy Epoch-Based Re-Evaluation on `GetPolicy(pid)`

- Maintain a monotonic `uint64_t _PolicyEpoch` incremented on every registry or explicit policy mutation.
- Cache `{Epoch, EffectivePolicy}` on each `ProcessNode`; on `GetPolicy(pid)`, if `node.Epoch != _PolicyEpoch`, walk up `ParentProcessSequence` to compute and cache the current effective policy.
- **Trade-offs vs. Option A**:
  - *Pros*: $O(1)$ mutation cost even if `_ProcessMap` had tens of thousands of nodes.
  - *Cons*: Cannot naturally track or revoke **orphaned** descendants whose parent has already exited (since the parent pointer is `std::nullopt`, walking up loses the parent's `Origin`), adds ancestor-walk latency to the first packet after any mutation, and `GetProcessTree()` still has to materialize all nodes anyway.

---

## Scope Boundary: Active Connections in `ConnectionTracker`

- Policy removal only affects **newly established flows**: fixing `ProcessTreeTracker` guarantees that all new flows from affected processes and subtrees immediately resolve to the updated policy (or `ByPassRoute{}`).
- **Already-established connections** cached in `ConnectionTracker` are intentionally left intact and drain naturally until they close or expire (see [conntrack-policy-invalidation](../closed/conntrack-policy-invalidation/README.md) and [per-process-policy-routing](../../todo/per-process-policy-routing/README.md)).

---

## Incremental Implementation Plan

1. **Add Non-Optional `ProcessPolicy::PolicyOrigin` & Shared Policy Storage** (`src/interface/InterfaceWin32.hpp`, `src/windows/policy/PolicyRegistry.{hpp,cpp}`, `src/windows/policy/ProcessTreeTracker.{hpp,cpp}`, `src/windows/policy/PolicySelector.{hpp,cpp}`, `src/windows/RoutingModeWinDivert.cpp`):
   - Nest `SystemOrigin`, `ExplicitOrigin`, `LaunchOrigin`, `PathRuleOrigin`, `PolicyOrigin`, and non-optional `PolicyOrigin Origin` inside `Interface::ProcessPolicy`.
   - Store `std::shared_ptr<const Interface::ProcessPolicy>` in `PolicyRegistry::_PathRules` (keyed by `PathRuleOrigin::SourcePath`) and `ProcessNode::Policy`.
   - Update `ProcessTreeTracker::GetPolicy()`, `PolicySelector::ResolveProcessPolicy()`, and `ProcessInfo::Policy` to `std::shared_ptr<const Interface::ProcessPolicy>` (`nullptr` when unmatched; `RoutingModeWinDivert::SelectOutput` maps `nullptr` to `Bypass{}`).
   - Implement `ReevaluateNodeLocked()`, `ReevaluateSubtreeLocked()`, and `ReevaluateAllPolicies()`.
   - Replace `ApplyPathRule()` with `ReevaluateAllPolicies()`.
2. **Update API Signatures & Wire Removal/Clear Operations** (`src/interface/InterfaceWin32.hpp`, `src/windows/Interface.cpp`, `src/windows/policy/PolicyEngine.{hpp,cpp}`):
   - Update `AddPathPolicy(const ProcessPolicy&)`, `AddProcessPolicy(const ProcessPolicy&)`, and `LaunchWithPolicy(const ProcessPolicy&)` to extract `SourcePath`, `SourceProcess`, and `{ImagePath, CommandLine}` from `policy.Origin`.
   - Replace `RemovePathPolicy(const std::string&)` with `RemovePolicy(const ProcessPolicy::PolicyOrigin&) -> std::expected<void, std::string>` across `PlatformInterfaceWin32`, `PlatformImpl`, and `PolicyEngine` (dispatching `PathRuleOrigin` to `_Registry.RemovePathRule` + `ReevaluateAllPolicies()`, `ExplicitOrigin` to `ProcessTreeTracker::RemoveProcessPolicy()`, and rejecting `SystemOrigin` / `LaunchOrigin`).
   - Call `_Selector.GetProcessTreeTracker().ReevaluateAllPolicies()` in `AddPathPolicy()` and `ClearPathRegistry()`.
3. **Unit Tests** (`src/windows/policy/tests/TestProcessTreeTracker.cpp`):
   - `RemovePolicy(PathRuleOrigin{...})` unbinds running `SingleProcess` node and `ProcessSubtree` descendants.
   - `ClearPathRegistry` unbinds all path-derived policies while preserving `_CurrentProcess`, `_DnsCacheProcess`, and explicit `RegisterProcessPolicy` / `LaunchWithPolicy` bindings.
   - Updating a path rule from `ProcessSubtree` → `SingleProcess` unbinds descendants.
   - Orphaned descendant of an exited `ProcessSubtree` path-policy parent loses its policy on `RemovePolicy(PathRuleOrigin{...})` / `ClearPathRegistry`, while an orphaned descendant of an exited `LaunchWithPolicy` parent retains its explicit policy.
   - Removing a child's path policy restores an ancestor's live `ProcessSubtree` policy if present.
   - `RemovePolicy(ExplicitOrigin{...})` unbinds an explicit policy and its subtree (falling back to any matching path rule or parent subtree policy), also revokes orphaned descendants when the parent has already exited, and rejects `_CurrentProcess`, `_DnsCacheProcess`, `SystemOrigin`, and `LaunchOrigin`.
   - Explicit per-process policy on a child overrides an ancestor's `ProcessSubtree` policy (and removing that explicit policy restores inheritance from the ancestor).
4. **Update Module Docs**:
   - Update [src/windows/policy/README.md](../../../src/windows/policy/README.md) (including `RemovePolicy(PolicyOrigin)` and updating §6 *Policy Non-Collision Constraint* to reflect explicit-policy precedence) and [src/windows/policy/DESIGN.md](../../../src/windows/policy/DESIGN.md) with the shared `ProcessPolicy` + `PolicyOrigin` provenance model.

---

## Resolved Decisions

1. **Explicit policy precedence**: Explicit per-process policies (`AddProcessPolicy` / `LaunchWithPolicy`) take top user priority and override derived policies (both path rules and ancestor `ProcessSubtree` inheritance), below only protected system bindings (`_CurrentProcess`, `_DnsCacheProcess`).
2. **Orphaned subtree revocation**: `RemovePolicy(ExplicitOrigin{parentSeq})` also scans and revokes orphaned descendants whose `Origin` holds `ProcessPolicy::ExplicitOrigin{parentSeq}` even after `parentSeq` has exited.
3. **Active connections**: Policy removal affects **new flows only**; existing `ConnectionTracker` entries are not invalidated.
4. **Non-optional `Origin`, unified `RemovePolicy`, & nullable resolution**: `ProcessPolicy::Origin` is a non-optional `std::variant<SystemOrigin, ExplicitOrigin, LaunchOrigin, PathRuleOrigin>` nested in `ProcessPolicy`. `AddPathPolicy(ProcessPolicy)`, `AddProcessPolicy(ProcessPolicy)`, and `LaunchWithPolicy(ProcessPolicy)` all take a single `const ProcessPolicy&` carrying its target in `Origin` (`LaunchOrigin{ImagePath, CommandLine}` is replaced with `ExplicitOrigin{newSeq}` on bind), `RemovePolicy(const ProcessPolicy::PolicyOrigin&)` replaces `RemovePathPolicy` for both path and explicit process removals, and `ResolveProcessPolicy` returns `nullptr` (`std::shared_ptr<const ProcessPolicy>`) when unmatched instead of a synthetic bypass policy.

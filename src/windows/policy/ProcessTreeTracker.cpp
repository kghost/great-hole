#include "ProcessTreeTracker.hpp"

#include <array>
#include <boost/log/sources/record_ostream.hpp>
#include <boost/log/sources/severity_feature.hpp>
#include <boost/log/trivial.hpp>
#include <cstddef>
#include <format>
#include <optional>
#include <string>
#include <thread>
#include <utility>

#include <evntcons.h>
#include <evntrace.h>
#include <psapi.h>
#include <windows.h>
#include <winsafer.h>

#include "AutoHandle.hpp"
#include "ErrorCode.hpp"
#include "InterfaceWin32.hpp"
#include "PolicyRegistry.hpp"
#include "Process.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "Strings.hpp"
#include "Utils/Nothing.hpp"
#include "Utils/Overload.hpp"

namespace gh::policy {

namespace {

constexpr size_t kEtwPropertiesBufferExtra = 1024;

void StopOrphanedSessions(gh::base::ComponentLogger& logger) {
  constexpr unsigned kMaxSessionNameLen = 1024;
  constexpr unsigned kMaxLogfilePathLen = 1024;
  constexpr unsigned kPropertiesSize =
      sizeof(EVENT_TRACE_PROPERTIES) + (kMaxSessionNameLen * sizeof(WCHAR)) + (kMaxLogfilePathLen * sizeof(WCHAR));

  constexpr ULONG kDefaultSessionCount = 64;
  ULONG sessionCount = kDefaultSessionCount;
  std::vector<EVENT_TRACE_PROPERTIES*> sessions;
  std::vector<BYTE> buffer;
  ULONG status = ERROR_MORE_DATA;

  while (status == ERROR_MORE_DATA) {
    sessions.resize(sessionCount);
    buffer.resize(static_cast<size_t>(kPropertiesSize) * static_cast<size_t>(sessionCount));

    for (size_t i = 0; i != sessions.size(); i += 1) {
      // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
      sessions[i] = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(&buffer[i * kPropertiesSize]);
      sessions[i]->Wnode.BufferSize = kPropertiesSize;
      sessions[i]->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
      sessions[i]->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + (kMaxSessionNameLen * sizeof(WCHAR));
    }

    status = QueryAllTracesW(sessions.data(), sessionCount, &sessionCount);
  }

  if (status == ERROR_SUCCESS) {
    for (ULONG i = 0; i < sessionCount; i++) {
      if (sessions[i]->LoggerNameOffset != 0) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast, cppcoreguidelines-pro-bounds-pointer-arithmetic)
        const auto* loggerName = reinterpret_cast<const wchar_t*>(reinterpret_cast<const char*>(sessions[i]) +
                                                                  sessions[i]->LoggerNameOffset);
        std::wstring name(loggerName);
        if (name.starts_with(L"DesktopHoleProcessTrace_")) {
          BOOST_LOG_SEV(logger, boost::log::trivial::info)
              << "ProcessTreeTracker: Stopping orphaned session: " << gh::ToString(name).value_or("");
          ControlTraceW(0, loggerName, sessions[i], EVENT_TRACE_CONTROL_STOP);
        }
      }
    }
  }
}

auto ExtractProcessSequence(const Interface::ProcessPolicy::PolicyOrigin& origin)
    -> std::optional<Interface::ProcessSequence> {
  return std::visit(
      Overload{
          [](const Interface::ProcessPolicy::SystemOrigin& sys) -> std::optional<Interface::ProcessSequence> {
            return sys.SourceProcess;
          },
          [](const Interface::ProcessPolicy::ExplicitOrigin& exp) -> std::optional<Interface::ProcessSequence> {
            return exp.SourceProcess;
          },
          [](const Interface::ProcessPolicy::LaunchOrigin&) -> std::optional<Interface::ProcessSequence> {
            return std::nullopt;
          },
          [](const Interface::ProcessPolicy::PathRuleOrigin&) -> std::optional<Interface::ProcessSequence> {
            return std::nullopt;
          },
      },
      origin);
}

auto IsOriginDerived(const ProcessNode& node, const Interface::ProcessPolicy::PolicyOrigin& origin) -> bool {
  return std::visit(
      Overload{
          [&](const Interface::ProcessPolicy::SystemOrigin& sys) -> bool {
            return sys.SourceProcess != node.ProcessSequence;
          },
          [&](const Interface::ProcessPolicy::ExplicitOrigin& exp) -> bool {
            return exp.SourceProcess != node.ProcessSequence;
          },
          [&](const Interface::ProcessPolicy::PathRuleOrigin& path) -> bool {
            return !node.ExecutablePath.has_value() || *node.ExecutablePath != path.SourcePath;
          },
          [](const Interface::ProcessPolicy::LaunchOrigin&) -> bool { return false; },
      },
      origin);
}

auto PolicyOriginRank(bool isDerived, const Interface::ProcessPolicy::PolicyOrigin& origin) -> int {
  return std::visit(
      Overload{
          [isDerived](const Interface::ProcessPolicy::SystemOrigin&) -> int { return isDerived ? 2 : 4; },
          [isDerived](const Interface::ProcessPolicy::ExplicitOrigin&) -> int { return isDerived ? 2 : 3; },
          [isDerived](const Interface::ProcessPolicy::PathRuleOrigin&) -> int { return isDerived ? 2 : 1; },
          [](const Interface::ProcessPolicy::LaunchOrigin&) -> int { return 0; },
      },
      origin);
}

auto CanOverridePolicy(bool isOriginDerived, const Interface::ProcessPolicy::PolicyOrigin& origin,
                       const Interface::ProcessPolicy::PolicyOrigin& target) -> bool {
  if (std::holds_alternative<Interface::ProcessPolicy::LaunchOrigin>(target)) {
    return false;
  }
  return PolicyOriginRank(false, target) >= PolicyOriginRank(isOriginDerived, origin);
}

auto IsDirectPinned(const ProcessNode& node) -> bool {
  if (!node.Policy.has_value()) {
    return false;
  }
  const auto& origin = (*node.Policy)->Origin;
  if (IsOriginDerived(node, origin)) {
    return false;
  }
  return std::holds_alternative<Interface::ProcessPolicy::SystemOrigin>(origin) ||
         std::holds_alternative<Interface::ProcessPolicy::ExplicitOrigin>(origin);
}

} // namespace

ProcessTreeTracker::ProcessTreeTracker(boost::asio::any_io_executor executor, const PolicyRegistry& registry,
                                       std::weak_ptr<SplitRule> vpnSplitRule,
                                       std::weak_ptr<SplitRule> dnsCacheSplitRule)
    : _Executor(std::move(executor)), _TaskQueue(_Executor), _Registry(registry),
      _VpnSplitRule(std::move(vpnSplitRule)), _DnsCacheSplitRule(std::move(dnsCacheSplitRule)) {
  WithProcessHandle(GetCurrentProcessId(), [this](std::optional<HANDLE> handle) -> Nothing {
    assert(handle.has_value());
    auto seq = GetProcessSequence(handle.value());
    assert(seq.has_value());
    _CurrentProcess = seq.value();
    return {};
  });
}

auto ProcessTreeTracker::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  StopOrphanedSessions(_Logger);
  _SessionName = std::format("DesktopHoleProcessTrace_{}", GetCurrentProcessId());

  std::vector<char> propertiesBuf(sizeof(EVENT_TRACE_PROPERTIES) + kEtwPropertiesBufferExtra);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertiesBuf.data());
  properties->Wnode.BufferSize = static_cast<ULONG>(propertiesBuf.size());
  properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
  properties->Wnode.ClientContext = 1;
  properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;

  ControlTraceW(0, ToWstring(_SessionName).value().c_str(), properties, EVENT_TRACE_CONTROL_STOP);

  ULONG status = StartTraceW(&_EtwSessionHandle, ToWstring(_SessionName).value().c_str(), properties);
  if (status != ERROR_SUCCESS) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::error) << "ProcessTreeTracker: StartTraceW failed: " << status;
    co_return gh::SysError(status);
  }

  status = EnableTraceEx2(_EtwSessionHandle, &_ProcessEventsGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                          TRACE_LEVEL_INFORMATION, 0, 0, 0, nullptr);
  if (status != ERROR_SUCCESS) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::error) << "ProcessTreeTracker: EnableTraceEx2 failed: " << status;
    ControlTraceW(_EtwSessionHandle, ToWstring(_SessionName).value().c_str(), properties, EVENT_TRACE_CONTROL_STOP);
    _EtwSessionHandle = 0;
    co_return gh::SysError(status);
  }

  BuildInitialSnapshot();
  auto result = RegisterProcessPolicy(Interface::ProcessPolicy{
      .Action = Interface::SplitRoute{.Rules = _VpnSplitRule},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::SystemOrigin{.SourceProcess = _CurrentProcess},
  });
  assert(result.has_value());
  ReevaluateAllPolicies();

  _EtwThread = std::thread([this]() -> void { EtwThreadProc(); });
  co_return ErrorCode{};
}

auto ProcessTreeTracker::DoWork() -> Omni::Fiber::Coroutine<void> {
  while (true) {
    auto [cancel, hasTask] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(_TaskQueue, [] -> void {}));
    if (cancel) {
      co_return;
    }
    if (hasTask) {
      while (!_TaskQueue.IsEmpty()) {
        co_await _TaskQueue.PopFront()();
      }
    }
  }
}

auto ProcessTreeTracker::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_EtwSessionHandle != 0) {
    std::vector<char> propertiesBuf(sizeof(EVENT_TRACE_PROPERTIES) + kEtwPropertiesBufferExtra);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertiesBuf.data());
    properties->Wnode.BufferSize = static_cast<ULONG>(propertiesBuf.size());
    ControlTraceW(_EtwSessionHandle, ToWstring(_SessionName).value().c_str(), properties, EVENT_TRACE_CONTROL_STOP);
    _EtwSessionHandle = 0;
  }

  if (_EtwThread.joinable()) {
    _EtwThread.join();
  }

  _TaskQueue.Clear();
  _ProcessMap.clear();
  _ProcessIdMap.clear();
  co_return ErrorCode{};
}

auto ProcessTreeTracker::ResolveInheritedPolicy(const ProcessNode& node) const
    -> std::optional<std::shared_ptr<const Interface::ProcessPolicy>> {
  if (node.ParentProcessSequence.has_value()) {
    if (auto parentIt = _ProcessMap.find(*node.ParentProcessSequence); parentIt != _ProcessMap.end()) {
      const auto& parentPolicy = parentIt->second.Policy;
      if (parentPolicy.has_value() && (*parentPolicy)->Scope == Interface::ProcessPolicy::PolicyScope::ProcessSubtree) {
        return parentPolicy;
      }
      return std::nullopt;
    }
  }

  // Parent is no longer alive: preserve orphaned inherited policy (reconciling PathRuleOrigin with registry).
  if (!node.Policy.has_value() || !IsOriginDerived(node, (*node.Policy)->Origin)) {
    return std::nullopt;
  }

  if (const auto* pathOrigin = std::get_if<Interface::ProcessPolicy::PathRuleOrigin>(&(*node.Policy)->Origin)) {
    if (auto updated = _Registry.GetRuleForPath(pathOrigin->SourcePath);
        updated.has_value() && (*updated)->Scope == Interface::ProcessPolicy::PolicyScope::ProcessSubtree) {
      return updated;
    }
    return std::nullopt;
  }

  return node.Policy;
}

void ProcessTreeTracker::ReevaluateNodeLocked(ProcessNode& node) {
  if (IsDirectPinned(node)) {
    return;
  }

  std::optional<std::shared_ptr<const Interface::ProcessPolicy>> nextPolicy;
  bool isInherited = false;

  if (auto inherited = ResolveInheritedPolicy(node); inherited.has_value()) {
    nextPolicy = std::move(inherited);
    isInherited = true;
  } else if (node.ExecutablePath.has_value()) {
    nextPolicy = _Registry.GetRuleForPath(*node.ExecutablePath);
  }

  if (node.Policy != nextPolicy && nextPolicy.has_value()) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::info)
        << "Process[" << node.ProcessSequence << ":" << node.ExecutablePath.value_or("") << "] "
        << (isInherited ? "Inheriting" : "Applying") << " policy " << PolicyRuleToString(**nextPolicy);
  }

  node.Policy = std::move(nextPolicy);
}

void ProcessTreeTracker::ReevaluateSubtreeLocked(ProcessNode& node) {
  ReevaluateNodeLocked(node);
  for (auto childSeq : node.Children) {
    auto childIt = _ProcessMap.find(childSeq);
    if (childIt != _ProcessMap.end()) {
      ReevaluateSubtreeLocked(childIt->second);
    }
  }
}

void ProcessTreeTracker::ReevaluateAllPolicies() {
  for (auto& [seq, node] : _ProcessMap) {
    bool hasLiveParent = node.ParentProcessSequence.has_value() && _ProcessMap.contains(*node.ParentProcessSequence);
    if (!hasLiveParent) {
      ReevaluateSubtreeLocked(node);
    }
  }
}

auto ProcessTreeTracker::RegisterProcessPolicy(const Interface::ProcessPolicy& rule)
    -> std::expected<void, std::string> {
  auto processOpt = ExtractProcessSequence(rule.Origin);
  if (!processOpt.has_value()) {
    return std::unexpected("Process policy requires ExplicitOrigin or SystemOrigin");
  }

  auto process = *processOpt;
  auto iterator = _ProcessMap.find(process);
  if (iterator == _ProcessMap.end()) {
    return std::unexpected("Process not found");
  }

  auto& node = iterator->second;
  if (node.Policy.has_value()) {
    const auto& currentOrigin = (*node.Policy)->Origin;
    if (!CanOverridePolicy(IsOriginDerived(node, currentOrigin), currentOrigin, rule.Origin)) {
      return std::unexpected(std::format("Cannot override existing policy ({}) with ({})",
                                         PolicyOriginToString(currentOrigin), PolicyOriginToString(rule.Origin)));
    }
  }

  BOOST_LOG_SEV(_Logger, boost::log::trivial::info)
      << "Seq[" << process << ":PID " << node.ProcessId << ":" << node.ExecutablePath.value_or("")
      << "] Register policy " << PolicyRuleToString(rule);
  node.Policy = std::make_shared<const Interface::ProcessPolicy>(rule);
  ReevaluateSubtreeLocked(node);
  return {};
}

auto ProcessTreeTracker::RemovePolicy(const Interface::ProcessPolicy::PolicyOrigin& origin)
    -> std::expected<void, std::string> {
  if (std::holds_alternative<Interface::ProcessPolicy::LaunchOrigin>(origin)) {
    return std::unexpected("Cannot remove policy with LaunchOrigin");
  }

  std::set<Interface::ProcessSequence> affected;
  for (auto& [seq, node] : _ProcessMap) {
    if (node.Policy.has_value() && (*node.Policy)->Origin == origin) {
      BOOST_LOG_SEV(_Logger, boost::log::trivial::info)
          << "Seq[" << seq << ":PID " << node.ProcessId << ":" << node.ExecutablePath.value_or("")
          << "] Remove policy (" << PolicyOriginToString(origin) << ")";
      node.Policy.reset();
      affected.insert(seq);
    }
  }

  if (affected.empty()) {
    if (std::holds_alternative<Interface::ProcessPolicy::PathRuleOrigin>(origin)) {
      return {};
    }
    return std::unexpected(std::format("No matching policy found for ({})", PolicyOriginToString(origin)));
  }

  for (auto seq : affected) {
    auto& node = _ProcessMap.at(seq);
    bool parentAffected = node.ParentProcessSequence.has_value() && affected.contains(*node.ParentProcessSequence);
    if (!parentAffected) {
      ReevaluateSubtreeLocked(node);
    }
  }

  return {};
}

void ProcessTreeTracker::SetDnsCacheProcess(std::optional<Interface::ProcessSequence> process) {
  if (_DnsCacheProcess == process) {
    return;
  }

  auto previousProcess = _DnsCacheProcess;
  _DnsCacheProcess = process;

  if (previousProcess.has_value()) {
    (void)RemovePolicy(Interface::ProcessPolicy::SystemOrigin{.SourceProcess = *previousProcess});
  }

  if (_DnsCacheProcess.has_value() && !_DnsCacheSplitRule.expired()) {
    (void)RegisterProcessPolicy(Interface::ProcessPolicy{
        .Action = Interface::SplitRoute{.Rules = _DnsCacheSplitRule},
        .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
        .Origin = Interface::ProcessPolicy::SystemOrigin{.SourceProcess = *_DnsCacheProcess},
    });
  }
}

auto ProcessTreeTracker::LaunchWithPolicy(const Interface::ProcessPolicy& policy)
    -> std::expected<Interface::ProcessSequence, std::string> {
  const auto* launchOrigin = std::get_if<Interface::ProcessPolicy::LaunchOrigin>(&policy.Origin);
  if (launchOrigin == nullptr) {
    return std::unexpected("LaunchWithPolicy requires LaunchOrigin");
  }

  const auto& imagePath = launchOrigin->ImagePath;
  const auto& commandLine = launchOrigin->CommandLine;
  STARTUPINFOW startupInfo{};
  startupInfo.cb = sizeof(startupInfo);
  PROCESS_INFORMATION processInfo{};

  std::optional<std::wstring> imagePathW;
  imagePathW = gh::ToWstring(imagePath);
  if (!imagePathW.has_value()) {
    return std::unexpected("Failed to convert image path to wstring");
  }

  std::optional<std::wstring> commandLineW;
  if (commandLine.has_value()) {
    commandLineW = gh::ToWstring(commandLine.value());
    if (!commandLineW.has_value()) {
      return std::unexpected("Failed to convert command line to wstring");
    }
  }

  HWND hShellWnd = GetShellWindow();
  if (hShellWnd == nullptr) {
    auto err = SysError(GetLastError());
    return std::unexpected(std::format("Failed to get shell window: {}", err.message()));
  }

  DWORD explorerPid = 0;
  if (GetWindowThreadProcessId(hShellWnd, &explorerPid) == 0) {
    auto err = SysError(GetLastError());
    return std::unexpected(std::format("Failed to get explorer process ID: {}", err.message()));
  }

  if (explorerPid == 0) {
    return std::unexpected("Failed to get explorer process ID");
  }

  AutoHandle hExplorerProcess(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, explorerPid));
  if (!hExplorerProcess.IsValid()) {
    auto err = SysError(GetLastError());
    return std::unexpected(std::format("Failed to open explorer process: {}", err.message()));
  }

  AutoHandle hExplorerToken;
  if (OpenProcessToken(hExplorerProcess.Get(), TOKEN_DUPLICATE | TOKEN_QUERY, hExplorerToken.Put()) == FALSE) {
    auto err = SysError(GetLastError());
    return std::unexpected(std::format("Failed to open explorer process token: {}", err.message()));
  }

  AutoHandle hPrimaryToken;
  if (DuplicateTokenEx(hExplorerToken.Get(), MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary,
                       hPrimaryToken.Put()) == FALSE) {
    auto err = SysError(GetLastError());
    return std::unexpected(std::format("Failed to duplicate explorer process token: {}", err.message()));
  }

  if (!hPrimaryToken.IsValid()) {
    return std::unexpected("Failed to obtain non-privileged primary user token");
  }

  if (CreateProcessWithTokenW(hPrimaryToken.Get(), 0, imagePathW.value().c_str(),
                              commandLineW.has_value() ? commandLineW.value().data() : nullptr, CREATE_SUSPENDED,
                              nullptr, nullptr, &startupInfo, &processInfo) == FALSE) {
    auto err = SysError(GetLastError());
    return std::unexpected(std::format("Failed to create process: {}", err.message()));
  }

  AutoHandle hThread(processInfo.hThread);
  AutoHandle hProcess(processInfo.hProcess);

  auto process = GetProcessSequence(hProcess.Get());
  if (!process.has_value()) {
    if (TerminateProcess(hProcess.Get(), -1) == FALSE) {
      BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
          << "ProcessTreeTracker::LaunchWithPolicy: TerminateProcess failed for PID " << processInfo.dwProcessId;
    }
    return std::unexpected("Failed to get process sequence number");
  }

  auto parent = GetProcessSequence(GetCurrentProcessId());
  assert(parent.has_value());
  const auto& node = AddProcess(process.value(), parent.value(), processInfo.dwProcessId, imagePath);
  Interface::ProcessPolicy boundPolicy = policy;
  boundPolicy.Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = node.ProcessSequence};
  auto res = RegisterProcessPolicy(boundPolicy);
  if (!res) {
    if (TerminateProcess(hProcess.Get(), -1) == FALSE) {
      BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
          << "ProcessTreeTracker::LaunchWithPolicy: TerminateProcess failed for PID " << processInfo.dwProcessId;
    }
    return std::unexpected(std::format("Failed to register process policy {}", res.error()));
  }

  ResumeThread(hThread.Get());

  return node.ProcessSequence;
}

auto ProcessTreeTracker::AddProcess(Interface::ProcessSequence process, Interface::ProcessSequence parent,
                                    Interface::ProcessId pid, std::optional<std::string> path) -> const ProcessNode& {
  auto [iterator, inserted] = _ProcessMap.try_emplace(process, ProcessNode{.ProcessSequence = process,
                                                                           .ParentProcessSequence = parent,
                                                                           .ProcessId = pid,
                                                                           .ExecutablePath = std::move(path)});
  if (inserted) {
    _ProcessIdMap.insert_or_assign(pid, std::ref(iterator->second));
    auto newParentIt = _ProcessMap.find(parent);
    if (newParentIt != _ProcessMap.end()) {
      newParentIt->second.Children.insert(process);
    }
    if (process == _CurrentProcess) {
      (void)RegisterProcessPolicy(Interface::ProcessPolicy{
          .Action = Interface::SplitRoute{.Rules = _VpnSplitRule},
          .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
          .Origin = Interface::ProcessPolicy::SystemOrigin{.SourceProcess = _CurrentProcess},
      });
    } else if (_DnsCacheProcess.has_value() && process == *_DnsCacheProcess && !_DnsCacheSplitRule.expired()) {
      (void)RegisterProcessPolicy(Interface::ProcessPolicy{
          .Action = Interface::SplitRoute{.Rules = _DnsCacheSplitRule},
          .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
          .Origin = Interface::ProcessPolicy::SystemOrigin{.SourceProcess = *_DnsCacheProcess},
      });
    } else {
      ReevaluateSubtreeLocked(iterator->second);
    }
  }
  return iterator->second;
}

void ProcessTreeTracker::RemoveProcess(Interface::ProcessSequence process) {
  auto iterator = _ProcessMap.find(process);
  if (iterator != _ProcessMap.end()) {
    for (Interface::ProcessSequence childSeq : iterator->second.Children) {
      auto childIt = _ProcessMap.find(childSeq);
      if (childIt != _ProcessMap.end()) {
        childIt->second.ParentProcessSequence = std::nullopt;
      }
    }
    if (iterator->second.ParentProcessSequence.has_value()) {
      auto parentIt = _ProcessMap.find(iterator->second.ParentProcessSequence.value());
      if (parentIt != _ProcessMap.end()) {
        parentIt->second.Children.erase(process);
      }
    }
    auto idIt = _ProcessIdMap.find(iterator->second.ProcessId);
    if (idIt != _ProcessIdMap.end() && idIt->second.get().ProcessSequence == process) {
      _ProcessIdMap.erase(idIt);
    }
    _ProcessMap.erase(iterator);
  } else {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
        << "ProcessTreeTracker: Process Seq " << process << " not found in process map";
  }
}

void ProcessTreeTracker::ClearAllMock() {
  _ProcessMap.clear();
  _ProcessIdMap.clear();
}

auto ProcessTreeTracker::GetPolicy(Interface::ProcessId process)
    -> std::optional<std::shared_ptr<const Interface::ProcessPolicy>> {
  auto iterator = _ProcessIdMap.find(process);
  if (iterator != _ProcessIdMap.end()) {
    return iterator->second.get().Policy;
  }

  auto ensureProcessInMap = [&](this auto& self,
                                Interface::ProcessId pid) -> std::optional<std::reference_wrapper<const ProcessNode>> {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::info) << "ProcessTreeTracker: Ensure process in map PID:" << pid;

    auto iterator = _ProcessIdMap.find(pid);
    if (iterator != _ProcessIdMap.end()) {
      BOOST_LOG_SEV(_Logger, boost::log::trivial::info)
          << "ProcessTreeTracker: Process Seq:" << iterator->second.get().ProcessSequence << " PID:" << pid
          << " already in map";
      return iterator->second;
    }

    return WithProcessHandle(
        pid, [&](std::optional<HANDLE> handle) -> std::optional<std::reference_wrapper<const ProcessNode>> {
          if (!handle.has_value()) {
            BOOST_LOG_SEV(_Logger, boost::log::trivial::warning) << "ProcessTreeTracker: PID " << pid << " not found";
            return std::nullopt;
          }
          auto seq = GetProcessSequence(handle.value());
          if (!seq.has_value()) {
            BOOST_LOG_SEV(_Logger, boost::log::trivial::warning)
                << "ProcessTreeTracker: PID " << pid << " Seq not found";
            return std::nullopt;
          }
          Interface::ProcessSequence parentSeq = 0;
          if (auto parentPid = GetParentProcessId(handle.value()); parentPid.has_value() && parentPid.value() != pid) {
            if (auto parentNodeOpt = self(parentPid.value()); parentNodeOpt.has_value()) {
              parentSeq = parentNodeOpt->get().ProcessSequence;
            }
          }

          BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
              << "ProcessTreeTracker: Add Process Seq:" << seq.value() << " PID:" << pid << " Parent Seq:" << parentSeq;
          return AddProcess(seq.value(), parentSeq, pid, GetProcessPath(handle.value()));
        });
  };

  auto nodeOpt = ensureProcessInMap(process);
  if (nodeOpt.has_value()) {
    return nodeOpt.value().get().Policy;
  }

  return std::nullopt;
}

auto ProcessTreeTracker::GetAction(Interface::ProcessId process) -> std::optional<Interface::RoutingAction> {
  if (auto policy = GetPolicy(process); policy.has_value()) {
    return (*policy)->Action;
  }
  return std::nullopt;
}

auto ProcessTreeTracker::GetProcessTree() const -> std::vector<Interface::ProcessInfo> {
  std::vector<Interface::ProcessInfo> list;
  list.reserve(_ProcessMap.size());
  for (const auto& [seq, node] : _ProcessMap) {
    list.push_back(Interface::ProcessInfo{
        .Process = node.ProcessSequence,
        .ParentProcess = node.ParentProcessSequence,
        .InfoProcessId = node.ProcessId,
        .Policy = node.Policy,
    });
  }
  return list;
}

void ProcessTreeTracker::BuildInitialSnapshot() {
  std::vector<DWORD> pids(1024);
  DWORD bytesReturned = 0;
  while (true) {
    if (EnumProcesses(pids.data(), static_cast<DWORD>(pids.size() * sizeof(DWORD)), &bytesReturned) == 0) {
      return;
    }
    if (bytesReturned < pids.size() * sizeof(DWORD)) {
      break;
    }
    pids.resize(pids.size() * 2);
  }

  auto count = bytesReturned / sizeof(DWORD);

  struct TempEntry {
    Interface::ProcessId Pid;
    Interface::ProcessSequence Seq;
    std::optional<Interface::ProcessId> ParentId;
    std::optional<std::string> Path;
  };

  std::vector<TempEntry> entries;
  entries.reserve(count);

  for (auto pid : pids) {
    WithProcessHandle(pid, [&](std::optional<HANDLE> handle) -> Nothing {
      if (handle.has_value()) {
        auto seq = GetProcessSequence(handle.value());
        if (seq.has_value()) {
          entries.push_back(TempEntry{.Pid = pid,
                                      .Seq = seq.value(),
                                      .ParentId = GetParentProcessId(handle.value()),
                                      .Path = GetProcessPath(handle.value())});
        }
      }
      return {};
    });
  }

  std::map<Interface::ProcessId, Interface::ProcessSequence> pidToSeqMap;
  for (const auto& item : entries) {
    pidToSeqMap[item.Pid] = item.Seq;
  }

  for (const auto& item : entries) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
        << "Bootstrap: Seq " << item.Seq << ", PID " << item.Pid << ", ParentSeq " << item.ParentId.value_or(0)
        << ", Path " << item.Path.value_or("");

    auto [iterator, inserted] =
        _ProcessMap.try_emplace(item.Seq, ProcessNode{.ProcessSequence = item.Seq,
                                                      .ParentProcessSequence = item.ParentId.and_then(
                                                          [&](auto pid) -> std::optional<Interface::ProcessSequence> {
                                                            auto iterator = pidToSeqMap.find(pid);
                                                            if (iterator != pidToSeqMap.end()) {
                                                              return iterator->second;
                                                            }
                                                            return std::nullopt;
                                                          }),
                                                      .ProcessId = item.Pid,
                                                      .ExecutablePath = item.Path});
    if (inserted) {
      auto [iterator2, inserted2] = _ProcessIdMap.try_emplace(item.Pid, std::ref(iterator->second));
      assert(inserted2);
    }
  }

  for (auto& [process, node] : _ProcessMap) {
    if (node.ParentProcessSequence.has_value()) {
      auto parentIt = _ProcessMap.find(node.ParentProcessSequence.value());
      if (parentIt != _ProcessMap.end()) {
        parentIt->second.Children.insert(process);
      }
    }
  }
}

void ProcessTreeTracker::EtwThreadProc() {
  EVENT_TRACE_LOGFILEW traceLogfile{};
  auto loggerName = ToWstring(_SessionName).value();
  traceLogfile.LoggerName = loggerName.data();
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-union-access)
  traceLogfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-union-access)
  traceLogfile.EventRecordCallback = [](PEVENT_RECORD record) -> void {
    auto* tracker = static_cast<ProcessTreeTracker*>(record->UserContext);
    if (tracker) {
      tracker->HandleEtwEvent(record);
    }
  };
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-union-access)
  traceLogfile.Context = this;

  TRACEHANDLE traceHandle = OpenTraceW(&traceLogfile);
  if (traceHandle == INVALID_PROCESSTRACE_HANDLE) {
    auto err = SysError(GetLastError());
    BOOST_LOG_SEV(_Logger, boost::log::trivial::error) << "ProcessTreeTracker: OpenTraceW failed: " << err.message();
    std::vector<char> propertiesBuf(sizeof(EVENT_TRACE_PROPERTIES) + kEtwPropertiesBufferExtra);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertiesBuf.data());
    properties->Wnode.BufferSize = static_cast<ULONG>(propertiesBuf.size());
    ControlTraceW(_EtwSessionHandle, ToWstring(_SessionName).value().c_str(), properties, EVENT_TRACE_CONTROL_STOP);
    _EtwSessionHandle = 0;
    return;
  }

  ULONG status = ProcessTrace(&traceHandle, 1, nullptr, nullptr);
  if (status != ERROR_SUCCESS && status != ERROR_CANCELLED) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::error) << "ProcessTreeTracker: ProcessTrace failed: " << status;
  }

  CloseTrace(traceHandle);
}

void ProcessTreeTracker::HandleEtwEvent(PEVENT_RECORD record) {
  try {
    krabs::schema schema(*record, _SchemaLocator);
    if (schema.provider_id() != _ProcessEventsGuid) {
      return;
    }

    auto eventId = schema.event_id();
    auto version = schema.event_version();

    krabs::parser parser(schema);

    if (eventId == 1) {
      if (version < 3) {
        Interface::ProcessId pid = 0;
        Interface::ProcessId ppid = 0;

        if (!parser.try_parse(L"ProcessID", pid) || !parser.try_parse(L"ParentProcessID", ppid)) {
          BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
              << "Add: Failed to parse process info, version " << static_cast<int>(version);
          return;
        }

        auto result1 = WithProcessHandle(pid, [](std::optional<HANDLE> handle) -> auto {
          return handle.and_then([](HANDLE handle) -> auto {
            return GetProcessSequence(handle).transform(
                [handle](auto seq) -> auto { return std::make_tuple(seq, GetProcessPath(handle)); });
          });
        });

        if (!result1.has_value()) {
          BOOST_LOG_SEV(_Logger, boost::log::trivial::error) << "Add: Failed to get process info for PID " << pid;
          return;
        }

        auto result2 =
            WithProcessHandle(ppid, [](std::optional<HANDLE> handle) -> std::optional<Interface::ProcessSequence> {
              return handle.and_then([](HANDLE handle) -> std::optional<Interface::ProcessSequence> {
                return GetProcessSequence(handle);
              });
            });

        if (!result2.has_value()) {
          BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
              << "Add: Failed to get process info for Parent PID " << ppid;
          return;
        }

        auto [seq, imagePath] = result1.value();
        auto parentSeq = result2.value();

        BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
            << "Add: Seq " << seq << ", PID " << pid << ", ParentSeq " << parentSeq << ", Path "
            << imagePath.value_or("") << ", version " << static_cast<int>(version);
        _TaskQueue.Push([this, seq, parentSeq, pid, imagePath]() -> Omni::Fiber::Coroutine<void> {
          AddProcess(seq, parentSeq, pid, imagePath);
          co_return;
        });
      } else if (version >= 3) {
        Interface::ProcessId pid = 0;
        Interface::ProcessSequence seq = 0;
        Interface::ProcessSequence parentSeq = 0;

        if (!parser.try_parse(L"ProcessID", pid) || !parser.try_parse(L"ProcessSequenceNumber", seq) ||
            !parser.try_parse(L"ParentProcessSequenceNumber", parentSeq)) {
          BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
              << "Add: Failed to parse process info, version " << static_cast<int>(version);
          return;
        }

        std::optional<std::string> imagePath =
            WithProcessHandle(pid, [](std::optional<HANDLE> handle) -> std::optional<std::string> {
              return handle.and_then([](HANDLE handle) -> auto { return GetProcessPath(handle); });
            });

        std::optional<std::string> imagePath2;
        std::wstring imagePath2W;
        if (parser.try_parse(L"ImageName", imagePath2W)) {
          imagePath2 = ToString(imagePath2W);
        }

        if (!imagePath.has_value()) {
          imagePath = imagePath2;
        }

        BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
            << "Add: Seq " << seq << ", PID " << pid << ", ParentSeq " << parentSeq << ", Path "
            << imagePath.value_or("") << ", version " << static_cast<int>(version) << ", Path2 "
            << imagePath2.value_or("");
        _TaskQueue.Push([this, seq, parentSeq, pid, imagePath]() -> Omni::Fiber::Coroutine<void> {
          AddProcess(seq, parentSeq, pid, imagePath);
          co_return;
        });
      } else {
        BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
            << "Add: Unsupported event version " << static_cast<int>(version);
      }
    } else if (eventId == 2) {
      if (version < 2) {
        Interface::ProcessId pid = 0;
        if (!parser.try_parse(L"ProcessID", pid)) {
          BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
              << "Remove: Failed to parse PID, version " << static_cast<int>(version);
          return;
        }

        auto seq = GetProcessSequence(pid);
        if (!seq.has_value()) {
          BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
              << "Remove: Failed to get process sequence for PID " << pid;
          return;
        }

        BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
            << "Remove: Seq " << seq.value() << ", PID " << pid << ", version " << static_cast<int>(version);
        _TaskQueue.Push([this, seq = seq.value()]() -> Omni::Fiber::Coroutine<void> {
          RemoveProcess(seq);
          co_return;
        });
      } else if (version >= 2) {
        Interface::ProcessSequence seq = 0;
        if (!parser.try_parse(L"ProcessSequenceNumber", seq)) {
          BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
              << "Remove: Failed to parse process sequence number, version " << static_cast<int>(version);
          return;
        }

        BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
            << "Remove: Seq " << seq << ", version " << static_cast<int>(version);
        _TaskQueue.Push([this, seq]() -> Omni::Fiber::Coroutine<void> {
          RemoveProcess(seq);
          co_return;
        });
      } else {
        BOOST_LOG_SEV(_Logger, boost::log::trivial::error)
            << "Remove: Unsupported event version " << static_cast<int>(version);
      }
    }
  } catch (const std::exception& e) {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::error) << "ProcessTreeTracker: Krabs ETW parse error: " << e.what();
  }
}

} // namespace gh::policy

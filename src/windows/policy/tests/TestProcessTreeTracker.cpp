#include <algorithm>
#include <memory>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <evntcons.h>
#include <evntrace.h>
#include <windows.h>

#include "Asio.hpp"
#include "Coroutine.hpp"
#include "Manager.hpp"
#include "PolicyEngine.hpp"
#include "PolicyRegistry.hpp"
#include "Process.hpp"
#include "ProcessTreeTracker.hpp"
#include "VpnClient.hpp"

using namespace gh;
using namespace gh::policy;

class TestProcessTreeTracker : public ::testing::Test {
protected:
  boost::asio::io_context ioContext;
  PolicyRegistry registry;
  ProcessTreeTracker tracker;

  TestProcessTreeTracker()
      : ioContext(), registry(), tracker(ioContext.get_executor(), registry, std::weak_ptr<SplitRule>{}) {}

  void RunPending() {
    if (!tracker._TaskQueue.IsEmpty()) {
      Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
      Omni::Fiber::Manager manager(executor);
      manager.SpawnRoot("drain-task-queue", [this]() -> Omni::Fiber::Coroutine<void> {
        while (!tracker._TaskQueue.IsEmpty()) {
          co_await tracker._TaskQueue.PopFront()();
        }
        co_return;
      });
      ioContext.restart();
      ioContext.run();
    } else {
      ioContext.restart();
      ioContext.poll();
    }
  }

  void CallHandleEtwEvent(PEVENT_RECORD record) { tracker.HandleEtwEvent(record); }

  void SetUp() override {
    registry.Clear();
    tracker.ClearAllMock();
    RunPending();
  }

  void TearDown() override {
    registry.Clear();
    tracker.ClearAllMock();
    RunPending();
  }

  auto HasPolicy(DWORD pid) const -> bool {
    auto tree = tracker.GetProcessTree();
    auto it = std::find_if(tree.begin(), tree.end(), [pid](const auto& info) { return info.InfoProcessId == pid; });
    return it != tree.end() && it->Policy.has_value();
  }
};

TEST_F(TestProcessTreeTracker, ProcessTreeInheritance) {
  PolicyRegistry& reg = registry;

  auto session99 = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "dummy");
  Interface::ProcessPolicy subtreeRule{
      .Action = Interface::EndpointRoute{session99},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\VSCode\\code.exe"},
  };
  ASSERT_TRUE(reg.AddPathRule(subtreeRule).has_value());

  const auto& p1000 = tracker.AddProcess(1000, 0, 1000, "C:\\VSCode\\code.exe");
  auto action1000 = tracker.GetAction(p1000.ProcessId);
  ASSERT_TRUE(action1000.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(action1000.value()));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(action1000.value()).Endpoint.lock(), session99);

  const auto& p1001 = tracker.AddProcess(1001, 1000, 1001, "C:\\Windows\\System32\\cmd.exe");
  auto action1001 = tracker.GetAction(p1001.ProcessId);
  ASSERT_TRUE(action1001.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(action1001.value()));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(action1001.value()).Endpoint.lock(), session99);

  const auto& p1002 = tracker.AddProcess(1002, 1001, 1002, "C:\\Git\\bin\\git.exe");
  auto action1002 = tracker.GetAction(p1002.ProcessId);
  ASSERT_TRUE(action1002.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(action1002.value()));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(action1002.value()).Endpoint.lock(), session99);
}

TEST_F(TestProcessTreeTracker, ProcessTreeSingleProcessScopeNoInheritance) {
  PolicyRegistry& reg = registry;

  Interface::ProcessPolicy singleRule{
      .Action = Interface::ByPassRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\app.exe"},
  };
  ASSERT_TRUE(reg.AddPathRule(singleRule).has_value());

  const auto& p2000 = tracker.AddProcess(2000, 0, 2000, "C:\\App\\app.exe");
  auto action2000 = tracker.GetAction(p2000.ProcessId);
  ASSERT_TRUE(action2000.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(action2000.value()));

  tracker.AddProcess(2001, 2000, 2001, "C:\\Windows\\System32\\cmd.exe");
  EXPECT_FALSE(HasPolicy(2001));
}

TEST_F(TestProcessTreeTracker, SubtreeParentExitedButNewDescendantSpawns) {
  PolicyRegistry& reg = registry;

  auto session42 = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "dummy");
  Interface::ProcessPolicy subtreeRule{
      .Action = Interface::EndpointRoute{session42},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\parent.exe"},
  };
  ASSERT_TRUE(reg.AddPathRule(subtreeRule).has_value());

  // 1. Parent starts (PID 4000)
  const auto& p4000 = tracker.AddProcess(4000, 0, 4000, "C:\\App\\parent.exe");

  // 2. Parent spawns Child 1 (PID 4001)
  const auto& p4001 = tracker.AddProcess(4001, 4000, 4001, "C:\\App\\child1.exe");
  auto action4001 = tracker.GetAction(p4001.ProcessId);
  ASSERT_TRUE(action4001.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(action4001.value()));

  // 3. Parent exits (PID 4000 is removed)
  tracker.RemoveProcess(p4000.ProcessSequence);

  // 4. Child 1 spawns Child 2 (PID 4002) after parent exited
  const auto& p4002 = tracker.AddProcess(4002, 4001, 4002, "C:\\App\\child2.exe");
  auto action4002 = tracker.GetAction(p4002.ProcessId);
  ASSERT_TRUE(action4002.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(action4002.value()));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(action4002.value()).Endpoint.lock(), session42);
}

TEST_F(TestProcessTreeTracker, ProcessTreePolicyCascading) {
  // 1. Setup mock processes with parent-child links: A(1000) -> B(1001) -> C(1002)
  const auto& p1000 = tracker.AddProcess(1000, 0, 1000, "C:\\App\\parent.exe");
  const auto& p1001 = tracker.AddProcess(1001, 1000, 1001, "C:\\App\\child.exe");
  const auto& p1002 = tracker.AddProcess(1002, 1001, 1002, "C:\\App\\grandchild.exe");

  EXPECT_FALSE(HasPolicy(1000));
  EXPECT_FALSE(HasPolicy(1001));
  EXPECT_FALSE(HasPolicy(1002));

  // 2. Register subtree policy on parent A
  auto session88 = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "dummy");
  Interface::ProcessPolicy subtreeRule{
      .Action = Interface::EndpointRoute{session88},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = p1000.ProcessSequence},
  };
  ASSERT_TRUE(tracker.RegisterProcessPolicy(subtreeRule).has_value());
  RunPending();

  // Verify all inherited the policy because of cascading
  auto actionA = tracker.GetAction(p1000.ProcessId);
  auto actionB = tracker.GetAction(p1001.ProcessId);
  auto actionC = tracker.GetAction(p1002.ProcessId);

  ASSERT_TRUE(actionA.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(actionA.value()));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(actionA.value()).Endpoint.lock(), session88);

  ASSERT_TRUE(actionB.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(actionB.value()));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(actionB.value()).Endpoint.lock(), session88);

  ASSERT_TRUE(actionC.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(actionC.value()));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(actionC.value()).Endpoint.lock(), session88);
}

TEST_F(TestProcessTreeTracker, ExposeProcessTree) {
  const auto& node6000 = tracker.AddProcess(6000, 0, 6000, "C:\\App\\grandparent.exe");
  const auto& node6001 = tracker.AddProcess(6001, 6000, 6001, "C:\\App\\parent.exe");

  auto session = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "dummy");
  Interface::ProcessPolicy rule{
      .Action = Interface::EndpointRoute{session},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = node6000.ProcessSequence},
  };
  ASSERT_TRUE(tracker.RegisterProcessPolicy(rule).has_value());

  auto tree = tracker.GetProcessTree();
  ASSERT_EQ(tree.size(), 2);

  bool found6000 = false;
  bool found6001 = false;
  for (const auto& entry : tree) {
    if (entry.InfoProcessId == 6000) {
      found6000 = true;
      EXPECT_EQ(entry.Process, node6000.ProcessSequence);
      EXPECT_EQ(entry.ParentProcess, 0);
      ASSERT_TRUE(entry.Policy.has_value());
      EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>((*entry.Policy)->Action));
      EXPECT_EQ((*entry.Policy)->Scope, Interface::ProcessPolicy::PolicyScope::ProcessSubtree);
    } else if (entry.InfoProcessId == 6001) {
      found6001 = true;
      EXPECT_EQ(entry.Process, node6001.ProcessSequence);
      EXPECT_EQ(entry.ParentProcess, node6000.ProcessSequence);
      ASSERT_TRUE(entry.Policy.has_value());
      EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>((*entry.Policy)->Action));
      EXPECT_EQ((*entry.Policy)->Scope, Interface::ProcessPolicy::PolicyScope::ProcessSubtree);
    }
  }
  EXPECT_TRUE(found6000);
  EXPECT_TRUE(found6001);
}

TEST_F(TestProcessTreeTracker, QueryActionForLiveProcessByOpenProcess) {
  DWORD currentPid = GetCurrentProcessId();
  HANDLE hCurrent = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, currentPid);
  ASSERT_NE(hCurrent, nullptr);
  auto parentPidOpt = gh::GetParentProcessId(hCurrent);
  CloseHandle(hCurrent);
  ASSERT_TRUE(parentPidOpt.has_value());

  DWORD targetPid = parentPidOpt.value();
  HANDLE hTarget = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, targetPid);
  ASSERT_NE(hTarget, nullptr);
  auto pathOpt = gh::GetProcessPath(hTarget);
  CloseHandle(hTarget);
  ASSERT_TRUE(pathOpt.has_value());

  Interface::ProcessPolicy rule{
      .Action = Interface::DiscardRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = pathOpt.value()},
  };
  ASSERT_TRUE(registry.AddPathRule(rule).has_value());

  auto action = tracker.GetAction(targetPid);
  ASSERT_TRUE(action.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(action.value()));
}

TEST_F(TestProcessTreeTracker, VpnProcessSystemPolicyProtectedFromExplicitOverrideAndRemoval) {
  DWORD currentPid = GetCurrentProcessId();
  auto currentSeqOpt = gh::GetProcessSequence(currentPid);
  ASSERT_TRUE(currentSeqOpt.has_value());
  auto currentSeq = currentSeqOpt.value();

  tracker.AddProcess(currentSeq, 0, currentPid, "C:\\App\\vpn.exe");

  // _CurrentProcess automatically receives its system SplitRoute policy
  auto sysPolicy = tracker.GetPolicy(currentPid);
  ASSERT_TRUE(sysPolicy.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::SplitRoute>((*sysPolicy)->Action));
  EXPECT_EQ((*sysPolicy)->Scope, Interface::ProcessPolicy::PolicyScope::ProcessSubtree);
  ASSERT_TRUE(std::holds_alternative<Interface::ProcessPolicy::SystemOrigin>((*sysPolicy)->Origin));

  // Reject user explicit registration on _CurrentProcess
  auto resBypass = tracker.RegisterProcessPolicy(Interface::ProcessPolicy{
      .Action = Interface::ByPassRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = currentSeq},
  });
  EXPECT_FALSE(resBypass.has_value());

  // Reject removal of _CurrentProcess policy
  auto resRemove = tracker.RemovePolicy(Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = currentSeq});
  EXPECT_FALSE(resRemove.has_value());
}

TEST_F(TestProcessTreeTracker, HandleEtwEventParseImagePath) {
  Interface::ProcessPolicy rule{
      .Action = Interface::DiscardRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\TestApp\\test.exe"},
  };
  ASSERT_TRUE(registry.AddPathRule(rule).has_value());

  std::vector<uint8_t> payload;

  auto appendU32 = [&](uint32_t val) {
    auto p = reinterpret_cast<const uint8_t*>(&val);
    payload.insert(payload.end(), p, p + sizeof(val));
  };
  auto appendU64 = [&](uint64_t val) {
    auto p = reinterpret_cast<const uint8_t*>(&val);
    payload.insert(payload.end(), p, p + sizeof(val));
  };

  appendU32(5000);   // ProcessID
  appendU64(50000);  // ProcessSequenceNumber
  appendU64(100000); // CreateTime
  appendU32(1000);   // ParentProcessID
  appendU64(10000);  // ParentProcessSequenceNumber
  appendU32(1);      // SessionID
  appendU32(0);      // Flags
  appendU32(2);      // ProcessTokenElevationType
  appendU32(1);      // ProcessTokenIsElevated

  // MandatoryLabel SID (12 bytes: Rev=1, SubAuthorityCount=1, IdentifierAuthority={0,0,0,0,0,16}, SubAuthority[0]=8192)
  payload.push_back(1); // Revision
  payload.push_back(1); // SubAuthorityCount
  payload.insert(payload.end(), {0, 0, 0, 0, 0, 16});
  appendU32(8192);

  std::wstring imageName = L"C:\\TestApp\\test.exe";
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  auto wbytes = reinterpret_cast<const uint8_t*>(imageName.c_str());
  payload.insert(payload.end(), wbytes, wbytes + (imageName.size() + 1) * sizeof(wchar_t));

  EVENT_RECORD record{};
  record.EventHeader.ProviderId = {0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}};
  record.EventHeader.EventDescriptor.Id = 1;
  record.EventHeader.EventDescriptor.Version = 3;
  record.UserData = payload.data();
  record.UserDataLength = static_cast<USHORT>(payload.size());

  CallHandleEtwEvent(&record);
  RunPending();

  auto action = tracker.GetAction(5000);
  ASSERT_TRUE(action.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(action.value()));
}

TEST_F(TestProcessTreeTracker, ReevaluateAllPoliciesUpdatesExistingProcessesSubtree) {
  const auto& p1000 = tracker.AddProcess(1000, 0, 1000, "C:\\App\\app.exe");
  const auto& p1001 = tracker.AddProcess(1001, 1000, 1001, "C:\\App\\child.exe");

  EXPECT_FALSE(HasPolicy(1000));
  EXPECT_FALSE(HasPolicy(1001));

  auto session = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "dummy");
  Interface::ProcessPolicy subtreeRule{
      .Action = Interface::EndpointRoute{session},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\app.exe"},
  };

  ASSERT_TRUE(registry.AddPathRule(subtreeRule).has_value());
  tracker.ReevaluateAllPolicies();

  auto action1000 = tracker.GetAction(p1000.ProcessId);
  ASSERT_TRUE(action1000.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(action1000.value()));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(action1000.value()).Endpoint.lock(), session);

  auto action1001 = tracker.GetAction(p1001.ProcessId);
  ASSERT_TRUE(action1001.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(action1001.value()));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(action1001.value()).Endpoint.lock(), session);
  // Shared pointer identity: child shares parent's policy instance
  EXPECT_EQ(tracker.GetPolicy(p1000.ProcessId), tracker.GetPolicy(p1001.ProcessId));
}

TEST_F(TestProcessTreeTracker, ReevaluateAllPoliciesUpdatesExistingProcessesSingleProcess) {
  const auto& p2000 = tracker.AddProcess(2000, 0, 2000, "C:\\App\\app2.exe");
  tracker.AddProcess(2001, 2000, 2001, "C:\\App\\child2.exe");

  EXPECT_FALSE(HasPolicy(2000));
  EXPECT_FALSE(HasPolicy(2001));

  Interface::ProcessPolicy singleRule{
      .Action = Interface::ByPassRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\app2.exe"},
  };

  ASSERT_TRUE(registry.AddPathRule(singleRule).has_value());
  tracker.ReevaluateAllPolicies();

  auto action2000 = tracker.GetAction(p2000.ProcessId);
  ASSERT_TRUE(action2000.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(action2000.value()));

  EXPECT_FALSE(HasPolicy(2001));
}

TEST_F(TestProcessTreeTracker, RemovePathPolicyAndClearPathRegistryUnbindBoundProcessesAndSubtrees) {
  auto session = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "dummy");
  ASSERT_TRUE(registry
                  .AddPathRule(Interface::ProcessPolicy{
                      .Action = Interface::EndpointRoute{session},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\parent.exe"},
                  })
                  .has_value());
  ASSERT_TRUE(registry
                  .AddPathRule(Interface::ProcessPolicy{
                      .Action = Interface::DiscardRoute{},
                      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\other.exe"},
                  })
                  .has_value());

  tracker.AddProcess(1000, 0, 1000, "C:\\App\\parent.exe");
  tracker.AddProcess(1001, 1000, 1001, "C:\\App\\child.exe");
  tracker.AddProcess(1002, 1001, 1002, "C:\\App\\grandchild.exe");
  tracker.AddProcess(2000, 0, 2000, "C:\\App\\other.exe");
  tracker.AddProcess(3000, 0, 3000, "C:\\App\\explicit.exe");
  ASSERT_TRUE(tracker
                  .RegisterProcessPolicy(Interface::ProcessPolicy{
                      .Action = Interface::DiscardRoute{},
                      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
                      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 3000},
                  })
                  .has_value());

  EXPECT_TRUE(HasPolicy(1000));
  EXPECT_TRUE(HasPolicy(1001));
  EXPECT_TRUE(HasPolicy(1002));
  EXPECT_TRUE(HasPolicy(2000));
  EXPECT_TRUE(HasPolicy(3000));

  // Remove parent.exe path policy -> unbinds parent and all descendants, leaves other.exe and explicit intact
  registry.RemovePathRule("C:\\App\\parent.exe");
  tracker.ReevaluateAllPolicies();
  EXPECT_FALSE(HasPolicy(1000));
  EXPECT_FALSE(HasPolicy(1001));
  EXPECT_FALSE(HasPolicy(1002));
  EXPECT_TRUE(HasPolicy(2000));
  EXPECT_TRUE(HasPolicy(3000));

  // ClearPathRegistry -> unbinds other.exe, preserves explicit process policy
  registry.Clear();
  tracker.ReevaluateAllPolicies();
  EXPECT_FALSE(HasPolicy(2000));
  ASSERT_TRUE(HasPolicy(3000));
  EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(tracker.GetAction(3000).value()));
}

TEST_F(TestProcessTreeTracker, DowngradePathRuleFromSubtreeToSingleProcessUnbindsDescendants) {
  auto session = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "dummy");
  ASSERT_TRUE(registry
                  .AddPathRule(Interface::ProcessPolicy{
                      .Action = Interface::EndpointRoute{session},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\parent.exe"},
                  })
                  .has_value());

  tracker.AddProcess(1000, 0, 1000, "C:\\App\\parent.exe");
  tracker.AddProcess(1001, 1000, 1001, "C:\\App\\child.exe");
  EXPECT_TRUE(HasPolicy(1000));
  EXPECT_TRUE(HasPolicy(1001));

  // Downgrade to SingleProcess
  ASSERT_TRUE(registry
                  .AddPathRule(Interface::ProcessPolicy{
                      .Action = Interface::DiscardRoute{},
                      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\parent.exe"},
                  })
                  .has_value());
  tracker.ReevaluateAllPolicies();

  ASSERT_TRUE(HasPolicy(1000));
  EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(tracker.GetAction(1000).value()));
  EXPECT_FALSE(HasPolicy(1001));
}

TEST_F(TestProcessTreeTracker, OrphanedDescendantsReconcilePathRuleUpdatesAndRemovals) {
  auto session1 = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "ep1");
  auto session2 = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "ep2");
  ASSERT_TRUE(registry
                  .AddPathRule(Interface::ProcessPolicy{
                      .Action = Interface::EndpointRoute{session1},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\launcher.exe"},
                  })
                  .has_value());

  tracker.AddProcess(1000, 0, 1000, "C:\\App\\launcher.exe");
  tracker.AddProcess(1001, 1000, 1001, "C:\\App\\worker.exe");
  tracker.AddProcess(1002, 1001, 1002, "C:\\App\\subworker.exe");
  // Parent exits, leaving worker.exe orphaned
  tracker.RemoveProcess(1000);

  // Update launcher.exe subtree policy to session2 -> orphan and its child refresh to session2
  ASSERT_TRUE(registry
                  .AddPathRule(Interface::ProcessPolicy{
                      .Action = Interface::EndpointRoute{session2},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\launcher.exe"},
                  })
                  .has_value());
  tracker.ReevaluateAllPolicies();
  ASSERT_TRUE(HasPolicy(1001));
  ASSERT_TRUE(HasPolicy(1002));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(1001).value()).Endpoint.lock(), session2);
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(1002).value()).Endpoint.lock(), session2);

  // Remove launcher.exe path policy -> orphan and its child are unbound
  registry.RemovePathRule("C:\\App\\launcher.exe");
  tracker.ReevaluateAllPolicies();
  EXPECT_FALSE(HasPolicy(1001));
  EXPECT_FALSE(HasPolicy(1002));
}

TEST_F(TestProcessTreeTracker, ExplicitPolicyOverridesSubtreeAndRemovalRestoresInheritance) {
  auto parentSession = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "parent-ep");
  ASSERT_TRUE(registry
                  .AddPathRule(Interface::ProcessPolicy{
                      .Action = Interface::EndpointRoute{parentSession},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\parent.exe"},
                  })
                  .has_value());

  tracker.AddProcess(1000, 0, 1000, "C:\\App\\parent.exe");
  tracker.AddProcess(1001, 1000, 1001, "C:\\App\\child.exe");
  tracker.AddProcess(1002, 1001, 1002, "C:\\App\\grandchild.exe");

  // Explicit policy on child overrides parent's ProcessSubtree policy
  ASSERT_TRUE(tracker
                  .RegisterProcessPolicy(Interface::ProcessPolicy{
                      .Action = Interface::DiscardRoute{},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1001},
                  })
                  .has_value());

  EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(tracker.GetAction(1001).value()));
  EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(tracker.GetAction(1002).value()));

  // Re-evaluating all policies preserves child's explicit override
  tracker.ReevaluateAllPolicies();
  EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(tracker.GetAction(1001).value()));
  EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(tracker.GetAction(1002).value()));

  // Removing child's explicit policy restores parent's ProcessSubtree inheritance
  ASSERT_TRUE(tracker.RemovePolicy(Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1001}).has_value());
  ASSERT_TRUE(HasPolicy(1001));
  ASSERT_TRUE(HasPolicy(1002));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(1001).value()).Endpoint.lock(), parentSession);
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(1002).value()).Endpoint.lock(), parentSession);
}

TEST_F(TestProcessTreeTracker, OrphanedExplicitPolicyPreservedAcrossClearAndRevokedByRemovePolicy) {
  auto session = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "launch-ep");
  tracker.AddProcess(1000, 0, 1000, "C:\\App\\launcher.exe");
  tracker.AddProcess(1001, 1000, 1001, "C:\\App\\worker.exe");
  tracker.AddProcess(1002, 1001, 1002, "C:\\App\\subworker.exe");

  ASSERT_TRUE(tracker
                  .RegisterProcessPolicy(Interface::ProcessPolicy{
                      .Action = Interface::EndpointRoute{session},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1000},
                  })
                  .has_value());

  // Launcher exits
  tracker.RemoveProcess(1000);

  // ClearPathRegistry must preserve orphaned explicit policy
  registry.Clear();
  tracker.ReevaluateAllPolicies();
  ASSERT_TRUE(HasPolicy(1001));
  ASSERT_TRUE(HasPolicy(1002));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(1001).value()).Endpoint.lock(), session);

  // RemovePolicy(ExplicitOrigin{exitedParentSeq}) revokes orphaned descendants too
  ASSERT_TRUE(tracker.RemovePolicy(Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1000}).has_value());
  EXPECT_FALSE(HasPolicy(1001));
  EXPECT_FALSE(HasPolicy(1002));

  // Removing again when neither process nor orphans exist returns error
  EXPECT_FALSE(tracker.RemovePolicy(Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1000}).has_value());
}

TEST_F(TestProcessTreeTracker, RemovePolicyByPathRuleOriginRecalculatesSubtreeAndOrphans) {
  auto parentSession = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "parent-ep");
  auto childSession = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "child-ep");
  ASSERT_TRUE(registry
                  .AddPathRule(Interface::ProcessPolicy{
                      .Action = Interface::EndpointRoute{parentSession},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\parent.exe"},
                  })
                  .has_value());
  ASSERT_TRUE(registry
                  .AddPathRule(Interface::ProcessPolicy{
                      .Action = Interface::EndpointRoute{childSession},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\child.exe"},
                  })
                  .has_value());

  tracker.AddProcess(1000, 0, 1000, "C:\\App\\parent.exe");
  tracker.AddProcess(1001, 1000, 1001, "C:\\App\\child.exe");
  tracker.AddProcess(1002, 1001, 1002, "C:\\App\\grandchild.exe");
  // Orphaned tree from another parent.exe instance
  tracker.AddProcess(2000, 0, 2000, "C:\\App\\parent.exe");
  tracker.AddProcess(2001, 2000, 2001, "C:\\App\\orphan.exe");
  tracker.RemoveProcess(2000);

  // Parent's subtree rule initially overrides child's own path rule
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(1001).value()).Endpoint.lock(), parentSession);
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(1002).value()).Endpoint.lock(), parentSession);
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(2001).value()).Endpoint.lock(), parentSession);

  // Remove parent.exe path rule via RemovePolicy(PathRuleOrigin)
  registry.RemovePathRule("C:\\App\\parent.exe");
  ASSERT_TRUE(
      tracker.RemovePolicy(Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\parent.exe"}).has_value());

  EXPECT_FALSE(HasPolicy(1000));
  ASSERT_TRUE(HasPolicy(1001));
  ASSERT_TRUE(HasPolicy(1002));
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(1001).value()).Endpoint.lock(), childSession);
  EXPECT_EQ(std::get<Interface::EndpointRoute>(tracker.GetAction(1002).value()).Endpoint.lock(), childSession);
  EXPECT_FALSE(HasPolicy(2001));

  // Removing a path rule with no matching running processes succeeds
  EXPECT_TRUE(
      tracker.RemovePolicy(Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\absent.exe"}).has_value());
  // LaunchOrigin is rejected
  EXPECT_FALSE(
      tracker.RemovePolicy(Interface::ProcessPolicy::LaunchOrigin{.ImagePath = "C:\\App\\parent.exe"}).has_value());
}

TEST(TestPolicyEngineRemoval, UnifiedRemovePolicyDispatchesAllOriginVariants) {
  boost::asio::io_context ioContext;
  auto vpnSplitRule = std::make_shared<SplitRule>("Vpn");
  auto dnsCacheSplitRule = std::make_shared<SplitRule>("DnsCache");
  PolicyEngine engine(ioContext.get_executor(), vpnSplitRule, dnsCacheSplitRule);

  auto& tracker = engine.GetPolicySelector().GetProcessTreeTracker();
  tracker.AddProcess(1000, 0, 1000, "C:\\App\\app.exe");
  tracker.AddProcess(1001, 1000, 1001, "C:\\App\\child.exe");

  ASSERT_TRUE(engine
                  .AddPathPolicy(Interface::ProcessPolicy{
                      .Action = Interface::DiscardRoute{},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\app.exe"},
                  })
                  .has_value());
  EXPECT_TRUE(tracker.GetPolicy(1000).has_value());
  EXPECT_TRUE(tracker.GetPolicy(1001).has_value());

  // GetPathPolicies returns the registered path policy
  auto pathPolicies = engine.GetPathPolicies();
  ASSERT_EQ(pathPolicies.size(), 1);
  ASSERT_NE(pathPolicies[0], nullptr);
  EXPECT_EQ(pathPolicies[0]->Origin,
            Interface::ProcessPolicy::PolicyOrigin(
                Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\app.exe"}));

  // Remove by PathRuleOrigin unbinds running processes and removes from GetPathPolicies
  ASSERT_TRUE(
      engine.RemovePolicy(Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\app.exe"}).has_value());
  EXPECT_TRUE(engine.GetPathPolicies().empty());
  EXPECT_FALSE(tracker.GetPolicy(1000).has_value());
  EXPECT_FALSE(tracker.GetPolicy(1001).has_value());

  // Add & remove by ExplicitOrigin
  ASSERT_TRUE(engine
                  .AddProcessPolicy(Interface::ProcessPolicy{
                      .Action = Interface::DiscardRoute{},
                      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
                      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1000},
                  })
                  .has_value());
  EXPECT_TRUE(tracker.GetPolicy(1000).has_value());
  EXPECT_TRUE(tracker.GetPolicy(1001).has_value());
  ASSERT_TRUE(engine.RemovePolicy(Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1000}).has_value());
  EXPECT_FALSE(tracker.GetPolicy(1000).has_value());
  EXPECT_FALSE(tracker.GetPolicy(1001).has_value());

  // Reject SystemOrigin and LaunchOrigin
  EXPECT_FALSE(engine.RemovePolicy(Interface::ProcessPolicy::SystemOrigin{.SourceProcess = 1000}).has_value());
  EXPECT_FALSE(engine.RemovePolicy(Interface::ProcessPolicy::LaunchOrigin{.ImagePath = "C:\\App\\app.exe"}).has_value());
}

TEST(TestProcessTreeTrackerDnsCache, BindBeforeAndAfterAddProcessAndProtectPolicy) {
  boost::asio::io_context ioContext;
  PolicyRegistry registry;
  auto vpnSplitRule = std::make_shared<SplitRule>("Vpn");
  auto dnsCacheSplitRule = std::make_shared<SplitRule>("DnsCache");
  ProcessTreeTracker tracker(ioContext.get_executor(), registry, vpnSplitRule, dnsCacheSplitRule);

  // Bind Dnscache before process arrives (SCM notification beats ETW Process Start)
  tracker.SetDnsCacheProcess(5001);
  const auto& dnsProc1 = tracker.AddProcess(5001, 0, 5001, "C:\\Windows\\System32\\svchost.exe");
  auto action1 = tracker.GetAction(dnsProc1.ProcessId);
  ASSERT_TRUE(action1.has_value());
  ASSERT_TRUE(std::holds_alternative<Interface::SplitRoute>(*action1));
  EXPECT_EQ(std::get<Interface::SplitRoute>(*action1).Rules.lock(), dnsCacheSplitRule);

  // RegisterProcessPolicy and RemovePolicy are rejected for Dnscache process
  auto overrideRes = tracker.RegisterProcessPolicy(Interface::ProcessPolicy{
      .Action = Interface::ByPassRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 5001},
  });
  EXPECT_FALSE(overrideRes.has_value());
  EXPECT_FALSE(tracker.RemovePolicy(Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 5001}).has_value());

  // Path rule on svchost.exe must not overwrite Dnscache policy
  Interface::ProcessPolicy pathRule{
      .Action = Interface::DiscardRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\Windows\\System32\\svchost.exe"},
  };
  ASSERT_TRUE(registry.AddPathRule(pathRule).has_value());
  tracker.ReevaluateAllPolicies();
  auto actionAfterPath = tracker.GetAction(dnsProc1.ProcessId);
  ASSERT_TRUE(actionAfterPath.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::SplitRoute>(*actionAfterPath));

  // Rebind to a new Dnscache process (existing in process map)
  const auto& dnsProc2 = tracker.AddProcess(5002, 0, 5002, "C:\\Windows\\System32\\svchost.exe");
  tracker.SetDnsCacheProcess(5002);
  auto action2 = tracker.GetAction(dnsProc2.ProcessId);
  ASSERT_TRUE(action2.has_value());
  ASSERT_TRUE(std::holds_alternative<Interface::SplitRoute>(*action2));
  EXPECT_EQ(std::get<Interface::SplitRoute>(*action2).Rules.lock(), dnsCacheSplitRule);

  // Previous process falls back to normal path rule evaluation
  auto oldAction = tracker.GetAction(dnsProc1.ProcessId);
  ASSERT_TRUE(oldAction.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(*oldAction));
}

#include <algorithm>
#include <memory>
#include <variant>

#include <gtest/gtest.h>

#include "PolicyRegistry.hpp"
#include "SplitRule.hpp"

using namespace gh;
using namespace gh::policy;

class TestPolicyRegistry : public ::testing::Test {
protected:
  PolicyRegistry registry;

  void SetUp() override { registry.Clear(); }

  void TearDown() override { registry.Clear(); }
};

TEST_F(TestPolicyRegistry, RegistryPathMatching) {
  PolicyRegistry& reg = registry;

  Interface::ProcessPolicy bypassRule{
      .Action = Interface::ByPassRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\Windows\\notepad.exe"},
  };
  Interface::ProcessPolicy endpointRule{
      .Action = Interface::EndpointRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\Program Files\\Git\\bin\\git.exe"},
  };

  EXPECT_TRUE(reg.AddPathRule(bypassRule).has_value());
  EXPECT_TRUE(reg.AddPathRule(endpointRule).has_value());

  // Reject non-PathRuleOrigin
  Interface::ProcessPolicy explicitRule{
      .Action = Interface::ByPassRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 123},
  };
  EXPECT_FALSE(reg.AddPathRule(explicitRule).has_value());

  auto match1 = reg.GetRuleForPath("C:\\Windows\\notepad.exe");
  ASSERT_TRUE(match1.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>((*match1)->Action));
  EXPECT_EQ((*match1)->Scope, Interface::ProcessPolicy::PolicyScope::SingleProcess);
  ASSERT_TRUE(std::holds_alternative<Interface::ProcessPolicy::PathRuleOrigin>((*match1)->Origin));
  EXPECT_EQ(std::get<Interface::ProcessPolicy::PathRuleOrigin>((*match1)->Origin).SourcePath,
            "C:\\Windows\\notepad.exe");

  auto match3 = reg.GetRuleForPath("C:\\Program Files\\Git\\bin\\git.exe");
  ASSERT_TRUE(match3.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>((*match3)->Action));
  EXPECT_EQ((*match3)->Scope, Interface::ProcessPolicy::PolicyScope::ProcessSubtree);

  auto match4 = reg.GetRuleForPath("C:\\Windows\\explorer.exe");
  EXPECT_FALSE(match4.has_value());
}

TEST_F(TestPolicyRegistry, PolicyRuleToStringFormat) {
  Interface::ProcessPolicy bypassRule{
      .Action = Interface::ByPassRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\a.exe"},
  };
  EXPECT_EQ(PolicyRuleToString(bypassRule), "Rule(Action=ByPass, Scope=SingleProcess, Origin=Path[C:\\a.exe])");

  Interface::ProcessPolicy endpointRule{
      .Action = Interface::EndpointRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 42},
  };
  EXPECT_EQ(PolicyRuleToString(endpointRule), "Rule(Action=Endpoint[Invalid], Scope=ProcessSubtree, Origin=Explicit[42])");

  Interface::ProcessPolicy invalidSplitRule{
      .Action = Interface::SplitRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::SystemOrigin{.SourceProcess = 7},
  };
  EXPECT_EQ(PolicyRuleToString(invalidSplitRule), "Rule(Action=Split[Invalid], Scope=ProcessSubtree, Origin=System[7])");

  auto unnamedSplitRule = std::make_shared<SplitRule>();
  Interface::ProcessPolicy validUnnamedSplitRule{
      .Action = Interface::SplitRoute{.Rules = unnamedSplitRule},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::SystemOrigin{.SourceProcess = 8},
  };
  EXPECT_EQ(PolicyRuleToString(validUnnamedSplitRule), "Rule(Action=Split, Scope=ProcessSubtree, Origin=System[8])");

  auto namedSplitRule = std::make_shared<SplitRule>("DnsCache");
  Interface::ProcessPolicy validNamedSplitRule{
      .Action = Interface::SplitRoute{.Rules = namedSplitRule},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::SystemOrigin{.SourceProcess = 9},
  };
  EXPECT_EQ(PolicyRuleToString(validNamedSplitRule),
            "Rule(Action=Split[DnsCache], Scope=SingleProcess, Origin=System[9])");

  Interface::ProcessPolicy invalidDnsRule{
      .Action = Interface::DnsForwardRoute{},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::LaunchOrigin{.ImagePath = "C:\\tool.exe"},
  };
  EXPECT_EQ(PolicyRuleToString(invalidDnsRule),
            "Rule(Action=DnsForward[Invalid], Scope=SingleProcess, Origin=Launch[C:\\tool.exe])");
}

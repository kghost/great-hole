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

  Interface::ProcessPolicy bypassRule{.Action = Interface::ByPassRoute{}, .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess};
  Interface::ProcessPolicy discardRule{.Action = Interface::EndpointRoute{}, .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree};

  reg.AddPathRule("C:\\Windows\\notepad.exe", bypassRule);
  reg.AddPathRule("C:\\Program Files\\Git\\bin\\git.exe", discardRule);

  auto match1 = reg.GetRuleForPath("C:\\Windows\\notepad.exe");
  ASSERT_TRUE(match1.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(match1->Action));
  EXPECT_EQ(match1->Scope, Interface::ProcessPolicy::PolicyScope::SingleProcess);

  auto match3 = reg.GetRuleForPath("C:\\Program Files\\Git\\bin\\git.exe");
  ASSERT_TRUE(match3.has_value());
  EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(match3->Action));
  EXPECT_EQ(match3->Scope, Interface::ProcessPolicy::PolicyScope::ProcessSubtree);

  auto match4 = reg.GetRuleForPath("C:\\Windows\\explorer.exe");
  EXPECT_FALSE(match4.has_value());
}

TEST_F(TestPolicyRegistry, GetAllPolicies) {
  PolicyRegistry& reg = registry;

  Interface::ProcessPolicy bypassRule{.Action = Interface::ByPassRoute{}, .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess};
  Interface::ProcessPolicy discardRule{.Action = Interface::EndpointRoute{}, .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree};

  reg.AddPathRule("C:\\Windows\\notepad.exe", bypassRule);
  reg.AddPathRule("C:\\Program Files\\Git\\bin\\git.exe", discardRule);

  const auto& policies = reg.GetAllPolicies();
  EXPECT_EQ(policies.size(), 2);
  EXPECT_TRUE(policies.contains("C:\\Windows\\notepad.exe"));
  EXPECT_TRUE(policies.contains("C:\\Program Files\\Git\\bin\\git.exe"));
}

TEST_F(TestPolicyRegistry, PolicyRuleToStringFormat) {
  Interface::ProcessPolicy bypassRule{.Action = Interface::ByPassRoute{}, .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess};
  EXPECT_EQ(PolicyRuleToString(bypassRule), "Rule(Action=ByPass, Scope=SingleProcess)");

  Interface::ProcessPolicy endpointRule{.Action = Interface::EndpointRoute{}, .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree};
  EXPECT_EQ(PolicyRuleToString(endpointRule), "Rule(Action=Endpoint[Invalid], Scope=ProcessSubtree)");

  Interface::ProcessPolicy invalidSplitRule{.Action = Interface::SplitRoute{}, .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree};
  EXPECT_EQ(PolicyRuleToString(invalidSplitRule), "Rule(Action=Split[Invalid], Scope=ProcessSubtree)");

  auto unnamedSplitRule = std::make_shared<SplitRule>();
  Interface::ProcessPolicy validUnnamedSplitRule{.Action = Interface::SplitRoute{.Rules = unnamedSplitRule},
                                   .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree};
  EXPECT_EQ(PolicyRuleToString(validUnnamedSplitRule), "Rule(Action=Split, Scope=ProcessSubtree)");

  auto namedSplitRule = std::make_shared<SplitRule>("DnsCache");
  Interface::ProcessPolicy validNamedSplitRule{.Action = Interface::SplitRoute{.Rules = namedSplitRule},
                                 .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess};
  EXPECT_EQ(PolicyRuleToString(validNamedSplitRule), "Rule(Action=Split[DnsCache], Scope=SingleProcess)");

  Interface::ProcessPolicy invalidDnsRule{.Action = Interface::DnsForwardRoute{}, .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess};
  EXPECT_EQ(PolicyRuleToString(invalidDnsRule), "Rule(Action=DnsForward[Invalid], Scope=SingleProcess)");
}

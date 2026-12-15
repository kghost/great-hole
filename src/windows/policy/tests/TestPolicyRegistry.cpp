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

  PolicyRule bypassRule{.Action = PolicyRule::ByPassRoute{}, .Scope = PolicyScope::SingleProcess};
  PolicyRule discardRule{.Action = PolicyRule::EndpointRoute{}, .Scope = PolicyScope::ProcessSubtree};

  reg.AddPathRule("C:\\Windows\\notepad.exe", bypassRule);
  reg.AddPathRule("C:\\Program Files\\Git\\bin\\git.exe", discardRule);

  auto match1 = reg.GetRuleForPath("C:\\Windows\\notepad.exe");
  ASSERT_TRUE(match1.has_value());
  EXPECT_TRUE(std::holds_alternative<PolicyRule::ByPassRoute>(match1->Action));
  EXPECT_EQ(match1->Scope, PolicyScope::SingleProcess);

  auto match3 = reg.GetRuleForPath("C:\\Program Files\\Git\\bin\\git.exe");
  ASSERT_TRUE(match3.has_value());
  EXPECT_TRUE(std::holds_alternative<PolicyRule::EndpointRoute>(match3->Action));
  EXPECT_EQ(match3->Scope, PolicyScope::ProcessSubtree);

  auto match4 = reg.GetRuleForPath("C:\\Windows\\explorer.exe");
  EXPECT_FALSE(match4.has_value());
}

TEST_F(TestPolicyRegistry, GetAllPolicies) {
  PolicyRegistry& reg = registry;

  PolicyRule bypassRule{.Action = PolicyRule::ByPassRoute{}, .Scope = PolicyScope::SingleProcess};
  PolicyRule discardRule{.Action = PolicyRule::EndpointRoute{}, .Scope = PolicyScope::ProcessSubtree};

  reg.AddPathRule("C:\\Windows\\notepad.exe", bypassRule);
  reg.AddPathRule("C:\\Program Files\\Git\\bin\\git.exe", discardRule);

  const auto& policies = reg.GetAllPolicies();
  EXPECT_EQ(policies.size(), 2);
  EXPECT_TRUE(policies.contains("C:\\Windows\\notepad.exe"));
  EXPECT_TRUE(policies.contains("C:\\Program Files\\Git\\bin\\git.exe"));
}

TEST_F(TestPolicyRegistry, PolicyRuleToStringFormat) {
  PolicyRule bypassRule{.Action = PolicyRule::ByPassRoute{}, .Scope = PolicyScope::SingleProcess};
  EXPECT_EQ(PolicyRuleToString(bypassRule), "Rule(Action=ByPass, Scope=SingleProcess)");

  PolicyRule endpointRule{.Action = PolicyRule::EndpointRoute{}, .Scope = PolicyScope::ProcessSubtree};
  EXPECT_EQ(PolicyRuleToString(endpointRule), "Rule(Action=Endpoint[Invalid], Scope=ProcessSubtree)");

  PolicyRule invalidSplitRule{.Action = PolicyRule::SplitRoute{}, .Scope = PolicyScope::ProcessSubtree};
  EXPECT_EQ(PolicyRuleToString(invalidSplitRule), "Rule(Action=Split[Invalid], Scope=ProcessSubtree)");

  auto unnamedSplitRule = std::make_shared<SplitRule>();
  PolicyRule validUnnamedSplitRule{.Action = PolicyRule::SplitRoute{.Rules = unnamedSplitRule},
                                   .Scope = PolicyScope::ProcessSubtree};
  EXPECT_EQ(PolicyRuleToString(validUnnamedSplitRule), "Rule(Action=Split, Scope=ProcessSubtree)");

  auto namedSplitRule = std::make_shared<SplitRule>("DnsCache");
  PolicyRule validNamedSplitRule{.Action = PolicyRule::SplitRoute{.Rules = namedSplitRule},
                                 .Scope = PolicyScope::SingleProcess};
  EXPECT_EQ(PolicyRuleToString(validNamedSplitRule), "Rule(Action=Split[DnsCache], Scope=SingleProcess)");

  PolicyRule invalidDnsRule{.Action = PolicyRule::DnsForwardRoute{}, .Scope = PolicyScope::SingleProcess};
  EXPECT_EQ(PolicyRuleToString(invalidDnsRule), "Rule(Action=DnsForward[Invalid], Scope=SingleProcess)");
}

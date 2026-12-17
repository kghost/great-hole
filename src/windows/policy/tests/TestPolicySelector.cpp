#include <memory>
#include <variant>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Coroutine.hpp"
#include "Fiber.hpp"
#include "InterfaceWin32.hpp"
#include "Manager.hpp"
#include "PolicyRegistry.hpp"
#include "PolicySelector.hpp"
#include "VpnClient.hpp"
#include "SplitRule.hpp"

using namespace gh;
using namespace gh::policy;

class TestPolicySelector : public ::testing::Test {
protected:
  void SetUp() override {}
  void TearDown() override {}
};

// Case 1: Best Case (F -> Pr -> P)
TEST_F(TestPolicySelector, OutOfOrder_F_Pr_P) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  PolicyRegistry reg;
  boost::asio::any_io_executor asioExecutor = ioContext.get_executor();
  PolicySelector selector(asioExecutor, reg, std::weak_ptr<SplitRule>{});

  auto session = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "test-endpoint");
  Interface::ProcessPolicy endpointRule{
      .Action = Interface::EndpointRoute{session},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\endpoint.exe"},
  };
  ASSERT_TRUE(reg.AddPathRule(endpointRule).has_value());

  auto localIp = boost::asio::ip::make_address("127.0.0.1").to_v4();
  auto remoteIp = boost::asio::ip::make_address("8.8.8.8").to_v4();
  ConnectionTracker::Ip4TcpKey key{
      .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 12345, .RemotePort = 443};
  DWORD pid = 3000;

  bool testDone = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    // 1. Process starts/policy resolved
    const auto& node = selector.GetProcessTreeTracker().AddProcess(1001, 0, pid, "C:\\App\\endpoint.exe");

    // 2. Flow establishing Sequence Number
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(key).value(), node.ProcessId);

    // 3. Packet arrives
    auto resolvedPolicy = selector.ResolveProcessPolicy(key);
    EXPECT_TRUE(resolvedPolicy.has_value());
    if (resolvedPolicy.has_value()) {
      const auto& resolved = (*resolvedPolicy)->Action;

      // Verification
      EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(resolved));
      if (std::holds_alternative<Interface::EndpointRoute>(resolved)) {
        EXPECT_EQ(std::get<Interface::EndpointRoute>(resolved).Endpoint.lock(), session);
      }
    }

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

// Case 2: Matched process without any rule defaults to Bypass mark
TEST_F(TestPolicySelector, UnmatchedProcessDefaultsToBypass) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  PolicyRegistry reg;
  boost::asio::any_io_executor asioExecutor = ioContext.get_executor();
  PolicySelector selector(asioExecutor, reg, std::weak_ptr<SplitRule>{});

  auto localIp = boost::asio::ip::make_address("127.0.0.1").to_v4();
  auto remoteIp = boost::asio::ip::make_address("8.8.8.8").to_v4();
  ConnectionTracker::Ip4TcpKey key{
      .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 12345, .RemotePort = 443};
  DWORD pid = 3000;

  bool testDone = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    // 1. Process starts with no matching rule
    const auto& node = selector.GetProcessTreeTracker().AddProcess(1001, 0, pid, "C:\\App\\unmatched.exe");

    // 2. Flow establishing Sequence Number
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(key).value(), node.ProcessId);

    // 3. Packet arrives -> returns std::nullopt (RoutingModeWinDivert maps to Bypass)
    auto resolved = selector.ResolveProcessPolicy(key);

    // Verification
    EXPECT_FALSE(resolved.has_value());

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

// Case 3: Unknown Flow / Packet without Flow mapping defaults to Bypass mark
TEST_F(TestPolicySelector, UnmappedFlowDefaultsToBypass) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  PolicyRegistry reg;
  boost::asio::any_io_executor asioExecutor = ioContext.get_executor();
  PolicySelector selector(asioExecutor, reg, std::weak_ptr<SplitRule>{});

  auto localIp = boost::asio::ip::make_address("127.0.0.1").to_v4();
  auto remoteIp = boost::asio::ip::make_address("8.8.8.8").to_v4();
  ConnectionTracker::Ip4TcpKey key{
      .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 54321, .RemotePort = 443};

  bool testDone = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto resolved = selector.ResolveProcessPolicy(key);
    EXPECT_FALSE(resolved.has_value());

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

namespace {

class MockSplitCallback : public SplitRule::Callback {
public:
  MockSplitCallback(uint16_t matchPort, Interface::RoutingAction action)
      : _MatchPort(matchPort), _Action(std::move(action)) {}

  [[nodiscard]] auto Resolve(const ConnectionTracker::ConnectionKey& key) const
      -> std::optional<Interface::RoutingAction> override {
    if (const auto* udp4 = std::get_if<ConnectionTracker::Ip4UdpKey>(&key)) {
      if (udp4->LocalPort == _MatchPort) {
        return _Action;
      }
    } else if (const auto* udp6 = std::get_if<ConnectionTracker::Ip6UdpKey>(&key)) {
      if (udp6->LocalPort == _MatchPort) {
        return _Action;
      }
    }
    return std::nullopt;
  }

private:
  uint16_t _MatchPort;
  Interface::RoutingAction _Action;
};

} // namespace

TEST_F(TestPolicySelector, SplitRouteResolvesTunnelAndDnsCallbacksAndFallsBackToBypass) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto splitRule = std::make_shared<SplitRule>();
  PolicyRegistry reg;
  boost::asio::any_io_executor asioExecutor = ioContext.get_executor();
  PolicySelector selector(asioExecutor, reg, splitRule);

  auto session = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "vpn-dns-endpoint");
  MockSplitCallback tunnelCallback(40000, Interface::ByPassRoute{});
  MockSplitCallback dnsEndpointCallback(50001, Interface::EndpointRoute{session});
  MockSplitCallback dnsDiscardCallback(50002, Interface::DiscardRoute{});

  splitRule->AddCallback(tunnelCallback);
  splitRule->AddCallback(dnsEndpointCallback);
  splitRule->AddCallback(dnsDiscardCallback);

  Interface::ProcessPolicy vpnRule{
      .Action = Interface::SplitRoute{.Rules = splitRule},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\vpn.exe"},
  };
  ASSERT_TRUE(reg.AddPathRule(vpnRule).has_value());

  auto localIp = boost::asio::ip::make_address("127.0.0.1").to_v4();
  auto remoteIp = boost::asio::ip::make_address("8.8.8.8").to_v4();
  DWORD pid = 4200;

  auto resolveAction = [&](const ConnectionTracker::ConnectionKey& k) -> Interface::RoutingAction {
    auto policy = selector.ResolveProcessPolicy(k);
    EXPECT_TRUE(policy.has_value());
    if (!policy.has_value()) {
      return Interface::ByPassRoute{};
    }
    if (const auto* sr = std::get_if<Interface::SplitRoute>(&(*policy)->Action)) {
      return SplitRule::ResolveRoute(*sr, k);
    }
    return (*policy)->Action;
  };

  bool testDone = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    const auto& node = selector.GetProcessTreeTracker().AddProcess(2001, 0, pid, "C:\\App\\vpn.exe");

    // 1. Tunnel UDP port -> ByPassRoute
    ConnectionTracker::Ip4UdpKey tunnelKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 40000, .RemotePort = 8443};
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(tunnelKey).value(), node.ProcessId);
    auto resolvedTunnel = resolveAction(tunnelKey);
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(resolvedTunnel));

    // 2. DNS upstream port 50001 -> EndpointRoute
    ConnectionTracker::Ip4UdpKey dnsKey1{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 50001, .RemotePort = 53};
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(dnsKey1).value(), node.ProcessId);
    auto resolvedDns1 = resolveAction(dnsKey1);
    EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(resolvedDns1));
    if (std::holds_alternative<Interface::EndpointRoute>(resolvedDns1)) {
      EXPECT_EQ(std::get<Interface::EndpointRoute>(resolvedDns1).Endpoint.lock(), session);
    }

    // 3. DNS upstream port 50002 -> DiscardRoute
    ConnectionTracker::Ip4UdpKey dnsKey2{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 50002, .RemotePort = 53};
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(dnsKey2).value(), node.ProcessId);
    auto resolvedDns2 = resolveAction(dnsKey2);
    EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(resolvedDns2));

    // 4. Unmatched UDP port -> fallback ByPassRoute
    ConnectionTracker::Ip4UdpKey otherUdpKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 60000, .RemotePort = 123};
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(otherUdpKey).value(),
                                                         node.ProcessId);
    auto resolvedOtherUdp = resolveAction(otherUdpKey);
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(resolvedOtherUdp));

    // 5. TCP connection on same port 50001 -> fallback ByPassRoute (since only UDP ports match)
    ConnectionTracker::Ip4TcpKey tcpKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 50001, .RemotePort = 443};
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(tcpKey).value(), node.ProcessId);
    auto resolvedTcp = resolveAction(tcpKey);
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(resolvedTcp));

    // 6. After removing dnsEndpointCallback, port 50001 falls back to ByPassRoute
    splitRule->RemoveCallback(dnsEndpointCallback);
    auto resolvedAfterRemove = resolveAction(dnsKey1);
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(resolvedAfterRemove));

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

TEST_F(TestPolicySelector, DnsCacheSplitRuleResolvesUdp53AndDohActions) {
  class MockDnsCacheCallback : public SplitRule::Callback {
  public:
    MockDnsCacheCallback(std::weak_ptr<DnsPacketEndpoint> listener, Interface::RoutingAction dohAction)
        : _Listener(std::move(listener)), _DohAction(std::move(dohAction)) {}

    [[nodiscard]] auto Resolve(const ConnectionTracker::ConnectionKey& key) const
        -> std::optional<Interface::RoutingAction> override {
      if (const auto* udp = std::get_if<ConnectionTracker::Ip4UdpKey>(&key)) {
        if (udp->RemotePort == 53) {
          return Interface::DnsForwardRoute{.Listener = _Listener};
        }
        if (udp->RemotePort == 443) {
          return _DohAction;
        }
      } else if (const auto* tcp = std::get_if<ConnectionTracker::Ip4TcpKey>(&key)) {
        if (tcp->RemotePort == 443 || tcp->RemotePort == 853) {
          return _DohAction;
        }
      }
      return std::nullopt;
    }

  private:
    std::weak_ptr<DnsPacketEndpoint> _Listener;
    Interface::RoutingAction _DohAction;
  };

  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto vpnSplitRule = std::make_shared<SplitRule>();
  auto dnsCacheSplitRule = std::make_shared<SplitRule>();
  auto listenerSentinel = std::make_shared<int>(1);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  std::shared_ptr<DnsPacketEndpoint> dnsListener(
      listenerSentinel, reinterpret_cast<DnsPacketEndpoint*>(listenerSentinel.get()));
  auto session = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "vpn-doh-endpoint");

  MockDnsCacheCallback dnsCallback(dnsListener, Interface::EndpointRoute{session});
  dnsCacheSplitRule->AddCallback(dnsCallback);

  PolicyRegistry reg;
  boost::asio::any_io_executor asioExecutor = ioContext.get_executor();
  PolicySelector selector(asioExecutor, reg, vpnSplitRule);

  const auto localIp = boost::asio::ip::make_address("192.168.1.10").to_v4();
  const auto remoteIp = boost::asio::ip::make_address("1.1.1.1").to_v4();
  const DWORD dnsCachePid = 5353;

  auto resolveAction = [&](const ConnectionTracker::ConnectionKey& k) -> Interface::RoutingAction {
    auto policy = selector.ResolveProcessPolicy(k);
    EXPECT_TRUE(policy.has_value());
    if (!policy.has_value()) {
      return Interface::ByPassRoute{};
    }
    if (const auto* sr = std::get_if<Interface::SplitRoute>(&(*policy)->Action)) {
      return SplitRule::ResolveRoute(*sr, k);
    }
    return (*policy)->Action;
  };

  bool testDone = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    const auto& node =
        selector.GetProcessTreeTracker().AddProcess(3001, 0, dnsCachePid, "C:\\Windows\\System32\\svchost.exe");
    auto regRes = selector.GetProcessTreeTracker().RegisterProcessPolicy(Interface::ProcessPolicy{
        .Action = Interface::SplitRoute{.Rules = dnsCacheSplitRule},
        .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
        .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = node.ProcessSequence},
    });
    EXPECT_TRUE(regRes.has_value());

    // 1. UDP:53 -> DnsForwardRoute
    ConnectionTracker::Ip4UdpKey dnsKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 51000, .RemotePort = 53};
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(dnsKey).value(), node.ProcessId);
    auto resolvedDns = resolveAction(dnsKey);
    EXPECT_TRUE(std::holds_alternative<Interface::DnsForwardRoute>(resolvedDns));
    if (std::holds_alternative<Interface::DnsForwardRoute>(resolvedDns)) {
      EXPECT_EQ(std::get<Interface::DnsForwardRoute>(resolvedDns).Listener.lock(), dnsListener);
    }

    // 2. TCP:443 (DoH) -> EndpointRoute
    ConnectionTracker::Ip4TcpKey dohTcpKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 51001, .RemotePort = 443};
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(dohTcpKey).value(),
                                                         node.ProcessId);
    auto resolvedDohTcp = resolveAction(dohTcpKey);
    EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(resolvedDohTcp));
    if (std::holds_alternative<Interface::EndpointRoute>(resolvedDohTcp)) {
      EXPECT_EQ(std::get<Interface::EndpointRoute>(resolvedDohTcp).Endpoint.lock(), session);
    }

    // 3. UDP:443 (DoH/QUIC) -> EndpointRoute
    ConnectionTracker::Ip4UdpKey dohUdpKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 51002, .RemotePort = 443};
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(dohUdpKey).value(),
                                                         node.ProcessId);
    auto resolvedDohUdp = resolveAction(dohUdpKey);
    EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(resolvedDohUdp));

    // 4. Other port -> ByPassRoute
    ConnectionTracker::Ip4UdpKey otherKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 51003, .RemotePort = 123};
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(otherKey).value(), node.ProcessId);
    auto resolvedOther = resolveAction(otherKey);
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(resolvedOther));

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

TEST_F(TestPolicySelector, ResolveProcessPolicyPreservesAndInheritsDnsPolicy) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  PolicyRegistry reg;
  boost::asio::any_io_executor asioExecutor = ioContext.get_executor();
  PolicySelector selector(asioExecutor, reg, std::weak_ptr<SplitRule>{});

  auto session = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "dns-policy-endpoint");
  auto dnsSession = std::make_shared<VpnClientSession>(UdpDynMux::PskType{}, "dns-only-endpoint");
  Interface::ProcessPolicy parentRule{
      .Action = Interface::EndpointRoute{session},
      .Scope = Interface::ProcessPolicy::PolicyScope::ProcessSubtree,
      .DnsPolicy = Interface::ProcessPolicy::Dns{
          .Ip4DnsServers = {Interface::Ip4Address{.Bytes = {1, 1, 1, 1}}},
          .Ip6DnsServers = {Interface::Ip6Address{.Bytes = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
                                                            0x11, 0x11}}},
          .Endpoint = dnsSession,
      },
      .Origin = Interface::ProcessPolicy::PathRuleOrigin{.SourcePath = "C:\\App\\browser.exe"},
  };
  ASSERT_TRUE(reg.AddPathRule(parentRule).has_value());

  const auto localIp = boost::asio::ip::make_address("192.168.1.10").to_v4();
  const auto remoteIp = boost::asio::ip::make_address("192.168.1.1").to_v4();
  ConnectionTracker::Ip4UdpKey key{
      .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = 52000, .RemotePort = 53};

  bool testDone = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    const auto& parentNode = selector.GetProcessTreeTracker().AddProcess(4001, 0, 6001, "C:\\App\\browser.exe");
    const auto& childNode =
        selector.GetProcessTreeTracker().AddProcess(4002, parentNode.ProcessSequence, 6002, "C:\\App\\helper.exe");
    co_await selector.GetFlowTracker().OnFlowEstablished(FlowTracker::ToFlowExactKey(key).value(), childNode.ProcessId);

    auto resolved = selector.ResolveProcessPolicy(key);
    EXPECT_TRUE(resolved.has_value());
    if (resolved.has_value()) {
      EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>((*resolved)->Action));
      EXPECT_TRUE((*resolved)->DnsPolicy.has_value());
      if ((*resolved)->DnsPolicy.has_value()) {
        EXPECT_EQ((*resolved)->DnsPolicy->Ip4DnsServers.size(), 1U);
        EXPECT_EQ((*resolved)->DnsPolicy->Ip4DnsServers[0], (Interface::Ip4Address{.Bytes = {1, 1, 1, 1}}));
        EXPECT_EQ((*resolved)->DnsPolicy->Ip6DnsServers.size(), 1U);
        EXPECT_EQ((*resolved)->DnsPolicy->Endpoint.lock(), dnsSession);
      }
    }

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

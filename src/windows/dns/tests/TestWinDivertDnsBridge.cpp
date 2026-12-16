#include <memory>
#include <optional>
#include <set>
#include <string>
#include <variant>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "EndpointUdpDynMux.hpp"
#include "InterfaceCommonTypes.hpp"
#include "InterfaceWin32.hpp"
#include "Manager.hpp"
#include "SplitRule.hpp"
#include "VpnClient.hpp"
#include "WinDivertDnsBridge.hpp"
#include "WindowsSystemDnsMonitor.hpp"

namespace gh::windows::dns::tests {

namespace {

class StubSystemDnsMonitor : public WindowsSystemDnsMonitor {
public:
  std::set<boost::asio::ip::address_v4> Servers4;
  std::set<boost::asio::ip::address_v6> Servers6;

  [[nodiscard]] auto IsSystemDnsServer(const boost::asio::ip::address_v4& address) const -> bool override {
    return Servers4.contains(address);
  }
  [[nodiscard]] auto IsSystemDnsServer(const boost::asio::ip::address_v6& address) const -> bool override {
    return Servers6.contains(address);
  }
};

class DummyDnsCallbacks : public Interface::DnsForwarderCallbacks {
public:
  void OnDnsQueryResult(const std::string& /*upstream*/, const std::string& /*domain*/,
                        DnsQueryResult /*results*/) override {}
};

auto MakeTestSession(const std::string& addr) -> std::shared_ptr<VpnClientSession> {
  UdpDynMux::PskType psk{};
  return std::make_shared<VpnClientSession>(psk, addr);
}

} // namespace

TEST(WinDivertDnsBridgeTest, Scenario1DnsCacheSplitRuleMatchingAndLifecycle) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool testDone = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    StubSystemDnsMonitor dnsMonitor;
    const auto sysDns4 = boost::asio::ip::make_address_v4("192.168.1.1");
    const auto nonSysDns4 = boost::asio::ip::make_address_v4("8.8.8.8");
    const auto sysDns6 = boost::asio::ip::make_address_v6("fe80::1");
    const auto nonSysDns6 = boost::asio::ip::make_address_v6("2001:4860:4860::8888");
    dnsMonitor.Servers4.insert(sysDns4);
    dnsMonitor.Servers6.insert(sysDns6);

    auto vpnSplitRule = std::make_shared<SplitRule>("Vpn");
    auto dnsCacheSplitRule = std::make_shared<SplitRule>("DnsCache");
    auto dohSession = MakeTestSession("127.0.0.1:51820");

    Interface::WinDivertDnsConfiguration config{
        .ForwarderConfig = {},
        .DohAction = Interface::EndpointRoute{.Endpoint = dohSession},
    };
    DummyDnsCallbacks callbacks;

    auto bridge = std::make_shared<WinDivertDnsBridge>(io.get_executor(), dnsMonitor, vpnSplitRule, dnsCacheSplitRule,
                                                       std::move(config), callbacks);
    auto errStart = co_await bridge->Start();
    EXPECT_FALSE(errStart);

    const auto local4 = boost::asio::ip::make_address_v4("192.168.1.50");
    const auto local6 = boost::asio::ip::make_address_v6("fe80::50");

    // UDP:53 to system DNS -> DnsForwardRoute
    auto udp53Sys4 = dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4UdpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 50000, .RemotePort = 53});
    EXPECT_TRUE(std::holds_alternative<Interface::DnsForwardRoute>(udp53Sys4));
    if (std::holds_alternative<Interface::DnsForwardRoute>(udp53Sys4)) {
      EXPECT_NE(std::get<Interface::DnsForwardRoute>(udp53Sys4).Listener.lock(), nullptr);
    }

    auto udp53Sys6 = dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip6UdpKey{.LocalAddress = local6, .RemoteAddress = sysDns6, .LocalPort = 50001, .RemotePort = 53});
    EXPECT_TRUE(std::holds_alternative<Interface::DnsForwardRoute>(udp53Sys6));

    // TCP:53 to system DNS -> DiscardRoute
    EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4TcpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 50002, .RemotePort = 53})));
    EXPECT_TRUE(std::holds_alternative<Interface::DiscardRoute>(dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip6TcpKey{.LocalAddress = local6, .RemoteAddress = sysDns6, .LocalPort = 50003, .RemotePort = 53})));

    // DoH (TCP/UDP:443) and DoT (TCP:853) to system DNS -> DohAction (EndpointRoute)
    auto dohTcp4 = dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4TcpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 50004, .RemotePort = 443});
    EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(dohTcp4));
    auto dohUdp6 = dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip6UdpKey{.LocalAddress = local6, .RemoteAddress = sysDns6, .LocalPort = 50005, .RemotePort = 443});
    EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(dohUdp6));
    auto dotTcp4 = dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4TcpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 50006, .RemotePort = 853});
    EXPECT_TRUE(std::holds_alternative<Interface::EndpointRoute>(dotTcp4));

    // Non-system DNS IPs -> ByPassRoute for UDP:53, TCP:53, DoH, DoT
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4UdpKey{.LocalAddress = local4, .RemoteAddress = nonSysDns4, .LocalPort = 50010, .RemotePort = 53})));
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4TcpKey{.LocalAddress = local4, .RemoteAddress = nonSysDns4, .LocalPort = 50011, .RemotePort = 53})));
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4TcpKey{.LocalAddress = local4, .RemoteAddress = nonSysDns4, .LocalPort = 50012, .RemotePort = 443})));
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip6UdpKey{.LocalAddress = local6, .RemoteAddress = nonSysDns6, .LocalPort = 50013, .RemotePort = 53})));

    // Non-DNS port on system DNS IP -> ByPassRoute
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4UdpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 50014, .RemotePort = 123})));

    // Dynamic system DNS update reflected immediately on the fly
    dnsMonitor.Servers4.insert(nonSysDns4);
    EXPECT_TRUE(std::holds_alternative<Interface::DnsForwardRoute>(dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4UdpKey{.LocalAddress = local4, .RemoteAddress = nonSysDns4, .LocalPort = 50015, .RemotePort = 53})));

    EXPECT_FALSE(co_await bridge->Stop());
    // After stop, callback is unregistered -> ByPassRoute
    EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(dnsCacheSplitRule->Resolve(
        ConnectionTracker::Ip4UdpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 50016, .RemotePort = 53})));

    testDone = true;
    co_return;
  });

  io.run();
  EXPECT_TRUE(testDone);
}

TEST(WinDivertDnsBridgeTest, RejectsInvalidListenerConfiguration) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool testDone = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    StubSystemDnsMonitor dnsMonitor;
    DummyDnsCallbacks callbacks;
    Interface::WinDivertDnsConfiguration config{
        .ForwarderConfig =
            {
                .Listeners =
                    {
                        Interface::DnsListenerConfiguration{
                            .LocalEndpoint = {.Address = Interface::Ip4Address{{127, 0, 0, 1}}, .Port = 5353},
                        },
                    },
            },
    };
    auto bridge = std::make_shared<WinDivertDnsBridge>(io.get_executor(), dnsMonitor, std::weak_ptr<SplitRule>{},
                                                       std::weak_ptr<SplitRule>{}, std::move(config), callbacks);
    auto err = co_await bridge->Start();
    EXPECT_EQ(err, std::make_error_code(std::errc::invalid_argument));
    testDone = true;
    co_return;
  });

  io.run();
  EXPECT_TRUE(testDone);
}

TEST(WinDivertDnsBridgeTest, Scenario2ProcessDnsPolicyFullNatAndFallbacks) {
  boost::asio::io_context io;
  StubSystemDnsMonitor dnsMonitor;
  const auto sysDns4 = boost::asio::ip::make_address_v4("192.168.1.1");
  const auto nonSysDns4 = boost::asio::ip::make_address_v4("8.8.8.8");
  const auto sysDns6 = boost::asio::ip::make_address_v6("fd00::1");
  const auto nonSysDns6 = boost::asio::ip::make_address_v6("2001:4860:4860::8888");
  dnsMonitor.Servers4.insert(sysDns4);
  dnsMonitor.Servers6.insert(sysDns6);

  DummyDnsCallbacks callbacks;
  WinDivertDnsBridge bridge(io.get_executor(), dnsMonitor, std::weak_ptr<SplitRule>{}, std::weak_ptr<SplitRule>{},
                            Interface::WinDivertDnsConfiguration{}, callbacks);

  const auto local4 = boost::asio::ip::make_address_v4("192.168.1.50");
  const auto local6 = boost::asio::ip::make_address_v6("fd00::50");
  const auto tun4 = boost::asio::ip::make_address_v4("10.0.0.2");
  const auto tun6 = boost::asio::ip::make_address_v6("2001:db8::2");

  auto sessionA = MakeTestSession("127.0.0.1:51820");
  auto sessionB = MakeTestSession("127.0.0.1:51821");

  Interface::ProcessPolicy::Dns dualStackPolicy{
      .Ip4DnsServers = {Interface::Ip4Address{{1, 1, 1, 1}}},
      .Ip6DnsServers = {Interface::Ip6Address{{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}}},
      .Endpoint = sessionA,
  };

  // IPv4 UDP:53 to system DNS -> FullNat4
  auto actUdp4 = bridge.SelectProcessDnsAction(
      ConnectionTracker::Ip4UdpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 51000, .RemotePort = 53},
      dualStackPolicy, tun4, tun6);
  ASSERT_TRUE(actUdp4.has_value());
  ASSERT_TRUE(std::holds_alternative<ConnectionTracker::Selector::Action::FullNat4>(actUdp4->Nat));
  const auto& nat4 = std::get<ConnectionTracker::Selector::Action::FullNat4>(actUdp4->Nat);
  EXPECT_EQ(nat4.LocalAddress, tun4);
  EXPECT_EQ(nat4.RemoteAddress, boost::asio::ip::make_address_v4("1.1.1.1"));
  EXPECT_FALSE(nat4.RemotePort.has_value());
  auto markUdp4 = std::dynamic_pointer_cast<VpnClient::Mark>(actUdp4->Mark);
  ASSERT_NE(markUdp4, nullptr);
  ASSERT_TRUE(std::holds_alternative<VpnClient::Mark::RouteVia>(markUdp4->GetValue()));
  EXPECT_EQ(std::get<VpnClient::Mark::RouteVia>(markUdp4->GetValue()).Endpoint.lock(), sessionA);

  // IPv4 TCP:53 to system DNS -> FullNat4
  auto actTcp4 = bridge.SelectProcessDnsAction(
      ConnectionTracker::Ip4TcpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 51001, .RemotePort = 53},
      dualStackPolicy, tun4, tun6);
  ASSERT_TRUE(actTcp4.has_value());
  EXPECT_TRUE(std::holds_alternative<ConnectionTracker::Selector::Action::FullNat4>(actTcp4->Nat));

  // IPv6 UDP:53 and TCP:53 to system DNS -> FullNat6
  auto actUdp6 = bridge.SelectProcessDnsAction(
      ConnectionTracker::Ip6UdpKey{.LocalAddress = local6, .RemoteAddress = sysDns6, .LocalPort = 51002, .RemotePort = 53},
      dualStackPolicy, tun4, tun6);
  ASSERT_TRUE(actUdp6.has_value());
  ASSERT_TRUE(std::holds_alternative<ConnectionTracker::Selector::Action::FullNat6>(actUdp6->Nat));
  EXPECT_EQ(std::get<ConnectionTracker::Selector::Action::FullNat6>(actUdp6->Nat).RemoteAddress,
            boost::asio::ip::make_address_v6("2606:4700:4700::1111"));

  // Non-system DNS (:53) and non-53 traffic -> std::nullopt (fall through to normal policy)
  EXPECT_FALSE(bridge.SelectProcessDnsAction(
      ConnectionTracker::Ip4UdpKey{.LocalAddress = local4, .RemoteAddress = nonSysDns4, .LocalPort = 51003, .RemotePort = 53},
      dualStackPolicy, tun4, tun6).has_value());
  EXPECT_FALSE(bridge.SelectProcessDnsAction(
      ConnectionTracker::Ip6TcpKey{.LocalAddress = local6, .RemoteAddress = nonSysDns6, .LocalPort = 51004, .RemotePort = 53},
      dualStackPolicy, tun4, tun6).has_value());
  EXPECT_FALSE(bridge.SelectProcessDnsAction(
      ConnectionTracker::Ip4TcpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 51005, .RemotePort = 443},
      dualStackPolicy, tun4, tun6).has_value());

  // IPv4-only DNS policy: IPv6 :53 to system IPv6 DNS -> Discard for instant IPv4 fallback
  Interface::ProcessPolicy::Dns v4OnlyPolicy{
      .Ip4DnsServers = {Interface::Ip4Address{{9, 9, 9, 9}}},
      .Ip6DnsServers = {},
      .Endpoint = sessionB,
  };
  auto actV6Fallback = bridge.SelectProcessDnsAction(
      ConnectionTracker::Ip6UdpKey{.LocalAddress = local6, .RemoteAddress = sysDns6, .LocalPort = 51006, .RemotePort = 53},
      v4OnlyPolicy, tun4, tun6);
  ASSERT_TRUE(actV6Fallback.has_value());
  auto markFallback = std::dynamic_pointer_cast<VpnClient::Mark>(actV6Fallback->Mark);
  ASSERT_NE(markFallback, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::Discard>(markFallback->GetValue()));

  // Expired endpoint -> Discard
  sessionB.reset();
  auto actExpired = bridge.SelectProcessDnsAction(
      ConnectionTracker::Ip4UdpKey{.LocalAddress = local4, .RemoteAddress = sysDns4, .LocalPort = 51007, .RemotePort = 53},
      v4OnlyPolicy, tun4, tun6);
  ASSERT_TRUE(actExpired.has_value());
  auto markExpired = std::dynamic_pointer_cast<VpnClient::Mark>(actExpired->Mark);
  ASSERT_NE(markExpired, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::Discard>(markExpired->GetValue()));
}

} // namespace gh::windows::dns::tests

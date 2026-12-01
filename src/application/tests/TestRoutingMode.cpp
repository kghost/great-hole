#include <array>
#include <memory>
#include <optional>
#include <variant>
#include <vector>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <gtest/gtest.h>

#include "ConnectionTracker.hpp"
#include "EndpointUdpDynMux.hpp"
#include "InterfaceCommonTypes.hpp"
#include "RoutingModeTun.hpp"
#ifdef _WIN32
#include "RoutingModeWinDivert.hpp"
#endif
#include "VpnClientMultiChannel.hpp"
#include "VpnSplitRule.hpp"

using namespace gh;

namespace {

class StubPolicyResolver : public TunnelDataPlanePolicyResolverCallback {
public:
  Interface::PolicyRule::RoutingAction NextAction = Interface::PolicyRule::ByPassRoute{};

  auto ResolvePolicy(const ConnectionTracker::ConnectionKey& /*key*/) -> Interface::PolicyRule::RoutingAction override {
    return NextAction;
  }
};

auto MakeTestSession() -> std::shared_ptr<VpnClientMultiChannelSession> {
  UdpDynMux::PskType psk{};
  return std::make_shared<VpnClientMultiChannelSession>(psk, "127.0.0.1:51820");
}

auto MakeIp4UdpKey() -> ConnectionTracker::ConnectionKey {
  return ConnectionTracker::Ip4UdpKey{
      .LocalAddress = boost::asio::ip::make_address_v4("192.168.1.10"),
      .RemoteAddress = boost::asio::ip::make_address_v4("8.8.8.8"),
      .LocalPort = 50000,
      .RemotePort = 53,
  };
}

auto MakeIp6UdpKey() -> ConnectionTracker::ConnectionKey {
  return ConnectionTracker::Ip6UdpKey{
      .LocalAddress = boost::asio::ip::make_address_v6("fd00::10"),
      .RemoteAddress = boost::asio::ip::make_address_v6("2001:4860:4860::8888"),
      .LocalPort = 50001,
      .RemotePort = 53,
  };
}

#ifdef _WIN32
class StubAddressMonitor : public WindowsLocalAddressMonitor {
public:
  std::optional<IpAddressInfo> Result;

  auto GetAddressInfo(const Address& /*address*/) const -> std::optional<IpAddressInfo> override { return Result; }
};
#endif

} // namespace

TEST(RoutingModeTest, TunModeOutputAndInputSelection) {
  StubPolicyResolver resolver;
  auto splitRule = std::make_shared<VpnSplitRule>();
  auto session = MakeTestSession();
  TunRoutingMode mode(resolver, splitRule);

  // Output: EndpointRoute -> RouteVia without NAT
  resolver.NextAction = Interface::PolicyRule::EndpointRoute{.Endpoint = session};
  auto outAction = mode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(outAction.has_value());
  EXPECT_TRUE(std::holds_alternative<std::monostate>(outAction->Nat));
  auto outMark = std::dynamic_pointer_cast<VpnClientMultiChannel::Mark>(outAction->Mark);
  ASSERT_NE(outMark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClientMultiChannel::Mark::RouteVia>(outMark->GetValue()));

  // Output: ByPassRoute -> Bypass
  resolver.NextAction = Interface::PolicyRule::ByPassRoute{};
  auto bypassAction = mode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(bypassAction.has_value());
  auto bypassMark = std::dynamic_pointer_cast<VpnClientMultiChannel::Mark>(bypassAction->Mark);
  ASSERT_NE(bypassMark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClientMultiChannel::Mark::Bypass>(bypassMark->GetValue()));

  // Input: valid session -> RouteVia without NAT
  auto inAction = mode.SelectInput(MakeIp4UdpKey(), session);
  ASSERT_TRUE(inAction.has_value());
  EXPECT_TRUE(std::holds_alternative<std::monostate>(inAction->Nat));
  auto inMark = std::dynamic_pointer_cast<VpnClientMultiChannel::Mark>(inAction->Mark);
  ASSERT_NE(inMark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClientMultiChannel::Mark::RouteVia>(inMark->GetValue()));

  // Input: expired session -> std::nullopt (drop)
  std::weak_ptr<VpnClientMultiChannelSession> expiredSession;
  {
    auto temp = MakeTestSession();
    expiredSession = temp;
  }
  EXPECT_FALSE(mode.SelectInput(MakeIp4UdpKey(), expiredSession).has_value());
}

#ifdef _WIN32
TEST(RoutingModeTest, WinDivertModeSnatAndInputDrop) {
  boost::asio::io_context io;
  ConnectionTracker tracker(io.get_executor());
  StubPolicyResolver resolver;
  StubAddressMonitor addrMonitor;
  auto splitRule = std::make_shared<VpnSplitRule>();
  auto session = MakeTestSession();

  WinDivertRoutingMode mode(resolver, splitRule, addrMonitor, tracker);
  resolver.NextAction = Interface::PolicyRule::EndpointRoute{.Endpoint = session};

  // Before Configure: no tunnel IPs -> Discard
  auto discard4 = mode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(discard4.has_value());
  auto discard4Mark = std::dynamic_pointer_cast<VpnClientMultiChannel::Mark>(discard4->Mark);
  ASSERT_NE(discard4Mark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClientMultiChannel::Mark::Discard>(discard4Mark->GetValue()));

  // Configure IPv4 and IPv6 tunnel addresses
  std::array<Interface::IpAddress, 2> addrs = {
      Interface::Ip4Address{{10, 0, 0, 2}},
      Interface::Ip6Address{{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}},
  };
  mode.Configure(addrs, 1400);

  // Output IPv4 -> RouteVia + Snat4
  auto snat4Action = mode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(snat4Action.has_value());
  ASSERT_TRUE(std::holds_alternative<ConnectionTracker::Selector::Action::Snat4>(snat4Action->Nat));
  EXPECT_EQ(std::get<ConnectionTracker::Selector::Action::Snat4>(snat4Action->Nat).LocalAddress,
            boost::asio::ip::make_address_v4("10.0.0.2"));

  // Output IPv6 -> RouteVia + Snat6
  auto snat6Action = mode.SelectOutput(MakeIp6UdpKey());
  ASSERT_TRUE(snat6Action.has_value());
  ASSERT_TRUE(std::holds_alternative<ConnectionTracker::Selector::Action::Snat6>(snat6Action->Nat));
  EXPECT_EQ(std::get<ConnectionTracker::Selector::Action::Snat6>(snat6Action->Nat).LocalAddress,
            boost::asio::ip::make_address_v6("fd00::2"));

  // Input miss -> std::nullopt (drop without tracking)
  EXPECT_FALSE(mode.SelectInput(MakeIp4UdpKey(), session).has_value());
  EXPECT_FALSE(mode.SelectInput(MakeIp6UdpKey(), session).has_value());
}
#endif

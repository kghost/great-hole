#include <algorithm>
#include <array>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <variant>
#include <vector>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <gtest/gtest.h>

#include "ConnectionTracker.hpp"
#include "DnsPacketEndpoint.hpp"
#include "EndpointUdpDynMux.hpp"
#include "InterfaceCommonTypes.hpp"
#include "InterfaceWin32.hpp"
#include "PolicySelector.hpp"
#include "RoutingModeWinDivert.hpp"
#include "SplitRule.hpp"
#include "UdpPacketCodec.hpp"
#include "VpnClient.hpp"
#include "WinDivertDnsBridge.hpp"
#include "WindowsLocalAddressMonitor.hpp"
#include "WindowsSystemDnsMonitor.hpp"

using namespace gh;

namespace {

class StubPolicyResolver : public policy::WindowsPolicyResolverCallback {
public:
  std::optional<std::shared_ptr<const Interface::ProcessPolicy>> NextPolicy;

  auto ResolveProcessPolicy(const ConnectionTracker::ConnectionKey& /*key*/)
      -> std::optional<std::shared_ptr<const Interface::ProcessPolicy>> override {
    return NextPolicy;
  }
};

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

auto MakeTestSession() -> std::shared_ptr<VpnClientSession> {
  UdpDynMux::PskType psk{};
  return std::make_shared<VpnClientSession>(psk, "127.0.0.1:51820");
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

class StubAddressMonitor : public WindowsLocalAddressMonitor {
public:
  std::optional<IpAddressInfo> Result;

  auto GetAddressInfo(const Address& /*address*/) const -> std::optional<IpAddressInfo> override { return Result; }
};

} // namespace

TEST(RoutingModeWinDivertTest, WinDivertModeSnatAndInputDrop) {
  boost::asio::io_context io;
  ConnectionTracker tracker(io.get_executor());
  StubPolicyResolver resolver;
  StubAddressMonitor addrMonitor;
  auto splitRule = std::make_shared<SplitRule>();
  auto session = MakeTestSession();
  resolver.NextPolicy = std::make_shared<const Interface::ProcessPolicy>(Interface::ProcessPolicy{
      .Action = Interface::EndpointRoute{.Endpoint = session},
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1},
  });

  // Without tunnel IPs -> Discard
  RoutingModeWinDivert emptyMode(resolver, splitRule, addrMonitor, {});
  emptyMode.AttachConnectionTracker(tracker);
  auto discard4 = emptyMode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(discard4.has_value());
  auto discard4Mark = std::dynamic_pointer_cast<VpnClient::Mark>(discard4->Mark);
  ASSERT_NE(discard4Mark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::Discard>(discard4Mark->GetValue()));

  // With IPv4 and IPv6 tunnel addresses
  std::array<Interface::IpAddress, 2> addrs = {
      Interface::Ip4Address{{10, 0, 0, 2}},
      Interface::Ip6Address{{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}},
  };
  RoutingModeWinDivert mode(resolver, splitRule, addrMonitor, addrs);
  mode.AttachConnectionTracker(tracker);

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

TEST(RoutingModeWinDivertTest, WinDivertModeDnsForwardRouteAndLocalSubnet) {
  class StubDnsPacketEndpoint : public DnsPacketEndpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "StubDnsPacketEndpoint"; }
    auto Read(Packet&, Cancel&) -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto Write(Packet&, Cancel&) -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

  protected:
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  };

  boost::asio::io_context io;
  ConnectionTracker tracker(io.get_executor());
  StubPolicyResolver resolver;
  StubAddressMonitor addrMonitor;
  addrMonitor.Result = WindowsLocalAddressMonitor::IpAddressInfo{.PrefixLength = 24, .InterfaceIndex = 1};
  auto splitRule = std::make_shared<SplitRule>();
  auto dnsListener = std::make_shared<StubDnsPacketEndpoint>();

  RoutingModeWinDivert mode(resolver, splitRule, addrMonitor, {});
  mode.AttachConnectionTracker(tracker);
  resolver.NextPolicy = std::make_shared<const Interface::ProcessPolicy>(Interface::ProcessPolicy{
      .Action = Interface::DnsForwardRoute{.Listener = dnsListener},
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1},
  });

  // 1. LAN subnet IPv4 UDP:53 -> Result::Normal with Mark::DnsForward (no SNAT)
  const auto lanSrc4 = boost::asio::ip::make_address_v4("192.168.1.10");
  const auto lanDst4 = boost::asio::ip::make_address_v4("192.168.1.1");
  auto lanPkt4 = BuildUdpReplyPacket(
      UdpPacketMeta{.SrcAddress = lanDst4, .DstAddress = lanSrc4, .SrcPort = 53, .DstPort = 55000},
      std::vector<uint8_t>{0x12, 0x34, 0x01, 0x00});
  ASSERT_TRUE(lanPkt4.has_value());
  EXPECT_EQ(mode.WinDivertRouteOutbound(*lanPkt4), WinDivertRouteCallback::Result::Normal);
  ASSERT_TRUE(lanPkt4->HasMark());
  auto& mark4 = dynamic_cast<VpnClient::Mark&>(lanPkt4->GetMark());
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::DnsForward>(mark4.GetValue()));
  EXPECT_TRUE(mark4.Validate());

  // 2. IPv6 link-local UDP:53 -> Result::Normal with Mark::DnsForward
  addrMonitor.Result = WindowsLocalAddressMonitor::IpAddressInfo{.PrefixLength = 64, .InterfaceIndex = 1};
  const auto llSrc6 = boost::asio::ip::make_address_v6("fe80::10");
  const auto llDst6 = boost::asio::ip::make_address_v6("fe80::1");
  auto llPkt6 = BuildUdpReplyPacket(
      UdpPacketMeta{.SrcAddress = llDst6, .DstAddress = llSrc6, .SrcPort = 53, .DstPort = 55001},
      std::vector<uint8_t>{0x12, 0x34, 0x01, 0x00});
  ASSERT_TRUE(llPkt6.has_value());
  EXPECT_EQ(mode.WinDivertRouteOutbound(*llPkt6), WinDivertRouteCallback::Result::Normal);
  ASSERT_TRUE(llPkt6->HasMark());
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::DnsForward>(
      dynamic_cast<VpnClient::Mark&>(llPkt6->GetMark()).GetValue()));

  // 3. Expiring listener invalidates Mark::DnsForward and falls back to Bypass
  dnsListener.reset();
  EXPECT_FALSE(mark4.Validate());
  auto fallbackAction = mode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(fallbackAction.has_value());
  auto fallbackMark = std::dynamic_pointer_cast<VpnClient::Mark>(fallbackAction->Mark);
  ASSERT_NE(fallbackMark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::Bypass>(fallbackMark->GetValue()));
}

TEST(RoutingModeWinDivertTest, WinDivertModeUnsupportedPacketBypass) {
  boost::asio::io_context io;
  ConnectionTracker tracker(io.get_executor());
  StubPolicyResolver resolver;
  StubAddressMonitor addrMonitor;
  addrMonitor.Result = WindowsLocalAddressMonitor::IpAddressInfo{.PrefixLength = 64, .InterfaceIndex = 1};
  auto splitRule = std::make_shared<SplitRule>();
  auto session = MakeTestSession();

  std::array<Interface::IpAddress, 2> addrs = {
      Interface::Ip4Address{{10, 0, 0, 2}},
      Interface::Ip6Address{{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}},
  };
  RoutingModeWinDivert mode(resolver, splitRule, addrMonitor, addrs);
  mode.AttachConnectionTracker(tracker);
  resolver.NextPolicy = std::make_shared<const Interface::ProcessPolicy>(Interface::ProcessPolicy{
      .Action = Interface::EndpointRoute{.Endpoint = session},
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1},
  });

  // Unicast ICMPv6 Neighbor Solicitation (Type 135) to link-local gateway fe80::1 -> Result::Bypass (no mark)
  Packet ndpPacket(64);
  auto buf = ndpPacket.Data();
  std::ranges::fill(buf, uint8_t{0});
  buf[0] = 0x60; // IPv6 version 6
  buf[4] = 0x00;
  buf[5] = 24;   // Payload length = 24 (ICMPv6 Neighbor Solicitation)
  buf[6] = 58;   // NextHeader = ICMPv6
  buf[7] = 255;  // HopLimit = 255
  const auto srcLl = boost::asio::ip::make_address_v6("fe80::10").to_bytes();
  const auto dstLl = boost::asio::ip::make_address_v6("fe80::1").to_bytes();
  std::ranges::copy(srcLl, buf.begin() + 8);
  std::ranges::copy(dstLl, buf.begin() + 24);
  buf[40] = 135; // ICMPv6 Type 135 (Neighbor Solicitation)
  buf[41] = 0;   // Code 0
  EXPECT_EQ(mode.WinDivertRouteOutbound(ndpPacket), WinDivertRouteCallback::Result::Bypass);
  EXPECT_FALSE(ndpPacket.HasMark());
}

TEST(RoutingModeWinDivertTest, WinDivertModeProcessDnsFullNatAndFallback) {
  boost::asio::io_context io;
  ConnectionTracker tracker(io.get_executor());
  StubPolicyResolver resolver;
  StubAddressMonitor addrMonitor;
  StubSystemDnsMonitor dnsMonitor;
  const auto sysDns4 = boost::asio::ip::make_address_v4("192.168.1.1");
  const auto sysDns6 = boost::asio::ip::make_address_v6("fd00::1");
  dnsMonitor.Servers4.insert(sysDns4);
  dnsMonitor.Servers6.insert(sysDns6);

  DummyDnsCallbacks dnsCallbacks;
  auto splitRule = std::make_shared<SplitRule>("Vpn");
  auto dnsBridge = std::make_shared<windows::dns::WinDivertDnsBridge>(
      io.get_executor(), dnsMonitor, splitRule, std::weak_ptr<SplitRule>{}, Interface::WinDivertDnsConfiguration{},
      dnsCallbacks);

  auto dataSession = MakeTestSession();
  auto dnsSession = MakeTestSession();
  std::array<Interface::IpAddress, 2> addrs = {
      Interface::Ip4Address{{10, 0, 0, 2}},
      Interface::Ip6Address{{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}},
  };
  RoutingModeWinDivert mode(resolver, splitRule, addrMonitor, addrs, dnsBridge);
  mode.AttachConnectionTracker(tracker);

  resolver.NextPolicy = std::make_shared<const Interface::ProcessPolicy>(Interface::ProcessPolicy{
      .Action = Interface::EndpointRoute{.Endpoint = dataSession},
      .Scope = Interface::ProcessPolicy::PolicyScope::SingleProcess,
      .DnsPolicy = Interface::ProcessPolicy::Dns{
          .Ip4DnsServers = {Interface::Ip4Address{{1, 1, 1, 1}}},
          .Ip6DnsServers = {},
          .Endpoint = dnsSession,
      },
      .Origin = Interface::ProcessPolicy::ExplicitOrigin{.SourceProcess = 1},
  });

  // System IPv4 DNS :53 -> FullNat4 to 1.1.1.1 via dnsSession
  auto sysDns4Key = ConnectionTracker::Ip4UdpKey{
      .LocalAddress = boost::asio::ip::make_address_v4("192.168.1.10"),
      .RemoteAddress = sysDns4,
      .LocalPort = 52000,
      .RemotePort = 53,
  };
  auto fullNatAct = mode.SelectOutput(sysDns4Key);
  ASSERT_TRUE(fullNatAct.has_value());
  ASSERT_TRUE(std::holds_alternative<ConnectionTracker::Selector::Action::FullNat4>(fullNatAct->Nat));
  EXPECT_EQ(std::get<ConnectionTracker::Selector::Action::FullNat4>(fullNatAct->Nat).RemoteAddress,
            boost::asio::ip::make_address_v4("1.1.1.1"));
  auto fullNatMark = std::dynamic_pointer_cast<VpnClient::Mark>(fullNatAct->Mark);
  ASSERT_NE(fullNatMark, nullptr);
  ASSERT_TRUE(std::holds_alternative<VpnClient::Mark::RouteVia>(fullNatMark->GetValue()));
  EXPECT_EQ(std::get<VpnClient::Mark::RouteVia>(fullNatMark->GetValue()).Endpoint.lock(), dnsSession);

  // Non-system IPv4 DNS (8.8.8.8:53) -> falls through to normal Snat4 via dataSession
  auto nonSysAct = mode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(nonSysAct.has_value());
  EXPECT_TRUE(std::holds_alternative<ConnectionTracker::Selector::Action::Snat4>(nonSysAct->Nat));
  auto nonSysMark = std::dynamic_pointer_cast<VpnClient::Mark>(nonSysAct->Mark);
  ASSERT_NE(nonSysMark, nullptr);
  EXPECT_EQ(std::get<VpnClient::Mark::RouteVia>(nonSysMark->GetValue()).Endpoint.lock(), dataSession);

  // System IPv6 DNS :53 with IPv4-only DnsPolicy -> Discard for instant IPv4 fallback
  auto sysDns6Key = ConnectionTracker::Ip6UdpKey{
      .LocalAddress = boost::asio::ip::make_address_v6("fd00::10"),
      .RemoteAddress = sysDns6,
      .LocalPort = 52001,
      .RemotePort = 53,
  };
  auto v6FallbackAct = mode.SelectOutput(sysDns6Key);
  ASSERT_TRUE(v6FallbackAct.has_value());
  auto v6FallbackMark = std::dynamic_pointer_cast<VpnClient::Mark>(v6FallbackAct->Mark);
  ASSERT_NE(v6FallbackMark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::Discard>(v6FallbackMark->GetValue()));

  // Null policy from PolicyResolver -> Bypass
  resolver.NextPolicy.reset();
  auto nullPolicyAct = mode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(nullPolicyAct.has_value());
  auto nullPolicyMark = std::dynamic_pointer_cast<VpnClient::Mark>(nullPolicyAct->Mark);
  ASSERT_NE(nullPolicyMark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::Bypass>(nullPolicyMark->GetValue()));
}

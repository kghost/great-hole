#include <memory>
#include <optional>
#include <variant>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <gtest/gtest.h>

#include "ConnectionTracker.hpp"
#include "EndpointUdpDynMux.hpp"
#include "InterfaceCommonTypes.hpp"
#include "RoutingModeTun.hpp"
#include "SplitRule.hpp"
#include "VpnClient.hpp"


using namespace gh;

namespace {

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

class StubRoutingModeTun : public RoutingModeTun {
public:
  using RoutingModeTun::RoutingModeTun;

  Interface::RoutingAction NextAction = Interface::ByPassRoute{};

  auto CreateEndpoint(boost::asio::any_io_executor /*executor*/) -> std::shared_ptr<Endpoint> override {
    return nullptr;
  }

protected:
  auto ResolvePolicy(const ConnectionTracker::ConnectionKey& /*key*/) -> Interface::RoutingAction override {
    return NextAction;
  }
};

} // namespace

TEST(RoutingModeTest, TunModeOutputAndInputSelection) {
  auto splitRule = std::make_shared<SplitRule>();
  auto session = MakeTestSession();
  StubRoutingModeTun mode(splitRule);

  // Output: EndpointRoute -> RouteVia without NAT
  mode.NextAction = Interface::EndpointRoute{.Endpoint = session};
  auto outAction = mode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(outAction.has_value());
  EXPECT_TRUE(std::holds_alternative<std::monostate>(outAction->Nat));
  auto outMark = std::dynamic_pointer_cast<VpnClient::Mark>(outAction->Mark);
  ASSERT_NE(outMark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::RouteVia>(outMark->GetValue()));

  // Output: ByPassRoute -> Bypass
  mode.NextAction = Interface::ByPassRoute{};
  auto bypassAction = mode.SelectOutput(MakeIp4UdpKey());
  ASSERT_TRUE(bypassAction.has_value());
  auto bypassMark = std::dynamic_pointer_cast<VpnClient::Mark>(bypassAction->Mark);
  ASSERT_NE(bypassMark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::Bypass>(bypassMark->GetValue()));

  // Input: valid session -> RouteVia without NAT
  auto inAction = mode.SelectInput(MakeIp4UdpKey(), session);
  ASSERT_TRUE(inAction.has_value());
  EXPECT_TRUE(std::holds_alternative<std::monostate>(inAction->Nat));
  auto inMark = std::dynamic_pointer_cast<VpnClient::Mark>(inAction->Mark);
  ASSERT_NE(inMark, nullptr);
  EXPECT_TRUE(std::holds_alternative<VpnClient::Mark::RouteVia>(inMark->GetValue()));

  // Input: expired session -> std::nullopt (drop)
  std::weak_ptr<VpnClientSession> expiredSession;
  {
    auto temp = MakeTestSession();
    expiredSession = temp;
  }
  EXPECT_FALSE(mode.SelectInput(MakeIp4UdpKey(), expiredSession).has_value());
}

#include <memory>
#include <optional>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Coroutine.hpp"
#include "Fiber.hpp"
#include "FlowTracker.hpp"
#include "Manager.hpp"

using namespace gh;
using namespace gh::policy;

class TestFlowTracker : public ::testing::Test {
protected:
  boost::asio::io_context ioContext;
  FlowTracker tracker;

  TestFlowTracker() : ioContext(), tracker() {}

  void SetUp() override {}
  void TearDown() override {}
};

TEST_F(TestFlowTracker, FlowTracking) {
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testDone = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::address localIp = boost::asio::ip::make_address("127.0.0.1");
    boost::asio::ip::address remoteIp = boost::asio::ip::make_address("8.8.8.8");
    ConnectionTracker::Ip4TcpKey key{
        .LocalAddress = localIp.to_v4(), .RemoteAddress = remoteIp.to_v4(), .LocalPort = 54321, .RemotePort = 443};

    // Initially no flow (assuming port 54321 is not bound)
    auto seq = tracker.GetProcessForConnection(key);
    EXPECT_FALSE(seq.has_value());

    // Establish flow
    co_await tracker.OnFlowEstablished(FlowTracker::ToFlowExactKey(key).value(), 12345678ULL);
    seq = tracker.GetProcessForConnection(key);
    EXPECT_TRUE(seq.has_value());
    if (seq.has_value()) {
      EXPECT_EQ(*seq, 12345678ULL);
    }

    // Delete flow
    co_await tracker.OnFlowDeleted(FlowTracker::ToFlowExactKey(key).value());
    seq = tracker.GetProcessForConnection(key);
    EXPECT_FALSE(seq.has_value());

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

TEST_F(TestFlowTracker, GetFlows) {
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testDone = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::address localIp = boost::asio::ip::make_address("127.0.0.1");
    boost::asio::ip::address remoteIp = boost::asio::ip::make_address("8.8.8.8");
    ConnectionTracker::Ip4TcpKey key1{
        .LocalAddress = localIp.to_v4(), .RemoteAddress = remoteIp.to_v4(), .LocalPort = 11111, .RemotePort = 80};
    ConnectionTracker::Ip4TcpKey key2{
        .LocalAddress = localIp.to_v4(), .RemoteAddress = remoteIp.to_v4(), .LocalPort = 22222, .RemotePort = 443};

    // No flows initially
    auto flows = tracker.GetFlows();
    EXPECT_TRUE(flows.empty());

    // Add key1
    co_await tracker.OnFlowEstablished(FlowTracker::ToFlowExactKey(key1).value(), 1001ULL);
    flows = tracker.GetFlows();
    EXPECT_EQ(flows.size(), 1);
    if (!flows.empty()) {
      EXPECT_EQ(flows[0].Process, 1001ULL);
      EXPECT_EQ(flows[0].LocalPort, 11111);
    }

    // Add key2
    co_await tracker.OnFlowEstablished(FlowTracker::ToFlowExactKey(key2).value(), 1002ULL);
    flows = tracker.GetFlows();
    EXPECT_EQ(flows.size(), 2);
    Interface::ProcessSequence seq1 = 0;
    Interface::ProcessSequence seq2 = 0;
    for (const auto& flow : flows) {
      if (flow.LocalPort == 11111) {
        seq1 = flow.Process;
      } else if (flow.LocalPort == 22222) {
        seq2 = flow.Process;
      }
    }
    EXPECT_EQ(seq1, 1001ULL);
    EXPECT_EQ(seq2, 1002ULL);

    // Delete key1
    co_await tracker.OnFlowDeleted(FlowTracker::ToFlowExactKey(key1).value());
    flows = tracker.GetFlows();
    EXPECT_EQ(flows.size(), 1);
    if (!flows.empty()) {
      EXPECT_EQ(flows[0].Process, 1002ULL);
      EXPECT_EQ(flows[0].LocalPort, 22222);
    }

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

TEST_F(TestFlowTracker, WildcardFlowTracking) {
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testDone = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::address localIp4 = boost::asio::ip::make_address("192.168.1.100");
    boost::asio::ip::address remoteIp4 = boost::asio::ip::make_address("8.8.8.8");
    ConnectionTracker::Ip4TcpKey key4{
        .LocalAddress = localIp4.to_v4(), .RemoteAddress = remoteIp4.to_v4(), .LocalPort = 33333, .RemotePort = 80};

    // Establish flow bound to 0.0.0.0 (any)
    WinDivertFlowSnifferCallback::FlowIp4Key wildcard4Key{.Proto = WinDivertFlowSnifferCallback::Protocol::Ipv4Tcp,
                                                          .LocalAddress = boost::asio::ip::address_v4::any(),
                                                          .LocalPort = 33333};
    co_await tracker.OnFlowEstablished(wildcard4Key, 5555ULL);

    // Matching exact local address should resolve to seq 5555ULL via wildcard fallback
    auto seq4 = tracker.GetProcessForConnection(key4);
    EXPECT_TRUE(seq4.has_value());
    if (seq4.has_value()) {
      EXPECT_EQ(*seq4, 5555ULL);
    }

    // Establish IPv6 flow bound to :: (any)
    boost::asio::ip::address localIp6 = boost::asio::ip::make_address("2001:db8::1");
    boost::asio::ip::address remoteIp6 = boost::asio::ip::make_address("2001:db8::2");
    ConnectionTracker::Ip6TcpKey key6{
        .LocalAddress = localIp6.to_v6(), .RemoteAddress = remoteIp6.to_v6(), .LocalPort = 44444, .RemotePort = 443};

    WinDivertFlowSnifferCallback::FlowIp6Key wildcard6Key{.Proto = WinDivertFlowSnifferCallback::Protocol::Ipv6Tcp,
                                                          .LocalAddress = boost::asio::ip::address_v6::any(),
                                                          .LocalPort = 44444};
    co_await tracker.OnFlowEstablished(wildcard6Key, 6666ULL);

    auto seq6 = tracker.GetProcessForConnection(key6);
    EXPECT_TRUE(seq6.has_value());
    if (seq6.has_value()) {
      EXPECT_EQ(*seq6, 6666ULL);
    }

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

TEST_F(TestFlowTracker, QuerySystemTablesForLiveSocket) {
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testDone = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    // Open a TCP acceptor on 127.0.0.1
    boost::asio::ip::tcp::acceptor acceptor(ioContext);
    boost::asio::ip::tcp::endpoint endpoint(boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(endpoint.protocol());
    acceptor.bind(endpoint);
    acceptor.listen();

    uint16_t port = acceptor.local_endpoint().port();

    ConnectionTracker::Ip4TcpKey key{.LocalAddress = boost::asio::ip::make_address("127.0.0.1").to_v4(),
                                     .RemoteAddress = boost::asio::ip::make_address("127.0.0.1").to_v4(),
                                     .LocalPort = port,
                                     .RemotePort = 12345};

    // Before OnFlowEstablished is called, GetSeqForConnection should query system tables and find current process
    // sequence number
    auto seq = tracker.GetProcessForConnection(key);
    EXPECT_TRUE(seq.has_value());

    acceptor.close();

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

TEST_F(TestFlowTracker, DualStackAndV4MappedIngestion) {
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testDone = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    // 1. V4-mapped FlowIp6Key is normalized to FlowIp4Key at ingestion
    const auto v4Addr = boost::asio::ip::make_address_v4("192.168.1.50");
    const WinDivertFlowSnifferCallback::FlowIp6Key mappedV6Key{
        .Proto = WinDivertFlowSnifferCallback::Protocol::Ipv6Udp,
        .LocalAddress = boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped, v4Addr),
        .LocalPort = 59353};
    co_await tracker.OnFlowEstablished(mappedV6Key, 7777U);

    const ConnectionTracker::Ip4UdpKey udp4Key{.LocalAddress = v4Addr,
                                               .RemoteAddress = boost::asio::ip::make_address_v4("8.8.8.8"),
                                               .LocalPort = 59353,
                                               .RemotePort = 53};
    EXPECT_EQ(tracker.GetProcessForConnection(udp4Key), 7777U);

    co_await tracker.OnFlowDeleted(mappedV6Key);
    EXPECT_FALSE(tracker.GetProcessForConnection(udp4Key).has_value());

    // 2. Wildcard [::]:port populates both FlowIp6Key and FlowIp4Key wildcard at ingestion
    const WinDivertFlowSnifferCallback::FlowIp6Key wildcard6Key{
        .Proto = WinDivertFlowSnifferCallback::Protocol::Ipv6Udp,
        .LocalAddress = boost::asio::ip::address_v6::any(),
        .LocalPort = 59354};
    co_await tracker.OnFlowEstablished(wildcard6Key, 8888U);

    const ConnectionTracker::Ip4UdpKey dualStackV4Key{.LocalAddress = v4Addr,
                                                      .RemoteAddress = boost::asio::ip::make_address_v4("8.8.8.8"),
                                                      .LocalPort = 59354,
                                                      .RemotePort = 53};
    const ConnectionTracker::Ip6UdpKey dualStackV6Key{.LocalAddress = boost::asio::ip::make_address_v6("2001:db8::1"),
                                                      .RemoteAddress = boost::asio::ip::make_address_v6("2001:4860:4860::8888"),
                                                      .LocalPort = 59354,
                                                      .RemotePort = 53};
    EXPECT_EQ(tracker.GetProcessForConnection(dualStackV4Key), 8888U);
    EXPECT_EQ(tracker.GetProcessForConnection(dualStackV6Key), 8888U);

    co_await tracker.OnFlowDeleted(wildcard6Key);
    EXPECT_FALSE(tracker.GetProcessForConnection(dualStackV4Key).has_value());
    EXPECT_FALSE(tracker.GetProcessForConnection(dualStackV6Key).has_value());

    testDone = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(testDone);
}

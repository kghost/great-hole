#include <chrono>
#include <cstdlib>
#include <deque>
#include <iostream>
#include <memory>
#include <vector>

#include <boost/asio.hpp>
#include <boost/lexical_cast.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "DnsPacketEndpoint.hpp"
#include "EndpointUdpDynMux.hpp"
#include "EventQueue.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "OmniYield.hpp"
#include "Packet.hpp"
#include "Pipe.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "RoutingModeForTests.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "TimeTravel.hpp"
#include "UdpPacketCodec.hpp"
#include "Utils.hpp"
#include "Utils/Overload.hpp"
#include "VpnClient.hpp"

using namespace gh;

namespace {

struct TestTarget : public UdpDynMux::ChannelNotificationTarget {};

class AsioWarpListener : public Omni::TimeTravel::IWarpListener {
public:
  explicit AsioWarpListener(boost::asio::io_context& io) : _Io(io) {}

  void OnPreWarp() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_prepare);
#endif
  }

  void OnPostWarpParent() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_parent);
#endif
  }

  void OnPostWarpChild() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_child);
#else
    boost::asio::post(_Io, [] {});
    auto dummyTimer = std::make_shared<boost::asio::steady_timer>(_Io);
    dummyTimer->expires_at(std::chrono::steady_clock::time_point::min());
    dummyTimer->async_wait([dummyTimer](const std::error_code&) {});
#endif
  }

private:
  boost::asio::io_context& _Io;
};

auto CreateTestIPv4Packet(const boost::asio::ip::address_v4& src, const boost::asio::ip::address_v4& dst,
                          uint8_t protocol, const std::vector<uint8_t>& payload) -> Packet {
  std::size_t totalLen = 20 + payload.size();
  Packet p(totalLen);
  auto data = p.Data();
  std::fill(data.begin(), data.end(), 0);
  data[0] = 0x45; // Version 4, IHL 5
  data[9] = protocol;

  // Total Length
  data[2] = (totalLen >> 8) & 0xFF;
  data[3] = totalLen & 0xFF;

  auto srcBytes = src.to_bytes();
  std::copy(srcBytes.begin(), srcBytes.end(), data.begin() + 12);
  auto destBytes = dst.to_bytes();
  std::copy(destBytes.begin(), destBytes.end(), data.begin() + 16);
  std::copy(payload.begin(), payload.end(), data.begin() + 20);
  return p;
}

auto CreateTestIPv6Packet(const boost::asio::ip::address_v6& src, const boost::asio::ip::address_v6& dst,
                          uint8_t nextHeader, const std::vector<uint8_t>& payload) -> Packet {
  std::size_t totalLen = 40 + payload.size();
  Packet p(totalLen);
  auto data = p.Data();
  std::fill(data.begin(), data.end(), 0);
  data[0] = 0x60; // Version 6
  data[6] = nextHeader;

  uint16_t payloadLen = payload.size();
  data[4] = (payloadLen >> 8) & 0xFF;
  data[5] = payloadLen & 0xFF;

  auto srcBytes = src.to_bytes();
  std::copy(srcBytes.begin(), srcBytes.end(), data.begin() + 8);
  auto destBytes = dst.to_bytes();
  std::copy(destBytes.begin(), destBytes.end(), data.begin() + 24);
  std::copy(payload.begin(), payload.end(), data.begin() + 40);
  return p;
}

auto CreateTcpPayload(uint16_t srcPort, uint16_t dstPort) -> std::vector<uint8_t> {
  std::vector<uint8_t> payload(20, 0);
  payload[0] = (srcPort >> 8) & 0xFF;
  payload[1] = srcPort & 0xFF;
  payload[2] = (dstPort >> 8) & 0xFF;
  payload[3] = dstPort & 0xFF;
  payload[12] = 0x50; // Data offset = 5 (20 bytes)
  return payload;
}

auto CreateUdpPayload(uint16_t srcPort, uint16_t dstPort) -> std::vector<uint8_t> {
  uint16_t totalLen = 8;
  std::vector<uint8_t> payload(totalLen, 0);
  payload[0] = (srcPort >> 8) & 0xFF;
  payload[1] = srcPort & 0xFF;
  payload[2] = (dstPort >> 8) & 0xFF;
  payload[3] = dstPort & 0xFF;
  payload[4] = (totalLen >> 8) & 0xFF;
  payload[5] = totalLen & 0xFF;
  return payload;
}

auto CreateIcmpEchoPayload(uint8_t type, uint16_t identifier) -> std::vector<uint8_t> {
  std::vector<uint8_t> payload(8, 0);
  payload[0] = type;
  payload[4] = (identifier >> 8) & 0xFF;
  payload[5] = identifier & 0xFF;
  return payload;
}

class MockEndpoint : public Endpoint {
public:
  MockEndpoint() = default;
  ~MockEndpoint() override = default;

  auto GetName() const -> std::string override { return "MockEndpoint"; }

  auto Read(Packet& p, Cancel& c) -> Omni::Fiber::Coroutine<ErrorCode> override {
    while (_ReadQueue.IsEmpty()) {
      if (c.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto [cancelFired, queueFired] =
          co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(c.GetFiberCancelEvent(), [] -> void {}),
                                       Omni::Fiber::SelectPair(_ReadQueue, [] -> void {}));
      if (cancelFired) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
    }
    p = _ReadQueue.PopFront();
    co_return ErrorCode{};
  }

  auto Write(Packet& p, Cancel& c) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (c.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    _WriteQueue.Push(std::move(p));
    co_return ErrorCode{};
  }

  void PushRead(Packet p) { _ReadQueue.Push(std::move(p)); }

  auto PopWrite(Cancel& c) -> Omni::Fiber::Coroutine<Packet> {
    while (_WriteQueue.IsEmpty()) {
      if (c.IsTriggered()) {
        co_return Packet();
      }
      auto [cancelFired, queueFired] =
          co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(c.GetFiberCancelEvent(), [] -> void {}),
                                       Omni::Fiber::SelectPair(_WriteQueue, [] -> void {}));
      if (cancelFired) {
        co_return Packet();
      }
    }
    co_return _WriteQueue.PopFront();
  }

  auto IsWriteEmpty() const -> bool { return _WriteQueue.IsEmpty(); }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

private:
  Omni::Fiber::EventQueue<Packet> _ReadQueue;
  Omni::Fiber::EventQueue<Packet> _WriteQueue;
};
struct CallbackArgs {
  boost::asio::ip::address_v6 Src;
  boost::asio::ip::address_v6 Dst;
  uint16_t SrcPort = 0;
  uint16_t DstPort = 0;
  uint8_t Protocol = 0;
};

class CallbackSelector : public RoutingModeForTests {
public:
  CallbackSelector(std::vector<CallbackArgs>& invocations) : _Invocations(invocations) {}

  auto SelectOutput(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<ConnectionTracker::Selector::Action> override {
    std::visit(
        Overload{[this](const ConnectionTracker::Ip4TcpKey& k) {
                   _Invocations.push_back(
                       CallbackArgs{MapToV6(k.LocalAddress), MapToV6(k.RemoteAddress), k.LocalPort, k.RemotePort, 6});
                 },
                 [this](const ConnectionTracker::Ip6TcpKey& k) {
                   _Invocations.push_back(CallbackArgs{k.LocalAddress, k.RemoteAddress, k.LocalPort, k.RemotePort, 6});
                 },
                 [this](const ConnectionTracker::Ip4UdpKey& k) {
                   _Invocations.push_back(
                       CallbackArgs{MapToV6(k.LocalAddress), MapToV6(k.RemoteAddress), k.LocalPort, k.RemotePort, 17});
                 },
                 [this](const ConnectionTracker::Ip6UdpKey& k) {
                   _Invocations.push_back(CallbackArgs{k.LocalAddress, k.RemoteAddress, k.LocalPort, k.RemotePort, 17});
                 },
                 [this](const ConnectionTracker::IcmpKey& k) {
                   _Invocations.push_back(
                       CallbackArgs{MapToV6(k.LocalAddress), MapToV6(k.RemoteAddress), k.Id, k.Id, 1});
                 },
                 [this](const ConnectionTracker::Icmp6Key& k) {
                   _Invocations.push_back(CallbackArgs{k.LocalAddress, k.RemoteAddress, k.Id, k.Id, 58});
                 }},
        key);
    return ConnectionTracker::Selector::Action(
        std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
  }

  auto SelectInput(const ConnectionTracker::ConnectionKey&, const std::weak_ptr<VpnClientSession>& session)
      -> std::optional<ConnectionTracker::Selector::Action> override {
    return ConnectionTracker::Selector::Action(
        std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{session}));
  }

private:
  std::vector<CallbackArgs>& _Invocations;
};

class RoutingSelector : public RoutingModeForTests {
public:
  RoutingSelector(std::shared_ptr<VpnClientSession>& resolvedSession, int& selectorCalls,
                  bool dropUnmatchedInput = false)
      : _ResolvedSession(resolvedSession), _SelectorCalls(selectorCalls), _DropUnmatchedInput(dropUnmatchedInput) {}

  auto SelectOutput(const ConnectionTracker::ConnectionKey&)
      -> std::optional<ConnectionTracker::Selector::Action> override {
    return ConnectionTracker::Selector::Action(Handle());
  }

  auto SelectInput(const ConnectionTracker::ConnectionKey&, const std::weak_ptr<VpnClientSession>& session)
      -> std::optional<ConnectionTracker::Selector::Action> override {
    if (_DropUnmatchedInput) {
      return std::nullopt;
    }
    return ConnectionTracker::Selector::Action(
        std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{session}));
  }

private:
  auto Handle() const -> std::shared_ptr<ConnectionMark> {
    _SelectorCalls++;
    if (_ResolvedSession) {
      return std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{_ResolvedSession});
    }
    return std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{});
  }

  std::shared_ptr<VpnClientSession>& _ResolvedSession;
  int& _SelectorCalls;
  bool _DropUnmatchedInput;
};

class MockDataPlaneCallbacks : public Interface::DataPlaneCallbacks {
public:
  struct EndpointEvent {
    Interface::VpnEndpoint Endpoint;
    Interface::TunnelState State;
    std::string Error;
  };
  struct VpnEvent {
    Interface::TunnelState State;
    std::string Message;
  };

  std::vector<EndpointEvent> EndpointEvents;
  std::vector<VpnEvent> VpnEvents;

  void OnVpnStateChanged(Interface::TunnelState state, const std::string& message) override {
    VpnEvents.push_back({state, message});
  }

  void OnEndpointStateChanged(Interface::VpnEndpoint endpoint, Interface::TunnelState state,
                              const std::string& error) override {
    EndpointEvents.push_back({endpoint, state, error});
  }
};

} // namespace

TEST(VpnClientTest, PacketParsingAndCallbackInvocation) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    std::vector<CallbackArgs> invocations;
    auto selector = std::make_unique<CallbackSelector>(invocations);
    MockDataPlaneCallbacks callbacks;
    auto mockTun = std::make_shared<MockEndpoint>();
    auto udpServer = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    selector->PushEndpoint(mockTun);
    selector->PushUdpDynMux(udpServer);
    auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector)));

    Cancel cancelObj;

    // 1. TCP IPv4
    {
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.1");
      auto dstIp = boost::asio::ip::make_address_v4("192.168.1.1");
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 6, CreateTcpPayload(1234, 80));
      mockTun->PushRead(std::move(p));
      co_await Omni::Fiber::OmniYield();

      EXPECT_EQ(invocations.size(), 1);
      if (invocations.size() < 1) {
        co_return;
      }
      EXPECT_EQ(invocations.back().Src, MapToV6(srcIp));
      EXPECT_EQ(invocations.back().Dst, MapToV6(dstIp));
      EXPECT_EQ(invocations.back().SrcPort, 1234);
      EXPECT_EQ(invocations.back().DstPort, 80);
      EXPECT_EQ(invocations.back().Protocol, 6);
    }

    // 2. UDP IPv6
    {
      auto srcIp = boost::asio::ip::make_address_v6("fd00::1");
      auto dstIp = boost::asio::ip::make_address_v6("fd00::2");
      auto p = CreateTestIPv6Packet(srcIp, dstIp, 17, CreateUdpPayload(5555, 6666));
      mockTun->PushRead(std::move(p));
      co_await Omni::Fiber::OmniYield();

      EXPECT_EQ(invocations.size(), 2);
      if (invocations.size() < 2) {
        co_return;
      }
      EXPECT_EQ(invocations.back().Src, srcIp);
      EXPECT_EQ(invocations.back().Dst, dstIp);
      EXPECT_EQ(invocations.back().SrcPort, 5555);
      EXPECT_EQ(invocations.back().DstPort, 6666);
      EXPECT_EQ(invocations.back().Protocol, 17);
    }

    // 3. ICMP Echo Request IPv4
    {
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.5");
      auto dstIp = boost::asio::ip::make_address_v4("10.0.0.6");
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 1, CreateIcmpEchoPayload(8, 0xabcd));
      mockTun->PushRead(std::move(p));
      co_await Omni::Fiber::OmniYield();

      EXPECT_EQ(invocations.size(), 3);
      if (invocations.size() < 3) {
        co_return;
      }
      EXPECT_EQ(invocations.back().Src, MapToV6(srcIp));
      EXPECT_EQ(invocations.back().Dst, MapToV6(dstIp));
      EXPECT_EQ(invocations.back().SrcPort, 0xabcd);
      EXPECT_EQ(invocations.back().DstPort, 0xabcd);
      EXPECT_EQ(invocations.back().Protocol, 1);
    }

    // 4. ICMPv6 Echo Reply IPv6
    {
      auto srcIp = boost::asio::ip::make_address_v6("fe80::1");
      auto dstIp = boost::asio::ip::make_address_v6("fe80::2");
      auto p = CreateTestIPv6Packet(srcIp, dstIp, 58, CreateIcmpEchoPayload(129, 0x1234));
      mockTun->PushRead(std::move(p));
      co_await Omni::Fiber::OmniYield();

      EXPECT_EQ(invocations.size(), 4);
      if (invocations.size() < 4) {
        co_return;
      }
      EXPECT_EQ(invocations.back().Src, srcIp);
      EXPECT_EQ(invocations.back().Dst, dstIp);
      EXPECT_EQ(invocations.back().SrcPort, 0x1234);
      EXPECT_EQ(invocations.back().DstPort, 0x1234);
      EXPECT_EQ(invocations.back().Protocol, 58);
    }

    co_await connTrack->Stop();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, BidirectionalRoutingAndTimeoutPruning) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  Omni::TimeTravel::Client timeClient;
  AsioWarpListener listener(io);
  timeClient.RegisterListener(listener);

  auto udpClient = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udpServer = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  UdpDynMux::PskType psk = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6};

  std::shared_ptr<VpnClientSession> resolvedSession;
  int selectorCalls = 0;

  MockDataPlaneCallbacks callbacks;
  auto selector = std::make_unique<RoutingSelector>(resolvedSession, selectorCalls);
  auto mockTun = std::make_shared<MockEndpoint>();
  selector->PushEndpoint(mockTun);
  selector->PushUdpDynMux(udpServer);
  auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    // Start all services
    EXPECT_FALSE(co_await udpClient->Start());
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector)));

    // Register channel on server side first so it can receive client initiates
    auto session = connTrack->AddEndpoint(psk, boost::lexical_cast<std::string>(udpClient->LocalEndpoint()));
    co_await connTrack->StartEndpoint(session);
    auto sharedSession = session.lock();
    EXPECT_NE(sharedSession, nullptr);
    if (sharedSession == nullptr) {
      co_return;
    }
    auto channel = sharedSession->State.template GetData<VpnClientSession::State::kStarting>().Channel;
    EXPECT_NE(channel, nullptr);
    if (channel == nullptr) {
      co_return;
    }
    resolvedSession = sharedSession;

    // Connect client to server
    TestTarget clientTarget;
    auto resolver = std::make_shared<ResolverStaticEndpoint>(udpServer->LocalEndpoint());
    auto clientChannel = co_await udpClient->CreateChannel(psk, clientTarget, resolver);
    EXPECT_NE(clientChannel, nullptr);
    if (clientChannel == nullptr) {
      co_return;
    }

    // Wait for OnChannelEstablished to be invoked on connTrack
    // Server should accept client channel
    do {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    } while (!sharedSession->State.template IsState<VpnClientSession::State::kRunning>());

    Cancel cancelObj;

    // Test 1: Incoming packet from client channel
    // It should automatically create conntrack entry and be read from MockEndpoint (written by _TunPipeline)
    {
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.1");
      auto dstIp = boost::asio::ip::make_address_v4("10.0.0.2");
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(5000, 6000));
      auto originalSize = p.DataSize();
      // Write from client to server (meaning it's an input packet to server conntrack)
      auto errWrite = co_await clientChannel->Write(p, cancelObj);
      EXPECT_FALSE(errWrite);

      Packet rxP = co_await mockTun->PopWrite(cancelObj);
      EXPECT_EQ(rxP.DataSize(), originalSize);
    }

    // Test 2: Outgoing packet from TunSide with reversed IP/ports
    // It should find the conntrack entry, write to resolvedChannel, and NOT call selector
    {
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.2"); // Reversed
      auto dstIp = boost::asio::ip::make_address_v4("10.0.0.1"); // Reversed
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(6000, 5000));
      auto originalSize = p.DataSize();

      EXPECT_EQ(selectorCalls, 0);
      mockTun->PushRead(std::move(p));

      // Verify client received the packet
      Packet rxClient;
      auto errRead = co_await clientChannel->Read(rxClient, cancelObj);
      EXPECT_FALSE(errRead);
      EXPECT_EQ(rxClient.DataSize(), originalSize);
      EXPECT_EQ(selectorCalls, 0); // Still 0, conntrack mapped it automatically!
    }

    // Test 3: New outgoing packet (no conntrack entry exists)
    // It should call selector callback, create entry, and send
    {
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.3");
      auto dstIp = boost::asio::ip::make_address_v4("10.0.0.4");
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 6, CreateTcpPayload(1111, 2222));
      auto originalSize = p.DataSize();

      EXPECT_EQ(selectorCalls, 0);
      mockTun->PushRead(std::move(p));

      // Verify client received the packet
      Packet rxClient;
      auto errRead = co_await clientChannel->Read(rxClient, cancelObj);
      EXPECT_FALSE(errRead);
      EXPECT_EQ(rxClient.DataSize(), originalSize);
      EXPECT_EQ(selectorCalls, 1); // Callback invoked!

      // Send again, should NOT call selector
      auto p2 = CreateTestIPv4Packet(srcIp, dstIp, 6, CreateTcpPayload(1111, 2222));
      mockTun->PushRead(std::move(p2));

      auto errRead2 = co_await clientChannel->Read(rxClient, cancelObj);
      EXPECT_FALSE(errRead2);
      EXPECT_EQ(selectorCalls, 1); // Still 1!
    }

    // Test 4: Conntrack pruning
    // Warp monotonic clock forward 61s so entry expires, then check if selector is called again
    {
      timeClient.FastForward(std::chrono::seconds(61));

      // Send packet for same connection
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.3");
      auto dstIp = boost::asio::ip::make_address_v4("10.0.0.4");
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 6, CreateTcpPayload(1111, 2222));

      mockTun->PushRead(std::move(p));

      Packet rxClient;
      auto errRead = co_await clientChannel->Read(rxClient, cancelObj);
      EXPECT_FALSE(errRead);
      EXPECT_EQ(selectorCalls, 2); // Callback invoked again because entry timed out and was pruned!
    }

    // Cleanup
    co_await connTrack->Stop();
    co_await udpClient->Stop();

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, SendPacketWithEstablishedConntrackToUnregisteredChannel) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udpClient = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udpServer = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  UdpDynMux::PskType psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6};

  std::shared_ptr<VpnClientSession> resolvedSession;
  int selectorCalls = 0;

  MockDataPlaneCallbacks callbacks;
  auto selector = std::make_unique<RoutingSelector>(resolvedSession, selectorCalls);
  auto mockTun = std::make_shared<MockEndpoint>();
  selector->PushEndpoint(mockTun);
  selector->PushUdpDynMux(udpServer);
  auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    // Start all services
    EXPECT_FALSE(co_await udpClient->Start());
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector)));

    // Register channel
    auto session = connTrack->AddEndpoint(psk, boost::lexical_cast<std::string>(udpClient->LocalEndpoint()));
    co_await connTrack->StartEndpoint(session);
    auto sharedSession = session.lock();
    EXPECT_NE(sharedSession, nullptr);
    if (sharedSession == nullptr) {
      co_return;
    }
    auto channel = sharedSession->State.template GetData<VpnClientSession::State::kStarting>().Channel;
    EXPECT_NE(channel, nullptr);
    if (channel == nullptr) {
      co_return;
    }
    resolvedSession = sharedSession;

    // Connect client to server
    TestTarget clientTarget2;
    auto resolver2 = std::make_shared<ResolverStaticEndpoint>(udpServer->LocalEndpoint());
    auto clientChannel = co_await udpClient->CreateChannel(psk, clientTarget2, resolver2);
    EXPECT_NE(clientChannel, nullptr);

    // Wait for OnChannelEstablished
    do {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    } while (!sharedSession->State.template IsState<VpnClientSession::State::kRunning>());

    Cancel cancelObj;

    // 1. Send incoming packet to establish conntrack entry
    auto srcIp = boost::asio::ip::make_address_v4("10.0.0.1");
    auto dstIp = boost::asio::ip::make_address_v4("10.0.0.2");
    {
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(5000, 6000));
      auto errWrite = co_await clientChannel->Write(p, cancelObj);
      EXPECT_FALSE(errWrite);

      Packet rxP = co_await mockTun->PopWrite(cancelObj);
    }

    // 2. Unregister the channel
    co_await connTrack->StopEndpoint(session);
    connTrack->RemoveEndpoint(session);
    resolvedSession = nullptr;

    // 3. Send an outgoing packet matching the established connection key
    {
      auto p = CreateTestIPv4Packet(dstIp, srcIp, 17, CreateUdpPayload(6000, 5000));
      mockTun->PushRead(std::move(p));

      do {
        // Wait a brief moment to ensure no crash occurs and packet is dropped
        boost::asio::steady_timer waitTimer(io.get_executor());
        waitTimer.expires_after(std::chrono::milliseconds(10));
        co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
      } while (selectorCalls < 1);

      EXPECT_EQ(selectorCalls, 1);
    }

    // Cleanup
    co_await connTrack->Stop();
    co_await udpClient->Stop();

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, MigrateTun) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockDataPlaneCallbacks callbacks;
    std::vector<CallbackArgs> invocations;
    auto selector = std::make_unique<CallbackSelector>(invocations);
    auto mockTun1 = std::make_shared<MockEndpoint>();
    auto mockTun2 = std::make_shared<MockEndpoint>();
    auto udpServer = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    selector->PushEndpoint(mockTun1);
    selector->PushEndpoint(mockTun2);
    selector->PushUdpDynMux(udpServer);
    auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector)));

    // 1. Send packet on mockTun1 and verify it gets processed.
    {
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.1");
      auto dstIp = boost::asio::ip::make_address_v4("192.168.1.1");
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 6, CreateTcpPayload(1234, 80));
      mockTun1->PushRead(std::move(p));
      co_await Omni::Fiber::OmniYield();

      EXPECT_EQ(invocations.size(), 1);
      if (invocations.size() < 1) {
        co_return;
      }
      EXPECT_EQ(invocations.back().Src, MapToV6(srcIp));
      EXPECT_EQ(invocations.back().Dst, MapToV6(dstIp));
    }

    // 2. Migrate to mockTun2.
    auto err = co_await connTrack->MigrateTun();
    EXPECT_FALSE(err);

    // 3. Send packet on mockTun1 and verify it does NOT get processed.
    {
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.1");
      auto dstIp = boost::asio::ip::make_address_v4("192.168.1.1");
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 6, CreateTcpPayload(1234, 80));
      mockTun1->PushRead(std::move(p));
      co_await Omni::Fiber::OmniYield();

      // Invocations count should still be 1 because mockTun1 is stopped/disconnected.
      EXPECT_EQ(invocations.size(), 1);
    }

    // 4. Send packet on mockTun2 and verify it gets processed.
    {
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.2");
      auto dstIp = boost::asio::ip::make_address_v4("192.168.1.2");
      auto p = CreateTestIPv4Packet(srcIp, dstIp, 6, CreateTcpPayload(1234, 80));
      mockTun2->PushRead(std::move(p));
      co_await Omni::Fiber::OmniYield();

      EXPECT_EQ(invocations.size(), 2);
      if (invocations.size() < 2) {
        co_return;
      }
      EXPECT_EQ(invocations.back().Src, MapToV6(srcIp));
      EXPECT_EQ(invocations.back().Dst, MapToV6(dstIp));
    }

    co_await connTrack->Stop();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, TrafficStatsWithRtt) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udpClient = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udpServer = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  UdpDynMux::PskType psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6};

  std::shared_ptr<VpnClientSession> resolvedSession;
  int selectorCalls = 0;

  MockDataPlaneCallbacks callbacks;
  auto selector = std::make_unique<RoutingSelector>(resolvedSession, selectorCalls);
  auto mockTun = std::make_shared<MockEndpoint>();
  selector->PushEndpoint(mockTun);
  selector->PushUdpDynMux(udpServer);
  auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    // Start all services
    EXPECT_FALSE(co_await udpClient->Start());
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector)));

    // Before StartEndpoint (kNone), stats should report Stopped
    auto session = connTrack->AddEndpoint(psk, boost::lexical_cast<std::string>(udpClient->LocalEndpoint()));
    auto beforeStartStats = connTrack->GetTrafficStats(session);
    EXPECT_TRUE(beforeStartStats.has_value());
    if (beforeStartStats.has_value()) {
      EXPECT_EQ(beforeStartStats->State, Interface::TunnelState::Stopped);
      EXPECT_EQ(beforeStartStats->RttMs, 0);
    }

    co_await connTrack->StartEndpoint(session);
    auto sharedSession = session.lock();
    EXPECT_NE(sharedSession, nullptr);
    if (sharedSession == nullptr) {
      co_return;
    }
    auto channel = sharedSession->State.template GetData<VpnClientSession::State::kStarting>().Channel;
    EXPECT_NE(channel, nullptr);
    if (channel == nullptr) {
      co_return;
    }
    resolvedSession = sharedSession;

    // While started but not yet established (kStarting), stats should report Starting
    auto initialStats = connTrack->GetTrafficStats(session);
    EXPECT_TRUE(initialStats.has_value());
    if (initialStats.has_value()) {
      EXPECT_EQ(initialStats->State, Interface::TunnelState::Starting);
      EXPECT_EQ(initialStats->RttMs, 0);
    }

    // Connect client to server to establish pipeline and running session
    TestTarget clientTarget3;
    auto resolver3 = std::make_shared<ResolverStaticEndpoint>(udpServer->LocalEndpoint());
    auto clientChannel = co_await udpClient->CreateChannel(psk, clientTarget3, resolver3);
    EXPECT_NE(clientChannel, nullptr);

    while (true) {
      auto currentStats = connTrack->GetTrafficStats(session);
      if (currentStats.has_value() && currentStats->State == Interface::TunnelState::Running) {
        break;
      }
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    // Now stats should be Running and RttMs should be initialized/retrieved
    auto stats = connTrack->GetTrafficStats(session);
    EXPECT_TRUE(stats.has_value());
    if (stats.has_value()) {
      EXPECT_EQ(stats->State, Interface::TunnelState::Running);
      EXPECT_EQ(stats->RttMs, 0); // initial default value
    }

    // Cleanup
    co_await connTrack->Stop();
    co_await udpClient->Stop();

    // After removing the endpoint and dropping all strong refs, expired handle should return nullopt
    connTrack->RemoveEndpoint(session);
    sharedSession.reset();
    resolvedSession.reset();
    EXPECT_FALSE(connTrack->GetTrafficStats(session).has_value());

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, SessionStateTransitions) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udpClient = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udpServer = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  UdpDynMux::PskType psk = {1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4};

  std::shared_ptr<VpnClientSession> resolvedSession;
  int selectorCalls = 0;

  auto selector = std::make_unique<RoutingSelector>(resolvedSession, selectorCalls);
  auto mockTun = std::make_shared<MockEndpoint>();
  MockDataPlaneCallbacks callbacks;
  selector->PushEndpoint(mockTun);
  selector->PushUdpDynMux(udpServer);

  auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    EXPECT_FALSE(co_await udpClient->Start());
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector)));

    // Register channel - initial state is kNone
    auto sessionWeak = connTrack->AddEndpoint(psk, boost::lexical_cast<std::string>(udpClient->LocalEndpoint()));
    auto session = sessionWeak.lock();
    EXPECT_NE(session, nullptr);
    EXPECT_TRUE(session->State.template IsState<VpnClientSession::State::kNone>());
    EXPECT_TRUE(callbacks.EndpointEvents.empty());

    // Start channel - state transitions to kStarting and fires OnEndpointStateChanged with Starting
    co_await connTrack->StartEndpoint(sessionWeak);
    EXPECT_TRUE(session->State.template IsState<VpnClientSession::State::kStarting>());
    EXPECT_EQ(callbacks.EndpointEvents.size(), 1);
    EXPECT_EQ(callbacks.EndpointEvents[0].State, Interface::TunnelState::Starting);

    // Establish channel connection from client
    TestTarget clientTarget;
    auto resolver = std::make_shared<ResolverStaticEndpoint>(udpServer->LocalEndpoint());
    auto clientChannel = co_await udpClient->CreateChannel(psk, clientTarget, resolver);
    EXPECT_NE(clientChannel, nullptr);

    do {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    } while (!session->State.template IsState<VpnClientSession::State::kRunning>());

    // After establishment, state transitions to kRunning and fires OnEndpointStateChanged with Running
    EXPECT_TRUE(session->State.template IsState<VpnClientSession::State::kRunning>());
    EXPECT_EQ(callbacks.EndpointEvents.size(), 2);
    EXPECT_EQ(callbacks.EndpointEvents[1].State, Interface::TunnelState::Running);

    // Stop channel - state transitions kRunning -> kStopping -> kNone and fires OnEndpointStateChanged with Stopping &
    // Stopped
    co_await connTrack->StopEndpoint(sessionWeak);
    EXPECT_TRUE(session->State.template IsState<VpnClientSession::State::kNone>());
    EXPECT_EQ(callbacks.EndpointEvents.size(), 4);
    EXPECT_EQ(callbacks.EndpointEvents[2].State, Interface::TunnelState::Stopping);
    EXPECT_EQ(callbacks.EndpointEvents[3].State, Interface::TunnelState::Stopped);

    connTrack->RemoveEndpoint(sessionWeak);

    co_await connTrack->Stop();
    co_await udpClient->Stop();
    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, SessionReconnectOnUnexpectedChannelClose) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  Omni::TimeTravel::Client timeClient;
  AsioWarpListener listener(io);
  timeClient.RegisterListener(listener);

  auto udpClient = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udpServer = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  UdpDynMux::PskType psk = {5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 8};

  std::shared_ptr<VpnClientSession> resolvedSession;
  int selectorCalls = 0;

  auto selector = std::make_unique<RoutingSelector>(resolvedSession, selectorCalls);
  auto mockTun = std::make_shared<MockEndpoint>();
  MockDataPlaneCallbacks callbacks;
  selector->PushEndpoint(mockTun);
  selector->PushUdpDynMux(udpServer);

  auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    EXPECT_FALSE(co_await udpClient->Start());
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector)));

    auto sessionWeak = connTrack->AddEndpoint(psk, boost::lexical_cast<std::string>(udpClient->LocalEndpoint()));
    auto session = sessionWeak.lock();

    co_await connTrack->StartEndpoint(sessionWeak);

    TestTarget clientTarget;
    auto resolver = std::make_shared<ResolverStaticEndpoint>(udpServer->LocalEndpoint());
    auto clientChannel = co_await udpClient->CreateChannel(psk, clientTarget, resolver);

    while (callbacks.EndpointEvents.size() < 2) {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    EXPECT_TRUE(session->State.template IsState<VpnClientSession::State::kRunning>());
    EXPECT_EQ(callbacks.EndpointEvents.size(), 2);
    EXPECT_EQ(callbacks.EndpointEvents[0].State, Interface::TunnelState::Starting);
    EXPECT_EQ(callbacks.EndpointEvents[1].State, Interface::TunnelState::Running);

    // Close client channel unexpectedly (simulating network disconnect)
    co_await udpClient->RemoveChannel(clientChannel);

    while (!session->State.template IsState<VpnClientSession::State::kStarting>()) {
      timeClient.FastForward(std::chrono::seconds(61));
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    };

    // Verify session state moved back to kStarting and OnEndpointStateChanged fired again with Starting (ready for
    // reconnect)
    EXPECT_TRUE(session->State.template IsState<VpnClientSession::State::kStarting>());
    EXPECT_EQ(callbacks.EndpointEvents.size(), 3);
    EXPECT_EQ(callbacks.EndpointEvents[2].State, Interface::TunnelState::Starting);

    // Clean up
    co_await connTrack->StopEndpoint(sessionWeak);
    connTrack->RemoveEndpoint(sessionWeak);

    co_await connTrack->Stop();
    co_await udpClient->Stop();
    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, SessionPersistenceAcrossStartStopCycles) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udpClient = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  UdpDynMux::PskType psk = {9, 9, 9, 9, 8, 8, 8, 8, 7, 7, 7, 7, 6, 6, 6, 6};
  UdpDynMux::PskType tempPsk = {1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4};

  std::shared_ptr<VpnClientSession> resolvedSession;
  int selectorCalls = 0;

  MockDataPlaneCallbacks callbacks;

  auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    EXPECT_FALSE(co_await udpClient->Start());

    // 1. Register and unregister a temporary channel BEFORE Start() is called
    auto tempWeak = connTrack->AddEndpoint(tempPsk, "[::1]:12345");
    EXPECT_FALSE(tempWeak.expired());
    connTrack->RemoveEndpoint(tempWeak);
    EXPECT_TRUE(tempWeak.expired());

    // 2. Register a persistent channel BEFORE Start() is called
    auto sessionWeak = connTrack->AddEndpoint(psk, boost::lexical_cast<std::string>(udpClient->LocalEndpoint()));
    EXPECT_FALSE(sessionWeak.expired());
    EXPECT_TRUE(sessionWeak.lock()->State.template IsState<VpnClientSession::State::kNone>());

    // 3. First Start() cycle
    auto mockTun1 = std::make_shared<MockEndpoint>();
    auto udpServer1 = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto selector1 = std::make_unique<RoutingSelector>(resolvedSession, selectorCalls);
    selector1->PushEndpoint(mockTun1);
    selector1->PushUdpDynMux(udpServer1);
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector1)));

    co_await connTrack->StartEndpoint(sessionWeak);
    EXPECT_TRUE(sessionWeak.lock()->State.template IsState<VpnClientSession::State::kStarting>());

    TestTarget clientTarget1;
    auto resolver1 = std::make_shared<ResolverStaticEndpoint>(udpServer1->LocalEndpoint());
    auto clientChannel1 = co_await udpClient->CreateChannel(psk, clientTarget1, resolver1);
    EXPECT_NE(clientChannel1, nullptr);

    while (!sessionWeak.lock()->State.template IsState<VpnClientSession::State::kRunning>()) {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    // 4. Stop VpnClientMultiChannel - session weak_ptr must remain valid and return to kNone
    co_await udpClient->RemoveChannel(clientChannel1);
    co_await connTrack->Stop();
    EXPECT_FALSE(sessionWeak.expired());
    EXPECT_TRUE(sessionWeak.lock()->State.template IsState<VpnClientSession::State::kNone>());

    // 5. Second Start() cycle reusing the same sessionWeak
    auto mockTun2 = std::make_shared<MockEndpoint>();
    auto udpServer2 = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto selector2 = std::make_unique<RoutingSelector>(resolvedSession, selectorCalls);
    selector2->PushEndpoint(mockTun2);
    selector2->PushUdpDynMux(udpServer2);
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector2)));

    co_await connTrack->StartEndpoint(sessionWeak);
    EXPECT_TRUE(sessionWeak.lock()->State.template IsState<VpnClientSession::State::kStarting>());

    TestTarget clientTarget2;
    auto resolver2 = std::make_shared<ResolverStaticEndpoint>(udpServer2->LocalEndpoint());
    auto clientChannel2 = co_await udpClient->CreateChannel(psk, clientTarget2, resolver2);
    EXPECT_NE(clientChannel2, nullptr);

    while (!sessionWeak.lock()->State.template IsState<VpnClientSession::State::kRunning>()) {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    co_await udpClient->RemoveChannel(clientChannel2);
    co_await connTrack->Stop();
    EXPECT_FALSE(sessionWeak.expired());
    EXPECT_TRUE(sessionWeak.lock()->State.template IsState<VpnClientSession::State::kNone>());

    // 6. Unregister after Stop()
    connTrack->RemoveEndpoint(sessionWeak);
    EXPECT_TRUE(sessionWeak.expired());

    co_await udpClient->Stop();
    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, DropUnmatchedInputPacketDoesNotStallPipeline) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  std::shared_ptr<VpnClientSession> resolvedSession;
  int selectorCalls = 0;
  auto selector = std::make_unique<RoutingSelector>(resolvedSession, selectorCalls, /*dropUnmatchedInput=*/true);
  auto mockTun = std::make_shared<MockEndpoint>();
  MockDataPlaneCallbacks callbacks;
  auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    auto udpServer = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto udpClient = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

    selector->PushEndpoint(mockTun);
    selector->PushUdpDynMux(udpServer);
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector)));
    EXPECT_FALSE(co_await udpClient->Start());

    UdpDynMux::PskType psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    auto sessionWeak = connTrack->AddEndpoint(psk, "127.0.0.1:0");
    resolvedSession = sessionWeak.lock();
    co_await connTrack->StartEndpoint(sessionWeak);

    TestTarget clientTarget;
    auto resolver = std::make_shared<ResolverStaticEndpoint>(udpServer->LocalEndpoint());
    auto clientChannel = co_await udpClient->CreateChannel(psk, clientTarget, resolver);
    EXPECT_NE(clientChannel, nullptr);

    while (!resolvedSession->State.template IsState<VpnClientSession::State::kRunning>()) {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    Cancel cancelObj;

    // 1. Send an unsolicited inbound UDP packet (misses conntrack -> SelectInput returns std::nullopt -> dropped)
    {
      auto srcIp = boost::asio::ip::make_address_v4("10.0.0.99");
      auto dstIp = boost::asio::ip::make_address_v4("10.0.0.2");
      auto unsolicited = CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(9999, 8888));
      EXPECT_FALSE(co_await clientChannel->Write(unsolicited, cancelObj));
    }

    // 2. Establish a tracked outbound connection, then send a matching inbound reply
    {
      auto localIp = boost::asio::ip::make_address_v4("10.0.0.2");
      auto remoteIp = boost::asio::ip::make_address_v4("10.0.0.1");
      auto outbound = CreateTestIPv4Packet(localIp, remoteIp, 17, CreateUdpPayload(6000, 5000));
      mockTun->PushRead(std::move(outbound));

      Packet rxClient;
      EXPECT_FALSE(co_await clientChannel->Read(rxClient, cancelObj));
      EXPECT_EQ(selectorCalls, 1);

      auto reply = CreateTestIPv4Packet(remoteIp, localIp, 17, CreateUdpPayload(5000, 6000));
      auto replySize = reply.DataSize();
      EXPECT_FALSE(co_await clientChannel->Write(reply, cancelObj));

      // The first packet delivered to mockTun MUST be the matched reply, NOT the dropped unsolicited packet!
      Packet rxTun = co_await mockTun->PopWrite(cancelObj);
      EXPECT_EQ(rxTun.DataSize(), replySize);
      auto ip4Src = boost::asio::ip::make_address_v4(
          (static_cast<uint32_t>(rxTun.Data()[12]) << 24) | (static_cast<uint32_t>(rxTun.Data()[13]) << 16) |
          (static_cast<uint32_t>(rxTun.Data()[14]) << 8) | static_cast<uint32_t>(rxTun.Data()[15]));
      EXPECT_EQ(ip4Src, remoteIp);
    }

    // Verify only the 1 legitimate outbound connection is in conntrack
    EXPECT_EQ(connTrack->GetConnections().size(), 1U);

    co_await udpClient->RemoveChannel(clientChannel);
    co_await connTrack->Stop();
    co_await udpClient->Stop();
    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, AccumulatedStatsAcrossReconnect) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  std::shared_ptr<VpnClientSession> resolvedSession;
  int selectorCalls = 0;
  auto selector = std::make_unique<RoutingSelector>(resolvedSession, selectorCalls);
  auto mockTun = std::make_shared<MockEndpoint>();
  MockDataPlaneCallbacks callbacks;
  auto connTrack = std::make_shared<VpnClient>(io.get_executor(), callbacks);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    auto udpServer = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto udpClient = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

    selector->PushEndpoint(mockTun);
    selector->PushUdpDynMux(udpServer);
    EXPECT_FALSE(co_await connTrack->Start(std::move(selector)));
    EXPECT_FALSE(co_await udpClient->Start());

    UdpDynMux::PskType psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    auto sessionWeak = connTrack->AddEndpoint(psk, "127.0.0.1:0");
    resolvedSession = sessionWeak.lock();
    co_await connTrack->StartEndpoint(sessionWeak);

    TestTarget clientTarget;
    auto resolver = std::make_shared<ResolverStaticEndpoint>(udpServer->LocalEndpoint());
    auto clientChannel = co_await udpClient->CreateChannel(psk, clientTarget, resolver);
    EXPECT_NE(clientChannel, nullptr);

    while (!resolvedSession->State.template IsState<VpnClientSession::State::kRunning>()) {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    Cancel cancelObj;
    auto localIp = boost::asio::ip::make_address_v4("10.0.0.2");
    auto remoteIp = boost::asio::ip::make_address_v4("10.0.0.1");

    auto sendAndVerifyRoundTrip = [&](uint16_t srcPort) -> Omni::Fiber::Coroutine<std::pair<uint64_t, uint64_t>> {
      auto outbound = CreateTestIPv4Packet(localIp, remoteIp, 17, CreateUdpPayload(srcPort, 5000));
      auto outboundSize = outbound.DataSize();
      mockTun->PushRead(std::move(outbound));

      Packet rxClient;
      EXPECT_FALSE(co_await clientChannel->Read(rxClient, cancelObj));

      auto reply = CreateTestIPv4Packet(remoteIp, localIp, 17, CreateUdpPayload(5000, srcPort));
      auto replySize = reply.DataSize();
      EXPECT_FALSE(co_await clientChannel->Write(reply, cancelObj));

      Packet rxTun = co_await mockTun->PopWrite(cancelObj);
      EXPECT_EQ(rxTun.DataSize(), replySize);
      co_return std::pair{outboundSize, replySize};
    };

    auto [fwdSize1, bwdSize1] = co_await sendAndVerifyRoundTrip(6000);
    auto stats1 = VpnClient::GetTrafficStats(sessionWeak);
    EXPECT_TRUE(stats1.has_value());
    if (stats1.has_value()) {
      EXPECT_EQ(stats1->State, Interface::TunnelState::Running);
      EXPECT_EQ(stats1->ForwardPackets, 1U);
      EXPECT_EQ(stats1->BackwardPackets, 1U);
      EXPECT_GE(stats1->ForwardBytes, fwdSize1);
      EXPECT_EQ(stats1->BackwardBytes, bwdSize1);
    }

    // Stop channel (kRunning -> kStopping -> kNone), stats should report Stopped with accumulated counters
    co_await udpClient->RemoveChannel(clientChannel);
    co_await connTrack->StopEndpoint(sessionWeak);
    auto stoppedStats = VpnClient::GetTrafficStats(sessionWeak);
    EXPECT_TRUE(stoppedStats.has_value());
    if (stoppedStats.has_value()) {
      EXPECT_EQ(stoppedStats->State, Interface::TunnelState::Stopped);
      EXPECT_EQ(stoppedStats->RttMs, 0);
      EXPECT_EQ(stoppedStats->ForwardPackets, 1U);
      EXPECT_EQ(stoppedStats->BackwardPackets, 1U);
      if (stats1.has_value()) {
        EXPECT_EQ(stoppedStats->ForwardBytes, stats1->ForwardBytes);
        EXPECT_EQ(stoppedStats->BackwardBytes, stats1->BackwardBytes);
      }
    }
    EXPECT_EQ(resolvedSession->AccumulatedStats.ForwardPackets, 1U);
    EXPECT_EQ(resolvedSession->AccumulatedStats.BackwardPackets, 1U);
    if (stats1.has_value()) {
      EXPECT_EQ(resolvedSession->AccumulatedStats.ForwardBytes, stats1->ForwardBytes);
      EXPECT_EQ(resolvedSession->AccumulatedStats.BackwardBytes, stats1->BackwardBytes);
    }

    // Reconnect channel and send more traffic; GetStats should report Starting while connecting, then Running
    co_await connTrack->StartEndpoint(sessionWeak);
    auto startingStats = VpnClient::GetTrafficStats(sessionWeak);
    EXPECT_TRUE(startingStats.has_value());
    if (startingStats.has_value()) {
      EXPECT_EQ(startingStats->State, Interface::TunnelState::Starting);
      EXPECT_EQ(startingStats->RttMs, 0);
      EXPECT_EQ(startingStats->ForwardPackets, 1U);
      EXPECT_EQ(startingStats->BackwardPackets, 1U);
    }
    clientChannel = co_await udpClient->CreateChannel(psk, clientTarget, resolver);
    EXPECT_NE(clientChannel, nullptr);

    while (!resolvedSession->State.template IsState<VpnClientSession::State::kRunning>()) {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    auto [fwdSize2, bwdSize2] = co_await sendAndVerifyRoundTrip(6001);
    auto stats2 = VpnClient::GetTrafficStats(sessionWeak);
    EXPECT_TRUE(stats2.has_value());
    if (stats2.has_value() && stats1.has_value()) {
      EXPECT_EQ(stats2->State, Interface::TunnelState::Running);
      EXPECT_EQ(stats2->ForwardPackets, 2U);
      EXPECT_EQ(stats2->BackwardPackets, 2U);
      EXPECT_GE(stats2->ForwardBytes, stats1->ForwardBytes + fwdSize2);
      EXPECT_EQ(stats2->BackwardBytes, stats1->BackwardBytes + bwdSize2);
    }

    co_await udpClient->RemoveChannel(clientChannel);
    co_await connTrack->Stop();
    co_await udpClient->Stop();
    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, LifecycleCallbacksSplitRuleAndGetConnections) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    auto splitRule = std::make_shared<VpnSplitRule>();
    MockDataPlaneCallbacks callbacks;

    auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);

    // 1. Start without an endpoint fails and emits Starting -> Failed
    auto failMode = std::make_unique<RoutingModeForTests>();
    auto failErr = co_await client->Start(std::move(failMode), {}, splitRule);
    EXPECT_TRUE(failErr);
    EXPECT_EQ(callbacks.VpnEvents.size(), 2U);
    if (callbacks.VpnEvents.size() == 2U) {
      EXPECT_EQ(callbacks.VpnEvents[0].State, Interface::TunnelState::Starting);
      EXPECT_EQ(callbacks.VpnEvents[1].State, Interface::TunnelState::Failed);
    }
    callbacks.VpnEvents.clear();

    // 2. Start with a mock endpoint succeeds and registers VpnSplitRule callback
    auto mockTun = std::make_shared<MockEndpoint>();
    auto udpServer = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto mode = std::make_unique<RoutingModeForTests>();
    mode->PushEndpoint(mockTun);
    mode->PushUdpDynMux(udpServer);

    EXPECT_FALSE(co_await client->Start(std::move(mode), {}, splitRule));
    EXPECT_EQ(callbacks.VpnEvents.size(), 2U);
    if (callbacks.VpnEvents.size() == 2U) {
      EXPECT_EQ(callbacks.VpnEvents[0].State, Interface::TunnelState::Starting);
      EXPECT_EQ(callbacks.VpnEvents[1].State, Interface::TunnelState::Running);
    }

    auto localPort = client->GetLocalPort();
    EXPECT_TRUE(localPort.has_value());
    if (!localPort.has_value()) {
      co_await client->Stop();
      co_return;
    }

    ConnectionTracker::Ip4UdpKey matchingUdpKey{
        .LocalAddress = boost::asio::ip::make_address_v4("127.0.0.1"),
        .RemoteAddress = boost::asio::ip::make_address_v4("8.8.8.8"),
        .LocalPort = localPort.value(),
        .RemotePort = 53,
    };
    ConnectionTracker::Ip4UdpKey otherUdpKey{
        .LocalAddress = boost::asio::ip::make_address_v4("127.0.0.1"),
        .RemoteAddress = boost::asio::ip::make_address_v4("8.8.8.8"),
        .LocalPort = static_cast<uint16_t>(localPort.value() + 1),
        .RemotePort = 53,
    };
    auto matched = client->Resolve(matchingUdpKey);
    EXPECT_TRUE(matched.has_value());
    if (matched.has_value()) {
      EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::ByPassRoute>(matched.value()));
    }
    EXPECT_FALSE(client->Resolve(otherUdpKey).has_value());

    auto splitRoute = Interface::PolicyRule::VpnSplitRoute{.Rules = splitRule};
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::ByPassRoute>(
        VpnSplitRule::ResolveRoute(splitRoute, matchingUdpKey)));

    // 3. Send a packet and verify GetConnections() reports the tracked entry
    auto srcIp = boost::asio::ip::make_address_v4("10.0.0.1");
    auto dstIp = boost::asio::ip::make_address_v4("192.168.1.1");
    mockTun->PushRead(CreateTestIPv4Packet(srcIp, dstIp, 6, CreateTcpPayload(1234, 80)));
    co_await Omni::Fiber::OmniYield();

    auto connections = client->GetConnections();
    EXPECT_EQ(connections.size(), 1U);
    if (connections.size() == 1U) {
      EXPECT_EQ(connections[0].Connection.Protocol, "TCPv4");
      EXPECT_EQ(connections[0].Connection.LocalAddress, "10.0.0.1");
      EXPECT_EQ(connections[0].Connection.RemoteAddress, "192.168.1.1");
      EXPECT_EQ(connections[0].Connection.LocalPort, 1234U);
      EXPECT_EQ(connections[0].Connection.RemotePort, 80U);
      EXPECT_EQ(connections[0].Mark, "Discard");
    }

    // 4. Stop emits Stopping -> Stopped and unregisters VpnSplitRule callback
    EXPECT_FALSE(co_await client->Stop());
    EXPECT_EQ(callbacks.VpnEvents.size(), 4U);
    if (callbacks.VpnEvents.size() == 4U) {
      EXPECT_EQ(callbacks.VpnEvents[2].State, Interface::TunnelState::Stopping);
      EXPECT_EQ(callbacks.VpnEvents[3].State, Interface::TunnelState::Stopped);
    }
    EXPECT_FALSE(client->GetLocalPort().has_value());
    EXPECT_FALSE(client->Resolve(matchingUdpKey).has_value());

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, DnsForwardEndpointRoundTrip) {
  class EchoDnsPacketEndpoint : public DnsPacketEndpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "EchoDnsPacketEndpoint"; }

    auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto [cancelFired, queueFired] = co_await Omni::Fiber::Select(
          Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
          Omni::Fiber::SelectPair(_ResponsePipe.GetConsumer(), [&packet](auto pkt) -> ErrorCode {
            if (pkt.has_value()) {
              packet = std::move(pkt.value());
              return ErrorCode{};
            }
            return Error(AppErrorCategory::kEndOfStream);
          }));
      if (queueFired.has_value()) {
        co_return queueFired.value();
      }
      co_return Error(AppErrorCategory::kOperationAborted);
    }

    auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto extracted = ExtractUdpPayload(packet.Data());
      if (extracted.has_value()) {
        std::vector<uint8_t> replyPayload = {0x99, 0x88, 0x81, 0x80};
        auto reply = BuildUdpReplyPacket(extracted->Meta, replyPayload);
        if (reply.has_value()) {
          (void)co_await _ResponsePipe.GetProducer().Put(std::move(*reply));
        }
      }
      co_return ErrorCode{};
    }

    void ClosePipes() { _ResponsePipe.GetConsumer().DiscardAndClose(); }

  protected:
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
      ClosePipes();
      co_return ErrorCode{};
    }

  private:
    Omni::Fiber::Pipe<Packet> _ResponsePipe;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockDataPlaneCallbacks callbacks;
    auto mockTun = std::make_shared<MockEndpoint>();
    auto mockMux = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto dnsEndpoint = std::make_shared<EchoDnsPacketEndpoint>();

    auto routingMode = std::make_unique<RoutingModeForTests>(
        [dnsEndpoint](const ConnectionTracker::ConnectionKey&) -> std::optional<ConnectionTracker::Selector::Action> {
          return ConnectionTracker::Selector::Action(
              std::make_unique<VpnClient::Mark>(VpnClient::Mark::DnsForward{dnsEndpoint}));
        });
    routingMode->PushEndpoint(mockTun);
    routingMode->PushUdpDynMux(mockMux);

    auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    EXPECT_FALSE(co_await client->Start(std::move(routingMode)));

    // Push outbound IPv4 UDP:53 query packet into MockTun
    const auto clientIp = boost::asio::ip::make_address_v4("192.168.1.50");
    const auto dnsServerIp = boost::asio::ip::make_address_v4("192.168.1.1");
    auto queryPkt = BuildUdpReplyPacket(
        UdpPacketMeta{.SrcAddress = dnsServerIp, .DstAddress = clientIp, .SrcPort = 53, .DstPort = 54321},
        std::vector<uint8_t>{0x12, 0x34, 0x01, 0x00});
    EXPECT_TRUE(queryPkt.has_value());
    mockTun->PushRead(std::move(*queryPkt));

    // Wait for synthesized inbound DNS reply on MockTun
    Cancel cancel;
    Packet replyPkt = co_await mockTun->PopWrite(cancel);
    auto extracted = ExtractUdpPayload(replyPkt.Data());
    EXPECT_TRUE(extracted.has_value());
    if (extracted.has_value()) {
      EXPECT_EQ(std::get<boost::asio::ip::address_v4>(extracted->Meta.SrcAddress), dnsServerIp);
      EXPECT_EQ(std::get<boost::asio::ip::address_v4>(extracted->Meta.DstAddress), clientIp);
      EXPECT_EQ(extracted->Meta.SrcPort, 53U);
      EXPECT_EQ(extracted->Meta.DstPort, 54321U);
      EXPECT_EQ(extracted->Payload, (std::vector<uint8_t>{0x99, 0x88, 0x81, 0x80}));
    }

    dnsEndpoint->ClosePipes();
    EXPECT_FALSE(co_await client->Stop());
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnClientTest, StopDoesNotDeadlockWhenDnsEndpointPushesMultipleInboundPackets) {
  class BurstDnsPacketEndpoint : public DnsPacketEndpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "BurstDnsPacketEndpoint"; }

    auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      if (!_PendingReplies.empty()) {
        packet = std::move(_PendingReplies.front());
        _PendingReplies.pop_front();
        co_return ErrorCode{};
      }
      auto [cancelFired, queueFired] = co_await Omni::Fiber::Select(
          Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
          Omni::Fiber::SelectPair(_ResponsePipe.GetConsumer(), [&packet](auto pkt) -> ErrorCode {
            if (pkt.has_value()) {
              packet = std::move(pkt.value());
              return ErrorCode{};
            }
            return Error(AppErrorCategory::kEndOfStream);
          }));
      if (queueFired.has_value()) {
        co_return queueFired.value();
      }
      co_return Error(AppErrorCategory::kOperationAborted);
    }

    auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto extracted = ExtractUdpPayload(packet.Data());
      if (extracted.has_value()) {
        std::vector<uint8_t> replyPayload = {0x99, 0x88, 0x81, 0x80};
        auto reply = BuildUdpReplyPacket(extracted->Meta, replyPayload);
        if (reply.has_value()) {
          (void)co_await _ResponsePipe.GetProducer().Put(std::move(*reply));
        }
      }
      co_return ErrorCode{};
    }

    void QueuePendingReply(Packet packet) { _PendingReplies.push_back(std::move(packet)); }

    auto PushWakeupReply(Packet packet) -> Omni::Fiber::Coroutine<void> {
      (void)co_await _ResponsePipe.GetProducer().Put(std::move(packet));
    }

    void ClosePipes() {
      if (!_ResponsePipe.IsClosed()) {
        _ResponsePipe.GetConsumer().DiscardAndClose();
      }
    }

  protected:
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
      ClosePipes();
      co_return ErrorCode{};
    }

  private:
    Omni::Fiber::Pipe<Packet> _ResponsePipe;
    std::deque<Packet> _PendingReplies;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    MockDataPlaneCallbacks callbacks;
    auto mockTun = std::make_shared<MockEndpoint>();
    auto mockMux = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto dnsEndpoint = std::make_shared<BurstDnsPacketEndpoint>();

    auto routingMode = std::make_unique<RoutingModeForTests>(
        [dnsEndpoint](const ConnectionTracker::ConnectionKey&) -> std::optional<ConnectionTracker::Selector::Action> {
          return ConnectionTracker::Selector::Action(
              std::make_unique<VpnClient::Mark>(VpnClient::Mark::DnsForward{dnsEndpoint}));
        });
    routingMode->PushEndpoint(mockTun);
    routingMode->PushUdpDynMux(mockMux);

    auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    EXPECT_FALSE(co_await client->Start(std::move(routingMode)));

    const auto clientIp = boost::asio::ip::make_address_v4("192.168.1.50");
    const auto dnsServerIp = boost::asio::ip::make_address_v4("192.168.1.1");
    auto makeDnsPacket = [&](uint8_t tag) {
      return BuildUdpReplyPacket(
          UdpPacketMeta{.SrcAddress = dnsServerIp, .DstAddress = clientIp, .SrcPort = 53, .DstPort = 54321},
          std::vector<uint8_t>{tag, 0x34, 0x01, 0x00});
    };

    auto queryPkt = makeDnsPacket(0x12);
    EXPECT_TRUE(queryPkt.has_value());
    mockTun->PushRead(std::move(*queryPkt));

    // Wait for first reply so DnsPipeline is active and parked in dnsEndpoint->Read()
    Cancel cancel;
    (void)co_await mockTun->PopWrite(cancel);

    // Spawn a fiber to push multiple inbound replies concurrently while client->Stop() runs
    auto burstFiber = current.Spawn("burst_producer", [&]() -> Omni::Fiber::Coroutine<void> {
      co_await Omni::Fiber::OmniYield();

      for (uint8_t i = 0; i < 3; ++i) {
        auto burstPkt = makeDnsPacket(static_cast<uint8_t>(0x20 + i));
        EXPECT_TRUE(burstPkt.has_value());
        if (burstPkt.has_value()) {
          dnsEndpoint->QueuePendingReply(std::move(*burstPkt));
        }
      }
      auto wakeupPkt = makeDnsPacket(0x30);
      EXPECT_TRUE(wakeupPkt.has_value());
      if (wakeupPkt.has_value()) {
        co_await dnsEndpoint->PushWakeupReply(std::move(*wakeupPkt));
      }
    });

    EXPECT_FALSE(co_await client->Stop());
    co_await current.Join(burstFiber);
    dnsEndpoint->ClosePipes();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

auto main(int argc, char* argv[]) -> int {
  if (std::getenv("OMNI_TIMETRAVEL_IS_CHILD")) {
    std::cout << "[Child] Running Google Test suite..." << std::endl;
    testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
  }

  std::cout << "[Parent] Starting orchestrator..." << std::endl;
  Omni::TimeTravel::Orchestrator orchestrator;
  int status = orchestrator.Run(argv);
  std::cout << "[Parent] Orchestrator completed. Child status: " << status << std::endl;
  return status;
}

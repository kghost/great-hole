#include <chrono>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "Packet.hpp"
#include "PacketHeader.hpp"
#include "TimeTravel.hpp"

#include "CapturedPackets.hpp"

using namespace gh;

namespace {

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
#endif
  }

private:
  boost::asio::io_context& _Io;
};

class MockConnectionMark : public ConnectionMark {
public:
  explicit MockConnectionMark(std::string name) : _Name(std::move(name)) {}
  auto GetDescription() const -> std::string override { return _Name; }
  auto Validate() const -> bool override { return Valid; }

  bool Valid = true;

private:
  std::string _Name;
};

class TestDiscardMark : public ConnectionMark {
public:
  auto GetDescription() const -> std::string override { return "Discard"; }
};

class TestBypassMark : public ConnectionMark {
public:
  auto GetDescription() const -> std::string override { return "Bypass"; }
};

inline TestDiscardMark g_TestDiscardMark;

class ReferenceMark : public ConnectionMark {
public:
  explicit ReferenceMark(ConnectionMark& mark) : _Mark(mark) {}
  auto GetDescription() const -> std::string override { return _Mark.GetDescription(); }
  auto Validate() const -> bool override { return _Mark.Validate(); }
  auto GetReferencedMark() const -> ConnectionMark& { return _Mark; }

private:
  ConnectionMark& _Mark;
};

class MockSelector : public ConnectionTracker::Selector {
public:
  explicit MockSelector(ConnectionMark& result) : Result(&result) {}

  auto Select(const ConnectionTracker::ConnectionKey&) -> std::optional<Action> override {
    return ConnectionTracker::Selector::Action(CloneResult());
  }

  mutable ConnectionMark* Result = nullptr;

private:
  auto CloneResult() const -> std::shared_ptr<ConnectionMark> {
    if (Result) {
      return std::make_unique<ReferenceMark>(*Result);
    }
    return std::make_unique<ReferenceMark>(g_TestDiscardMark);
  }
};

class ConstantSelector : public ConnectionTracker::Selector {
public:
  explicit ConstantSelector(ConnectionMark& mark) : _Mark(mark) {}
  auto Select(const ConnectionTracker::ConnectionKey&) -> std::optional<Action> override {
    return ConnectionTracker::Selector::Action(std::make_unique<ReferenceMark>(_Mark));
  }

private:
  ConnectionMark& _Mark;
};

static auto GetMark(const std::expected<std::shared_ptr<ConnectionMark>, ErrorCode>& res) -> ConnectionMark* {
  if (res.has_value()) {
    ConnectionMark* mark = res.value().get();
    if (auto* refMark = dynamic_cast<ReferenceMark*>(mark)) {
      return &refMark->GetReferencedMark();
    }
    return mark;
  }
  return nullptr;
}

auto CreatePacket(const std::vector<uint8_t>& bytes) -> Packet {
  Packet p(bytes.size(), 0);
  std::copy(bytes.begin(), bytes.end(), p.Data().begin());
  return p;
}

} // namespace

TEST(ConnectionTrackerTest, BasicOperations) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  Omni::TimeTravel::Client timeClient;
  AsioWarpListener listener(io);
  timeClient.RegisterListener(listener);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("mark1");
    MockConnectionMark mark2("mark2");

    MockSelector selector(g_TestDiscardMark);
    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());
    auto errStart = co_await tracker->Start();
    EXPECT_FALSE(errStart);

    // Using real captured IPv6 TCP packets
    auto p1 = CreatePacket(test::captured::Ip6TcpSyn);
    auto p1_reply = CreatePacket(test::captured::Ip6TcpSynAck);

    // Using real captured IPv4 TCP packets
    auto p2 = CreatePacket(test::captured::Ip4TcpSyn);

    // Initially empty
    auto resEmpty = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(resEmpty.has_value());
    EXPECT_EQ(GetMark(resEmpty), &g_TestDiscardMark);

    // Update/Insert p1
    selector.Result = &mark1;
    auto res1 = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(res1.has_value());
    EXPECT_EQ(GetMark(res1), &g_TestDiscardMark);

    timeClient.FastForward(std::chrono::seconds(61));

    auto res1m = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(res1m.has_value());
    EXPECT_EQ(GetMark(res1m), &mark1);

    ConstantSelector selectMark1(mark1);
    auto resInput = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(p1_reply, selectMark1);
    EXPECT_TRUE(resInput.has_value());

    auto res1_reply = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(res1_reply.has_value());
    EXPECT_EQ(GetMark(res1_reply), &mark1);

    // Update/Insert p2
    selector.Result = &mark2;
    auto res2 = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p2, selector);
    EXPECT_TRUE(res2.has_value());
    EXPECT_EQ(GetMark(res2), &mark2);

    auto connections = tracker->GetConnections();
    EXPECT_EQ(connections.size(), 2);
    if (connections.size() == 2) {
      EXPECT_FALSE(connections[0].Mark.empty());
      EXPECT_FALSE(connections[1].Mark.empty());
    }

    selector.Result = &g_TestDiscardMark;
    tracker->Clear();
    EXPECT_TRUE(tracker->GetConnections().empty());
    auto resClear = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p2, selector);
    EXPECT_TRUE(resClear.has_value());
    EXPECT_EQ(GetMark(resClear), &g_TestDiscardMark);

    auto errStop = co_await tracker->Stop();
    EXPECT_FALSE(errStop);

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(ConnectionTrackerTest, ExpirationAndPruning) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  Omni::TimeTravel::Client timeClient;
  AsioWarpListener listener(io);
  timeClient.RegisterListener(listener);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("mark1");
    MockSelector selector(g_TestDiscardMark);
    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());

    auto errStart = co_await tracker->Start();
    EXPECT_FALSE(errStart);

    auto p1 = CreatePacket(test::captured::Ip6TcpSyn);

    selector.Result = &mark1;
    auto res = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(res.has_value());
    EXPECT_EQ(GetMark(res), &mark1);

    // Warp monotonic clock forward for SYN timeout (61s)
    timeClient.FastForward(std::chrono::seconds(61));

    // Lookup should return Discard and prune the entry
    selector.Result = &g_TestDiscardMark;
    auto resExpired = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(resExpired.has_value());
    EXPECT_EQ(GetMark(resExpired), &g_TestDiscardMark);

    auto errStop = co_await tracker->Stop();
    EXPECT_FALSE(errStop);

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(ConnectionTrackerTest, SelectorAndValidator) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("mark1");
    MockSelector selector(mark1);
    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());
    auto errStart = co_await tracker->Start();
    EXPECT_FALSE(errStart);

    auto p1 = CreatePacket(test::captured::Ip6TcpSyn);

    // Lookup with selector
    auto res = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(res.has_value());
    EXPECT_EQ(GetMark(res), &mark1);

    // Subsequent lookup should find it directly
    auto resSubsequent = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(resSubsequent.has_value());
    EXPECT_EQ(GetMark(resSubsequent), &mark1);

    // Lookup with validation failing
    mark1.Valid = false;
    selector.Result = &g_TestDiscardMark;
    auto resInvalid = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(resInvalid.has_value());
    EXPECT_EQ(GetMark(resInvalid), &g_TestDiscardMark);

    // Should be erased/replaced now
    auto resErased = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(p1, selector);
    EXPECT_TRUE(resErased.has_value());
    EXPECT_EQ(GetMark(resErased), &g_TestDiscardMark);

    auto errStop = co_await tracker->Stop();
    EXPECT_FALSE(errStop);

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(ConnectionTrackerTest, TcpStateTransitions) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  Omni::TimeTravel::Client timeClient;
  AsioWarpListener listener(io);
  timeClient.RegisterListener(listener);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("mark1");
    MockSelector selector(g_TestDiscardMark);
    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());

    auto errStart = co_await tracker->Start();
    EXPECT_FALSE(errStart);

    // 1. SYN packet (state starts at SynSent, default timeout = 60s)
    auto pSyn = CreatePacket(test::captured::Ip6TcpSyn);
    selector.Result = &mark1;
    auto res = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pSyn, selector);
    EXPECT_TRUE(res.has_value());
    EXPECT_EQ(GetMark(res), &mark1);

    // Warp monotonic clock forward for SYN timeout (61s)
    timeClient.FastForward(std::chrono::seconds(61));

    // Should be expired now
    selector.Result = &g_TestDiscardMark;
    auto resExpired = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pSyn, selector);
    EXPECT_TRUE(resExpired.has_value());
    EXPECT_EQ(GetMark(resExpired), &g_TestDiscardMark);

    // Warp monotonic clock forward to expire the discard mark entry (61s)
    timeClient.FastForward(std::chrono::seconds(61));

    // 2. Re-establish, then send SYN-ACK to establish (state transitions to Established, default timeout = 1200s)
    selector.Result = &mark1;
    auto resReestablish = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pSyn, selector);
    EXPECT_TRUE(resReestablish.has_value());
    auto pSynAck = CreatePacket(test::captured::Ip6TcpSynAck);
    ConstantSelector selectMark1(mark1);
    auto resSynAck = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(pSynAck, selectMark1);
    EXPECT_TRUE(resSynAck.has_value());
    auto checkSynAck = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pSyn, selector);
    EXPECT_TRUE(checkSynAck.has_value());
    EXPECT_EQ(GetMark(checkSynAck), &mark1);

    // Warp monotonic clock forward 61s again. In established state, it shouldn't expire!
    timeClient.FastForward(std::chrono::seconds(61));
    auto checkEstablished = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pSyn, selector);
    EXPECT_TRUE(checkEstablished.has_value());
    EXPECT_EQ(GetMark(checkEstablished), &mark1);

    // 3. Send FIN packet (state transitions to FinWait, default timeout = 30s)
    auto pFin = CreatePacket(test::captured::Ip6TcpFin);
    selector.Result = &mark1;
    auto resFin = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pFin, selector);
    EXPECT_TRUE(resFin.has_value());

    // Warp monotonic clock forward 31s. It should expire!
    timeClient.FastForward(std::chrono::seconds(31));
    selector.Result = &g_TestDiscardMark;
    auto checkFinExpired = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pSyn, selector);
    EXPECT_TRUE(checkFinExpired.has_value());
    EXPECT_EQ(GetMark(checkFinExpired), &g_TestDiscardMark);

    auto errStop = co_await tracker->Stop();
    EXPECT_FALSE(errStop);

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(ConnectionTrackerTest, IcmpDestinationUnreachable) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("mark1");
    MockSelector selector(g_TestDiscardMark);
    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());
    auto errStart = co_await tracker->Start();
    EXPECT_FALSE(errStart);

    ConstantSelector selectMark1(mark1);

    // IPv4 association test
    {
      // Extract original inner packet from captured ICMPv4 Destination Unreachable
      std::vector<uint8_t> originalBytes(test::captured::Icmp4DestUnreachable.begin() + 28,
                                         test::captured::Icmp4DestUnreachable.end());
      auto originalUdp = CreatePacket(originalBytes);

      // Update tracker with original UDP connection
      selector.Result = &mark1;
      auto resOrig = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(originalUdp, selector);
      EXPECT_TRUE(resOrig.has_value());

      // Now use the real ICMPv4 Destination Unreachable packet
      auto icmpPacket = CreatePacket(test::captured::Icmp4DestUnreachable);

      // Lookup of the ICMP packet (direction: Input) should update state, and lookup output should return mark1
      auto resIcmp = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(icmpPacket, selectMark1);
      EXPECT_TRUE(resIcmp.has_value());
      auto checkRes = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(originalUdp, selector);
      EXPECT_TRUE(checkRes.has_value());
      EXPECT_EQ(GetMark(checkRes), &mark1);
    }

    // IPv6 association test
    {
      // Extract original inner packet from captured ICMPv6 Destination Unreachable
      std::vector<uint8_t> originalBytes(test::captured::Icmp6DestUnreachable.begin() + 48,
                                         test::captured::Icmp6DestUnreachable.end());
      auto originalUdp = CreatePacket(originalBytes);

      // Update tracker with original UDP connection
      selector.Result = &mark1;
      auto resOrig = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(originalUdp, selector);
      EXPECT_TRUE(resOrig.has_value());

      // Now use the real ICMPv6 Destination Unreachable packet
      auto icmpPacket = CreatePacket(test::captured::Icmp6DestUnreachable);

      // Lookup of the ICMPv6 packet should update state, and lookup output should return mark1
      auto resIcmp = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(icmpPacket, selectMark1);
      EXPECT_TRUE(resIcmp.has_value());
      auto checkRes = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(originalUdp, selector);
      EXPECT_TRUE(checkRes.has_value());
      EXPECT_EQ(GetMark(checkRes), &mark1);
    }

    auto errStop = co_await tracker->Stop();
    EXPECT_FALSE(errStop);

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

class SnatSelector : public ConnectionTracker::Selector {
public:
  SnatSelector(ConnectionMark& mark, ConnectionTracker::Selector::Action::Snat4 snat)
      : _Mark(mark), _Snat(std::move(snat)) {}

  auto Select(const ConnectionTracker::ConnectionKey&) -> std::optional<Action> override {
    return Action(std::make_unique<ReferenceMark>(_Mark), _Snat);
  }

private:
  ConnectionMark& _Mark;
  ConnectionTracker::Selector::Action::Snat4 _Snat;
};

static auto ChecksumOfWords(std::span<const uint16_t> words, std::span<const uint8_t> oddTail = {}) -> uint16_t {
  uint32_t sum = 0;
  for (uint16_t w : words) {
    sum += w;
  }
  if (!oddTail.empty()) {
    sum += static_cast<uint16_t>(oddTail[0]);
  }
  while (sum >> 16) {
    sum = (sum & 0xFFFF) + (sum >> 16);
  }
  return static_cast<uint16_t>(sum);
}

static auto ValidateIp4HeaderChecksum(const IPv4Header* ip4) -> bool {
  auto span = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ip4), ip4->GetIhl() * 4);
  auto wordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(span.data()), span.size() / 2);
  return ChecksumOfWords(wordSpan) == 0xFFFF;
}

static auto ValidateTcp4Checksum(const IPv4Header* ip4, const TCPHeader* tcp, std::span<const uint8_t> payload) -> bool {
  std::vector<uint16_t> words;
  const auto* srcPtr = reinterpret_cast<const uint16_t*>(&ip4->SrcIp);
  words.push_back(srcPtr[0]); words.push_back(srcPtr[1]);
  const auto* dstPtr = reinterpret_cast<const uint16_t*>(&ip4->DestIp);
  words.push_back(dstPtr[0]); words.push_back(dstPtr[1]);
  words.push_back(ArchEndian(static_cast<uint16_t>(IPProtocol::TCP)));
  uint16_t tcpLen = static_cast<uint16_t>(ip4->GetTotalLength() - ip4->GetIhl() * 4);
  words.push_back(ArchEndian(tcpLen));

  auto tcpSpan = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tcp), tcp->GetDataOffset() * 4);
  auto tcpWordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(tcpSpan.data()), tcpSpan.size() / 2);
  for (uint16_t w : tcpWordSpan) {
    words.push_back(w);
  }

  auto payloadWordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(payload.data()), payload.size() / 2);
  auto oddTail = payload.subspan(payload.size() / 2 * 2);
  for (uint16_t w : payloadWordSpan) {
    words.push_back(w);
  }
  return ChecksumOfWords(words, oddTail) == 0xFFFF;
}

static auto ValidateTcp6Checksum(const IPv6Header* ip6, const TCPHeader* tcp, std::span<const uint8_t> payload) -> bool {
  std::vector<uint16_t> words;
  const auto* srcPtr = reinterpret_cast<const uint16_t*>(ip6->SrcIp.data());
  for (int i = 0; i < 8; ++i) words.push_back(srcPtr[i]);
  const auto* dstPtr = reinterpret_cast<const uint16_t*>(ip6->DestIp.data());
  for (int i = 0; i < 8; ++i) words.push_back(dstPtr[i]);
  uint32_t len = ArchEndian(ip6->GetPayloadLength());
  const auto* lenPtr = reinterpret_cast<const uint16_t*>(&len);
  words.push_back(lenPtr[0]); words.push_back(lenPtr[1]);
  uint32_t nxt = ArchEndian(static_cast<uint32_t>(IPProtocol::TCP));
  const auto* nxtPtr = reinterpret_cast<const uint16_t*>(&nxt);
  words.push_back(nxtPtr[0]); words.push_back(nxtPtr[1]);

  auto tcpSpan = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tcp), tcp->GetDataOffset() * 4);
  auto tcpWordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(tcpSpan.data()), tcpSpan.size() / 2);
  for (uint16_t w : tcpWordSpan) {
    words.push_back(w);
  }

  auto payloadWordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(payload.data()), payload.size() / 2);
  auto oddTail = payload.subspan(payload.size() / 2 * 2);
  for (uint16_t w : payloadWordSpan) {
    words.push_back(w);
  }
  return ChecksumOfWords(words, oddTail) == 0xFFFF;
}

TEST(ConnectionTrackerTest, SnatOutputAndInputIPv4) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("mark1");
    SnatSelector snatSelector(mark1, ConnectionTracker::Selector::Action::Snat4{
                                         .LocalAddress = boost::asio::ip::make_address_v4("10.0.0.1"), .LocalPort = 54321});
    ConstantSelector dummySelector(mark1);

    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());
    auto errStart = co_await tracker->Start();
    EXPECT_FALSE(errStart);

    auto pOut = CreatePacket(test::captured::Ip4TcpSyn);
    const auto* ip4Orig = reinterpret_cast<const IPv4Header*>(pOut.Data().data());
    auto l4Orig = pOut.Data().subspan(ip4Orig->GetIhl() * 4);
    auto* tcpOrig = reinterpret_cast<TCPHeader*>(l4Orig.data());

    // Initialize valid initial TCP checksum on test packet before SNAT
    tcpOrig->Checksum = 0;
    tcpOrig->Checksum = ~ChecksumOfWords(
        [&] {
          std::vector<uint16_t> words;
          const auto* srcPtr = reinterpret_cast<const uint16_t*>(&ip4Orig->SrcIp);
          words.push_back(srcPtr[0]); words.push_back(srcPtr[1]);
          const auto* dstPtr = reinterpret_cast<const uint16_t*>(&ip4Orig->DestIp);
          words.push_back(dstPtr[0]); words.push_back(dstPtr[1]);
          words.push_back(ArchEndian(static_cast<uint16_t>(IPProtocol::TCP)));
          uint16_t tcpLen = static_cast<uint16_t>(ip4Orig->GetTotalLength() - ip4Orig->GetIhl() * 4);
          words.push_back(ArchEndian(tcpLen));
          auto tcpSpan = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tcpOrig), tcpOrig->GetDataOffset() * 4);
          auto tcpWordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(tcpSpan.data()), tcpSpan.size() / 2);
          for (uint16_t w : tcpWordSpan) words.push_back(w);
          return words;
        }());

    // Outbound packet: SNAT should rewrite SrcIp to 10.0.0.1 and SrcPort to 54321
    auto resOut = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pOut, snatSelector);
    EXPECT_TRUE(resOut.has_value());

    auto outSpan = pOut.Data();
    const auto* ip4Out = reinterpret_cast<const IPv4Header*>(outSpan.data());
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip4Out->GetSrcIp()), boost::asio::ip::make_address_v4("10.0.0.1"));
    auto l4Out = outSpan.subspan(ip4Out->GetIhl() * 4);
    const auto* tcpOut = reinterpret_cast<const TCPHeader*>(l4Out.data());
    EXPECT_EQ(tcpOut->GetSrcPort(), 54321);

    EXPECT_TRUE(ValidateIp4HeaderChecksum(ip4Out));
    EXPECT_TRUE(ValidateTcp4Checksum(ip4Out, tcpOut, l4Out.subspan(tcpOut->GetDataOffset() * 4)));

    // Inbound reply packet: DestIp = 10.0.0.1, DestPort = 54321
    // Build reply packet matching NAT key
    auto pIn = CreatePacket(test::captured::Ip4TcpSyn);
    auto inSpan = pIn.Data();
    auto* ip4In = reinterpret_cast<IPv4Header*>(inSpan.data());
    // Swap original src/dst to form incoming reply, set DestIp=10.0.0.1, DestPort=54321
    uint32_t origSrc = ip4In->SrcIp;
    uint32_t origDst = ip4In->DestIp;
    ip4In->SrcIp = origDst;
    ip4In->DestIp = ArchEndian(boost::asio::ip::make_address_v4("10.0.0.1").to_uint());
    auto l4In = inSpan.subspan(ip4In->GetIhl() * 4);
    auto* tcpIn = reinterpret_cast<TCPHeader*>(l4In.data());
    uint16_t origSrcPortHost = tcpIn->GetSrcPort();
    uint16_t origDstPortNet = tcpIn->DestPort;
    tcpIn->SrcPort = origDstPortNet;
    tcpIn->DestPort = ArchEndian(static_cast<uint16_t>(54321));

    // Recalculate initial checksums for incoming reply packet before NAT
    ip4In->Checksum = 0;
    tcpIn->Checksum = 0;
    uint16_t ip4InSum = ~ChecksumOfWords(std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(ip4In), ip4In->GetIhl() * 2));
    ip4In->Checksum = ip4InSum;
    tcpIn->Checksum = ~ChecksumOfWords(
        [&] {
          std::vector<uint16_t> words;
          const auto* srcPtr = reinterpret_cast<const uint16_t*>(&ip4In->SrcIp);
          words.push_back(srcPtr[0]); words.push_back(srcPtr[1]);
          const auto* dstPtr = reinterpret_cast<const uint16_t*>(&ip4In->DestIp);
          words.push_back(dstPtr[0]); words.push_back(dstPtr[1]);
          words.push_back(ArchEndian(static_cast<uint16_t>(IPProtocol::TCP)));
          uint16_t tcpLen = static_cast<uint16_t>(ip4In->GetTotalLength() - ip4In->GetIhl() * 4);
          words.push_back(ArchEndian(tcpLen));
          auto tcpSpan = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tcpIn), tcpIn->GetDataOffset() * 4);
          auto tcpWordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(tcpSpan.data()), tcpSpan.size() / 2);
          for (uint16_t w : tcpWordSpan) words.push_back(w);
          return words;
        }());

    // Input lookup should de-NAT DestIp back to original local address and DestPort back to original local port
    auto resIn = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(pIn, dummySelector);
    EXPECT_TRUE(resIn.has_value());

    EXPECT_EQ(ip4In->GetDestIp(), ArchEndian(origSrc));
    EXPECT_EQ(tcpIn->GetDestPort(), origSrcPortHost);

    EXPECT_TRUE(ValidateIp4HeaderChecksum(ip4In));
    EXPECT_TRUE(ValidateTcp4Checksum(ip4In, tcpIn, l4In.subspan(tcpIn->GetDataOffset() * 4)));

    auto errStop = co_await tracker->Stop();
    EXPECT_FALSE(errStop);

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

class Snat6Selector : public ConnectionTracker::Selector {
public:
  Snat6Selector(ConnectionMark& mark, ConnectionTracker::Selector::Action::Snat6 snat)
      : _Mark(mark), _Snat(std::move(snat)) {}

  auto Select(const ConnectionTracker::ConnectionKey&) -> std::optional<Action> override {
    return Action(std::make_unique<ReferenceMark>(_Mark), _Snat);
  }

private:
  ConnectionMark& _Mark;
  ConnectionTracker::Selector::Action::Snat6 _Snat;
};

TEST(ConnectionTrackerTest, SnatOutputAndInputIPv6) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("mark1");
    Snat6Selector snatSelector(mark1, ConnectionTracker::Selector::Action::Snat6{
                                          .LocalAddress = boost::asio::ip::make_address_v6("2001:db8::1"), .LocalPort = 54321});
    ConstantSelector dummySelector(mark1);

    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());
    auto errStart = co_await tracker->Start();
    EXPECT_FALSE(errStart);

    auto pOut = CreatePacket(test::captured::Ip6TcpSyn);
    const auto* ip6Orig = reinterpret_cast<const IPv6Header*>(pOut.Data().data());
    auto l4Orig = pOut.Data().subspan(sizeof(IPv6Header));
    auto* tcpOrig = reinterpret_cast<TCPHeader*>(l4Orig.data());

    // Initialize valid initial TCP checksum on test packet before SNAT
    tcpOrig->Checksum = 0;
    tcpOrig->Checksum = ~ChecksumOfWords(
        [&] {
          std::vector<uint16_t> words;
          const auto* srcPtr = reinterpret_cast<const uint16_t*>(ip6Orig->SrcIp.data());
          for (int i = 0; i < 8; ++i) words.push_back(srcPtr[i]);
          const auto* dstPtr = reinterpret_cast<const uint16_t*>(ip6Orig->DestIp.data());
          for (int i = 0; i < 8; ++i) words.push_back(dstPtr[i]);
          uint32_t len = ArchEndian(ip6Orig->GetPayloadLength());
          const auto* lenPtr = reinterpret_cast<const uint16_t*>(&len);
          words.push_back(lenPtr[0]); words.push_back(lenPtr[1]);
          uint32_t nxt = ArchEndian(static_cast<uint32_t>(IPProtocol::TCP));
          const auto* nxtPtr = reinterpret_cast<const uint16_t*>(&nxt);
          words.push_back(nxtPtr[0]); words.push_back(nxtPtr[1]);
          auto tcpSpan = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tcpOrig), tcpOrig->GetDataOffset() * 4);
          auto tcpWordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(tcpSpan.data()), tcpSpan.size() / 2);
          for (uint16_t w : tcpWordSpan) words.push_back(w);
          return words;
        }());

    // Outbound packet: SNAT should rewrite SrcIp to 2001:db8::1 and SrcPort to 54321
    auto resOut = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pOut, snatSelector);
    EXPECT_TRUE(resOut.has_value());

    auto outSpan = pOut.Data();
    const auto* ip6Out = reinterpret_cast<const IPv6Header*>(outSpan.data());
    EXPECT_EQ(boost::asio::ip::make_address_v6(ip6Out->SrcIp), boost::asio::ip::make_address_v6("2001:db8::1"));
    auto l4Out = outSpan.subspan(sizeof(IPv6Header));
    const auto* tcpOut = reinterpret_cast<const TCPHeader*>(l4Out.data());
    EXPECT_EQ(tcpOut->GetSrcPort(), 54321);

    EXPECT_TRUE(ValidateTcp6Checksum(ip6Out, tcpOut, l4Out.subspan(tcpOut->GetDataOffset() * 4)));

    auto errStop = co_await tracker->Stop();
    EXPECT_FALSE(errStop);

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(ConnectionTrackerTest, DropSelectorDoesNotTrackEntry) {
  class DropSelector : public ConnectionTracker::Selector {
  public:
    auto Select(const ConnectionTracker::ConnectionKey&) -> std::optional<Action> override {
      Calls++;
      return std::nullopt;
    }
    int Calls = 0;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());
    EXPECT_FALSE(co_await tracker->Start());

    DropSelector dropSelector;
    auto pOut = CreatePacket(test::captured::Ip6TcpSyn);

    auto resOut = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pOut, dropSelector);
    EXPECT_FALSE(resOut.has_value());
    EXPECT_EQ(resOut.error(), Error(AppMinorErrorCategory::kPacketDropped));
    EXPECT_EQ(dropSelector.Calls, 1);
    EXPECT_TRUE(tracker->GetConnections().empty());

    auto pIn = CreatePacket(test::captured::Ip6TcpSynAck);

    auto resIn = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(pIn, dropSelector);
    EXPECT_FALSE(resIn.has_value());
    EXPECT_EQ(resIn.error(), Error(AppMinorErrorCategory::kPacketDropped));
    EXPECT_EQ(dropSelector.Calls, 2);
    EXPECT_TRUE(tracker->GetConnections().empty());

    EXPECT_FALSE(co_await tracker->Stop());
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

namespace {

auto ValidateUdp4Checksum(const IPv4Header* ip4, const UDPHeader* udp, std::span<const uint8_t> payload) -> bool {
  if (udp->Checksum == 0) {
    return true;
  }
  std::vector<uint16_t> words;
  const auto* srcPtr = reinterpret_cast<const uint16_t*>(&ip4->SrcIp);
  words.push_back(srcPtr[0]);
  words.push_back(srcPtr[1]);
  const auto* dstPtr = reinterpret_cast<const uint16_t*>(&ip4->DestIp);
  words.push_back(dstPtr[0]);
  words.push_back(dstPtr[1]);
  words.push_back(ArchEndian(static_cast<uint16_t>(IPProtocol::UDP)));
  words.push_back(udp->Length);
  const auto* udpWords = reinterpret_cast<const uint16_t*>(udp);
  for (size_t i = 0; i < sizeof(UDPHeader) / 2; ++i) {
    words.push_back(udpWords[i]);
  }
  size_t payloadPairs = payload.size() / 2;
  const auto* payloadWords = reinterpret_cast<const uint16_t*>(payload.data());
  for (size_t i = 0; i < payloadPairs; ++i) {
    words.push_back(payloadWords[i]);
  }
  auto oddTail = payload.subspan(payload.size() - (payload.size() % 2));
  return ChecksumOfWords(words, oddTail) == 0xFFFF;
}

auto ValidateUdp6Checksum(const IPv6Header* ip6, const UDPHeader* udp, std::span<const uint8_t> payload) -> bool {
  if (udp->Checksum == 0) {
    return false;
  }
  std::vector<uint16_t> words;
  const auto* srcPtr = reinterpret_cast<const uint16_t*>(ip6->SrcIp.data());
  for (int i = 0; i < 8; ++i) {
    words.push_back(srcPtr[i]);
  }
  const auto* dstPtr = reinterpret_cast<const uint16_t*>(ip6->DestIp.data());
  for (int i = 0; i < 8; ++i) {
    words.push_back(dstPtr[i]);
  }
  uint32_t udpLen = ArchEndian(static_cast<uint32_t>(ArchEndian(udp->Length)));
  const auto* lenPtr = reinterpret_cast<const uint16_t*>(&udpLen);
  words.push_back(lenPtr[0]);
  words.push_back(lenPtr[1]);
  uint32_t nxt = ArchEndian(static_cast<uint32_t>(IPProtocol::UDP));
  const auto* nxtPtr = reinterpret_cast<const uint16_t*>(&nxt);
  words.push_back(nxtPtr[0]);
  words.push_back(nxtPtr[1]);
  const auto* udpWords = reinterpret_cast<const uint16_t*>(udp);
  for (size_t i = 0; i < sizeof(UDPHeader) / 2; ++i) {
    words.push_back(udpWords[i]);
  }
  size_t payloadPairs = payload.size() / 2;
  const auto* payloadWords = reinterpret_cast<const uint16_t*>(payload.data());
  for (size_t i = 0; i < payloadPairs; ++i) {
    words.push_back(payloadWords[i]);
  }
  auto oddTail = payload.subspan(payload.size() - (payload.size() % 2));
  return ChecksumOfWords(words, oddTail) == 0xFFFF;
}

auto BuildTestUdp4Packet(const boost::asio::ip::address_v4& src, uint16_t srcPort,
                         const boost::asio::ip::address_v4& dst, uint16_t dstPort, std::span<const uint8_t> payload,
                         bool zeroUdpChecksum = false) -> Packet {
  size_t totalLen = sizeof(IPv4Header) + sizeof(UDPHeader) + payload.size();
  Packet pkt(totalLen, 0);
  auto span = pkt.Data();
  auto* ip4 = reinterpret_cast<IPv4Header*>(span.data());
  ip4->VerIhl = 0x45;
  ip4->TotalLength = ArchEndian(static_cast<uint16_t>(totalLen));
  ip4->Ttl = 64;
  ip4->Protocol = static_cast<uint8_t>(IPProtocol::UDP);
  ip4->SrcIp = ArchEndian(src.to_uint());
  ip4->DestIp = ArchEndian(dst.to_uint());
  ip4->Checksum = 0;
  ip4->Checksum =
      ~ChecksumOfWords(std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(ip4), sizeof(IPv4Header) / 2));

  auto* udp = reinterpret_cast<UDPHeader*>(span.data() + sizeof(IPv4Header));
  udp->SrcPort = ArchEndian(srcPort);
  udp->DestPort = ArchEndian(dstPort);
  udp->Length = ArchEndian(static_cast<uint16_t>(sizeof(UDPHeader) + payload.size()));
  udp->Checksum = 0;
  std::copy(payload.begin(), payload.end(), span.data() + sizeof(IPv4Header) + sizeof(UDPHeader));

  if (!zeroUdpChecksum) {
    std::vector<uint16_t> words;
    const auto* srcPtr = reinterpret_cast<const uint16_t*>(&ip4->SrcIp);
    words.push_back(srcPtr[0]);
    words.push_back(srcPtr[1]);
    const auto* dstPtr = reinterpret_cast<const uint16_t*>(&ip4->DestIp);
    words.push_back(dstPtr[0]);
    words.push_back(dstPtr[1]);
    words.push_back(ArchEndian(static_cast<uint16_t>(IPProtocol::UDP)));
    words.push_back(udp->Length);
    const auto* udpWords = reinterpret_cast<const uint16_t*>(udp);
    for (size_t i = 0; i < sizeof(UDPHeader) / 2; ++i) {
      words.push_back(udpWords[i]);
    }
    const auto* payloadWords = reinterpret_cast<const uint16_t*>(payload.data());
    for (size_t i = 0; i < payload.size() / 2; ++i) {
      words.push_back(payloadWords[i]);
    }
    auto oddTail = payload.subspan(payload.size() - (payload.size() % 2));
    uint16_t sum = ~ChecksumOfWords(words, oddTail);
    udp->Checksum = (sum == 0) ? 0xFFFF : sum;
  }
  return pkt;
}

auto BuildTestUdp6Packet(const boost::asio::ip::address_v6& src, uint16_t srcPort,
                         const boost::asio::ip::address_v6& dst, uint16_t dstPort, std::span<const uint8_t> payload)
    -> Packet {
  size_t udpLen = sizeof(UDPHeader) + payload.size();
  Packet pkt(sizeof(IPv6Header) + udpLen, 0);
  auto span = pkt.Data();
  auto* ip6 = reinterpret_cast<IPv6Header*>(span.data());
  ip6->VTcFl = ArchEndian(static_cast<uint32_t>(0x60000000));
  ip6->PayloadLength = ArchEndian(static_cast<uint16_t>(udpLen));
  ip6->NextHeader = static_cast<uint8_t>(IPProtocol::UDP);
  ip6->HopLimit = 64;
  ip6->SrcIp = src.to_bytes();
  ip6->DestIp = dst.to_bytes();

  auto* udp = reinterpret_cast<UDPHeader*>(span.data() + sizeof(IPv6Header));
  udp->SrcPort = ArchEndian(srcPort);
  udp->DestPort = ArchEndian(dstPort);
  udp->Length = ArchEndian(static_cast<uint16_t>(udpLen));
  udp->Checksum = 0;
  std::copy(payload.begin(), payload.end(), span.data() + sizeof(IPv6Header) + sizeof(UDPHeader));

  std::vector<uint16_t> words;
  const auto* srcPtr = reinterpret_cast<const uint16_t*>(ip6->SrcIp.data());
  for (int i = 0; i < 8; ++i) {
    words.push_back(srcPtr[i]);
  }
  const auto* dstPtr = reinterpret_cast<const uint16_t*>(ip6->DestIp.data());
  for (int i = 0; i < 8; ++i) {
    words.push_back(dstPtr[i]);
  }
  uint32_t len32 = ArchEndian(static_cast<uint32_t>(udpLen));
  const auto* lenPtr = reinterpret_cast<const uint16_t*>(&len32);
  words.push_back(lenPtr[0]);
  words.push_back(lenPtr[1]);
  uint32_t nxt = ArchEndian(static_cast<uint32_t>(IPProtocol::UDP));
  const auto* nxtPtr = reinterpret_cast<const uint16_t*>(&nxt);
  words.push_back(nxtPtr[0]);
  words.push_back(nxtPtr[1]);
  const auto* udpWords = reinterpret_cast<const uint16_t*>(udp);
  for (size_t i = 0; i < sizeof(UDPHeader) / 2; ++i) {
    words.push_back(udpWords[i]);
  }
  const auto* payloadWords = reinterpret_cast<const uint16_t*>(payload.data());
  for (size_t i = 0; i < payload.size() / 2; ++i) {
    words.push_back(payloadWords[i]);
  }
  auto oddTail = payload.subspan(payload.size() - (payload.size() % 2));
  uint16_t sum = ~ChecksumOfWords(words, oddTail);
  udp->Checksum = (sum == 0) ? 0xFFFF : sum;
  return pkt;
}

class FullNatSelector : public ConnectionTracker::Selector {
public:
  FullNatSelector(ConnectionMark& mark, Action::FullNat4 nat) : _Mark(mark), _Nat(nat) {}
  FullNatSelector(ConnectionMark& mark, Action::FullNat6 nat) : _Mark(mark), _Nat(nat) {}

  auto Select(const ConnectionTracker::ConnectionKey&) -> std::optional<Action> override {
    if (std::holds_alternative<Action::FullNat4>(_Nat)) {
      return Action(std::make_unique<ReferenceMark>(_Mark), std::get<Action::FullNat4>(_Nat));
    }
    return Action(std::make_unique<ReferenceMark>(_Mark), std::get<Action::FullNat6>(_Nat));
  }

private:
  ConnectionMark& _Mark;
  std::variant<Action::FullNat4, Action::FullNat6> _Nat;
};

} // namespace

TEST(ConnectionTrackerTest, FullNatOutputAndInputIPv4Tcp) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("fullnat4_tcp");
    const auto tunIp = boost::asio::ip::make_address_v4("10.0.0.2");
    const auto targetDns = boost::asio::ip::make_address_v4("1.1.1.1");
    FullNatSelector selector(mark1, ConnectionTracker::Selector::Action::FullNat4{
                                        .LocalAddress = tunIp,
                                        .LocalPort = 54321,
                                        .RemoteAddress = targetDns,
                                        .RemotePort = 5353,
                                    });
    ConstantSelector dummySelector(mark1);

    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());
    EXPECT_FALSE(co_await tracker->Start());

    auto pOut = CreatePacket(test::captured::Ip4TcpSyn);
    auto* ip4Orig = reinterpret_cast<IPv4Header*>(pOut.Data().data());
    auto origSrcIp = boost::asio::ip::make_address_v4(ip4Orig->GetSrcIp());
    auto origDstIp = boost::asio::ip::make_address_v4(ip4Orig->GetDestIp());
    auto l4Orig = pOut.Data().subspan(ip4Orig->GetIhl() * 4);
    auto* tcpOrig = reinterpret_cast<TCPHeader*>(l4Orig.data());
    uint16_t origSrcPort = tcpOrig->GetSrcPort();
    uint16_t origDstPort = tcpOrig->GetDestPort();

    tcpOrig->Checksum = 0;
    tcpOrig->Checksum = ~ChecksumOfWords([&] {
      std::vector<uint16_t> words;
      const auto* srcPtr = reinterpret_cast<const uint16_t*>(&ip4Orig->SrcIp);
      words.push_back(srcPtr[0]);
      words.push_back(srcPtr[1]);
      const auto* dstPtr = reinterpret_cast<const uint16_t*>(&ip4Orig->DestIp);
      words.push_back(dstPtr[0]);
      words.push_back(dstPtr[1]);
      words.push_back(ArchEndian(static_cast<uint16_t>(IPProtocol::TCP)));
      uint16_t tcpLen = static_cast<uint16_t>(ip4Orig->GetTotalLength() - ip4Orig->GetIhl() * 4);
      words.push_back(ArchEndian(tcpLen));
      auto tcpSpan = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tcpOrig), tcpOrig->GetDataOffset() * 4);
      auto tcpWordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(tcpSpan.data()), tcpSpan.size() / 2);
      for (uint16_t w : tcpWordSpan) {
        words.push_back(w);
      }
      return words;
    }());

    auto resOut = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pOut, selector);
    EXPECT_TRUE(resOut.has_value());
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip4Orig->GetSrcIp()), tunIp);
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip4Orig->GetDestIp()), targetDns);
    EXPECT_EQ(tcpOrig->GetSrcPort(), 54321);
    EXPECT_EQ(tcpOrig->GetDestPort(), 5353);
    EXPECT_TRUE(ValidateIp4HeaderChecksum(ip4Orig));
    EXPECT_TRUE(ValidateTcp4Checksum(ip4Orig, tcpOrig, l4Orig.subspan(tcpOrig->GetDataOffset() * 4)));

    // Build inbound reply from targetDns:5353 -> tunIp:54321
    auto pIn = CreatePacket(test::captured::Ip4TcpSyn);
    auto* ip4In = reinterpret_cast<IPv4Header*>(pIn.Data().data());
    ip4In->SrcIp = ArchEndian(targetDns.to_uint());
    ip4In->DestIp = ArchEndian(tunIp.to_uint());
    auto l4In = pIn.Data().subspan(ip4In->GetIhl() * 4);
    auto* tcpIn = reinterpret_cast<TCPHeader*>(l4In.data());
    tcpIn->SrcPort = ArchEndian(static_cast<uint16_t>(5353));
    tcpIn->DestPort = ArchEndian(static_cast<uint16_t>(54321));
    ip4In->Checksum = 0;
    ip4In->Checksum = ~ChecksumOfWords(std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(ip4In), ip4In->GetIhl() * 2));
    tcpIn->Checksum = 0;
    tcpIn->Checksum = ~ChecksumOfWords([&] {
      std::vector<uint16_t> words;
      const auto* srcPtr = reinterpret_cast<const uint16_t*>(&ip4In->SrcIp);
      words.push_back(srcPtr[0]);
      words.push_back(srcPtr[1]);
      const auto* dstPtr = reinterpret_cast<const uint16_t*>(&ip4In->DestIp);
      words.push_back(dstPtr[0]);
      words.push_back(dstPtr[1]);
      words.push_back(ArchEndian(static_cast<uint16_t>(IPProtocol::TCP)));
      uint16_t tcpLen = static_cast<uint16_t>(ip4In->GetTotalLength() - ip4In->GetIhl() * 4);
      words.push_back(ArchEndian(tcpLen));
      auto tcpSpan = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tcpIn), tcpIn->GetDataOffset() * 4);
      auto tcpWordSpan = std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(tcpSpan.data()), tcpSpan.size() / 2);
      for (uint16_t w : tcpWordSpan) {
        words.push_back(w);
      }
      return words;
    }());

    auto resIn = tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(pIn, dummySelector);
    EXPECT_TRUE(resIn.has_value());
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip4In->GetSrcIp()), origDstIp);
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip4In->GetDestIp()), origSrcIp);
    EXPECT_EQ(tcpIn->GetSrcPort(), origDstPort);
    EXPECT_EQ(tcpIn->GetDestPort(), origSrcPort);
    EXPECT_TRUE(ValidateIp4HeaderChecksum(ip4In));
    EXPECT_TRUE(ValidateTcp4Checksum(ip4In, tcpIn, l4In.subspan(tcpIn->GetDataOffset() * 4)));

    EXPECT_FALSE(co_await tracker->Stop());
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(ConnectionTrackerTest, FullNatOutputAndInputIPv4UdpAndPortCollision) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("fullnat4_udp");
    const auto hostIp = boost::asio::ip::make_address_v4("192.168.1.50");
    const auto sysDns1 = boost::asio::ip::make_address_v4("192.168.1.1");
    const auto sysDns2 = boost::asio::ip::make_address_v4("192.168.1.2");
    const auto tunIp = boost::asio::ip::make_address_v4("10.0.0.2");
    const auto presetDns = boost::asio::ip::make_address_v4("1.1.1.1");
    FullNatSelector selector(mark1, ConnectionTracker::Selector::Action::FullNat4{
                                        .LocalAddress = tunIp,
                                        .LocalPort = std::nullopt,
                                        .RemoteAddress = presetDns,
                                        .RemotePort = std::nullopt,
                                    });
    ConstantSelector dummySelector(mark1);

    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());
    EXPECT_FALSE(co_await tracker->Start());

    const std::array<uint8_t, 5> payload = {0x12, 0x34, 0x01, 0x00, 0xAB};
    // Flow 1: hostIp:55000 -> sysDns1:53 (with checksum)
    auto pkt1Out = BuildTestUdp4Packet(hostIp, 55000, sysDns1, 53, payload, false);
    EXPECT_TRUE(tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pkt1Out, selector).has_value());
    const auto* ip1 = reinterpret_cast<const IPv4Header*>(pkt1Out.Data().data());
    const auto* udp1 = reinterpret_cast<const UDPHeader*>(pkt1Out.Data().data() + sizeof(IPv4Header));
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip1->GetSrcIp()), tunIp);
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip1->GetDestIp()), presetDns);
    EXPECT_EQ(udp1->GetSrcPort(), 55000);
    EXPECT_EQ(udp1->GetDestPort(), 53);
    EXPECT_TRUE(ValidateIp4HeaderChecksum(ip1));
    EXPECT_TRUE(ValidateUdp4Checksum(ip1, udp1, pkt1Out.Data().subspan(sizeof(IPv4Header) + sizeof(UDPHeader))));

    // Flow 2: same local port 55000 -> sysDns2:53 collapsing onto presetDns:53 (zero UDP checksum preserved)
    auto pkt2Out = BuildTestUdp4Packet(hostIp, 55000, sysDns2, 53, payload, true);
    EXPECT_TRUE(tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pkt2Out, selector).has_value());
    const auto* ip2 = reinterpret_cast<const IPv4Header*>(pkt2Out.Data().data());
    const auto* udp2 = reinterpret_cast<const UDPHeader*>(pkt2Out.Data().data() + sizeof(IPv4Header));
    uint16_t remappedPort = udp2->GetSrcPort();
    EXPECT_NE(remappedPort, 55000);
    EXPECT_GE(remappedPort, 49152);
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip2->GetDestIp()), presetDns);
    EXPECT_EQ(udp2->GetDestPort(), 53);
    EXPECT_EQ(udp2->Checksum, 0);
    EXPECT_TRUE(ValidateIp4HeaderChecksum(ip2));

    // Inbound replies should reverse-NAT back to sysDns1 and sysDns2 respectively
    auto pkt1In = BuildTestUdp4Packet(presetDns, 53, tunIp, 55000, payload, false);
    EXPECT_TRUE(tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(pkt1In, dummySelector).has_value());
    const auto* ip1In = reinterpret_cast<const IPv4Header*>(pkt1In.Data().data());
    const auto* udp1In = reinterpret_cast<const UDPHeader*>(pkt1In.Data().data() + sizeof(IPv4Header));
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip1In->GetSrcIp()), sysDns1);
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip1In->GetDestIp()), hostIp);
    EXPECT_EQ(udp1In->GetSrcPort(), 53);
    EXPECT_EQ(udp1In->GetDestPort(), 55000);
    EXPECT_TRUE(ValidateIp4HeaderChecksum(ip1In));
    EXPECT_TRUE(ValidateUdp4Checksum(ip1In, udp1In, pkt1In.Data().subspan(sizeof(IPv4Header) + sizeof(UDPHeader))));

    auto pkt2In = BuildTestUdp4Packet(presetDns, 53, tunIp, remappedPort, payload, false);
    EXPECT_TRUE(tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(pkt2In, dummySelector).has_value());
    const auto* ip2In = reinterpret_cast<const IPv4Header*>(pkt2In.Data().data());
    const auto* udp2In = reinterpret_cast<const UDPHeader*>(pkt2In.Data().data() + sizeof(IPv4Header));
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip2In->GetSrcIp()), sysDns2);
    EXPECT_EQ(boost::asio::ip::make_address_v4(ip2In->GetDestIp()), hostIp);
    EXPECT_EQ(udp2In->GetSrcPort(), 53);
    EXPECT_EQ(udp2In->GetDestPort(), 55000);
    EXPECT_TRUE(ValidateIp4HeaderChecksum(ip2In));
    EXPECT_TRUE(ValidateUdp4Checksum(ip2In, udp2In, pkt2In.Data().subspan(sizeof(IPv4Header) + sizeof(UDPHeader))));

    EXPECT_FALSE(co_await tracker->Stop());
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(ConnectionTrackerTest, FullNatOutputAndInputIPv6Udp) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    MockConnectionMark mark1("fullnat6_udp");
    const auto hostIp = boost::asio::ip::make_address_v6("fd00::10");
    const auto sysDns = boost::asio::ip::make_address_v6("fd00::1");
    const auto tunIp = boost::asio::ip::make_address_v6("2001:db8::2");
    const auto presetDns = boost::asio::ip::make_address_v6("2606:4700:4700::1111");
    FullNatSelector selector(mark1, ConnectionTracker::Selector::Action::FullNat6{
                                        .LocalAddress = tunIp,
                                        .LocalPort = std::nullopt,
                                        .RemoteAddress = presetDns,
                                        .RemotePort = 5353,
                                    });
    ConstantSelector dummySelector(mark1);

    auto tracker = std::make_shared<ConnectionTracker>(io.get_executor());
    EXPECT_FALSE(co_await tracker->Start());

    const std::array<uint8_t, 6> payload = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    auto pktOut = BuildTestUdp6Packet(hostIp, 56000, sysDns, 53, payload);
    EXPECT_TRUE(tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(pktOut, selector).has_value());
    const auto* ip6Out = reinterpret_cast<const IPv6Header*>(pktOut.Data().data());
    const auto* udpOut = reinterpret_cast<const UDPHeader*>(pktOut.Data().data() + sizeof(IPv6Header));
    EXPECT_EQ(boost::asio::ip::make_address_v6(ip6Out->SrcIp), tunIp);
    EXPECT_EQ(boost::asio::ip::make_address_v6(ip6Out->DestIp), presetDns);
    EXPECT_EQ(udpOut->GetSrcPort(), 56000);
    EXPECT_EQ(udpOut->GetDestPort(), 5353);
    EXPECT_TRUE(ValidateUdp6Checksum(ip6Out, udpOut, pktOut.Data().subspan(sizeof(IPv6Header) + sizeof(UDPHeader))));

    auto pktIn = BuildTestUdp6Packet(presetDns, 5353, tunIp, 56000, payload);
    EXPECT_TRUE(tracker->LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(pktIn, dummySelector).has_value());
    const auto* ip6In = reinterpret_cast<const IPv6Header*>(pktIn.Data().data());
    const auto* udpIn = reinterpret_cast<const UDPHeader*>(pktIn.Data().data() + sizeof(IPv6Header));
    EXPECT_EQ(boost::asio::ip::make_address_v6(ip6In->SrcIp), sysDns);
    EXPECT_EQ(boost::asio::ip::make_address_v6(ip6In->DestIp), hostIp);
    EXPECT_EQ(udpIn->GetSrcPort(), 53);
    EXPECT_EQ(udpIn->GetDestPort(), 56000);
    EXPECT_TRUE(ValidateUdp6Checksum(ip6In, udpIn, pktIn.Data().subspan(sizeof(IPv6Header) + sizeof(UDPHeader))));

    EXPECT_FALSE(co_await tracker->Stop());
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

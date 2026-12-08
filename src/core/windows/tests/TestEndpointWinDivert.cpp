#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <boost/asio.hpp>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointWinDivert.hpp"
#include "FakeWinDivert.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "OmniYield.hpp"
#include "Packet.hpp"

using namespace gh;

namespace {

class MockRouteCallback : public WinDivertRouteCallback {
public:
  Result RouteResultVal = Result::Normal;
  std::optional<InterfaceIndex> InboundIfIdxVal{12};

  auto WinDivertRouteOutbound(Packet& packet) -> Result override {
    std::string content(reinterpret_cast<const char*>(packet.Data().data()), packet._Length);
    if (content.find("Bypassed") != std::string::npos) {
      return Result::Bypass;
    }
    if (content.find("Discard") != std::string::npos) {
      return Result::Discard;
    }
    return RouteResultVal;
  }

  auto WinDivertRouteInbound(Packet& packet) -> std::optional<InterfaceIndex> override { return InboundIfIdxVal; }
};

void RunEventLoop(boost::asio::io_context& io) {
  io.restart();
  io.run();
}

} // namespace

TEST(WinDivertTest, StartStopOpenClose) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockRouteCallback callback;
  auto winDivert = std::make_shared<WinDivert>(io.get_executor(), "test_divert", callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  bool opened = false;
  bool closed = false;
  HANDLE openedHandle = INVALID_HANDLE_VALUE;

  controller.SetOpenCallback([&](HANDLE handle, const char* filter, WINDIVERT_LAYER layer) {
    opened = true;
    openedHandle = handle;
    EXPECT_EQ(layer, WINDIVERT_LAYER_NETWORK);
  });

  controller.SetCloseCallback([&](HANDLE handle) {
    closed = true;
    EXPECT_EQ(handle, openedHandle);
  });

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await winDivert->Start();
    EXPECT_FALSE(err);
    EXPECT_TRUE(opened);

    err = co_await winDivert->Stop();
    EXPECT_FALSE(err);
    EXPECT_TRUE(closed);
    co_return;
  });

  RunEventLoop(io);
}

TEST(WinDivertTest, WritePacket) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockRouteCallback callback;
  auto winDivert = std::make_shared<WinDivert>(io.get_executor(), "test_divert", callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  std::vector<uint8_t> sentData;
  WINDIVERT_ADDRESS sentAddr{};
  bool sendCalled = false;

  controller.SetSendCallback([&](HANDLE handle, const std::vector<uint8_t>& packet, const WINDIVERT_ADDRESS& addr) {
    sendCalled = true;
    sentData = packet;
    sentAddr = addr;
  });

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await winDivert->Start();
    EXPECT_FALSE(err);
    if (err) {
      co_return;
    }

    Packet packet;
    std::string testMsg = "Hello WinDivert!";
    std::copy(testMsg.begin(), testMsg.end(), packet._Data.begin() + packet._Offset);
    packet._Length = testMsg.size();

    Cancel cancel;
    err = co_await winDivert->Write(packet, cancel);
    EXPECT_FALSE(err);
    EXPECT_TRUE(sendCalled);

    std::string sentMsg(sentData.begin(), sentData.end());
    EXPECT_EQ(sentMsg, testMsg);
    EXPECT_EQ(sentAddr.Network.IfIdx, 12);
    EXPECT_EQ(sentAddr.Network.SubIfIdx, 0);

    co_await winDivert->Stop();
    co_return;
  });

  RunEventLoop(io);
}

TEST(WinDivertTest, ReadNormalPacket) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockRouteCallback callback;
  callback.RouteResultVal = WinDivertRouteCallback::Result::Normal;

  auto winDivert = std::make_shared<WinDivert>(io.get_executor(), "test_divert", callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  HANDLE targetHandle = INVALID_HANDLE_VALUE;
  controller.SetOpenCallback([&](HANDLE handle, const char* filter, WINDIVERT_LAYER layer) { targetHandle = handle; });

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await winDivert->Start();
    EXPECT_FALSE(err);
    if (err) {
      co_return;
    }
    EXPECT_NE(targetHandle, INVALID_HANDLE_VALUE);
    if (targetHandle == INVALID_HANDLE_VALUE) {
      co_return;
    }

    // Push a packet from the driver end
    std::string mockData = "DriverPacket";
    std::vector<uint8_t> packetData(mockData.begin(), mockData.end());
    WINDIVERT_ADDRESS addr{};
    addr.Network.IfIdx = 99;

    controller.PushRecvPacket(targetHandle, packetData, addr);

    Packet readPacket;
    Cancel cancel;
    err = co_await winDivert->Read(readPacket, cancel);
    EXPECT_FALSE(err);

    std::string readMsg(readPacket.Data().begin(), readPacket.Data().end());
    EXPECT_EQ(readMsg, mockData);

    co_await winDivert->Stop();
    co_return;
  });

  RunEventLoop(io);
}

TEST(WinDivertTest, ReadBypassAndDiscard) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockRouteCallback callback;
  auto winDivert = std::make_shared<WinDivert>(io.get_executor(), "test_divert", callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  HANDLE targetHandle = INVALID_HANDLE_VALUE;
  controller.SetOpenCallback([&](HANDLE handle, const char* filter, WINDIVERT_LAYER layer) { targetHandle = handle; });

  bool bypassSent = false;
  std::vector<uint8_t> bypassData;

  controller.SetSendCallback([&](HANDLE handle, const std::vector<uint8_t>& packet, const WINDIVERT_ADDRESS& addr) {
    bypassSent = true;
    bypassData = packet;
  });

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await winDivert->Start();
    EXPECT_FALSE(err);
    if (err) {
      co_return;
    }

    // 1. Test Bypass:
    callback.RouteResultVal = WinDivertRouteCallback::Result::Bypass;
    std::string bypassMsg = "BypassedTraffic";
    WINDIVERT_ADDRESS addr1{};
    addr1.Network.IfIdx = 100;

    controller.PushRecvPacket(targetHandle, std::vector<uint8_t>(bypassMsg.begin(), bypassMsg.end()), addr1);

    // 2. Test Discard:
    callback.RouteResultVal = WinDivertRouteCallback::Result::Discard;
    std::string discardMsg = "DiscardTraffic";
    WINDIVERT_ADDRESS addr2{};
    addr2.Network.IfIdx = 101;

    controller.PushRecvPacket(targetHandle, std::vector<uint8_t>(discardMsg.begin(), discardMsg.end()), addr2);

    // 3. Test Normal (to allow the Read call to complete and test loop behavior):
    callback.RouteResultVal = WinDivertRouteCallback::Result::Normal;
    std::string normalMsg = "NormalTraffic";
    WINDIVERT_ADDRESS addr3{};
    addr3.Network.IfIdx = 102;

    controller.PushRecvPacket(targetHandle, std::vector<uint8_t>(normalMsg.begin(), normalMsg.end()), addr3);

    Packet readPacket;
    Cancel cancel;
    err = co_await winDivert->Read(readPacket, cancel);
    EXPECT_FALSE(err);

    // Should read "NormalTraffic" since the other two were bypassed/discarded internally
    std::string readMsg(readPacket.Data().begin(), readPacket.Data().end());
    EXPECT_EQ(readMsg, normalMsg);

    // Check bypass send callback was indeed called
    EXPECT_TRUE(bypassSent);
    std::string sentBypass(bypassData.begin(), bypassData.end());
    EXPECT_EQ(sentBypass, bypassMsg);

    co_await winDivert->Stop();
    co_return;
  });

  RunEventLoop(io);
}

TEST(WinDivertTest, ReadCancelledByStop) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockRouteCallback callback;
  auto winDivert = std::make_shared<WinDivert>(io.get_executor(), "test_divert", callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  bool readCompleted = false;
  ErrorCode readErr{};

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await winDivert->Start();
    EXPECT_FALSE(err);
    if (err) {
      co_return;
    }

    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    auto reader = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet readPacket;
      Cancel cancel;
      readErr = co_await winDivert->Read(readPacket, cancel);
      readCompleted = true;
      co_return;
    });

    co_await Omni::Fiber::OmniYield();

    auto stopErr = co_await winDivert->Stop();
    EXPECT_FALSE(stopErr);

    co_await current.Join(reader);

    EXPECT_TRUE(readCompleted);
    EXPECT_EQ(readErr.value(), boost::asio::error::operation_aborted);

    co_return;
  });

  RunEventLoop(io);
}

TEST(WinDivertTest, ReadCancelledByCancelObject) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockRouteCallback callback;
  auto winDivert = std::make_shared<WinDivert>(io.get_executor(), "test_divert", callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  bool readCompleted = false;
  ErrorCode readErr{};

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await winDivert->Start();
    EXPECT_FALSE(err);
    if (err) {
      co_return;
    }

    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    Cancel cancel;
    auto reader = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet readPacket;
      readErr = co_await winDivert->Read(readPacket, cancel);
      readCompleted = true;
      co_return;
    });

    co_await Omni::Fiber::OmniYield();

    // Trigger the cancel object instead of calling Stop()!
    cancel.Trigger();

    // Wait a bit to let the scheduler run
    boost::asio::steady_timer timer(io);
    timer.expires_after(std::chrono::milliseconds(50));
    co_await timer.async_wait(Omni::Fiber::AsioUseFiber);

    EXPECT_TRUE(readCompleted);
    EXPECT_EQ(readErr.value(), boost::asio::error::operation_aborted);

    co_await winDivert->Stop();
    co_await current.Join(reader);
    co_return;
  });

  RunEventLoop(io);
}

namespace {

struct PcapNgBlock {
  uint32_t Type = 0;
  std::vector<uint8_t> Body;
};

auto ReadAllPcapNgBlocks(const std::filesystem::path& path) -> std::vector<PcapNgBlock> {
  std::ifstream file(path, std::ios::binary);
  EXPECT_TRUE(file.is_open());
  std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

  std::vector<PcapNgBlock> blocks;
  std::size_t offset = 0;
  while (offset + 12 <= bytes.size()) {
    uint32_t type = 0;
    uint32_t totalLen = 0;
    std::memcpy(&type, bytes.data() + offset, 4);
    std::memcpy(&totalLen, bytes.data() + offset + 4, 4);
    EXPECT_GE(totalLen, 12U);
    EXPECT_EQ(totalLen % 4U, 0U);
    EXPECT_LE(offset + totalLen, bytes.size());

    uint32_t trailingLen = 0;
    std::memcpy(&trailingLen, bytes.data() + offset + totalLen - 4, 4);
    EXPECT_EQ(totalLen, trailingLen);

    PcapNgBlock block;
    block.Type = type;
    block.Body.assign(bytes.begin() + static_cast<std::ptrdiff_t>(offset + 8),
                      bytes.begin() + static_cast<std::ptrdiff_t>(offset + totalLen - 4));
    blocks.push_back(std::move(block));
    offset += totalLen;
  }
  EXPECT_EQ(offset, bytes.size());
  return blocks;
}

auto ReadEpbFlags(const PcapNgBlock& epb) -> uint32_t {
  uint32_t capLen = 0;
  std::memcpy(&capLen, epb.Body.data() + 12, 4);
  const std::size_t paddedDataLen = (capLen + 3U) & ~std::size_t{3};
  std::size_t optOffset = 20 + paddedDataLen;
  while (optOffset + 4 <= epb.Body.size()) {
    uint16_t code = 0;
    uint16_t len = 0;
    std::memcpy(&code, epb.Body.data() + optOffset, 2);
    std::memcpy(&len, epb.Body.data() + optOffset + 2, 2);
    if (code == 0) {
      break;
    }
    if (code == 2 && len == 4) {
      uint32_t flags = 0;
      std::memcpy(&flags, epb.Body.data() + optOffset + 4, 4);
      return flags;
    }
    optOffset += 4 + ((len + 3U) & ~std::size_t{3});
  }
  return 0;
}

} // namespace

TEST(PcapNgWriterTest, WritesShbIdbAndEpbWithDirectionAndInterface) {
  const auto tempPath = std::filesystem::temp_directory_path() / "gh_test_pcapng_writer.pcapng";
  std::filesystem::remove(tempPath);

  {
    PcapNgWriter writer(tempPath);
    ASSERT_TRUE(writer.IsOpen());

    const std::vector<uint8_t> pkt1 = {0x45, 0x00, 0x00, 0x14, 0x01};
    const std::vector<uint8_t> pkt2 = {0x60, 0x00, 0x00, 0x00};
    writer.WritePacket(pkt1, 12, PcapNgWriter::Direction::kOutbound, PcapNgWriter::PacketType::kOutboundForward);
    writer.WritePacket(pkt2, 7, PcapNgWriter::Direction::kInbound, PcapNgWriter::PacketType::kInboundInject);
  }

  const auto blocks = ReadAllPcapNgBlocks(tempPath);
  ASSERT_EQ(blocks.size(), 5U); // SHB + IDB(12) + EPB1 + IDB(7) + EPB2

  EXPECT_EQ(blocks[0].Type, 0x0A0D0D0AU);
  uint32_t bom = 0;
  std::memcpy(&bom, blocks[0].Body.data(), 4);
  EXPECT_EQ(bom, 0x1A2B3C4DU);

  // First IDB (interface 12 -> pcap id 0)
  EXPECT_EQ(blocks[1].Type, 0x00000001U);
  uint16_t linkType = 0;
  std::memcpy(&linkType, blocks[1].Body.data(), 2);
  EXPECT_EQ(linkType, 101U);

  // First EPB (iface 0, outbound)
  EXPECT_EQ(blocks[2].Type, 0x00000006U);
  uint32_t epb1IfId = 99;
  std::memcpy(&epb1IfId, blocks[2].Body.data(), 4);
  EXPECT_EQ(epb1IfId, 0U);
  EXPECT_EQ(ReadEpbFlags(blocks[2]), 2U);

  // Second IDB (interface 7 -> pcap id 1)
  EXPECT_EQ(blocks[3].Type, 0x00000001U);

  // Second EPB (iface 1, inbound)
  EXPECT_EQ(blocks[4].Type, 0x00000006U);
  uint32_t epb2IfId = 99;
  std::memcpy(&epb2IfId, blocks[4].Body.data(), 4);
  EXPECT_EQ(epb2IfId, 1U);
  EXPECT_EQ(ReadEpbFlags(blocks[4]), 1U);

  std::filesystem::remove(tempPath);
}

TEST(WinDivertTest, RecordsAllPacketsToPcapNg) {
  const auto tempPath = std::filesystem::temp_directory_path() / "gh_test_windivert_capture.pcapng";
  std::filesystem::remove(tempPath);

  ASSERT_TRUE(SetEnvironmentVariableW(L"GREATHOLE_WINDIVERT_PCAP", tempPath.c_str()) != FALSE);
  ASSERT_TRUE(SetEnvironmentVariableW(L"GREATHOLE_WINDIVERT_PCAP_MASK", L"0xFFFFFFFF") != FALSE);
  struct EnvGuard {
    ~EnvGuard() {
      SetEnvironmentVariableW(L"GREATHOLE_WINDIVERT_PCAP", nullptr);
      SetEnvironmentVariableW(L"GREATHOLE_WINDIVERT_PCAP_MASK", nullptr);
    }
  } envGuard;

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockRouteCallback callback;
  callback.InboundIfIdxVal = 7;
  auto winDivert = std::make_shared<WinDivert>(io.get_executor(), "test_divert_pcap", callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  HANDLE targetHandle = INVALID_HANDLE_VALUE;
  controller.SetOpenCallback(
      [&](HANDLE handle, const char* /*filter*/, WINDIVERT_LAYER /*layer*/) { targetHandle = handle; });

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await winDivert->Start();
    EXPECT_FALSE(err);
    if (err) {
      co_return;
    }
    EXPECT_NE(targetHandle, INVALID_HANDLE_VALUE);

    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    Cancel cancel;

    WINDIVERT_ADDRESS outAddr = {};
    outAddr.Layer = WINDIVERT_LAYER_NETWORK;
    outAddr.Outbound = 1;
    outAddr.Network.IfIdx = 12; // NOLINT(cppcoreguidelines-pro-type-union-access)

    auto reader = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet readPacket;
      auto readErr = co_await winDivert->Read(readPacket, cancel);
      EXPECT_FALSE(readErr);
      co_return;
    });

    co_await Omni::Fiber::OmniYield();

    const std::string bypassMsg = "Bypassed packet";
    controller.PushRecvPacket(targetHandle, std::vector<uint8_t>(bypassMsg.begin(), bypassMsg.end()), outAddr);
    const std::string discardMsg = "Discard packet";
    controller.PushRecvPacket(targetHandle, std::vector<uint8_t>(discardMsg.begin(), discardMsg.end()), outAddr);
    const std::string normalMsg = "Normal packet";
    controller.PushRecvPacket(targetHandle, std::vector<uint8_t>(normalMsg.begin(), normalMsg.end()), outAddr);

    co_await current.Join(reader);

    Packet inPacket;
    const std::string inboundMsg = "Inbound packet";
    std::copy(inboundMsg.begin(), inboundMsg.end(), inPacket._Data.begin() + inPacket._Offset);
    inPacket._Length = inboundMsg.size();
    auto writeErr = co_await winDivert->Write(inPacket, cancel);
    EXPECT_FALSE(writeErr);

    auto stopErr = co_await winDivert->Stop();
    EXPECT_FALSE(stopErr);
    co_return;
  });

  RunEventLoop(io);

  const auto blocks = ReadAllPcapNgBlocks(tempPath);
  int idbCount = 0;
  int epbCount = 0;
  int outboundCount = 0;
  int inboundCount = 0;
  for (const auto& block : blocks) {
    if (block.Type == 0x00000001U) {
      ++idbCount;
    } else if (block.Type == 0x00000006U) {
      ++epbCount;
      const uint32_t dir = ReadEpbFlags(block);
      if (dir == 2U) {
        ++outboundCount;
      } else if (dir == 1U) {
        ++inboundCount;
      }
    }
  }

  EXPECT_EQ(idbCount, 2); // if12 (outbound) and if7 (inbound)
  EXPECT_EQ(epbCount, 4); // Bypass + Discard + Forward + Inbound
  EXPECT_EQ(outboundCount, 3);
  EXPECT_EQ(inboundCount, 1);

  std::filesystem::remove(tempPath);
}

TEST(WinDivertTest, RecordsFilteredPacketsByBitmask) {
  const auto tempPath = std::filesystem::temp_directory_path() / "gh_test_windivert_capture_mask.pcapng";
  std::filesystem::remove(tempPath);

  ASSERT_TRUE(SetEnvironmentVariableW(L"GREATHOLE_WINDIVERT_PCAP", tempPath.c_str()) != FALSE);
  // Unset mask defaults to 0x0101 = Outbound Forward (1 << 0) | Inbound Inject (1 << 8)
  ASSERT_TRUE(SetEnvironmentVariableW(L"GREATHOLE_WINDIVERT_PCAP_MASK", nullptr) != FALSE);
  struct EnvGuard {
    ~EnvGuard() {
      SetEnvironmentVariableW(L"GREATHOLE_WINDIVERT_PCAP", nullptr);
      SetEnvironmentVariableW(L"GREATHOLE_WINDIVERT_PCAP_MASK", nullptr);
    }
  } envGuard;

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockRouteCallback callback;
  callback.InboundIfIdxVal = 7;
  auto winDivert = std::make_shared<WinDivert>(io.get_executor(), "test_divert_pcap_mask", callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  HANDLE targetHandle = INVALID_HANDLE_VALUE;
  controller.SetOpenCallback([&](HANDLE handle, const char* /*filter*/, WINDIVERT_LAYER /*layer*/) {
    targetHandle = handle;
  });

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await winDivert->Start();
    EXPECT_FALSE(err);
    if (err) {
      co_return;
    }

    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    Cancel cancel;

    WINDIVERT_ADDRESS outAddr = {};
    outAddr.Layer = WINDIVERT_LAYER_NETWORK;
    outAddr.Outbound = 1;
    outAddr.Network.IfIdx = 12; // NOLINT(cppcoreguidelines-pro-type-union-access)

    auto reader = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet readPacket;
      auto readErr = co_await winDivert->Read(readPacket, cancel);
      EXPECT_FALSE(readErr);
      co_return;
    });

    co_await Omni::Fiber::OmniYield();

    const std::string bypassMsg = "Bypassed packet";
    controller.PushRecvPacket(targetHandle, std::vector<uint8_t>(bypassMsg.begin(), bypassMsg.end()), outAddr);
    const std::string discardMsg = "Discard packet";
    controller.PushRecvPacket(targetHandle, std::vector<uint8_t>(discardMsg.begin(), discardMsg.end()), outAddr);
    const std::string normalMsg = "Normal packet";
    controller.PushRecvPacket(targetHandle, std::vector<uint8_t>(normalMsg.begin(), normalMsg.end()), outAddr);

    co_await current.Join(reader);

    Packet inPacket;
    const std::string inboundMsg = "Inbound packet";
    std::copy(inboundMsg.begin(), inboundMsg.end(), inPacket._Data.begin() + inPacket._Offset);
    inPacket._Length = inboundMsg.size();
    auto writeErr = co_await winDivert->Write(inPacket, cancel);
    EXPECT_FALSE(writeErr);

    auto stopErr = co_await winDivert->Stop();
    EXPECT_FALSE(stopErr);
    co_return;
  });

  RunEventLoop(io);

  const auto blocks = ReadAllPcapNgBlocks(tempPath);
  int epbCount = 0;
  int outboundCount = 0;
  int inboundCount = 0;
  for (const auto& block : blocks) {
    if (block.Type == 0x00000006U) {
      ++epbCount;
      const uint32_t dir = ReadEpbFlags(block);
      if (dir == 2U) {
        ++outboundCount;
      } else if (dir == 1U) {
        ++inboundCount;
      }
    }
  }

  EXPECT_EQ(epbCount, 2); // Only Outbound Forward + Inbound Inject
  EXPECT_EQ(outboundCount, 1);
  EXPECT_EQ(inboundCount, 1);

  std::filesystem::remove(tempPath);
}

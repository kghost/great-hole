#include <boost/log/attributes/value_extraction.hpp>
#include <boost/log/trivial.hpp>
#include <cstring>
#include <memory>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>
#include <windivert.h>
#include <windows.h>
#include <winsock2.h>

#include "Asio.hpp"
#include "Coroutine.hpp"
#include "FakeWinDivert.hpp"
#include "Fiber.hpp"
#include "Manager.hpp"
#include "WinDivertFlowSniffer.hpp"

using namespace gh;

namespace {

class MockFlowSnifferCallback : public WinDivertFlowSnifferCallback {
public:
  struct EstablishedEvent {
    FlowKey Conn;
    Interface::ProcessId Process;
  };

  struct DeletedEvent {
    FlowKey Conn;
  };

  std::vector<EstablishedEvent> EstablishedEvents;
  std::vector<DeletedEvent> DeletedEvents;

  auto OnFlowEstablished(const FlowKey& key, Interface::ProcessId process) -> Omni::Fiber::Coroutine<void> override {
    EstablishedEvents.push_back({key, process});
    co_return;
  }

  auto OnFlowDeleted(const FlowKey& key) -> Omni::Fiber::Coroutine<void> override {
    DeletedEvents.push_back({key});
    co_return;
  }

  void Clear() {
    EstablishedEvents.clear();
    DeletedEvents.clear();
  }
};

void RunEventLoop(boost::asio::io_context& io) {
  io.restart();
  io.run();
}

void SetFlowAddress(UINT32* outAddr, const boost::asio::ip::address& addr) {
  boost::asio::ip::address_v6 v6Addr;
  if (addr.is_v4()) {
    v6Addr = boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped, addr.to_v4());
  } else {
    v6Addr = addr.to_v6();
  }
  auto bytes = v6Addr.to_bytes();
  std::memcpy(outAddr, bytes.data(), 16);
  for (int i = 0; i < 4; ++i) {
    outAddr[i] = ntohl(outAddr[i]);
  }
}

void PushFlowEvent(test::FakeWinDivertController& controller, HANDLE handle, WINDIVERT_EVENT event, uint32_t protocol,
                   const boost::asio::ip::address& localAddr, uint16_t localPort,
                   const boost::asio::ip::address& remoteAddr, uint16_t remotePort, uint32_t pid, bool isIpv6) {
  WINDIVERT_ADDRESS addr{};
  addr.Layer = WINDIVERT_LAYER_SOCKET;
  addr.Event = event;
  addr.IPv6 = isIpv6 ? 1 : 0;

  auto& flow = addr.Socket;
  flow.ProcessId = pid;
  flow.Protocol = protocol;
  flow.LocalPort = localPort;
  flow.RemotePort = remotePort;

  SetFlowAddress(flow.LocalAddr, localAddr);
  SetFlowAddress(flow.RemoteAddr, remoteAddr);

  controller.PushRecvPacket(handle, {}, addr);
}

} // namespace

TEST(WinDivertFlowSnifferTest, StartStop) {
  boost::log::core::get()->set_filter([](const boost::log::attribute_value_set& attrs) -> bool {
    auto value = boost::log::extract<boost::log::trivial::severity_level>("Severity", attrs);
    return value && value.get() >= boost::log::trivial::trace;
  });

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockFlowSnifferCallback callback;
  auto sniffer = std::make_shared<WinDivertFlowSniffer>(io.get_executor(), callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  bool opened = false;
  bool closed = false;
  HANDLE openedHandle = INVALID_HANDLE_VALUE;

  controller.SetOpenCallback([&](HANDLE handle, const char* filter, WINDIVERT_LAYER layer) {
    opened = true;
    openedHandle = handle;
    EXPECT_EQ(layer, WINDIVERT_LAYER_SOCKET);
  });

  controller.SetCloseCallback([&](HANDLE handle) {
    closed = true;
    EXPECT_EQ(handle, openedHandle);
  });

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await sniffer->Start();
    EXPECT_FALSE(err);
    EXPECT_TRUE(opened);

    err = co_await sniffer->Stop();
    EXPECT_FALSE(err);
    EXPECT_TRUE(closed);
    co_return;
  });

  RunEventLoop(io);
}

TEST(WinDivertFlowSnifferTest, FlowEventsTcpUdp) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  MockFlowSnifferCallback callback;
  auto sniffer = std::make_shared<WinDivertFlowSniffer>(io.get_executor(), callback);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  HANDLE targetHandle = INVALID_HANDLE_VALUE;
  controller.SetOpenCallback([&](HANDLE handle, const char* filter, WINDIVERT_LAYER layer) { targetHandle = handle; });

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto err = co_await sniffer->Start();
    EXPECT_FALSE(err);
    if (targetHandle == INVALID_HANDLE_VALUE) {
      ADD_FAILURE() << "targetHandle is invalid";
      co_return;
    }

    callback.Clear();

    // 1. TCP IPv4 Established
    {
      auto local = boost::asio::ip::make_address("192.168.1.100");
      auto remote = boost::asio::ip::make_address("8.8.8.8");
      PushFlowEvent(controller, targetHandle, WINDIVERT_EVENT_SOCKET_BIND, IPPROTO_TCP, local, 12345, remote, 443, 1111,
                    false);

      boost::asio::steady_timer timer(io.get_executor());
      timer.expires_after(std::chrono::milliseconds(10));
      co_await timer.async_wait(Omni::Fiber::AsioUseFiber);

      if (callback.EstablishedEvents.size() != 1) {
        ADD_FAILURE() << "Expected 1 established event, got " << callback.EstablishedEvents.size();
        co_await sniffer->Stop();
        co_return;
      }
      EXPECT_EQ(callback.EstablishedEvents[0].Process, 1111);
      WinDivertFlowSnifferCallback::FlowKey expected1 = WinDivertFlowSnifferCallback::FlowIp4Key{
          .Proto = WinDivertFlowSnifferCallback::Protocol::Ipv4Tcp, .LocalAddress = local.to_v4(), .LocalPort = 12345};
      EXPECT_EQ(callback.EstablishedEvents[0].Conn, expected1);
    }

    // 2. TCP IPv6 Established
    {
      auto local = boost::asio::ip::make_address("fe80::1");
      auto remote = boost::asio::ip::make_address("2001:4860:4860::8888");
      PushFlowEvent(controller, targetHandle, WINDIVERT_EVENT_SOCKET_BIND, IPPROTO_TCP, local, 54321, remote, 80, 2222,
                    true);

      boost::asio::steady_timer timer(io.get_executor());
      timer.expires_after(std::chrono::milliseconds(10));
      co_await timer.async_wait(Omni::Fiber::AsioUseFiber);

      if (callback.EstablishedEvents.size() != 2) {
        ADD_FAILURE() << "Expected 2 established events, got " << callback.EstablishedEvents.size();
        co_await sniffer->Stop();
        co_return;
      }
      EXPECT_EQ(callback.EstablishedEvents[1].Process, 2222);
      WinDivertFlowSnifferCallback::FlowKey expected2 = WinDivertFlowSnifferCallback::FlowIp6Key{
          .Proto = WinDivertFlowSnifferCallback::Protocol::Ipv6Tcp, .LocalAddress = local.to_v6(), .LocalPort = 54321};
      EXPECT_EQ(callback.EstablishedEvents[1].Conn, expected2);
    }

    // 3. UDP IPv4 Bound (using BIND)
    {
      auto local = boost::asio::ip::make_address("10.0.0.5");
      auto remote = boost::asio::ip::make_address("1.1.1.1");
      PushFlowEvent(controller, targetHandle, WINDIVERT_EVENT_SOCKET_BIND, IPPROTO_UDP, local, 9999, remote, 0, 3333,
                    false);

      boost::asio::steady_timer timer(io.get_executor());
      timer.expires_after(std::chrono::milliseconds(10));
      co_await timer.async_wait(Omni::Fiber::AsioUseFiber);

      if (callback.EstablishedEvents.size() != 3) {
        ADD_FAILURE() << "Expected 3 established events, got " << callback.EstablishedEvents.size();
        co_await sniffer->Stop();
        co_return;
      }
      EXPECT_EQ(callback.EstablishedEvents[2].Process, 3333);
      WinDivertFlowSnifferCallback::FlowKey expected3 = WinDivertFlowSnifferCallback::FlowIp4Key{
          .Proto = WinDivertFlowSnifferCallback::Protocol::Ipv4Udp, .LocalAddress = local.to_v4(), .LocalPort = 9999};
      EXPECT_EQ(callback.EstablishedEvents[2].Conn, expected3);
    }

    // 4. UDP IPv6 Bound (using BIND)
    {
      auto local = boost::asio::ip::make_address("2001:db8::1");
      auto remote = boost::asio::ip::make_address("2001:db8::2");
      PushFlowEvent(controller, targetHandle, WINDIVERT_EVENT_SOCKET_BIND, IPPROTO_UDP, local, 8888, remote, 0, 4444,
                    true);

      boost::asio::steady_timer timer(io.get_executor());
      timer.expires_after(std::chrono::milliseconds(10));
      co_await timer.async_wait(Omni::Fiber::AsioUseFiber);

      if (callback.EstablishedEvents.size() != 4) {
        ADD_FAILURE() << "Expected 4 established events, got " << callback.EstablishedEvents.size();
        co_await sniffer->Stop();
        co_return;
      }
      EXPECT_EQ(callback.EstablishedEvents[3].Process, 4444);
      WinDivertFlowSnifferCallback::FlowKey expected4 = WinDivertFlowSnifferCallback::FlowIp6Key{
          .Proto = WinDivertFlowSnifferCallback::Protocol::Ipv6Udp, .LocalAddress = local.to_v6(), .LocalPort = 8888};
      EXPECT_EQ(callback.EstablishedEvents[3].Conn, expected4);
    }

    // 5. TCP IPv4 Deleted
    {
      auto local = boost::asio::ip::make_address("192.168.1.100");
      auto remote = boost::asio::ip::make_address("8.8.8.8");
      PushFlowEvent(controller, targetHandle, WINDIVERT_EVENT_SOCKET_CLOSE, IPPROTO_TCP, local, 12345, remote, 443, 0,
                    false);

      boost::asio::steady_timer timer(io.get_executor());
      timer.expires_after(std::chrono::milliseconds(10));
      co_await timer.async_wait(Omni::Fiber::AsioUseFiber);

      if (callback.DeletedEvents.size() != 1) {
        ADD_FAILURE() << "Expected 1 deleted event, got " << callback.DeletedEvents.size();
        co_await sniffer->Stop();
        co_return;
      }
      WinDivertFlowSnifferCallback::FlowKey expected5 = WinDivertFlowSnifferCallback::FlowIp4Key{
          .Proto = WinDivertFlowSnifferCallback::Protocol::Ipv4Tcp, .LocalAddress = local.to_v4(), .LocalPort = 12345};
      EXPECT_EQ(callback.DeletedEvents[0].Conn, expected5);
    }

    // 6. Ignored flow events (e.g. invalid layer, unknown protocol)
    {
      // Unknown protocol
      auto local = boost::asio::ip::make_address("192.168.1.100");
      auto remote = boost::asio::ip::make_address("8.8.8.8");
      PushFlowEvent(controller, targetHandle, WINDIVERT_EVENT_SOCKET_BIND, 255 /* unknown */, local, 12345, remote, 443,
                    7777, false);

      // Wrong Layer
      WINDIVERT_ADDRESS wrongLayerAddr{};
      wrongLayerAddr.Layer = WINDIVERT_LAYER_NETWORK;
      wrongLayerAddr.Event = WINDIVERT_EVENT_SOCKET_BIND;
      wrongLayerAddr.Socket.Protocol = IPPROTO_TCP;
      wrongLayerAddr.Socket.ProcessId = 8888;
      controller.PushRecvPacket(targetHandle, {}, wrongLayerAddr);

      boost::asio::steady_timer timer(io.get_executor());
      timer.expires_after(std::chrono::milliseconds(10));
      co_await timer.async_wait(Omni::Fiber::AsioUseFiber);

      // Callback count should remain the same
      EXPECT_EQ(callback.EstablishedEvents.size(), 4);
      EXPECT_EQ(callback.DeletedEvents.size(), 1);
    }

    // 7. IPv6 flag with v4-mapped address normalizes to FlowIp4Key at ingestion
    {
      const auto localV4 = boost::asio::ip::make_address_v4("10.0.0.5");
      const auto localMapped = boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped, localV4);
      const auto remoteV6 = boost::asio::ip::make_address_v6("::ffff:8.8.8.8");
      PushFlowEvent(controller, targetHandle, WINDIVERT_EVENT_SOCKET_BIND, IPPROTO_UDP, localMapped, 9999, remoteV6, 0,
                    5555, true);

      boost::asio::steady_timer timer(io.get_executor());
      timer.expires_after(std::chrono::milliseconds(10));
      co_await timer.async_wait(Omni::Fiber::AsioUseFiber);

      if (callback.EstablishedEvents.size() != 5) {
        ADD_FAILURE() << "Expected 5 established events, got " << callback.EstablishedEvents.size();
        co_await sniffer->Stop();
        co_return;
      }
      EXPECT_EQ(callback.EstablishedEvents[4].Process, 5555);
      WinDivertFlowSnifferCallback::FlowKey expected7 = WinDivertFlowSnifferCallback::FlowIp4Key{
          .Proto = WinDivertFlowSnifferCallback::Protocol::Ipv4Udp, .LocalAddress = localV4, .LocalPort = 9999};
      EXPECT_EQ(callback.EstablishedEvents[4].Conn, expected7);
    }

    co_await sniffer->Stop();
    co_return;
  });

  RunEventLoop(io);
}

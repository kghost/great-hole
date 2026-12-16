#include <memory>

#include <gtest/gtest.h>

#include <boost/asio.hpp>

#include "Asio.hpp"
#include "InterfaceMonitor.hpp"
#include "Manager.hpp"

namespace gh::windows::network::tests {

class InterfaceMonitorTest : public ::testing::Test {
protected:
  boost::asio::io_context _IoContext;
};

TEST_F(InterfaceMonitorTest, StartStopLifecycle) {
  Omni::Fiber::AsioExecutor executor(_IoContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  manager.SpawnRoot("root", [this]() -> Omni::Fiber::Coroutine<void> {
    auto monitor = std::make_shared<InterfaceMonitor>(_IoContext.get_executor());

    EXPECT_EQ(monitor->GetState(), ServiceBase::State::kNone);
    auto err = co_await monitor->Start();
    EXPECT_FALSE(err);
    EXPECT_EQ(monitor->GetState(), ServiceBase::State::kRunning);

    auto stopErr = co_await monitor->Stop();
    EXPECT_FALSE(stopErr);
    EXPECT_EQ(monitor->GetState(), ServiceBase::State::kNone);
  });
  _IoContext.run();
}

TEST_F(InterfaceMonitorTest, GetAddressInfoNonExistent) {
  Omni::Fiber::AsioExecutor executor(_IoContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  manager.SpawnRoot("root", [this]() -> Omni::Fiber::Coroutine<void> {
    auto monitor = std::make_shared<InterfaceMonitor>(_IoContext.get_executor());
    auto err = co_await monitor->Start();
    EXPECT_FALSE(err);

    auto nonExistent = monitor->GetAddressInfo(boost::asio::ip::make_address_v4("203.0.113.199"));
    EXPECT_FALSE(nonExistent.has_value());

    co_await monitor->Stop();
  });
  _IoContext.run();
}

TEST_F(InterfaceMonitorTest, IpInterfaceCheck) {
  Omni::Fiber::AsioExecutor executor(_IoContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  manager.SpawnRoot("root", [this]() -> Omni::Fiber::Coroutine<void> {
    auto monitor = std::make_shared<InterfaceMonitor>(_IoContext.get_executor());
    auto err = co_await monitor->Start();
    EXPECT_FALSE(err);

    const auto& interfaces = monitor->GetInterfaces(false);
    EXPECT_FALSE(interfaces.empty());

    bool foundAddress = false;
    for (const auto& [key, info] : interfaces) {
      EXPECT_EQ(key, info.InterfaceLuid);
      EXPECT_TRUE(info.V4Info.has_value() || info.V6Info.has_value());
      NET_LUID luid{};
      luid.Value = info.InterfaceLuid;
      bool isLoopback = (luid.Info.IfType == IF_TYPE_SOFTWARE_LOOPBACK) ||
                        (info.InterfaceName.has_value() && info.InterfaceName->find("Loopback") != std::string::npos);
      if (info.V4Info.has_value() && !info.V4Info->Addresses.empty()) {
        foundAddress = true;
        for (const auto& addr : info.V4Info->Addresses) {
          EXPECT_GT(addr.PrefixLength, 0);
          if (isLoopback) {
            EXPECT_EQ(addr.Address.Bytes, (std::array<uint8_t, 4>{127, 0, 0, 1}));
          } else {
            EXPECT_NE(addr.Address.Bytes, (std::array<uint8_t, 4>{127, 0, 0, 1}));
          }
        }
        for (const auto& dns : info.V4Info->DnsServers.Servers) {
          EXPECT_NE(dns.Bytes, (std::array<uint8_t, 4>{0, 0, 0, 0}));
        }
      }
      if (info.V6Info.has_value() && !info.V6Info->Addresses.empty()) {
        foundAddress = true;
        for (const auto& addr : info.V6Info->Addresses) {
          EXPECT_GT(addr.PrefixLength, 0);
          if (isLoopback) {
            EXPECT_EQ(addr.Address.Bytes, (std::array<uint8_t, 16>{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
          } else {
            EXPECT_NE(addr.Address.Bytes, (std::array<uint8_t, 16>{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
          }
        }
        for (const auto& dns : info.V6Info->DnsServers.Servers) {
          EXPECT_NE(dns.Bytes, (std::array<uint8_t, 16>{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}));
        }
      }
    }
    EXPECT_TRUE(foundAddress);

    co_await monitor->Stop();
  });
  _IoContext.run();
}

TEST_F(InterfaceMonitorTest, SystemDnsServerCheck) {
  Omni::Fiber::AsioExecutor executor(_IoContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  manager.SpawnRoot("root", [this]() -> Omni::Fiber::Coroutine<void> {
    auto monitor = std::make_shared<InterfaceMonitor>(_IoContext.get_executor());
    auto err = co_await monitor->Start();
    EXPECT_FALSE(err);

    // Loopback, unspecified, and RFC 5737 test addresses must not be reported as system DNS servers.
    EXPECT_FALSE(monitor->IsSystemDnsServer(boost::asio::ip::make_address_v4("127.0.0.1")));
    EXPECT_FALSE(monitor->IsSystemDnsServer(boost::asio::ip::make_address_v4("0.0.0.0")));
    EXPECT_FALSE(monitor->IsSystemDnsServer(boost::asio::ip::make_address_v4("203.0.113.200")));
    EXPECT_FALSE(monitor->IsSystemDnsServer(boost::asio::ip::make_address_v6("::1")));
    EXPECT_FALSE(monitor->IsSystemDnsServer(boost::asio::ip::make_address_v6("::")));
    EXPECT_FALSE(monitor->IsSystemDnsServer(boost::asio::ip::make_address_v6("2001:db8::9999")));

    const auto& interfaces = monitor->GetInterfaces(false);
    for (const auto& [luid, info] : interfaces) {
      if (info.V4Info.has_value() && info.V4Info->Common.Connected) {
        for (const auto& dns : info.V4Info->DnsServers.Servers) {
          auto addr = boost::asio::ip::make_address_v4(dns.Bytes);
          if (!addr.is_loopback() && !addr.is_unspecified()) {
            EXPECT_TRUE(monitor->IsSystemDnsServer(addr));
          }
        }
      }
      if (info.V6Info.has_value() && info.V6Info->Common.Connected) {
        for (const auto& dns : info.V6Info->DnsServers.Servers) {
          auto addr = boost::asio::ip::make_address_v6(dns.Bytes);
          if (!addr.is_loopback() && !addr.is_unspecified()) {
            EXPECT_TRUE(monitor->IsSystemDnsServer(addr));
          }
        }
      }
    }

    co_await monitor->Stop();
  });
  _IoContext.run();
}

} // namespace gh::windows::network::tests

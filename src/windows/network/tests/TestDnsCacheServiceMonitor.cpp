#include <memory>
#include <optional>
#include <vector>

#include <gtest/gtest.h>

#include <boost/asio.hpp>

#include <windows.h>

#include "Asio.hpp"
#include "DnsCacheServiceMonitor.hpp"
#include "Manager.hpp"
#include "WindowsService.hpp"

namespace gh::windows::network::tests {

class DnsCacheServiceMonitorTest : public ::testing::Test {
protected:
  boost::asio::io_context _IoContext;
};

class TestableDnsCacheServiceMonitor : public DnsCacheServiceMonitor {
public:
  using DnsCacheServiceMonitor::DnsCacheServiceMonitor;

  auto InjectStatusEvent(Interface::ServiceState state, std::optional<Interface::ProcessId> pid)
      -> Omni::Fiber::Coroutine<void> {
    co_await HandleStatusEvent(ServiceStatusEvent{.State = state, .ProcessId = pid});
  }
};

TEST_F(DnsCacheServiceMonitorTest, EmptyServiceNameReturnsInvalidArgument) {
  Omni::Fiber::AsioExecutor executor(_IoContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  manager.SpawnRoot("root", [this]() -> Omni::Fiber::Coroutine<void> {
    auto monitor = std::make_shared<DnsCacheServiceMonitor>(
        _IoContext.get_executor(), DnsCacheServiceMonitor::PidChangedCallback{}, std::wstring{});
    auto err = co_await monitor->Start();
    EXPECT_EQ(err, std::make_error_code(std::errc::invalid_argument));
    EXPECT_EQ(monitor->GetState(), ServiceBase::State::kError);
  });
  _IoContext.run();
}

TEST_F(DnsCacheServiceMonitorTest, NonExistentServiceReturnsError) {
  Omni::Fiber::AsioExecutor executor(_IoContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  manager.SpawnRoot("root", [this]() -> Omni::Fiber::Coroutine<void> {
    auto monitor = std::make_shared<DnsCacheServiceMonitor>(
        _IoContext.get_executor(), DnsCacheServiceMonitor::PidChangedCallback{},
        L"GreatHoleNonExistentService_9f8e7d6c");
    auto err = co_await monitor->Start();
    EXPECT_TRUE(static_cast<bool>(err));
    EXPECT_TRUE(err.value() == ERROR_SERVICE_DOES_NOT_EXIST || err.value() == ERROR_ACCESS_DENIED);
    EXPECT_EQ(monitor->GetState(), ServiceBase::State::kError);
  });
  _IoContext.run();
}

TEST_F(DnsCacheServiceMonitorTest, StartStopDnscacheLifecycle) {
  Omni::Fiber::AsioExecutor executor(_IoContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  manager.SpawnRoot("root", [this]() -> Omni::Fiber::Coroutine<void> {
    auto monitor = std::make_shared<DnsCacheServiceMonitor>(_IoContext.get_executor());
    EXPECT_EQ(monitor->GetServiceName(), L"Dnscache");

    for (int cycle = 0; cycle < 2; ++cycle) {
      auto err = co_await monitor->Start();
      if (err) {
        EXPECT_EQ(err.value(), ERROR_ACCESS_DENIED);
        co_return;
      }

      EXPECT_EQ(monitor->GetState(), ServiceBase::State::kRunning);
      auto svc = QueryWindowsService(L"Dnscache");
      if (svc.has_value() && svc->State == Interface::ServiceState::Running) {
        EXPECT_TRUE(monitor->GetProcessId().has_value());
        EXPECT_EQ(monitor->GetProcessId(), svc->ProcessId);
        EXPECT_EQ(monitor->GetServiceState(), Interface::ServiceState::Running);
      }

      auto stopErr = co_await monitor->Stop();
      EXPECT_FALSE(stopErr);
      EXPECT_EQ(monitor->GetState(), ServiceBase::State::kNone);
    }
  });
  _IoContext.run();
}

TEST_F(DnsCacheServiceMonitorTest, HandleStatusEventDetectsPidChangesAndDeduplicates) {
  Omni::Fiber::AsioExecutor executor(_IoContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  manager.SpawnRoot("root", [this]() -> Omni::Fiber::Coroutine<void> {
    std::vector<std::optional<Interface::ProcessId>> observedPids;
    TestableDnsCacheServiceMonitor monitor(
        _IoContext.get_executor(),
        [&observedPids](std::optional<Interface::ProcessId> pid) -> Omni::Fiber::Coroutine<void> {
          observedPids.push_back(pid);
          co_return;
        });

    EXPECT_FALSE(monitor.GetProcessId().has_value());
    EXPECT_EQ(monitor.GetServiceState(), Interface::ServiceState::Unknown);

    // Initial running PID -> callback fires
    co_await monitor.InjectStatusEvent(Interface::ServiceState::Running, 100U);
    EXPECT_EQ(monitor.GetProcessId(), std::optional<Interface::ProcessId>{100U});
    EXPECT_EQ(monitor.GetServiceState(), Interface::ServiceState::Running);
    EXPECT_EQ(observedPids.size(), 1U);
    if (!observedPids.empty()) {
      EXPECT_EQ(observedPids.back(), std::optional<Interface::ProcessId>{100U});
    }

    // Duplicate PID -> no callback
    co_await monitor.InjectStatusEvent(Interface::ServiceState::Running, 100U);
    EXPECT_EQ(observedPids.size(), 1U);

    // State change with same PID -> state updated, no callback
    co_await monitor.InjectStatusEvent(Interface::ServiceState::StopPending, 100U);
    EXPECT_EQ(monitor.GetServiceState(), Interface::ServiceState::StopPending);
    EXPECT_EQ(observedPids.size(), 1U);

    // Service stopped -> PID cleared, callback fires with nullopt
    co_await monitor.InjectStatusEvent(Interface::ServiceState::Stopped, std::nullopt);
    EXPECT_FALSE(monitor.GetProcessId().has_value());
    EXPECT_EQ(monitor.GetServiceState(), Interface::ServiceState::Stopped);
    EXPECT_EQ(observedPids.size(), 2U);
    if (observedPids.size() == 2U) {
      EXPECT_FALSE(observedPids.back().has_value());
    }

    // Duplicate stopped -> no callback
    co_await monitor.InjectStatusEvent(Interface::ServiceState::Stopped, std::nullopt);
    EXPECT_EQ(observedPids.size(), 2U);

    // Service restarts with new PID -> callback fires with 200
    co_await monitor.InjectStatusEvent(Interface::ServiceState::StartPending, 200U);
    EXPECT_EQ(monitor.GetProcessId(), std::optional<Interface::ProcessId>{200U});
    EXPECT_EQ(monitor.GetServiceState(), Interface::ServiceState::StartPending);
    EXPECT_EQ(observedPids.size(), 3U);
    if (observedPids.size() == 3U) {
      EXPECT_EQ(observedPids.back(), std::optional<Interface::ProcessId>{200U});
    }

    // Transitions to Running with same PID 200 -> no callback
    co_await monitor.InjectStatusEvent(Interface::ServiceState::Running, 200U);
    EXPECT_EQ(monitor.GetServiceState(), Interface::ServiceState::Running);
    EXPECT_EQ(observedPids.size(), 3U);

    // Direct PID change (e.g. fast restart) -> callback fires with 300
    co_await monitor.InjectStatusEvent(Interface::ServiceState::Running, 300U);
    EXPECT_EQ(monitor.GetProcessId(), std::optional<Interface::ProcessId>{300U});
    EXPECT_EQ(observedPids.size(), 4U);
    if (observedPids.size() == 4U) {
      EXPECT_EQ(observedPids.back(), std::optional<Interface::ProcessId>{300U});
    }
  });
  _IoContext.run();
}

} // namespace gh::windows::network::tests

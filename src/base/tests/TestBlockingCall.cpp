#include "BlockingCall.hpp"

#include <atomic>
#include <chrono>
#include <stdexcept>
#include <string>
#include <thread>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Coroutine.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"

using namespace gh;

namespace {

void RunEventLoop(boost::asio::io_context& io) {
  io.restart();
  io.run();
}

} // namespace

TEST(BlockingCallTest, RunsOffEventLoopThreadAndDoesNotBlockOtherFibers) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  const auto eventLoopThreadId = std::this_thread::get_id();
  std::thread::id workerThreadId;
  std::atomic<bool> secondFiberRanWhileBlocked{false};
  std::atomic<bool> blockingDone{false};
  int result = 0;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber{};
    current.Spawn("other-fiber", [&]() -> Omni::Fiber::Coroutine<void> {
      if (!blockingDone.load()) {
        secondFiberRanWhileBlocked.store(true);
      }
      co_return;
    });

    result = co_await RunBlocking(
        io.get_executor(),
        [&](int a, int b) -> int {
          workerThreadId = std::this_thread::get_id();
          std::this_thread::sleep_for(std::chrono::milliseconds(50));
          blockingDone.store(true);
          return a + b;
        },
        19, 23);

    EXPECT_EQ(std::this_thread::get_id(), eventLoopThreadId);
    co_await current.WaitAll();
    co_return;
  });

  RunEventLoop(io);
  EXPECT_EQ(result, 42);
  EXPECT_NE(workerThreadId, std::thread::id{});
  EXPECT_NE(workerThreadId, eventLoopThreadId);
  EXPECT_TRUE(secondFiberRanWhileBlocked.load());
}

TEST(BlockingCallTest, SupportsVoidReturnAndThreadPoolExecutor) {
  boost::asio::io_context io;
  boost::asio::thread_pool pool(1);
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  const auto eventLoopThreadId = std::this_thread::get_id();
  std::thread::id workerThreadId;
  bool completed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    co_await RunBlocking(io.get_executor(), pool.get_executor(), [&]() -> void {
      workerThreadId = std::this_thread::get_id();
    });
    EXPECT_EQ(std::this_thread::get_id(), eventLoopThreadId);
    completed = true;
    co_return;
  });

  RunEventLoop(io);
  pool.join();

  EXPECT_TRUE(completed);
  EXPECT_NE(workerThreadId, std::thread::id{});
  EXPECT_NE(workerThreadId, eventLoopThreadId);
}

TEST(BlockingCallTest, PropagatesExceptionsToFiber) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool caught = false;
  std::string message;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    try {
      (void)co_await RunBlocking(io.get_executor(), []() -> int {
        throw std::runtime_error("boom");
      });
    } catch (const std::runtime_error& ex) {
      caught = true;
      message = ex.what();
    }
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(caught);
  EXPECT_EQ(message, "boom");
}

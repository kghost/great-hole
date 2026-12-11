#include <memory>
#include <string>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "ErrorCode.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "Packet.hpp"
#include "Pipeline.hpp"

using namespace gh;

namespace {

class MockPipelineEndpoint : public Endpoint {
public:
  MockPipelineEndpoint(std::string name, bool emitOnePacket, bool returnEofOnWrite)
      : _Name(std::move(name)), _EmitOnePacket(emitOnePacket), _ReturnEofOnWrite(returnEofOnWrite) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (_EmitOnePacket && !_Emitted) {
      _Emitted = true;
      packet = Packet(16);
      co_return ErrorCode{};
    }
    co_await cancel.GetFiberCancelEvent();
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  auto Write(Packet& /*packet*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    _WriteCalled = true;
    _WriteEvent.Fire();
    if (_ReturnEofOnWrite) {
      co_return Error(AppErrorCategory::kEndOfStream);
    }
    co_return ErrorCode{};
  }

  auto WaitWriteCalled() -> Omni::Fiber::Coroutine<void> { co_await _WriteEvent; }
  [[nodiscard]] auto WasWriteCalled() const -> bool { return _WriteCalled; }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

private:
  std::string _Name;
  bool _EmitOnePacket = false;
  bool _Emitted = false;
  bool _ReturnEofOnWrite = false;
  bool _WriteCalled = false;
  Omni::Fiber::Event<void> _WriteEvent;
};

} // namespace

TEST(PipelineTest, OutputWriteEndOfStreamExitsCleanlyWithoutThrowing) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto ep1 = std::make_shared<MockPipelineEndpoint>("ep1", true, false);
    auto ep2 = std::make_shared<MockPipelineEndpoint>("ep2", false, true);
    auto pipeline = std::make_shared<Pipeline>(ep1, std::vector<std::shared_ptr<Filter>>{}, ep2);

    EXPECT_FALSE(co_await ep1->Start());
    EXPECT_FALSE(co_await ep2->Start());
    EXPECT_FALSE(co_await pipeline->Start());

    co_await ep2->WaitWriteCalled();
    EXPECT_TRUE(ep2->WasWriteCalled());

    EXPECT_FALSE(co_await pipeline->Stop());
    EXPECT_FALSE(co_await ep2->Stop());
    EXPECT_FALSE(co_await ep1->Stop());

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

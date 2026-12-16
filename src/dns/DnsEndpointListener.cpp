#include "DnsEndpointListener.hpp"

#include <cassert>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "DnsRouter.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "UdpPacketCodec.hpp"

namespace gh::dns {

DnsEndpointListener::DnsEndpointListener(DnsRouter& router) : _Router(router) {}

DnsEndpointListener::~DnsEndpointListener() {
  if (!_QueryPipe.IsClosed()) {
    _QueryPipe.GetConsumer().DiscardAndClose();
  }
  if (!_ResponsePipe.IsClosed()) {
    _ResponsePipe.GetConsumer().DiscardAndClose();
  }
}

auto DnsEndpointListener::Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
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
  if (cancelFired) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  assert(false && "should not reach here");
  co_return ErrorCode{};
}

auto DnsEndpointListener::Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto res = co_await _QueryPipe.GetProducer().Put(std::move(packet));
  if (!res.has_value()) {
    co_return Error(AppErrorCategory::kEndOfStream);
  }
  co_return ErrorCode{};
}

auto DnsEndpointListener::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }

auto DnsEndpointListener::DoWork() -> Omni::Fiber::Coroutine<void> {
  bool stopped = false;
  while (!stopped && _Service.has_value() && !_Service.value()._Stop.IsTriggered()) {
    std::optional<Packet> queryPacket;
    auto [stopFired, queueFired] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(_QueryPipe.GetConsumer(), [&queryPacket](auto pkt) -> bool {
          if (pkt.has_value()) {
            queryPacket = std::move(pkt.value());
            return true;
          }
          return false;
        }));

    if (stopFired.has_value() || (queueFired.has_value() && !queueFired.value())) {
      stopped = true;
      break;
    }

    if (!queryPacket.has_value()) {
      continue;
    }

    auto extracted = ExtractUdpPayload(queryPacket->Data());
    if (!extracted.has_value()) {
      BOOST_LOG_TRIVIAL(debug) << GetName() << ": dropping non-UDP or malformed packet";
      continue;
    }

    auto self = shared_from_this();
    auto meta = std::move(extracted->Meta);
    co_await _Router.HandleRequest(
        std::move(extracted->Payload),
        [self = std::move(self), meta = std::move(meta)](std::vector<uint8_t> responseWire)
            -> Omni::Fiber::Coroutine<void> {
          auto replyPacket = BuildUdpReplyPacket(meta, responseWire);
          if (!replyPacket.has_value()) {
            BOOST_LOG_TRIVIAL(warning) << self->GetName() << ": failed to build UDP reply packet of "
                                       << responseWire.size() << " bytes";
            co_return;
          }
          (void)co_await self->_ResponsePipe.GetProducer().Put(std::move(*replyPacket));
        });
  }
}

auto DnsEndpointListener::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  _QueryPipe.GetConsumer().DiscardAndClose();
  _ResponsePipe.GetConsumer().DiscardAndClose();
  co_return ErrorCode{};
}

} // namespace gh::dns

#include "DnsEndpointListener.hpp"

#include <cassert>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

#include <boost/log/trivial.hpp>

#include "DnsRouter.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "UdpPacketCodec.hpp"
#include "Utils/Overload.hpp"

namespace gh::dns {

namespace {

constexpr uint16_t kDnsPort = 53;
constexpr uint16_t kDohPort = 443;
constexpr uint16_t kDotPort = 853;

} // namespace

DnsEndpointListener::DnsEndpointListener(DnsRouter& router, std::weak_ptr<VpnSplitRule> dnsCacheSplitRule,
                                         Interface::PolicyRule::RoutingAction dohAction)
    : _Router(router), _DnsCacheSplitRule(std::move(dnsCacheSplitRule)), _DohAction(std::move(dohAction)) {}

DnsEndpointListener::~DnsEndpointListener() {
  if (auto splitRule = _DnsCacheSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }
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

auto DnsEndpointListener::Resolve(const ConnectionTracker::ConnectionKey& key) const
    -> std::optional<Interface::PolicyRule::RoutingAction> {
  auto resolveUdp = [this](uint16_t remotePort) -> std::optional<Interface::PolicyRule::RoutingAction> {
    if (remotePort == kDnsPort) {
      return Interface::PolicyRule::DnsForwardRoute{
          .Listener = std::const_pointer_cast<DnsEndpointListener>(shared_from_this()),
      };
    }
    if (remotePort == kDohPort) {
      return _DohAction;
    }
    return std::nullopt;
  };

  auto resolveTcp = [this](uint16_t remotePort) -> std::optional<Interface::PolicyRule::RoutingAction> {
    if (remotePort == kDohPort || remotePort == kDotPort) {
      return _DohAction;
    }
    return std::nullopt;
  };

  return std::visit(
      Overload{
          [&](const ConnectionTracker::Ip4UdpKey& udp) -> std::optional<Interface::PolicyRule::RoutingAction> {
            return resolveUdp(udp.RemotePort);
          },
          [&](const ConnectionTracker::Ip6UdpKey& udp) -> std::optional<Interface::PolicyRule::RoutingAction> {
            return resolveUdp(udp.RemotePort);
          },
          [&](const ConnectionTracker::Ip4TcpKey& tcp) -> std::optional<Interface::PolicyRule::RoutingAction> {
            return resolveTcp(tcp.RemotePort);
          },
          [&](const ConnectionTracker::Ip6TcpKey& tcp) -> std::optional<Interface::PolicyRule::RoutingAction> {
            return resolveTcp(tcp.RemotePort);
          },
          [](const auto&) -> std::optional<Interface::PolicyRule::RoutingAction> { return std::nullopt; },
      },
      key);
}

auto DnsEndpointListener::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (auto splitRule = _DnsCacheSplitRule.lock()) {
    splitRule->AddCallback(*this);
  }
  co_return ErrorCode{};
}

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
  if (auto splitRule = _DnsCacheSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }
  _QueryPipe.GetConsumer().DiscardAndClose();
  _ResponsePipe.GetConsumer().DiscardAndClose();
  co_return ErrorCode{};
}

} // namespace gh::dns

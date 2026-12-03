#include "VpnClientMultiChannel.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <variant>

#include <boost/asio.hpp>
#include <boost/asio/any_io_executor.hpp>

#include "Cancel.hpp"
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"
#include "Packet.hpp"
#include "Pipe.hpp"
#include "ResolverHelper.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "ServiceBase.hpp"
#include "Utils/Overload.hpp"
#include "Utils/ToC.hpp"

namespace gh {

auto VpnClientMultiChannel::Mark::GetDescription() const -> std::string {
  return std::visit(Overload{[](const ToBeSelected&) -> std::string { return "ToBeSelected"; },
                             [](const Bypass&) -> std::string { return "Bypass"; },
                             [](const Discard&) -> std::string { return "Discard"; },
                             [](const RouteVia& via) -> std::string {
                               if (auto endpoint = via.Endpoint.lock()) {
                                 return endpoint->GetDescription();
                               }
                               return "Expired Session";
                             }},
                    _Value);
}

auto VpnClientMultiChannel::Mark::Validate() const -> bool {
  return std::visit(Overload{[](const ToBeSelected&) -> bool { return false; },
                             [](const Bypass&) -> bool { return true; }, [](const Discard&) -> bool { return true; },
                             [](const RouteVia& via) -> bool {
                               if (auto endpoint = via.Endpoint.lock()) {
                                 return endpoint->State.IsState<VpnClientMultiChannelSession::State::kRunning>();
                               }
                               return false;
                             }},
                    _Value);
}

class VpnClientMultiChannel::ChannelSideEndpoint : public Endpoint {
public:
  ChannelSideEndpoint(VpnClientMultiChannel& parent, std::shared_ptr<VpnClientMultiChannelSession> session)
      : _Parent(parent), _Session(std::move(session)) {}
  ~ChannelSideEndpoint() override = default;

  ChannelSideEndpoint(const ChannelSideEndpoint&) = delete;
  auto operator=(const ChannelSideEndpoint&) -> ChannelSideEndpoint& = delete;
  ChannelSideEndpoint(ChannelSideEndpoint&&) = delete;
  auto operator=(ChannelSideEndpoint&&) -> ChannelSideEndpoint& = delete;

  auto GetName() const -> std::string override {
    return std::format("VpnClientMultiChannel:ChannelSide:[{}]", _Session->address);
  }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto [cancelFired, queueFired] =
        co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
                                     Omni::Fiber::SelectPair(_Pipe.GetConsumer(), [&packet](auto pkt) -> ErrorCode {
                                       if (pkt.has_value()) {
                                         packet = std::move(pkt.value());
                                         return ErrorCode{};
                                       } else {
                                         return Error(AppErrorCategory::kEndOfStream);
                                       }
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

  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  auto PushOutgoing(Packet packet) -> Omni::Fiber::Coroutine<std::expected<void, Omni::Fiber::PipeClosed>> {
    co_return co_await _Pipe.GetProducer().Put(std::move(packet));
  }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
    _Pipe.GetConsumer().DiscardAndClose();
    co_return ErrorCode{};
  }

private:
  VpnClientMultiChannel& _Parent;
  std::shared_ptr<VpnClientMultiChannelSession> _Session;
  Omni::Fiber::Pipe<Packet> _Pipe;
};

class VpnClientMultiChannel::TunSideEndpoint : public Endpoint {
public:
  struct QueueEntry {
    Packet PacketData;
    std::weak_ptr<VpnClientMultiChannelSession> PacketSession;
  };

  explicit TunSideEndpoint(VpnClientMultiChannel& parent, ConnectionTracker& tracker, RoutingMode& routingMode)
      : _Parent(parent), _ConnectionTracker(tracker), _RoutingMode(routingMode) {}
  ~TunSideEndpoint() override = default;

  TunSideEndpoint(const TunSideEndpoint&) = delete;
  auto operator=(const TunSideEndpoint&) -> TunSideEndpoint& = delete;
  TunSideEndpoint(TunSideEndpoint&&) = delete;
  auto operator=(TunSideEndpoint&&) -> TunSideEndpoint& = delete;

  auto GetName() const -> std::string override {
    return std::format("VpnClientMultiChannel:TunSide:{}", _Parent.GetName());
  }

  auto PushIncoming(Packet packet, std::weak_ptr<VpnClientMultiChannelSession> session)
      -> Omni::Fiber::Coroutine<std::expected<void, Omni::Fiber::PipeClosed>> {
    co_return co_await _Pipe.GetProducer().Put(QueueEntry{.PacketData = std::move(packet), .PacketSession = session});
  }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    while (true) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      bool deliver = false;
      auto [cancelFired, queueFired] = co_await Omni::Fiber::Select(
          Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
          Omni::Fiber::SelectPair(_Pipe.GetConsumer(), [&packet, &deliver, this](auto&& entry) -> ErrorCode {
            if (!entry.has_value()) {
              return Error(AppErrorCategory::kEndOfStream);
            }
            auto candidate = std::move(entry.value().PacketData);
            RoutingMode::InputSelector inputSelector(_RoutingMode, std::move(entry.value().PacketSession));
            auto res = _ConnectionTracker.LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(candidate,
                                                                                                       inputSelector);
            if (!res) {
              if (res.error() == Error(AppMinorErrorCategory::kPacketDropped)) {
                BOOST_LOG_TRIVIAL(debug) << GetName() << ": Dropping unmatched input packet";
              } else {
                BOOST_LOG_TRIVIAL(warning) << GetName()
                                           << ": LookupAndUpdate on input path failed: " << res.error().message();
              }
              return ErrorCode{};
            }
            auto mark = std::dynamic_pointer_cast<Mark>(res.value());
            if (mark && std::holds_alternative<Mark::Discard>(mark->GetValue())) {
              BOOST_LOG_TRIVIAL(debug) << GetName() << ": Dropping discarded input packet";
              return ErrorCode{};
            }
            packet = std::move(candidate);
            deliver = true;
            return ErrorCode{};
          }));
      if (queueFired.has_value()) {
        if (queueFired.value() || deliver) {
          co_return queueFired.value();
        }
        continue;
      }
      if (cancelFired) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      assert(false && "should not reach here");
      co_return ErrorCode{};
    }
  }

  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }

    if (packet.HasMark()) {
      co_return co_await RouteByMark(packet, dynamic_cast<Mark&>(packet.GetMark()).GetValue());
    } else {
      RoutingMode::OutputSelector outputSelector(_RoutingMode);
      auto route =
          _ConnectionTracker.LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(packet, outputSelector);
      if (!route) {
        BOOST_LOG_TRIVIAL(debug) << GetName() << ": LookupAndUpdate failed: " << route.error().message()
                                 << ", dropping packet";
        co_return ErrorCode{};
      }
      co_return co_await RouteByMark(packet, std::dynamic_pointer_cast<Mark>(route.value())->GetValue());
    }
  }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
    _Pipe.GetConsumer().DiscardAndClose();
    co_return ErrorCode{};
  }

private:
  VpnClientMultiChannel& _Parent;
  ConnectionTracker& _ConnectionTracker;
  RoutingMode& _RoutingMode;
  Omni::Fiber::Pipe<QueueEntry> _Pipe;

  auto RouteByMark(Packet& packet, const Mark::ValueType& value) const -> Omni::Fiber::Coroutine<ErrorCode> {
    co_return co_await std::visit(
        Overload{
            [&](Mark::ToBeSelected) -> Omni::Fiber::Coroutine<ErrorCode> {
              assert(false && "should not reach here");
              std::unreachable();
            },
            [&](Mark::Bypass) -> Omni::Fiber::Coroutine<ErrorCode> {
              assert(false && "should not reach here");
              std::unreachable();
            },
            [&](Mark::Discard) -> Omni::Fiber::Coroutine<ErrorCode> {
              BOOST_LOG_TRIVIAL(debug) << GetName() << ": Packet marked Discard";
              co_return ErrorCode{};
            },
            [&](const Mark::RouteVia& via) -> Omni::Fiber::Coroutine<ErrorCode> {
              if (auto endpoint = via.Endpoint.lock()) {
                co_await endpoint->State.Action(Overload{
                    [&](C<VpnClientMultiChannelSession::State::kNone>, auto& /*data*/) -> void {
                      BOOST_LOG_TRIVIAL(info) << GetName() << " RouteByMark: Session is not started, dropping packet";
                    },
                    [&](C<VpnClientMultiChannelSession::State::kRunning>, auto& data) -> Omni::Fiber::Coroutine<void> {
                      auto result = co_await data.ChannelSide->PushOutgoing(std::move(packet));
                      if (!result.has_value()) {
                        BOOST_LOG_TRIVIAL(info) << GetName() << " RouteByMark: ChannelSide is closed";
                      }
                      co_return;
                    },
                });
              } else {
                BOOST_LOG_TRIVIAL(info) << GetName() << " RouteByMark: Session is expired, dropping packet";
              }
              co_return ErrorCode{};
            }},
        value);
  }
};

auto VpnClientMultiChannel::ChannelSideEndpoint::Write(Packet& packet, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto result = co_await _Parent._RunningContext->TunSide->PushIncoming(std::move(packet), _Session);
  if (!result.has_value()) {
    BOOST_LOG_TRIVIAL(info) << GetName() << " PushIncoming: TunSide is closed";
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return ErrorCode{};
}

VpnClientMultiChannel::RunningContext::RunningContext(VpnClientMultiChannel& parent, std::shared_ptr<Endpoint> tun,
                                                      std::shared_ptr<gh::UdpDynMux> udpDynMux,
                                                      std::vector<std::shared_ptr<Filter>> filters)
    : Tun(std::move(tun)), UdpDynMux(std::move(udpDynMux)), Filters(std::move(filters)),
      TunSide(std::make_shared<TunSideEndpoint>(parent, *parent._ConnectionTracker, parent._RoutingMode)) {
  UdpDynMux->SetChannelNotification(parent);
}

VpnClientMultiChannel::VpnClientMultiChannel(boost::asio::any_io_executor executor,
                                             Interface::DataPlaneCallbacks& callbacks,
                                             std::shared_ptr<ConnectionTracker> tracker, RoutingMode& routingMode)
    : _Executor(std::move(executor)), _Callbacks(callbacks), _ConnectionTracker(std::move(tracker)),
      _RoutingMode(routingMode) {}

VpnClientMultiChannel::~VpnClientMultiChannel() {
  for (const auto& session : _Sessions) {
    assert(session->State.IsState<VpnClientMultiChannelSession::State::kNone>());
  }
}

auto VpnClientMultiChannel::GetName() const -> std::string {
  return std::format("VpnClientMultiChannel:[{}]", _RunningContext ? _RunningContext->UdpDynMux->GetName() : "stopped");
}

auto VpnClientMultiChannel::Start(std::shared_ptr<Endpoint> tun, std::shared_ptr<UdpDynMux> udpDynMux,
                                  std::vector<std::shared_ptr<Filter>> filters) -> Omni::Fiber::Coroutine<ErrorCode> {
  assert(!_RunningContext.has_value());
  _RunningContext.emplace(*this, std::move(tun), std::move(udpDynMux), std::move(filters));
  co_return co_await ServiceBase::Start();
}

auto VpnClientMultiChannel::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  assert(_RunningContext.has_value());

  auto err = co_await _ConnectionTracker->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start ConnectionTracker: " << err.message();
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _RunningContext->Tun->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start Tun: " << err.message();
    co_await _ConnectionTracker->Stop();
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _RunningContext->UdpDynMux->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start UdpDynMux: " << err.message();
    co_await _RunningContext->Tun->Stop();
    co_await _ConnectionTracker->Stop();
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _RunningContext->TunSide->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start TunSideEndpoint: " << err.message();
    co_await _RunningContext->UdpDynMux->Stop();
    co_await _RunningContext->Tun->Stop();
    co_await _ConnectionTracker->Stop();
    _RunningContext.reset();
    co_return err;
  }

  _RunningContext->TunPipeline =
      std::make_shared<Pipeline>(_RunningContext->Tun, std::vector<std::shared_ptr<Filter>>{}, _RunningContext->TunSide);
  err = co_await _RunningContext->TunPipeline->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start TUN pipeline: " << err.message();
    _RunningContext->TunPipeline.reset();
    co_await _RunningContext->TunSide->Stop();
    co_await _RunningContext->UdpDynMux->Stop();
    co_await _RunningContext->Tun->Stop();
    co_await _ConnectionTracker->Stop();
    _RunningContext.reset();
    co_return err;
  }
  co_return ErrorCode{};
}

auto VpnClientMultiChannel::DoWork() -> Omni::Fiber::Coroutine<void> {
  BOOST_LOG_TRIVIAL(info) << GetName() << " run loop started";

  bool stopped = false;
  while (!stopped) {
    auto [stopResult, rpcResult] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(_RunningContext->ChannelCall.GetServiceAwaitor(), Omni::Fiber::RemoteCall::HandleRequest));
    if (stopResult) {
      stopped = true;
    }
    if (rpcResult.has_value() && !rpcResult.value()) {
      stopped = true;
    }
  }

  BOOST_LOG_TRIVIAL(info) << GetName() << " run loop finished";
}

auto VpnClientMultiChannel::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  auto name = GetName();
  BOOST_LOG_TRIVIAL(info) << name << " stopping";

  assert(_RunningContext.has_value());
  if (_RunningContext->TunPipeline) {
    co_await _RunningContext->TunPipeline->Stop();
    _RunningContext->TunPipeline.reset();
  }

  for (const auto& session : _Sessions) {
    co_await StopChannel(session);
  }
  co_await _RunningContext->TunSide->Stop();
  co_await _RunningContext->UdpDynMux->Stop();
  co_await _RunningContext->Tun->Stop();
  co_await _ConnectionTracker->Stop();
  _RunningContext->ChannelCall.DiscardAndClose();
  _RunningContext.reset();

  BOOST_LOG_TRIVIAL(info) << name << " stopped";
  co_return ErrorCode{};
}

auto VpnClientMultiChannel::StartChannel(const std::weak_ptr<VpnClientMultiChannelSession>& weak)
    -> Omni::Fiber::Coroutine<void> {
  if (_State != State::kRunning) {
    co_return;
  }
  auto session = weak.lock();
  assert(session);

  co_await session->State.Action(Overload{
      [&](C<VpnClientMultiChannelSession::State::kNone>, auto& /*data*/) ->
      typename decltype(session->State)::CoroutineActionResult<VpnClientMultiChannelSession::State::kNone> {
        _Callbacks.OnEndpointStateChanged(session, Interface::TunnelState::Starting, "");
        auto channel = co_await _RunningContext->UdpDynMux->CreateChannel(
            session->psk, *session, FindResolverEndpoint(session->address, *_RunningContext->UdpDynMux));
        if (channel) {
          co_return VpnClientMultiChannelSession::ActionStart{.Channel = std::move(channel)};
        } else {
          _Callbacks.OnEndpointStateChanged(session, Interface::TunnelState::Failed, "Failed to create channel");
          co_return std::monostate{};
        }
      },
  });

  co_return;
}

auto VpnClientMultiChannel::StopChannel(const std::weak_ptr<VpnClientMultiChannelSession>& weak)
    -> Omni::Fiber::Coroutine<void> {
  auto session = weak.lock();
  assert(session);

  bool needStop = false;

  co_await session->State.Action(Overload{
      [&](C<VpnClientMultiChannelSession::State::kStarting>,
          auto& data) -> VpnClientMultiChannelSession::ActionStartInterrupted {
        needStop = true;
        return VpnClientMultiChannelSession::ActionStartInterrupted{
            .Channel = std::move(data.Channel),
        };
      },
      [&](C<VpnClientMultiChannelSession::State::kRunning>, auto& data) -> VpnClientMultiChannelSession::ActionStop {
        needStop = true;
        return VpnClientMultiChannelSession::ActionStop{
            .Channel = std::move(data.Channel),
            .ChannelSide = std::move(data.ChannelSide),
            .SessionPipeline = std::move(data.SessionPipeline),
        };
      },
  });

  if (needStop) {
    _Callbacks.OnEndpointStateChanged(session, Interface::TunnelState::Stopping, "");
    // Because RemoveChannel calls OnChannelClosed callback, which modifies state, we can not call it inside state
    // action, otherwise it will deadlock. Instead we do it here.
    if (session->State.IsState<VpnClientMultiChannelSession::State::kStopping>()) {
      auto& data = session->State.GetData<VpnClientMultiChannelSession::State::kStopping>();
      co_await _RunningContext->UdpDynMux->RemoveChannel(data.Channel);
    } else if (session->State.IsState<VpnClientMultiChannelSession::State::kStartInterrupted>()) {
      auto& data = session->State.GetData<VpnClientMultiChannelSession::State::kStartInterrupted>();
      co_await _RunningContext->UdpDynMux->RemoveChannel(data.Channel);
    } else {
      assert(false);
    }
  }

  co_await session->State.Action(Overload{
      [&](C<VpnClientMultiChannelSession::State::kStartInterrupted>, auto& /*data*/)
          -> VpnClientMultiChannelSession::ActionClosed { return VpnClientMultiChannelSession::ActionClosed{}; },
  });

  assert(session->State.IsState<VpnClientMultiChannelSession::State::kNone>());
  co_return;
}

auto VpnClientMultiChannel::RegisterChannel(const UdpDynMux::PskType& psk, const std::string& address)
    -> std::weak_ptr<VpnClientMultiChannelSession> {
  auto session = std::make_shared<VpnClientMultiChannelSession>(psk, address);
  _Sessions.insert(session);
  return session;
}

void VpnClientMultiChannel::UnregisterChannel(const std::weak_ptr<VpnClientMultiChannelSession>& weak) {
  if (auto session = weak.lock(); session) {
    assert(session->State.IsState<VpnClientMultiChannelSession::State::kNone>());
    _Sessions.erase(session);
  }
}

auto VpnClientMultiChannel::OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& target)
    -> Omni::Fiber::Coroutine<void> {
  auto session = dynamic_cast<VpnClientMultiChannelSession&>(target).shared_from_this();
  BOOST_LOG_TRIVIAL(info) << GetName() << ": on channel established: " << session->GetDescription();
  if (_State != State::kRunning) {
    co_return;
  }

  co_await session->State.Action(Overload{
      [&](C<VpnClientMultiChannelSession::State::kStarting>, auto& data) ->
      typename decltype(session->State)::CoroutineActionResult<VpnClientMultiChannelSession::State::kStarting> {
        auto channelSide = std::make_shared<ChannelSideEndpoint>(*this, session);
        auto errChannel = co_await channelSide->Start();
        if (errChannel) {
          BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start channel side for " << data.Channel->GetName();
          co_await channelSide->Stop();
          _Callbacks.OnEndpointStateChanged(session, Interface::TunnelState::Failed,
                                            "Failed to start channel side: " + errChannel.message());
          co_return std::monostate{};
        }

        auto sessionPipeline = std::make_shared<Pipeline>(channelSide, _RunningContext->Filters, data.Channel);
        auto err = co_await sessionPipeline->Start();
        if (err) {
          BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start channel pipeline for " << data.Channel->GetName();
          co_await sessionPipeline->Stop();
          _Callbacks.OnEndpointStateChanged(session, Interface::TunnelState::Failed,
                                            "Failed to start channel pipeline: " + err.message());
          co_return std::monostate{};
        }
        _Callbacks.OnEndpointStateChanged(session, Interface::TunnelState::Running, "");
        co_return VpnClientMultiChannelSession::ActionStarted{
            .Channel = data.Channel, .ChannelSide = channelSide, .SessionPipeline = sessionPipeline};
      },
  });
}

auto VpnClientMultiChannel::OnChannelClosed(UdpDynMux::ChannelNotificationTarget& target)
    -> Omni::Fiber::Coroutine<void> {
  auto session = dynamic_cast<VpnClientMultiChannelSession&>(target).shared_from_this();
  BOOST_LOG_TRIVIAL(info) << GetName() << ": on channel closed: " << session->GetDescription();
  if (_State != State::kRunning && _State != State::kStopping) {
    co_return;
  }

  co_await session->State.Action(Overload{
      [&](C<VpnClientMultiChannelSession::State::kRunning>,
          auto& data) -> Omni::Fiber::Coroutine<VpnClientMultiChannelSession::ActionStopped> {
        co_await data.SessionPipeline->Stop();
        session->AccumulatedStats += data.SessionPipeline->GetTrafficStats();
        co_await data.ChannelSide->Stop();
        _Callbacks.OnEndpointStateChanged(session, Interface::TunnelState::Starting, "");
        co_return VpnClientMultiChannelSession::ActionStopped{.Channel = data.Channel};
      },
      [&](C<VpnClientMultiChannelSession::State::kStopping>,
          auto& data) -> Omni::Fiber::Coroutine<VpnClientMultiChannelSession::ActionStopped> {
        co_await data.SessionPipeline->Stop();
        session->AccumulatedStats += data.SessionPipeline->GetTrafficStats();
        co_await data.ChannelSide->Stop();
        _Callbacks.OnEndpointStateChanged(session, Interface::TunnelState::Stopped, "");
        co_return VpnClientMultiChannelSession::ActionStopped{.Channel = data.Channel};
      },
  });
}

auto VpnClientMultiChannel::MigrateTun(std::shared_ptr<Endpoint> newTun) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!_RunningContext.has_value()) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to migrate TUN endpoint: _RunningContext not active";
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto err = co_await _RunningContext->ChannelCall.Call([this, newTun]() -> Omni::Fiber::Coroutine<ErrorCode> {
    BOOST_LOG_TRIVIAL(info) << GetName() << ": migrating TUN endpoint";

    auto err = co_await newTun->Start();
    if (err) {
      BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start new Tun during migration: " << err.message();
      co_return err;
    }

    if (_RunningContext->TunPipeline) {
      co_await _RunningContext->TunPipeline->Stop();
      _RunningContext->TunPipeline.reset();
    }

    if (_RunningContext->Tun) {
      co_await _RunningContext->Tun->Stop();
    }

    _RunningContext->Tun = newTun;
    _RunningContext->TunPipeline = std::make_shared<Pipeline>(
        _RunningContext->Tun, std::vector<std::shared_ptr<Filter>>{}, _RunningContext->TunSide);
    auto errPipeline = co_await _RunningContext->TunPipeline->Start();
    if (errPipeline) {
      BOOST_LOG_TRIVIAL(error) << GetName()
                               << ": Failed to start new TUN pipeline during migration: " << errPipeline.message();
      co_await _RunningContext->Tun->Stop();
      _RunningContext->Tun.reset();
      co_return errPipeline;
    }
    co_return ErrorCode{};
  });
  if (err.has_value()) {
    if (err.value()) {
      BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to migrate TUN endpoint: " << err.value().message();
    }
    co_return err.value();
  } else {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to migrate TUN endpoint: _ChannelCall closed";
    co_return Error(AppErrorCategory::kOperationAborted);
  }
}

auto VpnClientMultiChannel::GetStats(const std::weak_ptr<VpnClientMultiChannelSession>& weak)
    -> std::optional<Interface::VpnTrafficStats> {
  if (auto session = weak.lock(); session) {
    Interface::TunnelState state = Interface::TunnelState::Stopped;
    switch (session->State.GetState()) {
    case VpnClientMultiChannelSession::State::kNone:
      state = Interface::TunnelState::Stopped;
      break;
    case VpnClientMultiChannelSession::State::kStarting:
      state = Interface::TunnelState::Starting;
      break;
    case VpnClientMultiChannelSession::State::kStartInterrupted:
      state = Interface::TunnelState::Stopping;
      break;
    case VpnClientMultiChannelSession::State::kRunning:
      state = Interface::TunnelState::Running;
      break;
    case VpnClientMultiChannelSession::State::kStopping:
      state = Interface::TunnelState::Stopping;
      break;
    }
    if (session->State.IsState<VpnClientMultiChannelSession::State::kRunning>()) {
      auto& data = session->State.GetData<VpnClientMultiChannelSession::State::kRunning>();
      return Interface::VpnTrafficStats{session->AccumulatedStats + data.SessionPipeline->GetTrafficStats(), state,
                                        data.Channel->GetRoundTripTime().count()};
    } else if (session->State.IsState<VpnClientMultiChannelSession::State::kStopping>()) {
      auto& data = session->State.GetData<VpnClientMultiChannelSession::State::kStopping>();
      return Interface::VpnTrafficStats{session->AccumulatedStats + data.SessionPipeline->GetTrafficStats(), state,
                                        data.Channel->GetRoundTripTime().count()};
    }
  }
  return std::nullopt;
}

} // namespace gh

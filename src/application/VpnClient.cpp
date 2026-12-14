#include "VpnClient.hpp"

#include <cassert>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

#include <boost/asio.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/log/trivial.hpp>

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

namespace {

using TunnelState = Interface::TunnelState;

auto ToFlowConnection(const ConnectionTracker::ConnectionKey& key) -> Interface::FlowConnection {
  return std::visit(Overload{
                        [](const ConnectionTracker::Ip4TcpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "TCPv4",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.LocalPort,
                                  .RemotePort = k.RemotePort};
                        },
                        [](const ConnectionTracker::Ip6TcpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "TCPv6",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.LocalPort,
                                  .RemotePort = k.RemotePort};
                        },
                        [](const ConnectionTracker::Ip4UdpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "UDPv4",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.LocalPort,
                                  .RemotePort = k.RemotePort};
                        },
                        [](const ConnectionTracker::Ip6UdpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "UDPv6",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.LocalPort,
                                  .RemotePort = k.RemotePort};
                        },
                        [](const ConnectionTracker::IcmpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "ICMPv4",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.Id,
                                  .RemotePort = 0};
                        },
                        [](const ConnectionTracker::Icmp6Key& k) -> Interface::FlowConnection {
                          return {.Protocol = "ICMPv6",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.Id,
                                  .RemotePort = 0};
                        },
                    },
                    key);
}

} // namespace

auto VpnClient::Mark::GetDescription() const -> std::string {
  return std::visit(Overload{[](const ToBeSelected&) -> std::string { return "ToBeSelected"; },
                             [](const Bypass&) -> std::string { return "Bypass"; },
                             [](const Discard&) -> std::string { return "Discard"; },
                             [](const RouteVia& via) -> std::string {
                               if (auto endpoint = via.Endpoint.lock()) {
                                 return endpoint->GetDescription();
                               }
                               return "Expired Session";
                             },
                             [](const DnsForward& dnsForward) -> std::string {
                               if (auto listener = dnsForward.Listener.lock()) {
                                 return listener->GetName();
                               }
                               return "Expired DnsForward";
                             }},
                    _Value);
}

auto VpnClient::Mark::Validate() const -> bool {
  return std::visit(Overload{[](const ToBeSelected&) -> bool { return false; },
                             [](const Bypass&) -> bool { return true; }, [](const Discard&) -> bool { return true; },
                             [](const RouteVia& via) -> bool {
                               if (auto endpoint = via.Endpoint.lock()) {
                                 return endpoint->State.IsState<VpnClientSession::State::kRunning>();
                               }
                               return false;
                             },
                             [](const DnsForward& dnsForward) -> bool { return !dnsForward.Listener.expired(); }},
                    _Value);
}

class VpnClient::ChannelSideEndpoint : public Endpoint {
public:
  ChannelSideEndpoint(VpnClient& parent, std::shared_ptr<VpnClientSession> session)
      : _Parent(parent), _Name(session->address), _Session(std::move(session)) {}
  ChannelSideEndpoint(VpnClient& parent, std::string name) : _Parent(parent), _Name(std::move(name)) {}
  ~ChannelSideEndpoint() override {
    if (!_Pipe.IsClosed()) {
      _Pipe.GetConsumer().DiscardAndClose();
    }
  }

  ChannelSideEndpoint(const ChannelSideEndpoint&) = delete;
  auto operator=(const ChannelSideEndpoint&) -> ChannelSideEndpoint& = delete;
  ChannelSideEndpoint(ChannelSideEndpoint&&) = delete;
  auto operator=(ChannelSideEndpoint&&) -> ChannelSideEndpoint& = delete;

  [[nodiscard]] auto GetName() const -> std::string override {
    return std::format("VpnClient:ChannelSide:[{}]", _Name);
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
  VpnClient& _Parent;
  std::string _Name;
  std::shared_ptr<VpnClientSession> _Session;
  Omni::Fiber::Pipe<Packet> _Pipe;
};

class VpnClient::TunSideEndpoint : public Endpoint {
public:
  struct QueueEntry {
    Packet PacketData;
    std::weak_ptr<VpnClientSession> PacketSession;
  };

  explicit TunSideEndpoint(VpnClient& parent, ConnectionTracker& tracker, RoutingMode& routingMode)
      : _Parent(parent), _ConnectionTracker(tracker), _RoutingMode(routingMode) {}
  ~TunSideEndpoint() override {
    if (!_Pipe.IsClosed()) {
      _Pipe.GetConsumer().DiscardAndClose();
    }
  }

  TunSideEndpoint(const TunSideEndpoint&) = delete;
  auto operator=(const TunSideEndpoint&) -> TunSideEndpoint& = delete;
  TunSideEndpoint(TunSideEndpoint&&) = delete;
  auto operator=(TunSideEndpoint&&) -> TunSideEndpoint& = delete;

  [[nodiscard]] auto GetName() const -> std::string override {
    return std::format("VpnClient:TunSide:{}", _Parent.GetName());
  }

  auto PushIncoming(Packet packet, std::weak_ptr<VpnClientSession> session)
      -> Omni::Fiber::Coroutine<std::expected<void, Omni::Fiber::PipeClosed>> {
    co_return co_await _Pipe.GetProducer().Put(
        QueueEntry{.PacketData = std::move(packet), .PacketSession = std::move(session)});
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
  VpnClient& _Parent;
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
                    [&](C<VpnClientSession::State::kNone>, auto& /*data*/) -> void {
                      BOOST_LOG_TRIVIAL(info) << GetName() << " RouteByMark: Session is not started, dropping packet";
                    },
                    [&](C<VpnClientSession::State::kRunning>, auto& data) -> Omni::Fiber::Coroutine<void> {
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
            },
            [&](const Mark::DnsForward& dnsForward) -> Omni::Fiber::Coroutine<ErrorCode> {
              if (auto listener = dnsForward.Listener.lock()) {
                auto channelSide = co_await _Parent.GetOrCreateDnsChannelSide(listener);
                if (channelSide) {
                  auto result = co_await channelSide->PushOutgoing(std::move(packet));
                  if (!result.has_value()) {
                    BOOST_LOG_TRIVIAL(info) << GetName() << " RouteByMark: DnsForward ChannelSide is closed";
                  }
                }
              } else {
                BOOST_LOG_TRIVIAL(info) << GetName() << " RouteByMark: DnsForward listener is expired, dropping packet";
              }
              co_return ErrorCode{};
            }},
        value);
  }
};

auto VpnClient::GetOrCreateDnsChannelSide(const std::shared_ptr<DnsPacketEndpoint>& listener)
    -> Omni::Fiber::Coroutine<std::shared_ptr<ChannelSideEndpoint>> {
  if (!_RunningContext.has_value()) {
    co_return nullptr;
  }
  if (auto iter = _RunningContext->DnsPipelines.find(listener); iter != _RunningContext->DnsPipelines.end()) {
    co_return iter->second.ChannelSide;
  }

  std::shared_ptr<ChannelSideEndpoint> createdChannelSide;
  auto rpcRes = co_await _RunningContext->ChannelCall.Call([this, listener, &createdChannelSide]()
                                                               -> Omni::Fiber::Coroutine<void> {
    if (!_RunningContext.has_value()) {
      co_return;
    }
    if (auto iter = _RunningContext->DnsPipelines.find(listener); iter != _RunningContext->DnsPipelines.end()) {
      createdChannelSide = iter->second.ChannelSide;
      co_return;
    }

    auto channelSide = std::make_shared<ChannelSideEndpoint>(*this, listener->GetName());
    auto errStart = co_await channelSide->Start();
    if (errStart) {
      BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start DNS ChannelSideEndpoint: " << errStart.message();
      co_return;
    }

    std::vector<std::shared_ptr<Filter>> noFilters;
    auto dnsPipeline = std::make_shared<Pipeline>(channelSide, noFilters, listener);
    auto errPipe = co_await dnsPipeline->Start();
    if (errPipe) {
      BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start DNS Pipeline: " << errPipe.message();
      co_await channelSide->Stop();
      co_return;
    }

    _RunningContext->DnsPipelines.emplace(
        listener, RunningContext::DnsPipelineEntry{.ChannelSide = channelSide, .DnsPipeline = std::move(dnsPipeline)});
    createdChannelSide = std::move(channelSide);
  });

  if (!rpcRes.has_value()) {
    co_return nullptr;
  }
  co_return createdChannelSide;
}

auto VpnClient::ChannelSideEndpoint::Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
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

VpnClient::RunningContext::RunningContext(VpnClient& parent, std::unique_ptr<RoutingMode> mode,
                                          std::shared_ptr<Endpoint> tun, std::shared_ptr<gh::UdpDynMux> udpDynMux,
                                          std::vector<std::shared_ptr<Filter>> filters,
                                          std::weak_ptr<gh::VpnSplitRule> vpnSplitRule)
    : Mode(std::move(mode)), Tun(std::move(tun)), UdpDynMux(std::move(udpDynMux)), Filters(std::move(filters)),
      VpnSplitRule(std::move(vpnSplitRule)),
      TunSide(std::make_shared<TunSideEndpoint>(parent, *parent._ConnectionTracker, *Mode)) {
  UdpDynMux->SetChannelNotification(parent);
}

VpnClient::VpnClient(boost::asio::any_io_executor executor, Interface::DataPlaneCallbacks& callbacks)
    : _Executor(std::move(executor)), _Callbacks(callbacks),
      _ConnectionTracker(std::make_shared<ConnectionTracker>(_Executor)) {}

VpnClient::~VpnClient() {
  assert(!_RunningContext.has_value());
  for (const auto& session : _Sessions) {
    assert(session->State.IsState<VpnClientSession::State::kNone>());
  }
}

auto VpnClient::GetName() const -> std::string {
  return std::format("VpnClient:[{}]", _RunningContext ? _RunningContext->UdpDynMux->GetName() : "stopped");
}

auto VpnClient::Start() -> Omni::Fiber::Coroutine<ErrorCode> { co_return std::make_error_code(std::errc::invalid_argument); }

auto VpnClient::Start(std::unique_ptr<RoutingMode> routingMode, std::vector<char> encryptionKey,
                      std::weak_ptr<VpnSplitRule> vpnSplitRule) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_State == State::kRunning) {
    co_return ErrorCode{};
  }
  if (!routingMode) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  _Callbacks.OnVpnStateChanged(TunnelState::Starting, "VPN starting");

  routingMode->AttachConnectionTracker(*_ConnectionTracker);

  auto tun = routingMode->CreateEndpoint(_Executor);
  if (!tun) {
    auto err = Error(AppErrorCategory::kOperationAborted);
    BOOST_LOG_TRIVIAL(error) << "Failed to create TUN endpoint";
    _Callbacks.OnVpnStateChanged(TunnelState::Failed, err.message());
    co_return err;
  }

  auto udpDynMux = routingMode->CreateUdpDynMux(_Executor);
  auto filters = routingMode->CreateFilters(std::move(encryptionKey));

  assert(!_RunningContext.has_value());
  _RunningContext.emplace(*this, std::move(routingMode), std::move(tun), std::move(udpDynMux), std::move(filters),
                          std::move(vpnSplitRule));

  auto err = co_await ServiceBase::Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << "Failed to start VpnClient: " << err.message();
    _Callbacks.OnVpnStateChanged(TunnelState::Failed, err.message());
    co_return err;
  }

  _Callbacks.OnVpnStateChanged(TunnelState::Running, "VPN tunnel established");
  co_return ErrorCode{};
}

auto VpnClient::Stop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_State != State::kRunning) {
    co_return ErrorCode{};
  }
  _Callbacks.OnVpnStateChanged(TunnelState::Stopping, "VPN stopping");

  auto err = co_await ServiceBase::Stop();
  if (err) {
    co_return err;
  }

  _Callbacks.OnVpnStateChanged(TunnelState::Stopped, "VPN tunnel stopped");
  co_return ErrorCode{};
}

auto VpnClient::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  assert(_RunningContext.has_value());

  auto err = co_await _RunningContext->Mode->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start RoutingMode: " << err.message();
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _ConnectionTracker->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start ConnectionTracker: " << err.message();
    co_await _RunningContext->Mode->Stop();
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _RunningContext->Tun->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start Tun: " << err.message();
    co_await _ConnectionTracker->Stop();
    co_await _RunningContext->Mode->Stop();
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _RunningContext->UdpDynMux->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start UdpDynMux: " << err.message();
    co_await _RunningContext->Tun->Stop();
    co_await _ConnectionTracker->Stop();
    co_await _RunningContext->Mode->Stop();
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _RunningContext->TunSide->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start TunSideEndpoint: " << err.message();
    co_await _RunningContext->UdpDynMux->Stop();
    co_await _RunningContext->Tun->Stop();
    co_await _ConnectionTracker->Stop();
    co_await _RunningContext->Mode->Stop();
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
    co_await _RunningContext->Mode->Stop();
    _RunningContext.reset();
    co_return err;
  }

  if (auto splitRule = _RunningContext->VpnSplitRule.lock()) {
    splitRule->AddCallback(*this);
  }
  co_return ErrorCode{};
}

auto VpnClient::DoWork() -> Omni::Fiber::Coroutine<void> {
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

auto VpnClient::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  auto name = GetName();
  BOOST_LOG_TRIVIAL(info) << name << " stopping";

  assert(_RunningContext.has_value());
  if (auto splitRule = _RunningContext->VpnSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }
  if (_RunningContext->TunPipeline) {
    co_await _RunningContext->TunPipeline->Stop();
    _RunningContext->TunPipeline.reset();
  }
  co_await _RunningContext->TunSide->Stop();

  for (const auto& session : _Sessions) {
    co_await StopEndpoint(session);
  }
  for (auto& [weakListener, entry] : _RunningContext->DnsPipelines) {
    if (entry.DnsPipeline) {
      co_await entry.DnsPipeline->Stop();
    }
    if (entry.ChannelSide) {
      co_await entry.ChannelSide->Stop();
    }
  }
  _RunningContext->DnsPipelines.clear();
  co_await _RunningContext->UdpDynMux->Stop();
  co_await _RunningContext->Tun->Stop();
  co_await _ConnectionTracker->Stop();
  co_await _RunningContext->Mode->Stop();
  _RunningContext->ChannelCall.DiscardAndClose();
  _RunningContext.reset();

  BOOST_LOG_TRIVIAL(info) << name << " stopped";
  co_return ErrorCode{};
}

auto VpnClient::AddEndpoint(const UdpDynMux::PskType& psk, const std::string& address)
    -> std::weak_ptr<VpnClientSession> {
  auto session = std::make_shared<VpnClientSession>(psk, address);
  _Sessions.insert(session);
  return session;
}

void VpnClient::RemoveEndpoint(const std::weak_ptr<VpnClientSession>& weak) {
  if (auto session = weak.lock(); session) {
    assert(session->State.IsState<VpnClientSession::State::kNone>());
    _Sessions.erase(session);
  }
}

auto VpnClient::StartEndpoint(const std::weak_ptr<VpnClientSession>& weak) -> Omni::Fiber::Coroutine<void> {
  if (_State != State::kRunning) {
    co_return;
  }
  auto session = weak.lock();
  assert(session);

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kNone>, auto& /*data*/) ->
      typename decltype(session->State)::CoroutineActionResult<VpnClientSession::State::kNone> {
        _Callbacks.OnEndpointStateChanged(session, TunnelState::Starting, "");
        auto channel = co_await _RunningContext->UdpDynMux->CreateChannel(
            session->psk, *session, FindResolverEndpoint(session->address, *_RunningContext->UdpDynMux));
        if (channel) {
          co_return VpnClientSession::ActionStart{.Channel = std::move(channel)};
        } else {
          _Callbacks.OnEndpointStateChanged(session, TunnelState::Failed, "Failed to create channel");
          co_return std::monostate{};
        }
      },
  });

  co_return;
}

auto VpnClient::StopEndpoint(const std::weak_ptr<VpnClientSession>& weak) -> Omni::Fiber::Coroutine<void> {
  auto session = weak.lock();
  assert(session);

  bool needStop = false;

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kStarting>, auto& data) -> VpnClientSession::ActionStartInterrupted {
        needStop = true;
        return VpnClientSession::ActionStartInterrupted{
            .Channel = std::move(data.Channel),
        };
      },
      [&](C<VpnClientSession::State::kRunning>, auto& data) -> VpnClientSession::ActionStop {
        needStop = true;
        return VpnClientSession::ActionStop{
            .Channel = std::move(data.Channel),
            .ChannelSide = std::move(data.ChannelSide),
            .SessionPipeline = std::move(data.SessionPipeline),
        };
      },
  });

  if (needStop) {
    _Callbacks.OnEndpointStateChanged(session, TunnelState::Stopping, "");
    // Because RemoveChannel calls OnChannelClosed callback, which modifies state, we can not call it inside state
    // action, otherwise it will deadlock. Instead we do it here.
    if (session->State.IsState<VpnClientSession::State::kStopping>()) {
      auto& data = session->State.GetData<VpnClientSession::State::kStopping>();
      co_await _RunningContext->UdpDynMux->RemoveChannel(data.Channel);
    } else if (session->State.IsState<VpnClientSession::State::kStartInterrupted>()) {
      auto& data = session->State.GetData<VpnClientSession::State::kStartInterrupted>();
      co_await _RunningContext->UdpDynMux->RemoveChannel(data.Channel);
    } else {
      assert(false);
    }
  }

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kStartInterrupted>, auto& /*data*/) -> VpnClientSession::ActionClosed {
        return VpnClientSession::ActionClosed{};
      },
  });

  assert(session->State.IsState<VpnClientSession::State::kNone>());
  co_return;
}

auto VpnClient::OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> {
  auto session = dynamic_cast<VpnClientSession&>(target).shared_from_this();
  BOOST_LOG_TRIVIAL(info) << GetName() << ": on channel established: " << session->GetDescription();
  if (_State != State::kRunning) {
    co_return;
  }

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kStarting>, auto& data) ->
      typename decltype(session->State)::CoroutineActionResult<VpnClientSession::State::kStarting> {
        auto channelSide = std::make_shared<ChannelSideEndpoint>(*this, session);
        auto errChannel = co_await channelSide->Start();
        if (errChannel) {
          BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start channel side for " << data.Channel->GetName();
          co_await channelSide->Stop();
          _Callbacks.OnEndpointStateChanged(session, TunnelState::Failed,
                                            "Failed to start channel side: " + errChannel.message());
          co_return std::monostate{};
        }

        auto sessionPipeline = std::make_shared<Pipeline>(channelSide, _RunningContext->Filters, data.Channel);
        auto err = co_await sessionPipeline->Start();
        if (err) {
          BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start channel pipeline for " << data.Channel->GetName();
          co_await sessionPipeline->Stop();
          _Callbacks.OnEndpointStateChanged(session, TunnelState::Failed,
                                            "Failed to start channel pipeline: " + err.message());
          co_return std::monostate{};
        }
        _Callbacks.OnEndpointStateChanged(session, TunnelState::Running, "");
        co_return VpnClientSession::ActionStarted{
            .Channel = data.Channel, .ChannelSide = channelSide, .SessionPipeline = sessionPipeline};
      },
  });
}

auto VpnClient::OnChannelClosed(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> {
  auto session = dynamic_cast<VpnClientSession&>(target).shared_from_this();
  BOOST_LOG_TRIVIAL(info) << GetName() << ": on channel closed: " << session->GetDescription();
  if (_State != State::kRunning && _State != State::kStopping) {
    co_return;
  }

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kRunning>, auto& data) -> Omni::Fiber::Coroutine<VpnClientSession::ActionStopped> {
        co_await data.SessionPipeline->Stop();
        session->AccumulatedStats += data.SessionPipeline->GetTrafficStats();
        co_await data.ChannelSide->Stop();
        _Callbacks.OnEndpointStateChanged(session, TunnelState::Starting, "");
        co_return VpnClientSession::ActionStopped{.Channel = data.Channel};
      },
      [&](C<VpnClientSession::State::kStopping>,
          auto& data) -> Omni::Fiber::Coroutine<VpnClientSession::ActionStopped> {
        co_await data.SessionPipeline->Stop();
        session->AccumulatedStats += data.SessionPipeline->GetTrafficStats();
        co_await data.ChannelSide->Stop();
        _Callbacks.OnEndpointStateChanged(session, TunnelState::Stopped, "");
        co_return VpnClientSession::ActionStopped{.Channel = data.Channel};
      },
  });
}

auto VpnClient::MigrateTun() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!_RunningContext.has_value()) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to migrate TUN endpoint: _RunningContext not active";
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto newTun = _RunningContext->Mode->CreateEndpoint(_Executor);
  if (!newTun) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to create new TUN endpoint during migration";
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

auto VpnClient::Resolve(const ConnectionTracker::ConnectionKey& key) const
    -> std::optional<Interface::PolicyRule::RoutingAction> {
  auto tunnelPort = GetLocalPort();
  if (!tunnelPort.has_value()) {
    return std::nullopt;
  }
  return std::visit(
      Overload{
          [&](const ConnectionTracker::Ip4UdpKey& udpKey) -> std::optional<Interface::PolicyRule::RoutingAction> {
            if (udpKey.LocalPort == tunnelPort.value()) {
              return Interface::PolicyRule::ByPassRoute{};
            }
            return std::nullopt;
          },
          [&](const ConnectionTracker::Ip6UdpKey& udpKey) -> std::optional<Interface::PolicyRule::RoutingAction> {
            if (udpKey.LocalPort == tunnelPort.value()) {
              return Interface::PolicyRule::ByPassRoute{};
            }
            return std::nullopt;
          },
          [](const auto&) -> std::optional<Interface::PolicyRule::RoutingAction> { return std::nullopt; },
      },
      key);
}

auto VpnClient::GetConnections() const -> std::vector<Interface::TrackedConnectionInfo> {
  if (!_ConnectionTracker) {
    return {};
  }
  auto entries = _ConnectionTracker->GetConnections();
  std::vector<Interface::TrackedConnectionInfo> result;
  result.reserve(entries.size());
  for (const auto& entry : entries) {
    result.push_back({.Connection = ToFlowConnection(entry.Key), .Mark = entry.Mark});
  }
  return result;
}

auto VpnClient::GetTrafficStats(const std::weak_ptr<VpnClientSession>& weak)
    -> std::optional<Interface::VpnTrafficStats> {
  if (auto session = weak.lock(); session) {
    switch (session->State.GetState()) {
    case VpnClientSession::State::kNone:
      return Interface::VpnTrafficStats{session->AccumulatedStats, TunnelState::Stopped, 0};
    case VpnClientSession::State::kStarting:
      return Interface::VpnTrafficStats{session->AccumulatedStats, TunnelState::Starting, 0};
    case VpnClientSession::State::kStartInterrupted:
      return Interface::VpnTrafficStats{session->AccumulatedStats, TunnelState::Stopping, 0};
    case VpnClientSession::State::kRunning: {
      auto& data = session->State.GetData<VpnClientSession::State::kRunning>();
      return Interface::VpnTrafficStats{session->AccumulatedStats + data.SessionPipeline->GetTrafficStats(),
                                        TunnelState::Running, data.Channel->GetRoundTripTime().count()};
    }
    case VpnClientSession::State::kStopping: {
      auto& data = session->State.GetData<VpnClientSession::State::kStopping>();
      return Interface::VpnTrafficStats{session->AccumulatedStats + data.SessionPipeline->GetTrafficStats(),
                                        TunnelState::Stopping, data.Channel->GetRoundTripTime().count()};
    }
    }
  }
  return std::nullopt;
}

} // namespace gh

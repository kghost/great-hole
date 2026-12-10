#include "DnsRouter.hpp"

#include <algorithm>
#include <cctype>
#include <memory>
#include <span>

#include <boost/log/trivial.hpp>

#include "DnsListener.hpp"
#include "DnsPacket.hpp"
#include "DnsUpstream.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"

namespace gh::dns {

DnsRouter::DnsRouter(DnsRouter::Configuration config, Interface::DnsForwarderCallbacks& callbacks)
    : _DefaultRoute(std::move(config.DefaultRoute)), _Callbacks(callbacks) {
  _Routes.reserve(config.Routes.size());
  for (auto&& [domainSuffix, client] : config.Routes) {
    std::string norm = NormalizeDomain(domainSuffix);
    if (norm.empty()) {
      _DefaultRoute = std::move(client);
    } else {
      _Routes[std::move(norm)] = std::move(client);
    }
  }
}

DnsRouter::~DnsRouter() { _Rpc.DiscardAndClose(); }

auto DnsRouter::NormalizeDomain(const std::string& domain) -> std::string {
  std::string norm = domain;
  std::ranges::transform(norm, norm.begin(), [](unsigned char charactor) -> auto { return std::tolower(charactor); });
  if (!norm.empty() && norm.back() == '.') {
    norm.pop_back();
  }
  return norm;
}

auto DnsRouter::Route(const std::string& domain) const -> std::optional<std::shared_ptr<DnsUpstream>> {
  std::string norm = NormalizeDomain(domain);

  auto tryLock = [](const std::weak_ptr<DnsUpstream>& weak) -> std::optional<std::shared_ptr<DnsUpstream>> {
    if (auto shared = weak.lock()) {
      return shared;
    }
    return std::nullopt;
  };

  if (norm.empty()) {
    if (_DefaultRoute) {
      return tryLock(*_DefaultRoute);
    }
    return std::nullopt;
  }

  if (auto matchIt = _Routes.find(norm); matchIt != _Routes.end()) {
    if (auto locked = tryLock(matchIt->second)) {
      return locked;
    }
  }

  size_t dotPos = 0;
  while ((dotPos = norm.find('.', dotPos)) != std::string::npos) {
    std::string suffix = norm.substr(dotPos + 1);
    if (auto matchIt = _Routes.find(suffix); matchIt != _Routes.end()) {
      if (auto locked = tryLock(matchIt->second)) {
        return locked;
      }
    }
    dotPos++;
  }

  if (_DefaultRoute) {
    return tryLock(*_DefaultRoute);
  }

  return std::nullopt;
}

auto DnsRouter::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }

auto DnsRouter::DoWork() -> Omni::Fiber::Coroutine<void> {
  auto& currentFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
  bool stopped = false;

  while (!stopped) {
    auto [stopResult, rpcResult, childResult] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(_Rpc.GetServiceAwaitor(),
                                [](auto req) -> Omni::Fiber::Coroutine<bool> {
                                  if (!req.has_value()) {
                                    co_return false;
                                  }
                                  co_await req.value()();
                                  co_return true;
                                }),
        Omni::Fiber::SelectPair(currentFiber.ChildAwaitor(), [] -> void {}));

    if (stopResult.has_value() || (rpcResult.has_value() && !rpcResult.value())) {
      stopped = true;
    }

    while (auto finishedChild = currentFiber.TryWait()) {
      std::erase_if(_RequestFibers,
                    [&](const RequestContext& ctx) -> bool { return ctx.FiberHandle == *finishedChild; });
    }
  }

  for (auto& ctx : _RequestFibers) {
    if (ctx.CancelToken) {
      ctx.CancelToken->Trigger();
    }
  }
  co_await currentFiber.WaitAll();
  _RequestFibers.clear();
}

auto DnsRouter::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  _Rpc.DiscardAndClose();

  for (auto& ctx : _RequestFibers) {
    if (ctx.CancelToken) {
      ctx.CancelToken->Trigger();
    }
  }

  auto& currentFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
  for (auto& ctx : _RequestFibers) {
    co_await currentFiber.Join(ctx.FiberHandle);
  }
  _RequestFibers.clear();

  co_return ErrorCode{};
}

auto DnsRouter::HandleRequest(std::vector<uint8_t> data, ResponseCallback responder) -> Omni::Fiber::Coroutine<void> {
  auto result = co_await _Rpc.Call([this, data = std::move(data),
                                    responder = std::move(responder)]() mutable -> Omni::Fiber::Coroutine<void> {
    auto& currentFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
    auto cancelToken = std::make_shared<Cancel>();
    uint64_t reqId = ++_NextRequestId;
    std::string fiberName = "DnsRequest-" + std::to_string(reqId);
    auto fiber = currentFiber.Spawn(
        std::move(fiberName),
        [this, data = std::move(data), responder = std::move(responder),
         cancelToken]() mutable -> Omni::Fiber::Coroutine<void> {
          auto parseResult = DnsPacket::Parse(std::span<const uint8_t>(data.data(), data.size()));
          if (!parseResult) {
            co_return;
          }

          std::string qname = parseResult->GetPrimaryQName();
          std::vector<uint8_t> txBuffer;
          std::string upstreamName;
          std::expected<DnsPacket, ErrorCode> resolveRes = std::unexpected(SysError(EINVAL));
          if (auto routeTarget = Route(qname); routeTarget.has_value()) {
            upstreamName = routeTarget.value()->GetUpstreamName();
            auto wireRes = co_await routeTarget.value()->Resolve(std::move(data), *cancelToken);
            if (wireRes) {
              txBuffer = std::move(*wireRes);
              resolveRes = DnsPacket::Parse(std::span<const uint8_t>(txBuffer.data(), txBuffer.size()));
              if (!resolveRes) {
                BOOST_LOG_TRIVIAL(warning) << "DnsRouter failed to parse upstream response for " << qname
                                           << "; forwarding raw " << txBuffer.size() << " bytes";
              } else {
                BOOST_LOG_TRIVIAL(debug) << "DnsRouter got response " << txBuffer.size() << " bytes for " << qname;
              }
            } else {
              BOOST_LOG_TRIVIAL(error) << "DnsRouter resolve error: " << wireRes.error().message();
              txBuffer = DnsPacket::MakeErrorResponse(parseResult->Header.Id, DnsRCode::ServFail);
            }
          } else {
            BOOST_LOG_TRIVIAL(error) << "DnsRouter no route for " << qname;
            txBuffer = DnsPacket::MakeErrorResponse(parseResult->Header.Id, DnsRCode::Refused);
          }

          for (const auto& question : parseResult->Questions) {
            if (question.QType == std::to_underlying(DnsType::A)) {
              std::vector<Interface::Ip4Address> results;
              if (resolveRes.has_value()) {
                for (const auto& ans : resolveRes->Answers) {
                  if (ans.Type == std::to_underlying(DnsType::A) && ans.RData.size() == Interface::Ip4Address::kSize) {
                    Interface::Ip4Address ip4{};
                    std::copy_n(ans.RData.begin(), Interface::Ip4Address::kSize, ip4.Bytes.begin());
                    results.emplace_back(ip4);
                  }
                }
              }
              _Callbacks.OnDnsQueryResult(upstreamName, question.QName,
                                          std::span<const Interface::Ip4Address>(results));
            } else if (question.QType == std::to_underlying(DnsType::AAAA)) {
              std::vector<Interface::Ip6Address> results;
              if (resolveRes.has_value()) {
                for (const auto& ans : resolveRes->Answers) {
                  if (ans.Type == std::to_underlying(DnsType::AAAA) &&
                      ans.RData.size() == Interface::Ip6Address::kSize) {
                    Interface::Ip6Address ip6{};
                    std::copy_n(ans.RData.begin(), Interface::Ip6Address::kSize, ip6.Bytes.begin());
                    results.emplace_back(ip6);
                  }
                }
              }
              _Callbacks.OnDnsQueryResult(upstreamName, question.QName,
                                          std::span<const Interface::Ip6Address>(results));
            }
          }

          if (!txBuffer.empty() && !cancelToken->IsTriggered() && responder) {
            co_await responder(std::move(txBuffer));
          }
        });

    _RequestFibers.push_back(RequestContext{.FiberHandle = fiber, .CancelToken = cancelToken});
  });
  if (!result.has_value()) {
    BOOST_LOG_TRIVIAL(error) << "DnsRouter::HandleRequest rpc failed";
  }
}

auto DnsRouter::HandleRequest(DnsListener& listener, boost::asio::ip::udp::endpoint sender, std::vector<uint8_t> data)
    -> Omni::Fiber::Coroutine<void> {
  co_await HandleRequest(std::move(data),
                         [&listener, sender](std::vector<uint8_t> response) -> Omni::Fiber::Coroutine<void> {
                           co_await listener.SendResponse(sender, std::move(response));
                         });
}

} // namespace gh::dns

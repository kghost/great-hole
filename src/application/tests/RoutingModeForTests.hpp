#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <queue>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>

#include "ConnectionTracker.hpp"
#include "Endpoint.hpp"
#include "EndpointUdpDynMux.hpp"
#include "Filter.hpp"
#include "RoutingMode.hpp"
#include "VpnClient.hpp"

namespace gh {

class RoutingModeForTests : public RoutingMode {
public:
  using SelectOutputCallback =
      std::function<std::optional<ConnectionTracker::Selector::Action>(const ConnectionTracker::ConnectionKey&)>;
  using SelectInputCallback = std::function<std::optional<ConnectionTracker::Selector::Action>(
      const ConnectionTracker::ConnectionKey&, const std::weak_ptr<VpnClientSession>&)>;

  explicit RoutingModeForTests(SelectOutputCallback selectOutput = nullptr, SelectInputCallback selectInput = nullptr)
      : _SelectOutput(std::move(selectOutput)), _SelectInput(std::move(selectInput)) {}
  ~RoutingModeForTests() override = default;

  RoutingModeForTests(const RoutingModeForTests&) = delete;
  auto operator=(const RoutingModeForTests&) -> RoutingModeForTests& = delete;
  RoutingModeForTests(RoutingModeForTests&&) = delete;
  auto operator=(RoutingModeForTests&&) -> RoutingModeForTests& = delete;

  void PushEndpoint(std::shared_ptr<Endpoint> endpoint) { _Endpoints.push(std::move(endpoint)); }
  void PushUdpDynMux(std::shared_ptr<UdpDynMux> udpDynMux) { _UdpDynMuxes.push(std::move(udpDynMux)); }
  void SetFilters(std::vector<std::shared_ptr<Filter>> filters) { _Filters = std::move(filters); }

  auto CreateEndpoint(boost::asio::any_io_executor /*executor*/) -> std::shared_ptr<Endpoint> override {
    if (_Endpoints.empty()) {
      return nullptr;
    }
    auto ep = std::move(_Endpoints.front());
    _Endpoints.pop();
    return ep;
  }

  auto CreateUdpDynMux(boost::asio::any_io_executor executor) -> std::shared_ptr<UdpDynMux> override {
    if (!_UdpDynMuxes.empty()) {
      auto mux = std::move(_UdpDynMuxes.front());
      _UdpDynMuxes.pop();
      return mux;
    }
    return RoutingMode::CreateUdpDynMux(std::move(executor));
  }

  auto CreateFilters(std::vector<char> /*encryptionKey*/) -> std::vector<std::shared_ptr<Filter>> override {
    return _Filters;
  }

  auto SelectOutput(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<ConnectionTracker::Selector::Action> override {
    if (_SelectOutput) {
      return _SelectOutput(key);
    }
    return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
  }

  auto SelectInput(const ConnectionTracker::ConnectionKey& key, const std::weak_ptr<VpnClientSession>& session)
      -> std::optional<ConnectionTracker::Selector::Action> override {
    if (_SelectInput) {
      return _SelectInput(key, session);
    }
    if (session.expired()) {
      return std::nullopt;
    }
    return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{session}));
  }

private:
  std::queue<std::shared_ptr<Endpoint>> _Endpoints;
  std::queue<std::shared_ptr<UdpDynMux>> _UdpDynMuxes;
  std::vector<std::shared_ptr<Filter>> _Filters;
  SelectOutputCallback _SelectOutput;
  SelectInputCallback _SelectInput;
};

} // namespace gh

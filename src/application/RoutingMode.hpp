#pragma once

#include <memory>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

#include <boost/asio/any_io_executor.hpp>

#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "Filter.hpp"
#include "FilterXor.hpp"
#include "InterfaceCommonTypes.hpp"
#include "VpnSplitRule.hpp"

namespace gh {

class VpnClientSession;

class VpnPolicyResolverCallback {
public:
  explicit VpnPolicyResolverCallback() = default;
  virtual ~VpnPolicyResolverCallback() = default;

  VpnPolicyResolverCallback(const VpnPolicyResolverCallback&) = default;
  VpnPolicyResolverCallback(VpnPolicyResolverCallback&&) = delete;
  auto operator=(const VpnPolicyResolverCallback&) -> VpnPolicyResolverCallback& = default;
  auto operator=(VpnPolicyResolverCallback&&) -> VpnPolicyResolverCallback& = delete;

  [[nodiscard]] virtual auto ResolvePolicy(const ConnectionTracker::ConnectionKey& key)
      -> Interface::PolicyRule::RoutingAction = 0;
};

class RoutingMode {
public:
  explicit RoutingMode() = default;
  virtual ~RoutingMode() = default;

  RoutingMode(const RoutingMode&) = delete;
  auto operator=(const RoutingMode&) -> RoutingMode& = delete;
  RoutingMode(RoutingMode&&) = delete;
  auto operator=(RoutingMode&&) -> RoutingMode& = delete;

  virtual void AttachConnectionTracker(ConnectionTracker& /*tracker*/) {}

  virtual auto Start() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }
  virtual auto Stop() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }

  virtual auto CreateEndpoint(boost::asio::any_io_executor executor) -> std::shared_ptr<Endpoint> = 0;

  virtual auto CreateUdpDynMux(boost::asio::any_io_executor executor) -> std::shared_ptr<UdpDynMux> {
    return std::make_shared<UdpDynMux>(std::move(executor));
  }

  virtual auto CreateFilters(std::vector<char> encryptionKey) -> std::vector<std::shared_ptr<Filter>> {
    return {std::make_shared<FilterXor>(std::move(encryptionKey))};
  }

  virtual auto SelectOutput(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<ConnectionTracker::Selector::Action> = 0;
  virtual auto SelectInput(const ConnectionTracker::ConnectionKey& key,
                           const std::weak_ptr<VpnClientSession>& session)
      -> std::optional<ConnectionTracker::Selector::Action> = 0;

  class OutputSelector final : public ConnectionTracker::Selector {
  public:
    explicit OutputSelector(RoutingMode& mode) : _Mode(mode) {}
    ~OutputSelector() override = default;

    OutputSelector(const OutputSelector&) = delete;
    auto operator=(const OutputSelector&) -> OutputSelector& = delete;
    OutputSelector(OutputSelector&&) = delete;
    auto operator=(OutputSelector&&) -> OutputSelector& = delete;

    auto Select(const ConnectionTracker::ConnectionKey& key) -> std::optional<Action> override {
      return _Mode.SelectOutput(key);
    }

  private:
    RoutingMode& _Mode;
  };

  class InputSelector final : public ConnectionTracker::Selector {
  public:
    explicit InputSelector(RoutingMode& mode, std::weak_ptr<VpnClientSession> session)
        : _Mode(mode), _Session(std::move(session)) {}
    ~InputSelector() override = default;

    InputSelector(const InputSelector&) = delete;
    auto operator=(const InputSelector&) -> InputSelector& = delete;
    InputSelector(InputSelector&&) = delete;
    auto operator=(InputSelector&&) -> InputSelector& = delete;

    auto Select(const ConnectionTracker::ConnectionKey& key) -> std::optional<Action> override {
      return _Mode.SelectInput(key, _Session);
    }

  private:
    RoutingMode& _Mode;
    std::weak_ptr<VpnClientSession> _Session;
  };

protected:
  static auto ResolvePolicyAction(VpnPolicyResolverCallback& policyResolver,
                                  const ConnectionTracker::ConnectionKey& key)
      -> Interface::PolicyRule::RoutingAction {
    auto action = policyResolver.ResolvePolicy(key);
    if (const auto* splitRoute = std::get_if<Interface::PolicyRule::VpnSplitRoute>(&action)) {
      action = VpnSplitRule::ResolveRoute(*splitRoute, key);
    }
    return action;
  }
};

} // namespace gh

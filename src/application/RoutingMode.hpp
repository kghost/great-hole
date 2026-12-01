#pragma once

#include <memory>
#include <optional>
#include <utility>
#include <variant>

#include "ConnectionTracker.hpp"
#include "InterfaceCommonTypes.hpp"
#include "VpnSplitRule.hpp"

namespace gh {

class VpnClientMultiChannelSession;

class TunnelDataPlanePolicyResolverCallback {
public:
  explicit TunnelDataPlanePolicyResolverCallback() = default;
  virtual ~TunnelDataPlanePolicyResolverCallback() = default;

  TunnelDataPlanePolicyResolverCallback(const TunnelDataPlanePolicyResolverCallback&) = default;
  TunnelDataPlanePolicyResolverCallback(TunnelDataPlanePolicyResolverCallback&&) = delete;
  auto operator=(const TunnelDataPlanePolicyResolverCallback&) -> TunnelDataPlanePolicyResolverCallback& = default;
  auto operator=(TunnelDataPlanePolicyResolverCallback&&) -> TunnelDataPlanePolicyResolverCallback& = delete;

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

  virtual auto SelectOutput(const ConnectionTracker::ConnectionKey& key)
      -> std::optional<ConnectionTracker::Selector::Action> = 0;
  virtual auto SelectInput(const ConnectionTracker::ConnectionKey& key,
                           const std::weak_ptr<VpnClientMultiChannelSession>& session)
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
    explicit InputSelector(RoutingMode& mode, std::weak_ptr<VpnClientMultiChannelSession> session)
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
    std::weak_ptr<VpnClientMultiChannelSession> _Session;
  };

protected:
  static auto ResolvePolicyAction(TunnelDataPlanePolicyResolverCallback& policyResolver,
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

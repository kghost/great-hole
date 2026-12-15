#pragma once

#include <algorithm>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "ConnectionTracker.hpp"
#include "InterfaceCommonTypes.hpp"

namespace gh {

class SplitRule {
public:
  using RoutingAction = Interface::PolicyRule::RoutingAction;

  class Callback {
  public:
    explicit Callback() = default;
    virtual ~Callback() = default;

    Callback(const Callback&) = delete;
    auto operator=(const Callback&) -> Callback& = delete;
    Callback(Callback&&) = delete;
    auto operator=(Callback&&) -> Callback& = delete;

    [[nodiscard]] virtual auto Resolve(const ConnectionTracker::ConnectionKey& key) const
        -> std::optional<RoutingAction> = 0;
  };

  explicit SplitRule(std::string name = {}) : _Name(std::move(name)) {}
  ~SplitRule() = default;

  SplitRule(const SplitRule&) = delete;
  auto operator=(const SplitRule&) -> SplitRule& = delete;
  SplitRule(SplitRule&&) = delete;
  auto operator=(SplitRule&&) -> SplitRule& = delete;

  [[nodiscard]] auto GetName() const -> const std::string& { return _Name; }

  void AddCallback(Callback& callback) {
    auto iterator = std::ranges::find_if(
        _Callbacks,
        [&callback](const std::reference_wrapper<Callback>& item) -> bool { return &item.get() == &callback; });
    if (iterator == _Callbacks.end()) {
      _Callbacks.emplace_back(callback);
    }
  }

  void RemoveCallback(Callback& callback) {
    std::erase_if(_Callbacks,
                  [&callback](const std::reference_wrapper<Callback>& item) -> bool { return &item.get() == &callback; });
  }

  [[nodiscard]] auto Resolve(const ConnectionTracker::ConnectionKey& key) const -> RoutingAction {
    for (const auto& callbackRef : _Callbacks) {
      if (auto action = callbackRef.get().Resolve(key); action.has_value()) {
        if (std::holds_alternative<Interface::PolicyRule::SplitRoute>(action.value())) {
          return Interface::PolicyRule::ByPassRoute{};
        }
        return action.value();
      }
    }
    return Interface::PolicyRule::ByPassRoute{};
  }

  [[nodiscard]] static auto ResolveRoute(const Interface::PolicyRule::SplitRoute& route,
                                         const ConnectionTracker::ConnectionKey& key) -> RoutingAction {
    if (auto rules = route.Rules.lock()) {
      return rules->Resolve(key);
    }
    return Interface::PolicyRule::ByPassRoute{};
  }

private:
  std::string _Name;
  std::vector<std::reference_wrapper<Callback>> _Callbacks;
};

} // namespace gh

#pragma once

#include <optional>

#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"

namespace gh::dns {

class DnsListenerBase {
public:
  explicit DnsListenerBase() = default;
  virtual ~DnsListenerBase() = default;

  DnsListenerBase(const DnsListenerBase&) = delete;
  auto operator=(const DnsListenerBase&) -> DnsListenerBase& = delete;
  DnsListenerBase(DnsListenerBase&&) = delete;
  auto operator=(DnsListenerBase&&) -> DnsListenerBase& = delete;

  [[nodiscard]] virtual auto StartListener() -> Omni::Fiber::Coroutine<ErrorCode> = 0;
  [[nodiscard]] virtual auto StopListener() -> Omni::Fiber::Coroutine<ErrorCode> = 0;
  [[nodiscard]] virtual auto GetListenerConfiguration() const -> std::optional<Interface::DnsListenerConfiguration> = 0;
};

} // namespace gh::dns

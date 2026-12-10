#pragma once

#include <variant>

#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"

namespace gh::dns {

class DnsListenerBase {
public:
  using ListenerConfiguration =
      std::variant<Interface::DnsListenerConfiguration, Interface::DnsEndpointListenerConfiguration>;

  explicit DnsListenerBase() = default;
  virtual ~DnsListenerBase() = default;

  DnsListenerBase(const DnsListenerBase&) = delete;
  auto operator=(const DnsListenerBase&) -> DnsListenerBase& = delete;
  DnsListenerBase(DnsListenerBase&&) = delete;
  auto operator=(DnsListenerBase&&) -> DnsListenerBase& = delete;

  [[nodiscard]] virtual auto StartListener() -> Omni::Fiber::Coroutine<ErrorCode> = 0;
  [[nodiscard]] virtual auto StopListener() -> Omni::Fiber::Coroutine<ErrorCode> = 0;
  [[nodiscard]] virtual auto GetListenerConfiguration() const -> ListenerConfiguration = 0;
};

} // namespace gh::dns

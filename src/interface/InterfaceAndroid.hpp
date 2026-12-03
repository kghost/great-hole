#pragma once

#include <cstdint>
#include <span>
#include <system_error>

#include "InterfaceCommonTypes.hpp"

namespace gh::Interface {

class FlowPolicyResolver {
public:
  explicit FlowPolicyResolver() = default;
  virtual ~FlowPolicyResolver() = default;

  FlowPolicyResolver(const FlowPolicyResolver&) = delete;
  auto operator=(const FlowPolicyResolver&) -> FlowPolicyResolver& = delete;
  FlowPolicyResolver(FlowPolicyResolver&&) = delete;
  auto operator=(FlowPolicyResolver&&) -> FlowPolicyResolver& = delete;

  virtual auto ResolveFlow(uint8_t protocol, const IpAddress& localAddress, uint16_t localPort,
                           const IpAddress& remoteAddress, uint16_t remotePort) -> PolicyRule::RoutingAction = 0;
};

class PlatformInterfaceAndroid {
public:
  explicit PlatformInterfaceAndroid() = default;
  virtual ~PlatformInterfaceAndroid() = default;

  PlatformInterfaceAndroid(const PlatformInterfaceAndroid&) = delete;
  auto operator=(const PlatformInterfaceAndroid&) -> PlatformInterfaceAndroid& = delete;
  PlatformInterfaceAndroid(PlatformInterfaceAndroid&&) = delete;
  auto operator=(PlatformInterfaceAndroid&&) -> PlatformInterfaceAndroid& = delete;

  virtual void SetFlowPolicyResolver(FlowPolicyResolver& resolver) = 0;
  virtual auto StartVpnWithFd(int tunFd, int32_t mtu, std::span<uint8_t> encryptionKey) -> std::error_code = 0;
  virtual auto MigrateTun(int tunFd) -> std::error_code = 0;
};

} // namespace gh::Interface

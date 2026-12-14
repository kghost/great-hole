#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <system_error>

#include "InterfaceCommonTypes.hpp"

#if defined(_WIN32)
#include "InterfaceWin32.hpp"
#elif defined(__ANDROID__)
#include "InterfaceAndroid.hpp"
#endif

#if defined(_WIN32)
#if defined(GREAT_HOLE_WINDOWS_BUILD_DLL)
#define GREAT_HOLE_INTERFACE_API __declspec(dllexport)
#else
#define GREAT_HOLE_INTERFACE_API __declspec(dllimport)
#endif
#else
#define GREAT_HOLE_INTERFACE_API
#endif

namespace gh::Interface {

// Interface for the Tunnel Data Plane and Policy Engine
class PlatformInterface
#ifdef _WIN32
    : public PlatformInterfaceWin32
#elifdef __ANDROID__
    : public PlatformInterfaceAndroid
#endif
{
public:
  explicit PlatformInterface() = default;
  virtual ~PlatformInterface() = default;

  PlatformInterface(const PlatformInterface&) = delete;
  auto operator=(const PlatformInterface&) -> PlatformInterface& = delete;
  PlatformInterface(PlatformInterface&&) = delete;
  auto operator=(PlatformInterface&&) -> PlatformInterface& = delete;

  GREAT_HOLE_INTERFACE_API static auto GetVersion() -> std::string;

  virtual auto StartEngine(DataPlaneCallbacks& callbacks) -> std::error_code = 0;
  virtual auto StopEngine() -> std::error_code = 0;

  virtual auto StopVpn() -> std::error_code = 0;

  static constexpr size_t kPskSize = 16;
  using PskType = std::array<uint8_t, kPskSize>;
  virtual auto AddEndpoint(const PskType& psk, const std::string& address) -> VpnEndpoint = 0;
  virtual void RemoveEndpoint(VpnEndpoint endpoint) = 0;

  virtual void StartEndpoint(VpnEndpoint endpoint) = 0;
  virtual void StopEndpoint(VpnEndpoint endpoint) = 0;

  // Returns traffic counters, current TunnelState, and RTT (ms) for a valid registered endpoint,
  // or std::nullopt only if the endpoint handle has expired (removed or engine stopped).
  // When Stopped or Starting (connecting/reconnecting), returns accumulated stats with RttMs == 0.
  virtual auto GetTrafficStats(VpnEndpoint endpoint) -> std::optional<VpnTrafficStats> = 0;

  // Logging Interface
  virtual void SetLogLevel(LogLevel level) = 0;
};

GREAT_HOLE_INTERFACE_API auto CreatePlatform() -> std::shared_ptr<PlatformInterface>;

} // namespace gh::Interface

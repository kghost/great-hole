#pragma once

#include <concepts>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <system_error>
#include <variant>
#include <vector>

#include "InterfaceCommonTypes.hpp"

namespace gh::Interface {

template <typename T>
concept AddressTypes = (std::same_as<T, Ip4Address> || std::same_as<T, Ip6Address>);

template <AddressTypes AddressType> struct InterfaceAddress {
  AddressType Address;
  uint8_t PrefixLength;

  auto operator<=>(const InterfaceAddress&) const = default;
};

struct IpInterfaceCommon {
  uint32_t NlMtu{0};
  uint32_t Metric{0};
  bool Connected{false};
  bool ForwardingEnabled{false};
};

template <AddressTypes AddressType> struct DnsInfo {
  std::vector<AddressType> Servers;
  bool IsDhcp{false};
  auto operator<=>(const DnsInfo&) const = default;
};

template <AddressTypes AddressType> struct IpInterfaceInfo {
  IpInterfaceCommon Common;
  std::set<InterfaceAddress<AddressType>> Addresses;
  DnsInfo<AddressType> DnsServers;
};

using InterfaceLuid = uint64_t;

struct InterfaceInfo {
  uint32_t InterfaceIndex{0};
  InterfaceLuid InterfaceLuid{0};
  std::optional<std::string> InterfaceName;
  std::optional<IpInterfaceInfo<Ip4Address>> V4Info;
  std::optional<IpInterfaceInfo<Ip6Address>> V6Info;
};

using ProcessId = uint32_t;
using ProcessSequence = uint64_t;

struct ProcessPolicy {
  enum class PolicyScope : std::uint8_t { SingleProcess, ProcessSubtree };

  struct Dns {
    std::vector<Ip4Address> Ip4DnsServers;
    std::vector<Ip6Address> Ip6DnsServers;
    VpnEndpoint Endpoint;
  };

  struct SystemOrigin {
    ProcessSequence SourceProcess{0};
    auto operator<=>(const SystemOrigin&) const = default;
  };

  struct ExplicitOrigin {
    ProcessSequence SourceProcess{0};
    auto operator<=>(const ExplicitOrigin&) const = default;
  };

  struct LaunchOrigin {
    std::string ImagePath;
    std::optional<std::string> CommandLine;
    auto operator<=>(const LaunchOrigin&) const = default;
  };

  struct PathRuleOrigin {
    std::string SourcePath;
    auto operator<=>(const PathRuleOrigin&) const = default;
  };

  using PolicyOrigin = std::variant<SystemOrigin, ExplicitOrigin, LaunchOrigin, PathRuleOrigin>;

  RoutingAction Action;
  PolicyScope Scope = PolicyScope::SingleProcess;
  std::optional<Dns> DnsPolicy;
  PolicyOrigin Origin;
};

struct WinDivertDnsConfiguration {
  DnsForwarderConfiguration ForwarderConfig;
  RoutingAction DohAction = ByPassRoute{};
};

struct FlowInfo {
  std::string Protocol;
  std::string LocalAddress;
  uint16_t LocalPort{0};
  ProcessId Process{0};
};

struct ProcessInfo {
  ProcessSequence Process{0};
  std::optional<ProcessSequence> ParentProcess{0};
  ProcessId InfoProcessId{0};
  std::optional<std::shared_ptr<const ProcessPolicy>> Policy;
};

enum class ServiceState : uint8_t {
  Unknown,
  Stopped,
  StartPending,
  StopPending,
  Running,
  ContinuePending,
  PausePending,
  Paused,
};

struct WindowsServiceInfo {
  std::string ServiceName;
  std::string DisplayName;
  std::string BinaryPath;
  ServiceState State{ServiceState::Unknown};
  bool IsKernelDriver{false};
  std::optional<ProcessId> ProcessId;
};

struct WfpCalloutInfo {
  std::string CalloutKey;
  std::string CalloutName;
  std::string CalloutDescription;
  std::string LayerKey;
  std::string LayerName;
  uint32_t ActiveFilterCount{0};
  std::string ProviderKey;
  std::string ProviderName;
  std::string ProviderDescription;
  std::string ProviderServiceName;
};

// Interface for the Tunnel Data Plane and Policy Engine
class PlatformInterfaceWin32 {
public:
  explicit PlatformInterfaceWin32() = default;
  virtual ~PlatformInterfaceWin32() = default;

  PlatformInterfaceWin32(const PlatformInterfaceWin32&) = delete;
  auto operator=(const PlatformInterfaceWin32&) -> PlatformInterfaceWin32& = delete;
  PlatformInterfaceWin32(PlatformInterfaceWin32&&) = delete;
  auto operator=(PlatformInterfaceWin32&&) -> PlatformInterfaceWin32& = delete;

  virtual auto StartVpnWinDivert(std::span<IpAddress> addresses, std::span<uint8_t> encryptionKey,
                                 const WinDivertDnsConfiguration& dnsConfig, DnsForwarderCallbacks& dnsCallbacks)
      -> std::error_code = 0;
  virtual auto GetDnsForwarderConfiguration() -> DnsForwarderConfiguration = 0;

  // Policy Interface
  virtual auto AddPathPolicy(const ProcessPolicy& policy) -> std::expected<void, std::string> = 0;
  virtual auto GetPathPolicies() -> std::vector<std::shared_ptr<const ProcessPolicy>> = 0;
  virtual auto RemovePolicy(const ProcessPolicy::PolicyOrigin& origin) -> std::expected<void, std::string> = 0;
  virtual auto AddProcessPolicy(const ProcessPolicy& policy) -> std::expected<void, std::string> = 0;
  virtual auto LaunchWithPolicy(const ProcessPolicy& policy) -> std::expected<ProcessSequence, std::string> = 0;
  virtual auto GetFlows() -> std::vector<FlowInfo> = 0;
  virtual auto GetConnections() -> std::vector<TrackedConnectionInfo> = 0;
  virtual auto GetProcessTree() -> std::vector<ProcessInfo> = 0;
  virtual auto GetInterfaces(bool refresh) -> std::vector<InterfaceInfo> = 0;

  // WFP Diagnostics & Service Control
  virtual auto GetWfpCallouts(bool includeAll = false) -> std::expected<std::vector<WfpCalloutInfo>, std::string> = 0;
  virtual auto QueryService(const std::string& serviceName) -> std::expected<WindowsServiceInfo, std::string> = 0;
  virtual auto StopService(const std::string& serviceName) -> std::expected<void, std::string> = 0;

  // Logging Interface
  virtual void SetProcessTreeTrackerLogLevel(LogLevel level) = 0;
  virtual void SetFlowTrackerLogLevel(LogLevel level) = 0;
  virtual void SetPolicySelectorLogLevel(LogLevel level) = 0;
};

} // namespace gh::Interface

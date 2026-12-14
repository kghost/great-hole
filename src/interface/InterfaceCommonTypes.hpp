#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

namespace gh {

class DnsPacketEndpoint;
class VpnSplitRule;
class VpnClientSession;

namespace Interface {

struct Ip4Address {
  static constexpr const size_t kSize = 4;
  std::array<uint8_t, kSize> Bytes;

  auto operator<=>(const Ip4Address&) const = default;
};
struct Ip6Address {
  static constexpr const size_t kSize = 16;
  std::array<uint8_t, kSize> Bytes;

  auto operator<=>(const Ip6Address&) const = default;
};
using IpAddress = std::variant<Ip4Address, Ip6Address>;
template <typename T>
concept AddressTypes = (std::same_as<T, Ip4Address> || std::same_as<T, Ip6Address>);

template <AddressTypes AddressType> struct InterfaceAddress {
  AddressType Address;
  uint8_t PrefixLength;

  auto operator<=>(const InterfaceAddress&) const = default;
};

enum class LogLevel : std::uint8_t { Trace = 0, Debug = 1, Info = 2, Warning = 3, Error = 4, Fatal = 5, Off = 6 };
// Lifecycle state for the VPN data plane and individual VpnEndpoints.
// For endpoints:
//   Starting: StartEndpoint called; connecting or reconnecting to peer (including when peer is unreachable).
//   Running:  Channel established and actively forwarding traffic.
//   Stopping: StopEndpoint in progress.
//   Stopped:  Not started (before StartEndpoint, or after StopEndpoint completes).
//   Failed:   Transient error notification emitted via DataPlaneCallbacks (not a steady GetTrafficStats state).
enum class TunnelState : std::uint8_t { Starting = 0, Running = 1, Stopping = 2, Stopped = 3, Failed = 4 };
enum class PolicyScope : std::uint8_t { SingleProcess, ProcessSubtree };

struct TrafficStats {
  uint64_t ForwardBytes{0};
  uint64_t BackwardBytes{0};
  uint64_t ForwardPackets{0};
  uint64_t BackwardPackets{0};

  void OnForward(uint64_t bytes) {
    ForwardBytes += bytes;
    ForwardPackets++;
  }

  void OnBackword(uint64_t bytes) {
    BackwardBytes += bytes;
    BackwardPackets++;
  }

  auto operator+=(const TrafficStats& other) -> TrafficStats& {
    ForwardBytes += other.ForwardBytes;
    BackwardBytes += other.BackwardBytes;
    ForwardPackets += other.ForwardPackets;
    BackwardPackets += other.BackwardPackets;
    return *this;
  }

  friend auto operator+(TrafficStats lhs, const TrafficStats& rhs) -> TrafficStats {
    lhs += rhs;
    return lhs;
  }
};

struct VpnTrafficStats : public TrafficStats {
  explicit VpnTrafficStats(const TrafficStats& stats, TunnelState state, int64_t rttMs)
      : TrafficStats(stats), State(state), RttMs(rttMs) {}

  TunnelState State;
  int64_t RttMs;
};

using VpnEndpoint = std::weak_ptr<VpnClientSession>;

class DataPlaneCallbacks {
public:
  explicit DataPlaneCallbacks() = default;
  virtual ~DataPlaneCallbacks() = default;

  DataPlaneCallbacks(const DataPlaneCallbacks&) = delete;
  auto operator=(const DataPlaneCallbacks&) -> DataPlaneCallbacks& = delete;
  DataPlaneCallbacks(DataPlaneCallbacks&&) = delete;
  auto operator=(DataPlaneCallbacks&&) -> DataPlaneCallbacks& = delete;

  virtual void OnVpnStateChanged(TunnelState state, const std::string& message) = 0;
  virtual void OnEndpointStateChanged(VpnEndpoint endpoint, TunnelState state, const std::string& error) = 0;
};

struct PolicyRule {
  struct ByPassRoute {};
  struct DiscardRoute {};
  struct EndpointRoute {
    VpnEndpoint Endpoint;
  };
  struct VpnSplitRoute {
    std::weak_ptr<VpnSplitRule> Rules;
  };
  struct DnsForwardRoute {
    std::weak_ptr<DnsPacketEndpoint> Listener;
  };

  using RoutingAction = std::variant<ByPassRoute, DiscardRoute, EndpointRoute, VpnSplitRoute, DnsForwardRoute>;

  RoutingAction Action;
  PolicyScope Scope = PolicyScope::SingleProcess;
};

struct DnsEndpoint {
  IpAddress Address;
  uint16_t Port{0};

  auto operator<=>(const DnsEndpoint&) const = default;
};

struct DnsListenerConfiguration {
  DnsEndpoint LocalEndpoint;
};

struct DnsEndpointListenerConfiguration {};

struct DnsUpstreamConfiguration {
  std::vector<DnsEndpoint> ServerEndpoints;
  uint16_t LocalPort{0};
  PolicyRule::RoutingAction Action = PolicyRule::ByPassRoute{};
};

struct DnsForwarderConfiguration {
  std::vector<std::variant<DnsListenerConfiguration, DnsEndpointListenerConfiguration>> Listeners;
  std::unordered_map<std::string, DnsUpstreamConfiguration> Upstreams;
  std::optional<std::string> DefaultRoute;
  std::unordered_map<std::string, std::string> Routes;
  PolicyRule::RoutingAction DohAction = PolicyRule::ByPassRoute{};
};

class DnsForwarderCallbacks {
public:
  explicit DnsForwarderCallbacks() = default;
  virtual ~DnsForwarderCallbacks() = default;

  DnsForwarderCallbacks(const DnsForwarderCallbacks&) = delete;
  auto operator=(const DnsForwarderCallbacks&) -> DnsForwarderCallbacks& = delete;
  DnsForwarderCallbacks(DnsForwarderCallbacks&&) = delete;
  auto operator=(DnsForwarderCallbacks&&) -> DnsForwarderCallbacks& = delete;

  using DnsQueryResultA = std::span<const Ip4Address>;
  using DnsQueryResultAAAA = std::span<const Ip6Address>;
  using DnsQueryResult = std::variant<DnsQueryResultA, DnsQueryResultAAAA>;

  virtual void OnDnsQueryResult(const std::string& upstream, const std::string& domain, DnsQueryResult results) = 0;
};

struct FlowConnection {
  std::string Protocol;
  std::string LocalAddress;
  std::string RemoteAddress;
  uint16_t LocalPort{0};
  uint16_t RemotePort{0};
};

struct TrackedConnectionInfo {
  FlowConnection Connection;
  std::string Mark;
};

} // namespace Interface
} // namespace gh

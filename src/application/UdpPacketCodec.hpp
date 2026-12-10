#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <variant>
#include <vector>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>

#include "Packet.hpp"

namespace gh {

struct UdpPacketMeta {
  using Address = std::variant<boost::asio::ip::address_v4, boost::asio::ip::address_v6>;

  Address SrcAddress;
  Address DstAddress;
  uint16_t SrcPort{0};
  uint16_t DstPort{0};
};

struct ExtractedUdpPacket {
  UdpPacketMeta Meta;
  std::vector<uint8_t> Payload;
};

/// \brief Extracts metadata and UDP payload from a non-fragmented IPv4 or IPv6 UDP packet.
[[nodiscard]] auto ExtractUdpPayload(std::span<const uint8_t> ipPacket) -> std::optional<ExtractedUdpPacket>;

/// \brief Builds a reply IPv4 or IPv6 UDP packet by swapping source and destination addresses/ports in \p meta.
[[nodiscard]] auto BuildUdpReplyPacket(const UdpPacketMeta& meta, std::span<const uint8_t> payload)
    -> std::optional<Packet>;

} // namespace gh

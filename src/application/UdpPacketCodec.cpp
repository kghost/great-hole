#include "UdpPacketCodec.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <variant>

#include "PacketHeader.hpp"
#include "Utils/Endian.hpp"

namespace gh {

namespace {

constexpr uint8_t kIpv4VersionAndIhl = 0x45;
constexpr uint8_t kDefaultTtl = 64;
constexpr uint32_t kIpv6VersionField = 0x60000000U;
constexpr uint16_t kIpv4FragmentMask = 0x3FFFU; // MF flag (0x2000) | Fragment Offset (0x1FFF)

auto AccumulateChecksum(uint32_t sum, std::span<const uint8_t> data) noexcept -> uint32_t {
  size_t i = 0;
  for (; i + 1 < data.size(); i += 2) {
    sum += (static_cast<uint32_t>(data[i]) << 8U) | static_cast<uint32_t>(data[i + 1]);
  }
  if (i < data.size()) {
    sum += static_cast<uint32_t>(data[i]) << 8U;
  }
  return sum;
}

auto FinalizeChecksum(uint32_t sum) noexcept -> uint16_t {
  while ((sum >> 16U) != 0U) {
    sum = (sum & 0xFFFFU) + (sum >> 16U);
  }
  return static_cast<uint16_t>(~sum & 0xFFFFU);
}

auto ComputeUdpChecksumV4(const boost::asio::ip::address_v4& src, const boost::asio::ip::address_v4& dst,
                          std::span<const uint8_t> udpSegment) noexcept -> uint16_t {
  std::array<uint8_t, 12> pseudoHeader{};
  const auto srcBytes = src.to_bytes();
  const auto dstBytes = dst.to_bytes();
  std::ranges::copy(srcBytes, pseudoHeader.begin());
  std::ranges::copy(dstBytes, pseudoHeader.begin() + 4);
  pseudoHeader[8] = 0;
  pseudoHeader[9] = static_cast<uint8_t>(IPProtocol::UDP);
  const auto udpLen = static_cast<uint16_t>(udpSegment.size());
  pseudoHeader[10] = static_cast<uint8_t>((udpLen >> 8U) & 0xFFU);
  pseudoHeader[11] = static_cast<uint8_t>(udpLen & 0xFFU);

  uint32_t sum = AccumulateChecksum(0, pseudoHeader);
  sum = AccumulateChecksum(sum, udpSegment);
  const uint16_t checksum = FinalizeChecksum(sum);
  return checksum == 0U ? 0xFFFFU : checksum;
}

auto ComputeUdpChecksumV6(const boost::asio::ip::address_v6& src, const boost::asio::ip::address_v6& dst,
                          std::span<const uint8_t> udpSegment) noexcept -> uint16_t {
  std::array<uint8_t, 40> pseudoHeader{};
  const auto srcBytes = src.to_bytes();
  const auto dstBytes = dst.to_bytes();
  std::ranges::copy(srcBytes, pseudoHeader.begin());
  std::ranges::copy(dstBytes, pseudoHeader.begin() + 16);
  const auto udpLen = static_cast<uint32_t>(udpSegment.size());
  pseudoHeader[32] = static_cast<uint8_t>((udpLen >> 24U) & 0xFFU);
  pseudoHeader[33] = static_cast<uint8_t>((udpLen >> 16U) & 0xFFU);
  pseudoHeader[34] = static_cast<uint8_t>((udpLen >> 8U) & 0xFFU);
  pseudoHeader[35] = static_cast<uint8_t>(udpLen & 0xFFU);
  pseudoHeader[36] = 0;
  pseudoHeader[37] = 0;
  pseudoHeader[38] = 0;
  pseudoHeader[39] = static_cast<uint8_t>(IPProtocol::UDP);

  uint32_t sum = AccumulateChecksum(0, pseudoHeader);
  sum = AccumulateChecksum(sum, udpSegment);
  const uint16_t checksum = FinalizeChecksum(sum);
  return checksum == 0U ? 0xFFFFU : checksum;
}

auto ExtractUdpFromSegment(std::span<const uint8_t> udpSpan, UdpPacketMeta::Address srcAddr,
                           UdpPacketMeta::Address dstAddr) -> std::optional<ExtractedUdpPacket> {
  if (udpSpan.size() < sizeof(UDPHeader)) {
    return std::nullopt;
  }

  UDPHeader udpHeader{};
  std::memcpy(&udpHeader, udpSpan.data(), sizeof(UDPHeader));

  const uint16_t udpLen = udpHeader.GetLength();
  if (udpLen < sizeof(UDPHeader) || udpLen > udpSpan.size()) {
    return std::nullopt;
  }

  const auto payloadSpan = udpSpan.subspan(sizeof(UDPHeader), udpLen - sizeof(UDPHeader));
  return ExtractedUdpPacket{
      .Meta =
          UdpPacketMeta{
              .SrcAddress = std::move(srcAddr),
              .DstAddress = std::move(dstAddr),
              .SrcPort = udpHeader.GetSrcPort(),
              .DstPort = udpHeader.GetDestPort(),
          },
      .Payload = std::vector<uint8_t>(payloadSpan.begin(), payloadSpan.end()),
  };
}

} // namespace

auto ExtractUdpPayload(std::span<const uint8_t> ipPacket) -> std::optional<ExtractedUdpPacket> {
  if (ipPacket.empty()) {
    return std::nullopt;
  }

  const uint8_t version = (ipPacket[0] >> 4U) & 0x0FU;
  if (version == 4U) {
    if (ipPacket.size() < sizeof(IPv4Header)) {
      return std::nullopt;
    }

    IPv4Header ip4{};
    std::memcpy(&ip4, ipPacket.data(), sizeof(IPv4Header));

    const size_t headerLen = static_cast<size_t>(ip4.GetIhl()) * 4U;
    const size_t totalLen = ip4.GetTotalLength();
    if (headerLen < sizeof(IPv4Header) || totalLen < headerLen || totalLen > ipPacket.size()) {
      return std::nullopt;
    }

    // Reject fragmented packets (MF bit or non-zero fragment offset).
    if ((ip4.GetFlagsAndFragmentOffset() & kIpv4FragmentMask) != 0U) {
      return std::nullopt;
    }

    if (ip4.GetProtocol() != IPProtocol::UDP) {
      return std::nullopt;
    }

    const auto udpSpan = ipPacket.subspan(headerLen, totalLen - headerLen);
    return ExtractUdpFromSegment(udpSpan, boost::asio::ip::make_address_v4(ip4.GetSrcIp()),
                                 boost::asio::ip::make_address_v4(ip4.GetDestIp()));
  }

  if (version == 6U) {
    if (ipPacket.size() < sizeof(IPv6Header)) {
      return std::nullopt;
    }

    IPv6Header ip6{};
    std::memcpy(&ip6, ipPacket.data(), sizeof(IPv6Header));

    const size_t payloadLen = ip6.GetPayloadLength();
    if (sizeof(IPv6Header) + payloadLen > ipPacket.size()) {
      return std::nullopt;
    }

    IPProtocol nextHeader = ip6.GetNextHeader();
    auto remaining = ipPacket.subspan(sizeof(IPv6Header), payloadLen);

    // Walk standard non-fragment IPv6 extension headers (Hop-by-Hop, Routing, Destination Options).
    while (nextHeader == IPProtocol::HopByHop || nextHeader == IPProtocol::IPv6Route ||
           nextHeader == IPProtocol::IPv6Opts) {
      if (remaining.size() < 8U) {
        return std::nullopt;
      }
      const auto extNext = static_cast<IPProtocol>(remaining[0]);
      const size_t extLen = (static_cast<size_t>(remaining[1]) + 1U) * 8U;
      if (extLen > remaining.size()) {
        return std::nullopt;
      }
      nextHeader = extNext;
      remaining = remaining.subspan(extLen);
    }

    if (nextHeader != IPProtocol::UDP) {
      return std::nullopt;
    }

    return ExtractUdpFromSegment(remaining, boost::asio::ip::make_address_v6(ip6.SrcIp),
                                 boost::asio::ip::make_address_v6(ip6.DestIp));
  }

  return std::nullopt;
}

auto BuildUdpReplyPacket(const UdpPacketMeta& meta, std::span<const uint8_t> payload) -> std::optional<Packet> {
  const size_t udpLen = sizeof(UDPHeader) + payload.size();
  if (udpLen > std::numeric_limits<uint16_t>::max()) {
    return std::nullopt;
  }

  if (std::holds_alternative<boost::asio::ip::address_v4>(meta.SrcAddress) &&
      std::holds_alternative<boost::asio::ip::address_v4>(meta.DstAddress)) {
    const size_t totalLen = sizeof(IPv4Header) + udpLen;
    if (totalLen > Packet::kCapacity || totalLen > std::numeric_limits<uint16_t>::max()) {
      return std::nullopt;
    }

    const auto& replySrc = std::get<boost::asio::ip::address_v4>(meta.DstAddress);
    const auto& replyDst = std::get<boost::asio::ip::address_v4>(meta.SrcAddress);

    Packet packet(totalLen);
    auto buf = packet.Data();

    IPv4Header ip4{};
    ip4.VerIhl = kIpv4VersionAndIhl;
    ip4.Tos = 0;
    ip4.TotalLength = ArchEndian(static_cast<uint16_t>(totalLen));
    ip4.Id = 0;
    ip4.FragmentOffset = 0;
    ip4.Ttl = kDefaultTtl;
    ip4.Protocol = static_cast<uint8_t>(IPProtocol::UDP);
    ip4.Checksum = 0;
    ip4.SrcIp = ArchEndian(replySrc.to_uint());
    ip4.DestIp = ArchEndian(replyDst.to_uint());

    std::memcpy(buf.data(), &ip4, sizeof(IPv4Header));
    const uint16_t ipChecksum = FinalizeChecksum(AccumulateChecksum(0, buf.subspan(0, sizeof(IPv4Header))));
    ip4.Checksum = ArchEndian(ipChecksum);
    std::memcpy(buf.data(), &ip4, sizeof(IPv4Header));

    UDPHeader udp{};
    udp.SrcPort = ArchEndian(meta.DstPort);
    udp.DestPort = ArchEndian(meta.SrcPort);
    udp.Length = ArchEndian(static_cast<uint16_t>(udpLen));
    udp.Checksum = 0;

    auto udpSpan = buf.subspan(sizeof(IPv4Header), udpLen);
    std::memcpy(udpSpan.data(), &udp, sizeof(UDPHeader));
    if (!payload.empty()) {
      std::ranges::copy(payload, udpSpan.begin() + sizeof(UDPHeader));
    }

    const uint16_t udpChecksum = ComputeUdpChecksumV4(replySrc, replyDst, udpSpan);
    udp.Checksum = ArchEndian(udpChecksum);
    std::memcpy(udpSpan.data(), &udp, sizeof(UDPHeader));

    return packet;
  }

  if (std::holds_alternative<boost::asio::ip::address_v6>(meta.SrcAddress) &&
      std::holds_alternative<boost::asio::ip::address_v6>(meta.DstAddress)) {
    const size_t totalLen = sizeof(IPv6Header) + udpLen;
    if (totalLen > Packet::kCapacity) {
      return std::nullopt;
    }

    const auto& replySrc = std::get<boost::asio::ip::address_v6>(meta.DstAddress);
    const auto& replyDst = std::get<boost::asio::ip::address_v6>(meta.SrcAddress);

    Packet packet(totalLen);
    auto buf = packet.Data();

    IPv6Header ip6{};
    ip6.VTcFl = ArchEndian(kIpv6VersionField);
    ip6.PayloadLength = ArchEndian(static_cast<uint16_t>(udpLen));
    ip6.NextHeader = static_cast<uint8_t>(IPProtocol::UDP);
    ip6.HopLimit = kDefaultTtl;
    ip6.SrcIp = replySrc.to_bytes();
    ip6.DestIp = replyDst.to_bytes();
    std::memcpy(buf.data(), &ip6, sizeof(IPv6Header));

    UDPHeader udp{};
    udp.SrcPort = ArchEndian(meta.DstPort);
    udp.DestPort = ArchEndian(meta.SrcPort);
    udp.Length = ArchEndian(static_cast<uint16_t>(udpLen));
    udp.Checksum = 0;

    auto udpSpan = buf.subspan(sizeof(IPv6Header), udpLen);
    std::memcpy(udpSpan.data(), &udp, sizeof(UDPHeader));
    if (!payload.empty()) {
      std::ranges::copy(payload, udpSpan.begin() + sizeof(UDPHeader));
    }

    const uint16_t udpChecksum = ComputeUdpChecksumV6(replySrc, replyDst, udpSpan);
    udp.Checksum = ArchEndian(udpChecksum);
    std::memcpy(udpSpan.data(), &udp, sizeof(UDPHeader));

    return packet;
  }

  return std::nullopt;
}

} // namespace gh

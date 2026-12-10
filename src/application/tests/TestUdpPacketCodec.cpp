#include "UdpPacketCodec.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <gtest/gtest.h>

#include "PacketHeader.hpp"

namespace gh {
namespace {

auto FoldOnesComplement(uint32_t sum) -> uint16_t {
  while ((sum >> 16U) != 0U) {
    sum = (sum & 0xFFFFU) + (sum >> 16U);
  }
  return static_cast<uint16_t>(sum & 0xFFFFU);
}

auto SumBytes(uint32_t init, std::span<const uint8_t> data) -> uint32_t {
  uint32_t sum = init;
  size_t i = 0;
  for (; i + 1 < data.size(); i += 2) {
    sum += (static_cast<uint32_t>(data[i]) << 8U) | static_cast<uint32_t>(data[i + 1]);
  }
  if (i < data.size()) {
    sum += static_cast<uint32_t>(data[i]) << 8U;
  }
  return sum;
}

TEST(UdpPacketCodecTest, RoundTripIpv4OddAndEvenPayload) {
  const auto clientIp = boost::asio::ip::make_address_v4("192.168.1.42");
  const auto serverIp = boost::asio::ip::make_address_v4("8.8.8.8");

  // Build an outbound query packet via BuildUdpReplyPacket (with swapped meta) to exercise both directions.
  const UdpPacketMeta initialMeta{
      .SrcAddress = serverIp,
      .DstAddress = clientIp,
      .SrcPort = 53,
      .DstPort = 54321,
  };
  const std::vector<uint8_t> queryPayload = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0xAB}; // odd length (7)
  auto queryPacket = BuildUdpReplyPacket(initialMeta, queryPayload);
  ASSERT_TRUE(queryPacket.has_value());
  ASSERT_EQ(queryPacket->DataSize(), sizeof(IPv4Header) + sizeof(UDPHeader) + queryPayload.size());

  // Verify IPv4 header checksum sums to 0xFFFF.
  const auto queryData = queryPacket->Data();
  EXPECT_EQ(FoldOnesComplement(SumBytes(0, queryData.subspan(0, sizeof(IPv4Header)))), 0xFFFFU);

  // Extract the query.
  auto extracted = ExtractUdpPayload(queryData);
  ASSERT_TRUE(extracted.has_value());
  EXPECT_EQ(std::get<boost::asio::ip::address_v4>(extracted->Meta.SrcAddress), clientIp);
  EXPECT_EQ(std::get<boost::asio::ip::address_v4>(extracted->Meta.DstAddress), serverIp);
  EXPECT_EQ(extracted->Meta.SrcPort, 54321U);
  EXPECT_EQ(extracted->Meta.DstPort, 53U);
  EXPECT_EQ(extracted->Payload, queryPayload);

  // Build reply from extracted metadata.
  const std::vector<uint8_t> replyPayload = {0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01}; // even length (8)
  auto replyPacket = BuildUdpReplyPacket(extracted->Meta, replyPayload);
  ASSERT_TRUE(replyPacket.has_value());

  const auto replyData = replyPacket->Data();
  EXPECT_EQ(FoldOnesComplement(SumBytes(0, replyData.subspan(0, sizeof(IPv4Header)))), 0xFFFFU);

  // Verify IPv4 UDP pseudo-header + UDP segment (including checksum) folds to 0xFFFF.
  std::array<uint8_t, 12> pseudo{};
  auto srcBytes = serverIp.to_bytes();
  auto dstBytes = clientIp.to_bytes();
  std::ranges::copy(srcBytes, pseudo.begin());
  std::ranges::copy(dstBytes, pseudo.begin() + 4);
  pseudo[9] = static_cast<uint8_t>(IPProtocol::UDP);
  const auto udpLen = static_cast<uint16_t>(sizeof(UDPHeader) + replyPayload.size());
  pseudo[10] = static_cast<uint8_t>(udpLen >> 8U);
  pseudo[11] = static_cast<uint8_t>(udpLen & 0xFFU);
  EXPECT_EQ(FoldOnesComplement(SumBytes(SumBytes(0, pseudo), replyData.subspan(sizeof(IPv4Header)))), 0xFFFFU);

  // Re-extract reply and verify swapped addresses/ports.
  auto extractedReply = ExtractUdpPayload(replyData);
  ASSERT_TRUE(extractedReply.has_value());
  EXPECT_EQ(std::get<boost::asio::ip::address_v4>(extractedReply->Meta.SrcAddress), serverIp);
  EXPECT_EQ(std::get<boost::asio::ip::address_v4>(extractedReply->Meta.DstAddress), clientIp);
  EXPECT_EQ(extractedReply->Meta.SrcPort, 53U);
  EXPECT_EQ(extractedReply->Meta.DstPort, 54321U);
  EXPECT_EQ(extractedReply->Payload, replyPayload);
}

TEST(UdpPacketCodecTest, RoundTripIpv6) {
  const auto clientIp = boost::asio::ip::make_address_v6("fe80::1234:5678");
  const auto serverIp = boost::asio::ip::make_address_v6("2001:4860:4860::8888");

  const UdpPacketMeta queryMeta{
      .SrcAddress = clientIp,
      .DstAddress = serverIp,
      .SrcPort = 60000,
      .DstPort = 53,
  };
  const std::vector<uint8_t> replyPayload = {0xDE, 0xAD, 0xBE, 0xEF, 0x42};
  auto replyPacket = BuildUdpReplyPacket(queryMeta, replyPayload);
  ASSERT_TRUE(replyPacket.has_value());
  ASSERT_EQ(replyPacket->DataSize(), sizeof(IPv6Header) + sizeof(UDPHeader) + replyPayload.size());

  const auto replyData = replyPacket->Data();

  // Verify IPv6 UDP pseudo-header + UDP segment folds to 0xFFFF.
  std::array<uint8_t, 40> pseudo{};
  auto srcBytes = serverIp.to_bytes();
  auto dstBytes = clientIp.to_bytes();
  std::ranges::copy(srcBytes, pseudo.begin());
  std::ranges::copy(dstBytes, pseudo.begin() + 16);
  const auto udpLen = static_cast<uint32_t>(sizeof(UDPHeader) + replyPayload.size());
  pseudo[34] = static_cast<uint8_t>((udpLen >> 8U) & 0xFFU);
  pseudo[35] = static_cast<uint8_t>(udpLen & 0xFFU);
  pseudo[39] = static_cast<uint8_t>(IPProtocol::UDP);
  EXPECT_EQ(FoldOnesComplement(SumBytes(SumBytes(0, pseudo), replyData.subspan(sizeof(IPv6Header)))), 0xFFFFU);

  auto extracted = ExtractUdpPayload(replyData);
  ASSERT_TRUE(extracted.has_value());
  EXPECT_EQ(std::get<boost::asio::ip::address_v6>(extracted->Meta.SrcAddress), serverIp);
  EXPECT_EQ(std::get<boost::asio::ip::address_v6>(extracted->Meta.DstAddress), clientIp);
  EXPECT_EQ(extracted->Meta.SrcPort, 53U);
  EXPECT_EQ(extracted->Meta.DstPort, 60000U);
  EXPECT_EQ(extracted->Payload, replyPayload);
}

TEST(UdpPacketCodecTest, RejectsInvalidAndFragmentedPackets) {
  EXPECT_FALSE(ExtractUdpPayload({}).has_value());

  // Non-UDP (TCP) IPv4 packet.
  const UdpPacketMeta meta{
      .SrcAddress = boost::asio::ip::make_address_v4("10.0.0.1"),
      .DstAddress = boost::asio::ip::make_address_v4("10.0.0.2"),
      .SrcPort = 1234,
      .DstPort = 53,
  };
  auto pkt = BuildUdpReplyPacket(meta, std::vector<uint8_t>{1, 2, 3, 4});
  ASSERT_TRUE(pkt.has_value());

  std::vector<uint8_t> tcpBytes(pkt->Data().begin(), pkt->Data().end());
  tcpBytes[9] = static_cast<uint8_t>(IPProtocol::TCP);
  EXPECT_FALSE(ExtractUdpPayload(tcpBytes).has_value());

  // Fragmented IPv4 packet (MF flag set).
  std::vector<uint8_t> fragBytes(pkt->Data().begin(), pkt->Data().end());
  fragBytes[6] |= 0x20U;
  EXPECT_FALSE(ExtractUdpPayload(fragBytes).has_value());

  // Truncated packet.
  EXPECT_FALSE(ExtractUdpPayload(std::span<const uint8_t>(pkt->Data().data(), 10)).has_value());

  // Oversized reply payload (> Packet::kCapacity).
  std::vector<uint8_t> hugePayload(Packet::kCapacity, 0xAA);
  EXPECT_FALSE(BuildUdpReplyPacket(meta, hugePayload).has_value());

  // Mismatched address families.
  const UdpPacketMeta mismatchedMeta{
      .SrcAddress = boost::asio::ip::make_address_v4("10.0.0.1"),
      .DstAddress = boost::asio::ip::make_address_v6("::1"),
      .SrcPort = 1234,
      .DstPort = 53,
  };
  EXPECT_FALSE(BuildUdpReplyPacket(mismatchedMeta, std::vector<uint8_t>{1, 2}).has_value());
}

} // namespace
} // namespace gh

#include "PcapNgWriter.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cwchar>
#include <format>
#include <limits>
#include <string>
#include <string_view>

#include <windows.h>

#include <boost/log/trivial.hpp>

namespace gh {

namespace {

constexpr uint32_t kSectionHeaderBlockType = 0x0A0D0D0A;
constexpr uint32_t kInterfaceDescriptionBlockType = 0x00000001;
constexpr uint32_t kEnhancedPacketBlockType = 0x00000006;

constexpr uint32_t kByteOrderMagic = 0x1A2B3C4D;
constexpr uint16_t kPcapNgMajorVersion = 1;
constexpr uint16_t kPcapNgMinorVersion = 0;
constexpr uint64_t kUnspecifiedSectionLength = 0xFFFFFFFFFFFFFFFFULL;

constexpr uint16_t kLinkTypeRaw = 101;
constexpr uint32_t kDefaultSnapLen = 65535;
constexpr uint8_t kTsResolMicros = 6; // 10^-6 seconds

constexpr uint16_t kOptEndOfOpt = 0;
constexpr uint16_t kOptComment = 1;
constexpr uint16_t kOptIfName = 2;
constexpr uint16_t kOptIfTsResol = 9;
constexpr uint16_t kOptEpbFlags = 2;

constexpr auto PadTo4(std::size_t size) -> std::size_t { return (size + 3U) & ~std::size_t{3}; }

auto ReadEnvString(const wchar_t* envVarName) -> std::optional<std::wstring> {
  if (envVarName == nullptr) {
    return std::nullopt;
  }
  const DWORD len = GetEnvironmentVariableW(envVarName, nullptr, 0);
  if (len == 0) {
    return std::nullopt;
  }
  std::wstring buffer(len, L'\0');
  const DWORD written = GetEnvironmentVariableW(envVarName, buffer.data(), len);
  if (written == 0 || written >= len) {
    return std::nullopt;
  }
  buffer.resize(written);
  return buffer;
}

auto ParseCaptureMask(const wchar_t* maskEnvVarName, uint32_t defaultCaptureMask) -> uint32_t {
  const auto raw = ReadEnvString(maskEnvVarName);
  if (!raw.has_value() || raw->empty()) {
    return defaultCaptureMask;
  }
  wchar_t* end = nullptr;
  const unsigned long parsed = std::wcstoul(raw->c_str(), &end, 0);
  if (end == raw->c_str() || *end != L'\0') {
    BOOST_LOG_TRIVIAL(warning) << "PcapNgWriter: Invalid capture mask, using default mask";
    return defaultCaptureMask;
  }
  return static_cast<uint32_t>(parsed);
}

auto FormatPacketComment(PcapNgWriter::Direction direction, PcapNgWriter::PacketType packetType) -> std::string_view {
  switch (direction) {
  case PcapNgWriter::Direction::kOutbound:
    switch (packetType) {
    case PcapNgWriter::PacketType::kOutboundForward:
      return "Outbound [Forward]";
    case PcapNgWriter::PacketType::kOutboundDiscard:
      return "Outbound [Discard]";
    case PcapNgWriter::PacketType::kOutboundBypass:
      return "Outbound [Bypass]";
    default:
      return "Outbound";
    }
  case PcapNgWriter::Direction::kInbound:
    switch (packetType) {
    case PcapNgWriter::PacketType::kInboundInject:
      return "Inbound [Inject]";
    case PcapNgWriter::PacketType::kInboundDiscard:
      return "Inbound [Discard]";
    default:
      return "Inbound";
    }
  case PcapNgWriter::Direction::kUnknown:
  default:
    return "Unknown";
  }
}

} // namespace

PcapNgWriter::PcapNgWriter(const std::filesystem::path& path) : _State(std::make_unique<State>()) {
  _State->Stream.open(path, std::ios::binary | std::ios::out | std::ios::trunc);
  if (!_State->Stream.is_open()) {
    BOOST_LOG_TRIVIAL(warning) << "PcapNgWriter: Failed to open pcapng file: " << path.string();
    return;
  }
  WriteSectionHeaderBlock();
  _State->Stream.flush();
}

PcapNgWriter::~PcapNgWriter() {
  if (!_State) {
    return;
  }
  std::scoped_lock lock(_State->Mutex);
  if (_State->Stream.is_open()) {
    _State->Stream.flush();
    _State->Stream.close();
  }
}

auto PcapNgWriter::OpenFromEnv(const wchar_t* envVarName, const wchar_t* maskEnvVarName, uint32_t defaultCaptureMask)
    -> std::optional<PcapNgWriter> {
  const auto envPath = ReadEnvString(envVarName);
  if (!envPath.has_value() || envPath->empty()) {
    return std::nullopt;
  }

  const std::filesystem::path path(*envPath);
  PcapNgWriter writer(path);
  if (!writer.IsOpen()) {
    return std::nullopt;
  }
  writer._State->CaptureMask = ParseCaptureMask(maskEnvVarName, defaultCaptureMask);
  BOOST_LOG_TRIVIAL(info) << "PcapNgWriter: Recording packets to " << path.string()
                          << std::format(" (mask=0x{:x})", writer._State->CaptureMask);
  return writer;
}

auto PcapNgWriter::CaptureMask() const -> uint32_t {
  if (!_State) {
    return 0;
  }
  return _State->CaptureMask;
}

auto PcapNgWriter::IsOpen() const -> bool {
  if (!_State) {
    return false;
  }
  std::scoped_lock lock(_State->Mutex);
  return _State->Stream.is_open();
}

void PcapNgWriter::Flush() {
  if (!_State) {
    return;
  }
  std::scoped_lock lock(_State->Mutex);
  if (_State->Stream.is_open()) {
    _State->Stream.flush();
  }
}

void PcapNgWriter::WritePacket(std::span<const uint8_t> data, uint32_t interfaceIndex, Direction direction,
                               PacketType packetType) {
  const uint32_t packetTypeMask = ToMask(packetType);
  if (!_State || (_State->CaptureMask & packetTypeMask) == 0U || data.size() > (std::numeric_limits<uint32_t>::max)()) {
    return;
  }

  std::scoped_lock lock(_State->Mutex);
  if (!_State->Stream.is_open()) {
    return;
  }

  const uint32_t pcapIfId = EnsureInterface(interfaceIndex);

  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto micros = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now).count());
  const auto tsHigh = static_cast<uint32_t>(micros >> 32U);
  const auto tsLow = static_cast<uint32_t>(micros & 0xFFFFFFFFU);

  const auto capLen = static_cast<uint32_t>(data.size());
  const std::size_t paddedDataLen = PadTo4(data.size());
  const std::string_view comment = FormatPacketComment(direction, packetType);

  // Options: epb_flags (4 + 4 bytes) + epb_comment (4 + padded) + endofopt (4 bytes)
  const std::size_t optionsSize = 8 + (4 + PadTo4(comment.size())) + 4;

  const auto blockTotalLength = static_cast<uint32_t>(32 + paddedDataLen + optionsSize);

  WritePod(kEnhancedPacketBlockType);
  WritePod(blockTotalLength);
  WritePod(pcapIfId);
  WritePod(tsHigh);
  WritePod(tsLow);
  WritePod(capLen);
  WritePod(capLen);
  WriteBytes(data);
  WritePadding(data.size());

  const uint32_t flags = static_cast<uint32_t>(direction) & 0x3U;
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  WriteOption(kOptEpbFlags, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(&flags), sizeof(flags)));
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  WriteOption(kOptComment, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(comment.data()), comment.size()));
  WriteOption(kOptEndOfOpt, {});
  WritePod(blockTotalLength);
}

auto PcapNgWriter::EnsureInterface(uint32_t interfaceIndex) -> uint32_t {
  auto [it, inserted] =
      _State->InterfaceIds.try_emplace(interfaceIndex, static_cast<uint32_t>(_State->InterfaceIds.size()));
  if (inserted) {
    WriteInterfaceDescriptionBlock(interfaceIndex);
  }
  return it->second;
}

void PcapNgWriter::WriteSectionHeaderBlock() {
  constexpr uint32_t kShbLength = 28;
  WritePod(kSectionHeaderBlockType);
  WritePod(kShbLength);
  WritePod(kByteOrderMagic);
  WritePod(kPcapNgMajorVersion);
  WritePod(kPcapNgMinorVersion);
  WritePod(kUnspecifiedSectionLength);
  WritePod(kShbLength);
}

void PcapNgWriter::WriteInterfaceDescriptionBlock(uint32_t interfaceIndex) {
  const std::string ifName = std::format("if{}", interfaceIndex);
  // Options: if_name (4 + padded) + if_tsresol (4 + 4) + endofopt (4)
  const std::size_t optionsSize = (4 + PadTo4(ifName.size())) + 8 + 4;
  const auto blockTotalLength = static_cast<uint32_t>(20 + optionsSize);
  constexpr uint16_t kReserved = 0;

  WritePod(kInterfaceDescriptionBlockType);
  WritePod(blockTotalLength);
  WritePod(kLinkTypeRaw);
  WritePod(kReserved);
  WritePod(kDefaultSnapLen);

  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  WriteOption(kOptIfName, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ifName.data()), ifName.size()));
  WriteOption(kOptIfTsResol, std::span<const uint8_t>(&kTsResolMicros, sizeof(kTsResolMicros)));
  WriteOption(kOptEndOfOpt, {});

  WritePod(blockTotalLength);
}

void PcapNgWriter::WriteOption(uint16_t code, std::span<const uint8_t> value) {
  WritePod(code);
  WritePod(static_cast<uint16_t>(value.size()));
  if (!value.empty()) {
    WriteBytes(value);
    WritePadding(value.size());
  }
}

void PcapNgWriter::WriteBytes(std::span<const uint8_t> bytes) {
  if (!bytes.empty()) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    _State->Stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }
}

void PcapNgWriter::WritePadding(std::size_t unpaddedSize) {
  const std::size_t rem = unpaddedSize % 4U;
  if (rem != 0U) {
    constexpr std::array<uint8_t, 4> kZeroPad{};
    const std::size_t padLen = 4U - rem;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    _State->Stream.write(reinterpret_cast<const char*>(kZeroPad.data()), static_cast<std::streamsize>(padLen));
  }
}

template <typename T> void PcapNgWriter::WritePod(T value) {
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  _State->Stream.write(reinterpret_cast<const char*>(&value), static_cast<std::streamsize>(sizeof(T)));
}

} // namespace gh

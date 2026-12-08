#pragma once

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <unordered_map>

namespace gh {

class PcapNgWriter {
public:
  explicit PcapNgWriter(const std::filesystem::path& path);
  ~PcapNgWriter();

  PcapNgWriter(const PcapNgWriter&) = delete;
  auto operator=(const PcapNgWriter&) -> PcapNgWriter& = delete;
  PcapNgWriter(PcapNgWriter&&) noexcept = default;
  auto operator=(PcapNgWriter&&) noexcept -> PcapNgWriter& = default;

  enum class Direction : uint32_t {
    kUnknown = 0,
    kInbound = 1,
    kOutbound = 2,
  };

  static auto OpenFromEnv(const wchar_t* envVarName = L"GREATHOLE_WINDIVERT_PCAP",
                          const wchar_t* maskEnvVarName = L"GREATHOLE_WINDIVERT_PCAP_MASK",
                          uint32_t defaultCaptureMask = 0xFFFFFFFFU) -> std::optional<PcapNgWriter>;

  [[nodiscard]] auto IsOpen() const -> bool;
  [[nodiscard]] auto CaptureMask() const -> uint32_t;

  void WritePacket(std::span<const uint8_t> data, uint32_t interfaceIndex, Direction direction,
                   std::string_view comment = {}, uint32_t packetTypeMask = 0xFFFFFFFFU);
  void Flush();

private:
  struct State {
    mutable std::mutex Mutex;
    std::ofstream Stream;
    std::unordered_map<uint32_t, uint32_t> InterfaceIds;
    uint32_t CaptureMask = 0xFFFFFFFFU;
  };

  auto EnsureInterface(uint32_t interfaceIndex) -> uint32_t;
  void WriteSectionHeaderBlock();
  void WriteInterfaceDescriptionBlock(uint32_t interfaceIndex);
  void WriteOption(uint16_t code, std::span<const uint8_t> value);
  void WriteBytes(std::span<const uint8_t> bytes);
  void WritePadding(std::size_t unpaddedSize);

  template <typename T> void WritePod(T value);

  std::unique_ptr<State> _State;
};

} // namespace gh

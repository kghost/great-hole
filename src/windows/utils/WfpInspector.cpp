#include "WfpInspector.hpp"

#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>

#include <fwpmu.h>

#include "Strings.hpp"

namespace gh {

namespace {

struct GuidKey {
  GUID Value{};

  auto operator==(const GuidKey& other) const noexcept -> bool {
    return std::memcmp(&Value, &other.Value, sizeof(GUID)) == 0;
  }
};

struct GuidKeyHash {
  auto operator()(const GuidKey& key) const noexcept -> std::size_t {
    std::uint64_t lo = 0;
    std::uint64_t hi = 0;
    std::memcpy(&lo, &key.Value, sizeof(lo));
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    std::memcpy(&hi, reinterpret_cast<const std::byte*>(&key.Value) + sizeof(lo), sizeof(hi));
    return std::hash<std::uint64_t>{}(lo) ^ (std::hash<std::uint64_t>{}(hi) * 0x9e3779b97f4a7c15ULL);
  }
};

struct ProviderMetadata {
  std::string Key;
  std::string Name;
  std::string Description;
  std::wstring WideServiceName;
  std::string ServiceName;
};

struct CalloutFilterCounts {
  std::uint32_t TotalCount = 0;
  std::uint32_t TerminatingCount = 0;
};

auto MakeWin32Error(DWORD error) -> std::error_code {
  return {static_cast<int>(error), std::system_category()};
}

auto ToUtf8(std::wstring_view wstr) -> std::string {
  if (wstr.empty()) {
    return {};
  }
  return ToString(wstr).value_or(std::string{});
}

auto SafeUtf8(const wchar_t* str) -> std::string {
  return str != nullptr ? ToUtf8(str) : std::string{};
}

auto ContainsCaseInsensitive(std::string_view haystack, std::string_view needle) -> bool {
  if (needle.empty() || haystack.size() < needle.size()) {
    return false;
  }
  for (std::size_t i = 0; i <= haystack.size() - needle.size(); ++i) {
    bool match = true;
    for (std::size_t j = 0; j < needle.size(); ++j) {
      if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
          std::tolower(static_cast<unsigned char>(needle[j]))) {
        match = false;
        break;
      }
    }
    if (match) {
      return true;
    }
  }
  return false;
}

auto IsOutboundConflictLayer(const GUID& layerKey) noexcept -> bool {
  static constexpr std::array<const GUID*, 8> kOutboundLayers = {
      &FWPM_LAYER_OUTBOUND_IPPACKET_V4,
      &FWPM_LAYER_OUTBOUND_IPPACKET_V6,
      &FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
      &FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
      &FWPM_LAYER_DATAGRAM_DATA_V4,
      &FWPM_LAYER_DATAGRAM_DATA_V6,
      &FWPM_LAYER_STREAM_V4,
      &FWPM_LAYER_STREAM_V6,
  };
  for (const GUID* candidate : kOutboundLayers) {
    if (std::memcmp(&layerKey, candidate, sizeof(GUID)) == 0) {
      return true;
    }
  }
  return false;
}

auto IsExcludedBuiltInOrOwnCallout(const Interface::WfpCalloutInfo& entry) -> bool {
  return ContainsCaseInsensitive(entry.ProviderName, "Microsoft") ||
         ContainsCaseInsensitive(entry.CalloutName, "Microsoft") ||
         ContainsCaseInsensitive(entry.ProviderName, "WinDivert") ||
         ContainsCaseInsensitive(entry.CalloutName, "WinDivert");
}

class AutoWfpEngine {
public:
  AutoWfpEngine() = default;
  ~AutoWfpEngine() noexcept {
    if (_Handle != nullptr) {
      FwpmEngineClose0(_Handle);
    }
  }

  AutoWfpEngine(const AutoWfpEngine&) = delete;
  auto operator=(const AutoWfpEngine&) -> AutoWfpEngine& = delete;
  AutoWfpEngine(AutoWfpEngine&&) = delete;
  auto operator=(AutoWfpEngine&&) -> AutoWfpEngine& = delete;

  [[nodiscard]] auto Get() const noexcept -> HANDLE { return _Handle; }
  [[nodiscard]] auto Put() noexcept -> HANDLE* { return &_Handle; }

private:
  HANDLE _Handle = nullptr;
};

class AutoServiceHandle {
public:
  explicit AutoServiceHandle(SC_HANDLE handle = nullptr) noexcept : _Handle(handle) {}
  ~AutoServiceHandle() noexcept {
    if (_Handle != nullptr) {
      CloseServiceHandle(_Handle);
    }
  }

  AutoServiceHandle(const AutoServiceHandle&) = delete;
  auto operator=(const AutoServiceHandle&) -> AutoServiceHandle& = delete;
  AutoServiceHandle(AutoServiceHandle&&) = delete;
  auto operator=(AutoServiceHandle&&) -> AutoServiceHandle& = delete;

  [[nodiscard]] auto Get() const noexcept -> SC_HANDLE { return _Handle; }
  explicit operator bool() const noexcept { return _Handle != nullptr; }

private:
  SC_HANDLE _Handle = nullptr;
};

template <typename DestroyFn> class AutoWfpEnumHandle {
public:
  AutoWfpEnumHandle(HANDLE engine, DestroyFn destroyFn) noexcept
      : _Engine(engine), _DestroyFn(destroyFn) {}
  ~AutoWfpEnumHandle() noexcept {
    if (_EnumHandle != nullptr) {
      _DestroyFn(_Engine, _EnumHandle);
    }
  }

  AutoWfpEnumHandle(const AutoWfpEnumHandle&) = delete;
  auto operator=(const AutoWfpEnumHandle&) -> AutoWfpEnumHandle& = delete;
  AutoWfpEnumHandle(AutoWfpEnumHandle&&) = delete;
  auto operator=(AutoWfpEnumHandle&&) -> AutoWfpEnumHandle& = delete;

  [[nodiscard]] auto Get() const noexcept -> HANDLE { return _EnumHandle; }
  [[nodiscard]] auto Put() noexcept -> HANDLE* { return &_EnumHandle; }

private:
  HANDLE _Engine = nullptr;
  HANDLE _EnumHandle = nullptr;
  DestroyFn _DestroyFn;
};

template <typename T> class AutoWfpMemory {
public:
  AutoWfpMemory() = default;
  ~AutoWfpMemory() noexcept { Reset(); }

  AutoWfpMemory(const AutoWfpMemory&) = delete;
  auto operator=(const AutoWfpMemory&) -> AutoWfpMemory& = delete;
  AutoWfpMemory(AutoWfpMemory&&) = delete;
  auto operator=(AutoWfpMemory&&) -> AutoWfpMemory& = delete;

  void Reset() noexcept {
    if (_Ptr != nullptr) {
      FwpmFreeMemory0(reinterpret_cast<void**>(&_Ptr));
      _Ptr = nullptr;
    }
  }

  [[nodiscard]] auto Get() const noexcept -> T** { return _Ptr; }
  [[nodiscard]] auto Put() noexcept -> T*** {
    Reset();
    return &_Ptr;
  }

private:
  T** _Ptr = nullptr;
};

auto ServiceStateToString(DWORD currentState) -> std::string {
  switch (currentState) {
  case SERVICE_STOPPED:
    return "Stopped";
  case SERVICE_START_PENDING:
    return "StartPending";
  case SERVICE_STOP_PENDING:
    return "StopPending";
  case SERVICE_RUNNING:
    return "Running";
  case SERVICE_CONTINUE_PENDING:
    return "ContinuePending";
  case SERVICE_PAUSE_PENDING:
    return "PausePending";
  case SERVICE_PAUSED:
    return "Paused";
  default:
    return std::format("Unknown({})", currentState);
  }
}

auto QueryScmServiceInfo(SC_HANDLE scm, const std::wstring& wideServiceName, const std::string& utf8ServiceName)
    -> std::optional<Interface::WfpServiceInfo> {
  if (scm == nullptr || wideServiceName.empty()) {
    return std::nullopt;
  }

  AutoServiceHandle service(OpenServiceW(scm, wideServiceName.c_str(), SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS));
  if (!service) {
    return std::nullopt;
  }

  Interface::WfpServiceInfo info{};
  info.ServiceName = utf8ServiceName;

  DWORD bytesNeeded = 0;
  if (QueryServiceConfigW(service.Get(), nullptr, 0, &bytesNeeded) == FALSE &&
      GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytesNeeded > 0) {
    std::vector<std::byte> buffer(bytesNeeded);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
    if (QueryServiceConfigW(service.Get(), config, bytesNeeded, &bytesNeeded) != FALSE) {
      info.DisplayName = SafeUtf8(config->lpDisplayName);
      info.BinaryPath = SafeUtf8(config->lpBinaryPathName);
      info.IsKernelDriver =
          (config->dwServiceType & (SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER)) != 0;
    }
  }

  SERVICE_STATUS_PROCESS status{};
  DWORD statusBytes = 0;
  if (QueryServiceStatusEx(service.Get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status),
                           &statusBytes) != FALSE) {
    info.State = ServiceStateToString(status.dwCurrentState);
  } else {
    info.State = "Unknown";
  }

  return info;
}

auto EnumerateProviders(HANDLE engine)
    -> std::expected<std::unordered_map<GuidKey, ProviderMetadata, GuidKeyHash>, std::error_code> {
  AutoWfpEnumHandle enumHandle(engine, FwpmProviderDestroyEnumHandle0);
  const DWORD createStatus = FwpmProviderCreateEnumHandle0(engine, nullptr, enumHandle.Put());
  if (createStatus != ERROR_SUCCESS) {
    return std::unexpected(MakeWin32Error(createStatus));
  }

  std::unordered_map<GuidKey, ProviderMetadata, GuidKeyHash> providers;
  constexpr UINT32 kBatchSize = 256;
  while (true) {
    AutoWfpMemory<FWPM_PROVIDER0> entries;
    UINT32 numReturned = 0;
    const DWORD enumStatus = FwpmProviderEnum0(engine, enumHandle.Get(), kBatchSize, entries.Put(), &numReturned);
    if (enumStatus != ERROR_SUCCESS) {
      return std::unexpected(MakeWin32Error(enumStatus));
    }
    if (numReturned == 0) {
      break;
    }

    for (UINT32 i = 0; i < numReturned; ++i) {
      // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
      const FWPM_PROVIDER0* provider = entries.Get()[i];
      if (provider == nullptr) {
        continue;
      }
      const std::wstring wideServiceName =
          provider->serviceName != nullptr ? std::wstring{provider->serviceName} : std::wstring{};
      providers.emplace(GuidKey{provider->providerKey},
                        ProviderMetadata{
                            .Key = FormatGuid(provider->providerKey),
                            .Name = SafeUtf8(provider->displayData.name),
                            .Description = SafeUtf8(provider->displayData.description),
                            .WideServiceName = wideServiceName,
                            .ServiceName = ToUtf8(wideServiceName),
                        });
    }
  }

  return providers;
}

auto CountActiveCalloutFilters(HANDLE engine)
    -> std::expected<std::unordered_map<GuidKey, CalloutFilterCounts, GuidKeyHash>, std::error_code> {
  AutoWfpEnumHandle enumHandle(engine, FwpmFilterDestroyEnumHandle0);
  const DWORD createStatus = FwpmFilterCreateEnumHandle0(engine, nullptr, enumHandle.Put());
  if (createStatus != ERROR_SUCCESS) {
    return std::unexpected(MakeWin32Error(createStatus));
  }

  std::unordered_map<GuidKey, CalloutFilterCounts, GuidKeyHash> counts;
  constexpr UINT32 kBatchSize = 256;
  while (true) {
    AutoWfpMemory<FWPM_FILTER0> entries;
    UINT32 numReturned = 0;
    const DWORD enumStatus = FwpmFilterEnum0(engine, enumHandle.Get(), kBatchSize, entries.Put(), &numReturned);
    if (enumStatus != ERROR_SUCCESS) {
      return std::unexpected(MakeWin32Error(enumStatus));
    }
    if (numReturned == 0) {
      break;
    }

    for (UINT32 i = 0; i < numReturned; ++i) {
      // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
      const FWPM_FILTER0* filter = entries.Get()[i];
      if (filter == nullptr) {
        continue;
      }
      const auto actionType = filter->action.type;
      if (actionType == FWP_ACTION_CALLOUT_TERMINATING || actionType == FWP_ACTION_CALLOUT_INSPECTION ||
          actionType == FWP_ACTION_CALLOUT_UNKNOWN) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-union-access)
        auto& entry = counts[GuidKey{filter->action.calloutKey}];
        ++entry.TotalCount;
        if (actionType == FWP_ACTION_CALLOUT_TERMINATING || actionType == FWP_ACTION_CALLOUT_UNKNOWN) {
          ++entry.TerminatingCount;
        }
      }
    }
  }

  return counts;
}

} // namespace

auto FormatGuid(const GUID& guid) -> std::string {
  return std::format("{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}", guid.Data1,
                     guid.Data2, guid.Data3, guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
                     guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
}

auto GetWfpLayerDisplayName(const GUID& layerKey) -> std::string {
  struct LayerMapping {
    const GUID* Key;
    const char* Name;
  };

  static constexpr std::array<LayerMapping, 22> kKnownLayers = {{
      {&FWPM_LAYER_INBOUND_IPPACKET_V4, "FWPM_LAYER_INBOUND_IPPACKET_V4"},
      {&FWPM_LAYER_INBOUND_IPPACKET_V6, "FWPM_LAYER_INBOUND_IPPACKET_V6"},
      {&FWPM_LAYER_OUTBOUND_IPPACKET_V4, "FWPM_LAYER_OUTBOUND_IPPACKET_V4"},
      {&FWPM_LAYER_OUTBOUND_IPPACKET_V6, "FWPM_LAYER_OUTBOUND_IPPACKET_V6"},
      {&FWPM_LAYER_IPFORWARD_V4, "FWPM_LAYER_IPFORWARD_V4"},
      {&FWPM_LAYER_IPFORWARD_V6, "FWPM_LAYER_IPFORWARD_V6"},
      {&FWPM_LAYER_INBOUND_TRANSPORT_V4, "FWPM_LAYER_INBOUND_TRANSPORT_V4"},
      {&FWPM_LAYER_INBOUND_TRANSPORT_V6, "FWPM_LAYER_INBOUND_TRANSPORT_V6"},
      {&FWPM_LAYER_OUTBOUND_TRANSPORT_V4, "FWPM_LAYER_OUTBOUND_TRANSPORT_V4"},
      {&FWPM_LAYER_OUTBOUND_TRANSPORT_V6, "FWPM_LAYER_OUTBOUND_TRANSPORT_V6"},
      {&FWPM_LAYER_STREAM_V4, "FWPM_LAYER_STREAM_V4"},
      {&FWPM_LAYER_STREAM_V6, "FWPM_LAYER_STREAM_V6"},
      {&FWPM_LAYER_DATAGRAM_DATA_V4, "FWPM_LAYER_DATAGRAM_DATA_V4"},
      {&FWPM_LAYER_DATAGRAM_DATA_V6, "FWPM_LAYER_DATAGRAM_DATA_V6"},
      {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, "FWPM_LAYER_ALE_AUTH_CONNECT_V4"},
      {&FWPM_LAYER_ALE_AUTH_CONNECT_V6, "FWPM_LAYER_ALE_AUTH_CONNECT_V6"},
      {&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4"},
      {&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6"},
      {&FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, "FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4"},
      {&FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6, "FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6"},
      {&FWPM_LAYER_ALE_CONNECT_REDIRECT_V4, "FWPM_LAYER_ALE_CONNECT_REDIRECT_V4"},
      {&FWPM_LAYER_ALE_CONNECT_REDIRECT_V6, "FWPM_LAYER_ALE_CONNECT_REDIRECT_V6"},
  }};

  for (const auto& entry : kKnownLayers) {
    if (std::memcmp(&layerKey, entry.Key, sizeof(GUID)) == 0) {
      return entry.Name;
    }
  }
  return FormatGuid(layerKey);
}

auto EnumerateWfpCallouts(WfpCalloutQueryMode mode)
    -> std::expected<std::vector<Interface::WfpCalloutInfo>, std::error_code> {
  AutoWfpEngine engine;
  const DWORD openStatus = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, engine.Put());
  if (openStatus != ERROR_SUCCESS) {
    return std::unexpected(MakeWin32Error(openStatus));
  }

  auto providers = EnumerateProviders(engine.Get());
  if (!providers.has_value()) {
    return std::unexpected(providers.error());
  }

  auto filterCounts = CountActiveCalloutFilters(engine.Get());
  if (!filterCounts.has_value()) {
    return std::unexpected(filterCounts.error());
  }

  AutoWfpEnumHandle calloutEnum(engine.Get(), FwpmCalloutDestroyEnumHandle0);
  const DWORD createStatus = FwpmCalloutCreateEnumHandle0(engine.Get(), nullptr, calloutEnum.Put());
  if (createStatus != ERROR_SUCCESS) {
    return std::unexpected(MakeWin32Error(createStatus));
  }

  AutoServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  std::unordered_map<std::wstring, std::optional<Interface::WfpServiceInfo>> serviceCache;
  std::vector<Interface::WfpCalloutInfo> results;

  constexpr UINT32 kBatchSize = 256;
  while (true) {
    AutoWfpMemory<FWPM_CALLOUT0> entries;
    UINT32 numReturned = 0;
    const DWORD enumStatus =
        FwpmCalloutEnum0(engine.Get(), calloutEnum.Get(), kBatchSize, entries.Put(), &numReturned);
    if (enumStatus != ERROR_SUCCESS) {
      return std::unexpected(MakeWin32Error(enumStatus));
    }
    if (numReturned == 0) {
      break;
    }

    for (UINT32 i = 0; i < numReturned; ++i) {
      // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
      const FWPM_CALLOUT0* callout = entries.Get()[i];
      if (callout == nullptr) {
        continue;
      }

      CalloutFilterCounts counts{};
      if (const auto it = filterCounts->find(GuidKey{callout->calloutKey}); it != filterCounts->end()) {
        counts = it->second;
      }

      if (mode == WfpCalloutQueryMode::PotentialConflictsOnly) {
        if (counts.TerminatingCount == 0 || !IsOutboundConflictLayer(callout->applicableLayer)) {
          continue;
        }
      }

      Interface::WfpCalloutInfo entry{};
      entry.CalloutKey = FormatGuid(callout->calloutKey);
      entry.CalloutName = SafeUtf8(callout->displayData.name);
      entry.CalloutDescription = SafeUtf8(callout->displayData.description);
      entry.LayerKey = FormatGuid(callout->applicableLayer);
      entry.LayerName = GetWfpLayerDisplayName(callout->applicableLayer);
      entry.ActiveFilterCount = counts.TotalCount;

      std::wstring wideServiceName;
      if (callout->providerKey != nullptr) {
        if (const auto provIt = providers->find(GuidKey{*callout->providerKey}); provIt != providers->end()) {
          entry.ProviderKey = provIt->second.Key;
          entry.ProviderName = provIt->second.Name;
          entry.ProviderDescription = provIt->second.Description;
          entry.ProviderServiceName = provIt->second.ServiceName;
          wideServiceName = provIt->second.WideServiceName;
        } else {
          entry.ProviderKey = FormatGuid(*callout->providerKey);
        }
      }

      if (mode == WfpCalloutQueryMode::PotentialConflictsOnly && IsExcludedBuiltInOrOwnCallout(entry)) {
        continue;
      }

      if (!wideServiceName.empty()) {
        auto [cacheIt, inserted] = serviceCache.try_emplace(wideServiceName, std::nullopt);
        if (inserted) {
          cacheIt->second = QueryScmServiceInfo(scm.Get(), wideServiceName, entry.ProviderServiceName);
        }
        entry.Service = cacheIt->second;
      }

      results.push_back(std::move(entry));
    }
  }

  return results;
}

auto StopWindowsService(std::wstring_view serviceName, std::chrono::milliseconds stopTimeout)
    -> std::expected<void, std::error_code> {
  if (serviceName.empty()) {
    return std::unexpected(std::make_error_code(std::errc::invalid_argument));
  }

  AutoServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!scm) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  const std::wstring serviceNameOwned{serviceName};
  AutoServiceHandle service(
      OpenServiceW(scm.Get(), serviceNameOwned.c_str(), SERVICE_STOP | SERVICE_QUERY_STATUS));
  if (!service) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  SERVICE_STATUS_PROCESS status{};
  DWORD bytesNeeded = 0;
  if (QueryServiceStatusEx(service.Get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status),
                           &bytesNeeded) == FALSE) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  if (status.dwCurrentState == SERVICE_STOPPED) {
    return {};
  }

  if (status.dwCurrentState != SERVICE_STOP_PENDING) {
    SERVICE_STATUS stopStatus{};
    if (ControlService(service.Get(), SERVICE_CONTROL_STOP, &stopStatus) == FALSE) {
      const DWORD err = GetLastError();
      if (err != ERROR_SERVICE_NOT_ACTIVE) {
        return std::unexpected(MakeWin32Error(err));
      }
      return {};
    }
  }

  const auto deadline = std::chrono::steady_clock::now() + stopTimeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (QueryServiceStatusEx(service.Get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status),
                             &bytesNeeded) == FALSE) {
      return std::unexpected(MakeWin32Error(GetLastError()));
    }
    if (status.dwCurrentState == SERVICE_STOPPED) {
      return {};
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{50});
  }

  return std::unexpected(std::make_error_code(std::errc::timed_out));
}

} // namespace gh

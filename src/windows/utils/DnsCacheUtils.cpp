#include "DnsCacheUtils.hpp"

#include <windows.h>

namespace gh {

namespace {

using DnsFlushResolverCacheFn = BOOL(WINAPI*)();

auto MakeWin32Error(DWORD error) -> std::error_code { return {static_cast<int>(error), std::system_category()}; }

} // namespace

auto FlushWindowsDnsCache() -> std::expected<void, std::error_code> {
  HMODULE module = LoadLibraryW(L"dnsapi.dll");
  if (module == nullptr) {
    return std::unexpected(MakeWin32Error(GetLastError()));
  }

  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  auto* flushFn = reinterpret_cast<DnsFlushResolverCacheFn>(GetProcAddress(module, "DnsFlushResolverCache"));
  if (flushFn == nullptr) {
    const DWORD err = GetLastError();
    FreeLibrary(module);
    return std::unexpected(MakeWin32Error(err));
  }

  const BOOL result = flushFn();
  const DWORD err = result == FALSE ? GetLastError() : ERROR_SUCCESS;
  FreeLibrary(module);

  if (result == FALSE) {
    return std::unexpected(MakeWin32Error(err != ERROR_SUCCESS ? err : ERROR_GEN_FAILURE));
  }
  return {};
}

} // namespace gh

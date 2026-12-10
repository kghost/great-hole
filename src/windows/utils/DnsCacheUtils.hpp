#pragma once

#include <expected>
#include <system_error>

namespace gh {

/// \brief Flushes the Windows DNS Client (Dnscache) resolver cache via dnsapi.dll!DnsFlushResolverCache.
[[nodiscard]] auto FlushWindowsDnsCache() -> std::expected<void, std::error_code>;

} // namespace gh

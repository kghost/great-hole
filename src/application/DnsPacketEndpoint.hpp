#pragma once

#include "Endpoint.hpp"

namespace gh {

/// \brief Base Endpoint type for packet-level DNS listeners referenced by PolicyRule::DnsForwardRoute.
class DnsPacketEndpoint : public Endpoint {
public:
  ~DnsPacketEndpoint() override = default;
};

} // namespace gh

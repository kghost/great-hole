# Problem: Large DNS Responses (`EDNS0` > 2048 Bytes) & `TCP:53` Truncation Fallback Leak

- **Severity**: `High`
- **Complexity**: `Medium–High` *(Option B: Medium, Option A: High)*
- **Impact**: `DNS Leak` · `Dropped Large Replies`
- **Area**: `dns` · `application`
- **Status**: `Open`

## Problem Statement

Two DNS protocol gaps in `DnsUpstream`, `UdpPacketCodec`, and `DnsEndpointListener` affect large DNS answers and truncated (`TC=1`) responses:

### 1. >2048-Byte `EDNS0` UDP Responses Dropped (`WSAEMSGSIZE` & `Packet::kCapacity`)
- Windows `dnscache` includes an `EDNS0` `OPT` pseudo-record in outbound queries advertising a large UDP payload size (typically `4096` bytes).
- Because `DnsRouter` and `DnsUpstream` use raw wire passthrough, that `4096`-byte `EDNS0` advertisement is forwarded untouched to upstream DNS servers.
- However:
  1. `DnsUpstream::ReceiveLoop()` ([src/dns/DnsUpstream.cpp](../../../src/dns/DnsUpstream.cpp)) allocates `kRxBufferSize = 2048`. On Windows Winsock, receiving a UDP datagram larger than 2048 bytes into a 2048-byte buffer fails `async_receive_from` with **`WSAEMSGSIZE` (10040)**, silently dropping the response and leaving the pending request fiber waiting indefinitely.
  2. `BuildUdpReplyPacket()` ([src/application/UdpPacketCodec.cpp](../../../src/application/UdpPacketCodec.cpp)) rejects packets exceeding `Packet::kCapacity = 2048` (>2020B UDP payload on IPv4, >2000B on IPv6), logging a warning and dropping the reply instead of signaling truncation (`TC=1`) to `dnscache`.

### 2. Unhandled `TCP:53` Fallback Causes DNS Leaks & Split-Routing Failures
- In [src/dns/DnsEndpointListener.cpp](../../../src/dns/DnsEndpointListener.cpp), `DnsEndpointListener::Resolve()` intercepts `UDP:53` (`DnsForwardRoute`) and `TCP/UDP:443` + `TCP:853` (`_DohAction`), **but returns `std::nullopt` (`ByPassRoute`) for `TCP:53`**.
- Whenever an upstream DNS server returns a response with **`TC=1` (Truncated)** (common for DNSSEC records, large `TXT`/`HTTPS`/`SRV` records, or anti-spoofing TCP challenges), `DnsRouter` passes `TC=1` directly back to `dnscache`.
- Windows `dnscache` immediately retries the exact same query over **`TCP:53`** directly to the adapter's original DNS server:
  - Bypasses `DnsForwarder` and the VPN tunnel, **leaking the queried domain in cleartext** to the local ISP/LAN DNS server.
  - Fails or returns poisoned/NXDOMAIN answers for split-routed or internal VPN domains.
  - Skips `DnsForwarderCallbacks::OnDnsQueryResult()`, so downstream IP-based routing tables never receive the resolved `A`/`AAAA` addresses.

---

## Proposed Design Options

### Baseline UDP Hardening (Always Apply)
1. Increase `DnsUpstream::ReceiveLoop()` buffer size from `2048` to `4096` (or `65536`) bytes so Winsock never drops large datagrams with `WSAEMSGSIZE`.
2. Clamp the outbound `EDNS0` `OPT` record's UDP payload size field (when larger than `1232`) down to **`1232` bytes** (DNS Flag Day 2020 / RFC 8900 safe IPv4/IPv6 MTU ceiling, fitting comfortably inside `Packet::kCapacity = 2048`).
3. If a non-compliant upstream still returns a UDP response larger than `Packet::kCapacity`, synthesize a minimal truncated (`TC=1`) DNS reply header from the request rather than silently dropping the packet.

### Handling `TC=1` & `TCP:53`
- **Option A (Recommended — Upstream DNS-over-TCP Retry Inside `DnsUpstream` + Configurable `TCP:53` Policy)**:
  - When `DnsUpstream::Resolve()` receives a UDP response with `TC=1`, transparently re-query the upstream server over **DNS-over-TCP** (`boost::asio::ip::tcp::socket` with RFC 1035 2-byte length framing, registering/matching the TCP socket's local port in `DnsForwarder::Resolve()` to `upstream->GetAction()`).
  - If the untruncated TCP answer fits within `Packet::kCapacity` (or an enlarged `4096`-byte `Packet::kCapacity`), return it to `dnscache` over UDP with `TC=0` — preserving domain-based split routing and `OnDnsQueryResult` callbacks without `dnscache` ever falling back to `TCP:53`.
  - For direct `dnscache` `TCP:53` connections in `DnsEndpointListener::Resolve()`, apply a configurable fallback action (e.g., `DiscardRoute` or `EndpointRoute`) so `TCP:53` never leaks out-of-band.
- **Option B (Simpler — `EDNS0` 1232B Clamping + `TCP:53` Routing Action Only)**:
  - Apply the baseline UDP hardening (`4096`B rx buffer + `1232`B `EDNS0` clamping + `TC=1` fallback synthesis) and add a `TcpDnsAction` (`ByPassRoute` / `DiscardRoute` / `EndpointRoute`) for `TCP:53` in `DnsEndpointListener::Resolve()`, deferring DNS-over-TCP client support in `DnsUpstream`.

---

## Open Questions

1. Should we implement transparent upstream DNS-over-TCP retry in `DnsUpstream` (**Option A**, potentially paired with bumping `Packet::kCapacity` or IP fragmentation for >2000B replies), or start with `EDNS0` `1232`B clamping + `TCP:53` policy (**Option B**)?

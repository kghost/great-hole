# Problem: Missing Query Timeout & Broken Server Failover in `DnsUpstream::Resolve()`

- **Severity**: `Medium`
- **Complexity**: `Low–Medium`
- **Impact**: `Fiber/Map Leak` · `No UDP Failover`
- **Area**: `dns`
- **Status**: `Open`

## Problem Statement

In [src/dns/DnsUpstream.cpp](../../../src/dns/DnsUpstream.cpp), `DnsUpstream::Resolve()` has two reliability defects when upstream UDP packets are lost or an upstream DNS server is unreachable:

1. **Sequential `async_send_to` loop never fails over on network blackholes or packet loss**:
   ```cpp
   for (const auto& target : targets) {
     const boost::asio::ip::udp::endpoint sendTarget(MapToV6(target.address()), target.port());
     auto [err, bytesSent] =
         co_await _Socket.async_send_to(boost::asio::buffer(requestWire), sendTarget, cancel.AsioSlot()());
     if (!err) {
       sent = true;
       break;
     }
   }
   ```
   On an unconnected UDP socket, `async_send_to` succeeds locally as soon as the OS network stack queues the datagram. Even if `targets[0]` is offline, firewalled, or drops the packet, `async_send_to` returns `!err` and `break`s immediately — **secondary servers (`targets[1..]`) are never queried**.

2. **Infinite `co_await *event` leaks fibers and `_PendingQueries` entries**:
   - After `async_send_to`, `Resolve()` executes `auto res = co_await *event;` with **no timeout timer** (only cancelled when the entire `DnsForwarder` stops).
   - Under WinDivert `dnscache` hijacking, every dropped upstream DNS packet causes Windows `dnscache` to retransmit 1s, 2s, 4s later. Each retransmission spawns a new `DnsRequest-<id>` child fiber in `DnsRouter::_RequestFibers` ([src/dns/DnsRouter.cpp](../../../src/dns/DnsRouter.cpp)) and inserts a new entry into `DnsUpstream::_PendingQueries` that **never completes and leaks until `StopDnsForwarder()`**.
   - After 65,535 lost queries, `_NextTxId` wraps around and overwrites hung `_PendingQueries` entries without waking their waiting fibers.

---

## Proposed Solution

1. **Collision-Safe Transaction ID Allocation**:
   - In `GenerateTxId()`, skip any `txId` currently present in `_PendingQueries` (returning an error if all 65,535 IDs are exhausted) so wrap-around can never silently overwrite an active `PendingQuery`.

2. **Per-Server Attempt Timeout & True Sequential Failover**:
   - For each `target` in `targets`:
     1. Allocate (or reuse) `clientTxId` and send the query via `_Socket.async_send_to(...)`. If `async_send_to` returns an immediate local error, continue to the next `target`.
     2. Await `Omni::Fiber::Select` across:
        - `*event` (upstream response arrived -> return response immediately),
        - `cancel.GetFiberCancelEvent()` (router shutdown -> clean up `_PendingQueries` and return `ECANCELED`),
        - `boost::asio::steady_timer` (per-attempt timeout, e.g., `2000ms` -> continue loop to try the next server in `targets`).
   - If all servers in `targets` fail or time out, erase `_PendingQueries[clientTxId]` and return `std::make_error_code(std::errc::timed_out)` (causing `DnsRouter` to emit `ServFail` and `OnDnsQueryResult` with empty results, and allowing the child fiber to exit and be reaped cleanly).

---

## Open Questions

1. Should the per-attempt UDP timeout be fixed (e.g., `2000ms` per server) or configurable in `DnsUpstreamConfiguration`?
2. When failing over from `targets[0]` to `targets[1]` after a timeout, should `Resolve()` keep the same `clientTxId` (so a late reply from `targets[0]` can still satisfy the query while waiting on `targets[1]`)? *(Keeping the same `clientTxId` across retries for the same query is standard and lowers latency on jittery links.)*

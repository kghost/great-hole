> **Closed — Won't Fix (Enforced Lifecycle Ordering)**:
> The DNS forwarder is required to be started **before** `StartVpn()` and stopped **after** `StopVpn()` (see [src/interface/README.md](../../../../src/interface/README.md)). Because `ConnectionTracker` starts empty on `StartVpn()` and is cleared on `StopVpn()`, `dnscache` cannot accumulate stale `Mark::Bypass` entries before `StartDnsForwarder()` or retain `Mark::DnsForward` entries after `StopDnsForwarder()`. Runtime user policy invalidation is tracked separately in [per-process-policy-routing](../../../todo/per-process-policy-routing/README.md).

# Problem: Stale `Bypass` / `Discard` Conntrack Entries Across `DnsForwarder` & Policy Changes

## Problem Statement

In [src/application/VpnClient.cpp](../../../../src/application/VpnClient.cpp), `VpnClient::Mark::Validate()` always returns `true` for `Mark::Bypass` and `Mark::Discard`:

```cpp
[](const Bypass&) -> bool { return true; },
[](const Discard&) -> bool { return true; },
```

When `VpnClient` (`StartVpn()`) is started **before** `StartDnsForwarder()` — or across a `StopDnsForwarder()` -> `StartDnsForwarder()` reconfiguration while the VPN remains active — existing `dnscache` flows are already cached in `ConnectionTracker` ([src/application/ConnectionTracker.cpp](../../../../src/application/ConnectionTracker.cpp)) with `Mark::Bypass`:

1. **Persistent DoH connections (`TCP:443` / `UDP:443`)**: Windows `dnscache` keeps long-lived HTTP/2 (`TCP:443`, `EstablishedTimeout = 1200s` / 20 minutes) and HTTP/3 (`UDP:443`, `30s` refreshed on every query) connections open to DoH resolvers.
2. **Reused UDP sockets (`UDP:53`)**: Active UDP 5-tuples remain valid for `30s` (refreshed on each packet).

Even though `StartDnsForwarder()` calls `FlushWindowsDnsCache()` ([src/windows/Interface.cpp](../../../../src/windows/Interface.cpp)), `ConnectionTracker` is never invalidated, so `dnscache` continues sending DNS/DoH queries over its cached `Mark::Bypass` flows for up to 20 minutes, bypassing `DnsEndpointListener` and `DohAction`.

*(The same staleness also affects `AddPathPolicy`, `RemovePathPolicy`, `ClearPathRegistry`, and `AddProcessPolicy` when user routing rules change while flows are active.)*

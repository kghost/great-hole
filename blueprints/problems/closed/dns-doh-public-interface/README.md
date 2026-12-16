# Problem: Public `PlatformInterface` Configuration for `DohAction` & `Listeners`

- **Severity**: `High`
- **Complexity**: `Low`
- **Impact**: `API Gap` · `Round-Trip Assert`
- **Area**: `interface` · `dns` · `windows`
- **Status**: `Resolved`

## Problem Statement

There is a mismatch between [blueprints/done/dnscache-windivert-hijack/PLAN.md](../../../done/dnscache-windivert-hijack/PLAN.md), [src/interface/InterfaceCommonTypes.hpp](../../../../src/interface/InterfaceCommonTypes.hpp), and [src/windows/Interface.cpp](../../../../src/windows/Interface.cpp) regarding how `DohAction` and `Listeners` are configured through the public `PlatformInterface`:

1. **`DohAction` cannot be configured on Windows via `PlatformInterface::StartDnsForwarder()`**:
   - `PLAN.md` Step 3 originally specified adding `PolicyRule::RoutingAction DohAction = PolicyRule::ByPassRoute{};` to `DnsForwarderConfiguration`, but the implementation placed `DohAction` exclusively inside `DnsEndpointListenerConfiguration`.
   - Meanwhile, Windows `PlatformImpl::StartDnsForwarder()` asserts `assert(config.Listeners.empty());` and unconditionally injects `DnsEndpointListenerConfiguration{.DnsCacheSplitRule = context.DnsCacheSplitRule}` with the default `DohAction = ByPassRoute{}`.
   - As a result, external Windows callers cannot configure `DohAction` (`DiscardRoute` or `EndpointRoute`) at all without tripping the debug assertion (and cannot construct a valid `DnsCacheSplitRule` even in release builds).

2. **`GetDnsForwarderConfiguration()` round-trip triggers an assertion failure**:
   - `DnsForwarder::GetConfiguration()` returns `Listeners` populated with the injected `DnsEndpointListenerConfiguration`.
   - Passing `platform->GetDnsForwarderConfiguration()` back into `platform->StartDnsForwarder(cfg, callbacks)` immediately aborts on `assert(config.Listeners.empty())`.

3. **Internal `gh::VpnSplitRule` leaked into public `src/interface`**:
   - `Interface::DnsEndpointListenerConfiguration` exposes `std::weak_ptr<gh::VpnSplitRule> DnsCacheSplitRule` in `InterfaceCommonTypes.hpp`. `gh::VpnSplitRule` is an internal `src/application` type that external UI/FFI consumers of `PlatformInterface` cannot construct or inspect.

4. **Documentation gaps**:
   - [src/interface/README.md](../../../../src/interface/README.md) does not document Windows' `Listeners.empty()` constraint or `DohAction` usage, and `PLAN.md` still shows mixed Step 3 vs Step 4 definitions.

---

## Proposed Design Options

### Option A (Recommended): Move `DohAction` to `DnsForwarderConfiguration` & Keep Split Rules Internal
- In [src/interface/InterfaceCommonTypes.hpp](../../../../src/interface/InterfaceCommonTypes.hpp):
  - Add `PolicyRule::RoutingAction DohAction = PolicyRule::ByPassRoute{};` directly to `DnsForwarderConfiguration`.
  - Revert `DnsForwarderConfiguration::Listeners` to `std::vector<DnsListenerConfiguration>` (for UDP socket listeners used by standalone tools / non-WinDivert platforms) and remove `DnsEndpointListenerConfiguration` (and `std::weak_ptr<VpnSplitRule>`) from the public header.
- In [src/dns/DnsForwarder.hpp](../../../../src/dns/DnsForwarder.hpp):
  - Accept an optional `std::weak_ptr<VpnSplitRule> dnsCacheSplitRule = {}` parameter in `DnsForwarder`'s C++ constructor (alongside `vpnSplitRule`). When provided, `DnsForwarder` instantiates `DnsEndpointListener` internally with `config.DohAction`.
- **Result**:
  - Windows callers pass `Listeners = {}` and set `config.DohAction` (`ByPassRoute`, `DiscardRoute`, or `EndpointRoute`) cleanly.
  - `GetDnsForwarderConfiguration()` preserves `DohAction` and keeps `Listeners` empty on Windows, so round-tripping into `StartDnsForwarder()` works without assertions.
  - `src/interface` remains clean of internal `VpnSplitRule` wiring.

### Option B: Keep `Listeners` Variant, Remove `DnsCacheSplitRule` From Public Struct
- Keep `std::variant<DnsListenerConfiguration, DnsEndpointListenerConfiguration>` in `DnsForwarderConfiguration::Listeners`, but remove `std::weak_ptr<VpnSplitRule> DnsCacheSplitRule` from `Interface::DnsEndpointListenerConfiguration` (passing `dnsCacheSplitRule` via `DnsForwarder`'s constructor).
- In Windows `PlatformImpl::StartDnsForwarder()`, allow zero or one `DnsEndpointListenerConfiguration` in `config.Listeners` (inserting a default `DnsEndpointListenerConfiguration{}` only when `Listeners.empty()`, and returning an error if `DnsListenerConfiguration` is passed on Windows).

---

## Resolution

Moved `DohAction` onto `DnsForwarderConfiguration` and `DnsCacheSplitRule` out of `DnsEndpointListenerConfiguration` (leaving `DnsEndpointListenerConfiguration` as an empty tag struct):

- In [src/interface/InterfaceCommonTypes.hpp](../../../../src/interface/InterfaceCommonTypes.hpp):
  - `DnsEndpointListenerConfiguration` is an empty tag (`struct DnsEndpointListenerConfiguration {};`), removing `DnsCacheSplitRule` and `DohAction` from it.
  - `PolicyRule::RoutingAction DohAction = PolicyRule::ByPassRoute{};` is on `DnsForwarderConfiguration`.
- In [src/dns/DnsForwarder.hpp](../../../../src/dns/DnsForwarder.hpp) / [src/dns/DnsForwarder.cpp](../../../../src/dns/DnsForwarder.cpp) and [src/dns/DnsEndpointListener.hpp](../../../../src/dns/DnsEndpointListener.hpp):
  - `DnsForwarder` accepts `std::weak_ptr<VpnSplitRule> dnsCacheSplitRule = {}` in its constructor, stores `config.DohAction`, and wires both into `DnsEndpointListener` when `DnsEndpointListenerConfiguration{}` is present in `Listeners`.
  - `DnsForwarder::GetConfiguration()` preserves `DohAction` and `Listeners` for clean round-tripping.
- In [src/windows/Interface.cpp](../../../../src/windows/Interface.cpp), `PlatformImpl::StartDnsForwarder()` removed `assert(config.Listeners.empty())`, accepts 0 or 1 `DnsEndpointListenerConfiguration{}` (returning `std::errc::invalid_argument` otherwise), and passes `context.DnsCacheSplitRule` to `DnsForwarder`.
- Updated [src/interface/README.md](../../../../src/interface/README.md) to document Windows listener rules and `DohAction` configuration.

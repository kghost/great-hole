> **Closed — Fixed**:
> - `VpnClient::DoGracefulStop()` now stops `TunSide` (`_RunningContext->TunSide->Stop()`, closing `TunSideEndpoint::_Pipe`) immediately after `TunPipeline->Stop()` and before stopping `_Sessions` and `DnsPipelines`, preventing 1-element `Pipe` deadlocks during shutdown; the dead `DnsPipelines` cleanup loop in `VpnClient::DoStart()` was also removed.
> - `~ChannelSideEndpoint()`, `~TunSideEndpoint()`, and `~DnsEndpointListener()` now close their `Omni::Fiber::Pipe` instances via `GetConsumer().DiscardAndClose()` if `!IsClosed()`, preventing `~Pipe()` debug assertions when destroyed without `Start()`/`Stop()`.
> - `Pipeline::RunDirection()` now handles `errWrite == Error(AppErrorCategory::kEndOfStream)` cleanly by logging EoF and breaking out of the loop instead of throwing `std::system_error`.

# Problem: `VpnClient` Shutdown Deadlock & Unstarted `~Pipe()` Safety

- **Severity**: `High`
- **Complexity**: `Low`
- **Impact**: `Shutdown Deadlock` · `Debug Abort`
- **Area**: `application` · `core` · `dns`
- **Status**: `Closed (Fixed)`

> *(The `StopDnsForwarder()` hot-stop `DnsPipelines` retention / `Pipeline::Write` EOF issue was moved to [dns-forwarder-hot-stop-invalidation](../dns-forwarder-hot-stop-invalidation/README.md).)*

## Problem Statement

Two lifecycle hazards remain in how `VpnClient` and `DnsEndpointListener` manage `Omni::Fiber::Pipe<Packet>`:

### 1. Shutdown Deadlock in `VpnClient::DoGracefulStop()` Due to 1-Element `Pipe` Ordering
- `Omni::Fiber::Pipe<T>` ([libs/omni-fiber/Pipe.hpp](../../../../libs/omni-fiber/Pipe.hpp)) has a capacity of **1 element**, and `Producer::Put()` suspends without cancellation whenever `_Data` holds an unconsumed item.
- `VpnClient::DoGracefulStop()` ([src/application/VpnClient.cpp](../../../../src/application/VpnClient.cpp)) stops `TunPipeline` first — terminating the sole consumer of `TunSideEndpoint::_Pipe` — **before** stopping `Sessions` and `DnsPipelines`, while `TunSide->Stop()` (`_Pipe.GetConsumer().DiscardAndClose()`) is called only *after* joining them.
- Because `DnsForwarder` stays active across `StopVpn()`, if two in-flight DNS replies arrive during shutdown (the first fills `TunSideEndpoint::_Pipe` and the second blocks `DnsPipeline`'s backward fiber inside `ChannelSideEndpoint::Write` -> `TunSide->PushIncoming`), `co_await entry.DnsPipeline->Stop()` (`Join(_Fiber2)`) **deadlocks forever**. (The same ordering hazard applies to `VpnClientSession` pipelines.)
- Minor cleanup: `VpnClient::DoStart()` also contains a dead, mis-indented `DnsPipelines` cleanup loop when `TunPipeline->Start()` fails (where `DnsPipelines` is guaranteed empty).

### 2. `~Pipe()` Assertion Crash When Destroyed Without `Start()` -> `Stop()`
- `Omni::Fiber::Pipe::~Pipe()` asserts `std::holds_alternative<Closed>(_Data)`.
- `DnsEndpointListener` is constructed inside `DnsForwarder`'s constructor, while `_QueryPipe` and `_ResponsePipe` are only closed inside `DoGracefulStop()`. If an upstream or earlier listener fails during `DnsForwarder::DoStart()` (or `DnsForwarder` is destroyed without `Start()`), `~DnsEndpointListener()` destroys unclosed `Pipe`s and aborts in debug builds.
- The same issue applies to `VpnClient::TunSideEndpoint` if `VpnClient::DoStart()` fails before `TunSide->Start()`.

---

## Proposed Solution

1. **`VpnClient::DoGracefulStop()` Ordering**: Stop `TunSide` (closing `TunSideEndpoint::_Pipe`) **immediately after** `TunPipeline->Stop()` and **before** stopping `Sessions` and `DnsPipelines`; remove the dead `DnsPipelines` loop in `VpnClient::DoStart()`.
2. **Destructor `Pipe` Closure**: In `~DnsEndpointListener()`, `~TunSideEndpoint()`, and `~ChannelSideEndpoint()`, call `GetConsumer().DiscardAndClose()` if `!IsClosed()`.
3. **`Pipeline::RunDirection` `Write()` EOF**: Handle `errWrite == Error(AppErrorCategory::kEndOfStream)` with a clean `break;` (matching `Read()`) rather than throwing `std::system_error`.

> **Closed — Won't Fix (Enforced Lifecycle Ordering)**:
> The DNS forwarder is required to be started **before** `StartVpn()` and stopped **after** `StopVpn()` (see [src/interface/README.md](../../../../src/interface/README.md)). Because `StopVpn()` (`VpnClient::DoGracefulStop()`) stops and clears `_RunningContext->DnsPipelines` and `ConnectionTracker` before `StopDnsForwarder()` runs, `DnsEndpointListener::Write()` is never called after `DnsForwarder` stops and stale `DnsPipelines` entries cannot accumulate across `DnsForwarder` restarts.
>
> *(Note: [PlatformImpl::StopEngineContext()](../../../../src/windows/Interface.cpp) still needs to stop `context.Client` before `context.DnsForwarder` if `StopEngine()` is called while the VPN is active.)*

# Problem: Strong `shared_ptr` Retention Breaks `StopDnsForwarder()` Invalidation & Crashes `Pipeline`

## Problem Statement

- In [src/application/VpnClient.cpp](../../../../src/application/VpnClient.cpp) (`GetOrCreateDnsChannelSide`), `VpnClient` lazily creates a `ChannelSideEndpoint` and a `gh::Pipeline(channelSide, noFilters, listener)` stored in `_RunningContext->DnsPipelines` ([src/application/VpnClient.hpp](../../../../src/application/VpnClient.hpp)).
- `gh::Pipeline` ([src/core/Pipeline.cpp](../../../../src/core/Pipeline.cpp)) stores a **strong `std::shared_ptr<Endpoint> _Ep2`** to `DnsEndpointListener` (and holds a strong `std::shared_ptr<Endpoint>` on the stack of `RunDirection`).
- If `StopDnsForwarder()` runs while `VpnClient` remains active:
  1. `DnsForwarder::DoGracefulStop()` stops `DnsEndpointListener` (closing `_QueryPipe` and `_ResponsePipe`) and clears `_Listeners`, **but `DnsPipeline::_Ep2` keeps the stopped `DnsEndpointListener` alive in memory** until `StopVpn()`.
  2. Because `DnsEndpointListener` is not destroyed, `VpnClient::Mark::DnsForward::Validate()` (`!dnsForward.Listener.expired()`) **continues returning `true`** (unlike `Mark::RouteVia`, which checks `State::kRunning`).
  3. Any subsequent packet matching a cached `Mark::DnsForward` conntrack entry (or an in-flight packet racing with `StopDnsForwarder()`) is pushed into `ChannelSideEndpoint` and written by `DnsPipeline` to `DnsEndpointListener::Write()`, which returns `Error(AppErrorCategory::kEndOfStream)` ([src/dns/DnsEndpointListener.cpp](../../../../src/dns/DnsEndpointListener.cpp)).
  4. `Pipeline::RunDirection` only handles `kEndOfStream` on `input->Read()`, **not** on `output->Write()`, and `Pipeline::IsCritical()` returns `true` for `AppErrorCategory` — **throwing an uncaught `std::system_error("Pipeline write error")`** inside the pipeline fiber.
  5. Repeated `StartDnsForwarder()` / `StopDnsForwarder()` cycles while `VpnClient` is running also accumulate stale entries in `_RunningContext->DnsPipelines`.

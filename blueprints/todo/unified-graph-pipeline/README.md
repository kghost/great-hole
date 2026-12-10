# TODO: Unified Multi-Input / Multi-Output Graph Pipeline

## Problem Statement

Currently, `gh::Pipeline` ([src/core/Pipeline.hpp](../../../src/core/Pipeline.hpp)) is strictly a point-to-point, 2-endpoint bidirectional pipe (`Endpoint A <-> [Filters] <-> Endpoint B`).

Because `VpnClient` multiplexes a single OS endpoint (`EndpointWinDivert` / `EndpointTun`) across multiple VPN sessions (`UdpDynMux::Channel`) and local service endpoints (`DnsEndpointListener`), it has to stitch multiple `Pipeline` instances together using synthetic internal endpoints and extra `Omni::Fiber::Pipe<Packet>` hops:

```
EndpointWinDivert <── TunPipeline ──> TunSideEndpoint
                                          │
                 ┌────────────────────────┼────────────────────────┐
                 ▼ (Pipe)                 ▼ (Pipe)                 ▼ (Pipe)
        ChannelSideEndpoint 1    ChannelSideEndpoint 2    ChannelSideEndpoint (DNS)
                 │                        │                        │
        SessionPipeline 1        SessionPipeline 2           DnsPipeline
          (+ FilterXor)            (+ FilterXor)             (no filters)
                 │                        │                        │
                 ▼                        ▼                        ▼
            VPN Channel 1            VPN Channel 2        DnsEndpointListener
```

### Pain Points
1. **Redundant internal proxy endpoints**: `TunSideEndpoint` and `ChannelSideEndpoint` exist solely to bridge between 1-to-1 `Pipeline`s.
2. **Extra fiber hops & queue latency**: Every packet crosses multiple `Omni::Fiber::Pipe` hops and fiber context switches (e.g., `TunPipeline` → `TunSideEndpoint` → `ChannelSideEndpoint` → `SessionPipeline` → `Channel`).
3. **Complex lifecycle & shutdown ordering**: Stopping an endpoint (`DnsEndpointListener`, `VpnClientSession`) requires carefully coordinating multiple `Pipeline` instances and `PipielineUsageCounter`s to avoid deadlocks or orphaned fibers.
4. **Rigid filter placement**: Filters can only be attached linearly between two endpoints rather than per-branch or as composable nodes (e.g., PCAP tap, metrics, per-session encryption, SNAT).

---

## Proposed Architecture: Single Multi-Input / Multi-Output Node Pipeline

Replace multiple 1-to-1 `Pipeline`s and internal proxy endpoints with a single **node-based packet pipeline (graph)** where each node has well-defined input/output ports and executes directly in the pipeline's fiber runtime:

```mermaid
flowchart LR
    OS["EndpointNode<br/>(WinDivert / TUN)"] <--> Conntrack["RoutingNode<br/>(ConnectionTracker + Policy)"]

    Conntrack <--> Filter1["FilterNode<br/>(FilterXor)"]
    Filter1 <--> Ch1["EndpointNode<br/>(VPN Channel 1)"]

    Conntrack <--> Filter2["FilterNode<br/>(FilterXor)"]
    Filter2 <--> Ch2["EndpointNode<br/>(VPN Channel 2)"]

    Conntrack <--> Dns["EndpointNode<br/>(DnsEndpointListener)"]
```

### Node Types
1. **Endpoint Node (`EndpointNode`)**:
   - Wraps an external `gh::Endpoint` (`EndpointWinDivert`, `EndpointTun`, `UdpDynMux::Channel`, `DnsEndpointListener`).
   - Owns a single reader fiber (pulling packets via `Endpoint::Read` into the graph) and exposes a write sink (`Endpoint::Write`).
2. **Routing Node (`RoutingNode`)**:
   - Multi-input / multi-output demultiplexer and multiplexer.
   - Evaluates `ConnectionTracker` + `RoutingMode` / `PolicyRule` on outbound packets and dispatches directly to the target downstream port (VPN branch, DNS branch, bypass, or discard) with zero intermediate proxy endpoints.
   - On inbound packets from any downstream branch, performs reverse-SNAT / `ConnectionDirectionInput` lookup and forwards directly to the OS `EndpointNode`.
3. **Filter / Transform Node (`FilterNode`)**:
   - Single-input / single-output synchronous or async packet transformer (`FilterXor`, future AEAD encryption, compression, MTU clamping, PCAPNG tap, traffic stats).
   - Zero-copy in-place `Packet` mutation; can be chained inline on any branch without spawning extra fibers.
4. **Control / Tap Nodes (Optional)**:
   - Observability taps (PCAP writer, per-branch byte/packet counters) attached cleanly as pass-through nodes.

---

## Key Design Goals & Challenges

- **Zero-copy, minimal fiber hops**: Inline synchronous nodes (`RoutingNode`, `FilterNode`) execute directly on the ingress fiber without queuing through intermediate `Omni::Fiber::Pipe`s; only true async I/O boundaries (`EndpointNode::Read`/`Write`) suspend.
- **Dynamic graph mutation**:
  - Dynamically attach/detach `EndpointNode` branches at runtime (e.g., `StartEndpoint` / `StopEndpoint`, `StartDnsForwarder` / `StopDnsForwarder`, Android `MigrateTun`) safely on the single-threaded Asio/OmniFiber executor.
  - When a branch detaches or hits `kEndOfStream`, cleanly cancel its ingress fiber and remove its port from `RoutingNode` without affecting other active branches.
- **Backpressure & cancellation**:
  - Per-branch bounded buffering or direct backpressure to avoid one slow VPN channel stalling `DnsEndpointListener` or other channels.
  - Unified `Cancel` propagation on pipeline shutdown so all endpoint reader fibers exit deterministically.
- **Clean migration path**:
  1. Design the `PipelineNode` / `PipelineGraph` abstraction in `src/core/` with unit tests using `MockEndpoint`.
  2. Port `VpnClient` from `TunPipeline` + `TunSideEndpoint` + `ChannelSideEndpoint` + `SessionPipeline` + `DnsPipelines` to a single `PipelineGraph`.
  3. Verify all existing `TestVpnClient`, `TestRoutingMode`, and `DnsForwarderTest` suites pass under ASAN and benchmark packet latency/throughput.

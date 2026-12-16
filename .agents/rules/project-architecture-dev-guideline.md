---
trigger: model_decision
description: "Project architecture and module structure guidelines: use external READMEs for usage and internal DESIGN.md for implementation details. Prioritize reading documentation before development, and keep documents updated."
---

# GreatHole Module Documentation & Architecture Rules

To maintain high development velocity and clear abstraction boundaries, developers and agents must interact with each module and submodule using a documentation-first approach. 

Documentation in this project is split into two categories based on target audience and purpose:

1. **`README.md` (External Reference)**
   - **Target**: Consumers of the module.
   - **Focus**: External usage, public APIs, integration guidelines, and configuration options.
   - **Goal**: Help users utilize the module's public interfaces without needing to understand its internal structure.

2. **`DESIGN.md` (Internal Knowledge)**
   - **Target**: Developers or agents modifying the module itself.
   - **Focus**: Internal architecture, design decisions, data structures, state machines, protocol specs, and implementation details.
   - **Goal**: Help developers quickly understand the inner workings of the module and catch up on design choices.

---

## Guidelines for Submodule Exploration & Updates

- **Read Documentation Before Development**:
  - Prioritize reading `README.md` to understand how to interact with the module.
  - Read `DESIGN.md` to understand the internal mechanisms, structures, and assumptions of the module before starting development.
  - Avoid defaulting to auditing raw source files.

- **Justify Source Code Audits & Update Docs**:
  - If you find that the documentation (`README.md` or `DESIGN.md`) lacks necessary details and you are forced to inspect raw implementation source code, you must explicitly explain in your response why you had to read the code.
  - You **must** also update the module's `README.md` (if the missing details concern external usage/APIs) or `DESIGN.md` (if they concern internal implementation) with your findings so that future agents do not have to perform the same raw source code lookup.

- **Mandatory Updates & Documentation Creation**:
  - **Create Missing Docs**: If you are working on a module that is missing its `README.md` (for external usage) or `DESIGN.md` (for internal design details), you **must** create these missing files.
  - **Append to References**: Whenever you create or add a new `README.md` or `DESIGN.md` to a module, you **must** append its link to the **Key References in the Project** section of this guideline file.
  - **For Public Interface Changes**: If your changes modify the public APIs, usage patterns, or configuration, you must update `README.md` (or create it if it doesn't exist).
  - **For Implementation Changes**: If you modify the internal structure, protocols, state machines, or discover details that were previously undocumented, you **must** update `DESIGN.md` (or create it if it doesn't exist) before finishing development. This ensures future agents can read it to quickly catch up.
  - **Capture Insights**: Any internal insights gained from raw source code auditing should be captured and written back into `DESIGN.md`.

---

## Key References in the Project

- **libs/omni-fiber**:
  - [libs/omni-fiber/README.md](../../libs/omni-fiber/README.md) - Public API guidelines (concurrency, fiber lifecycle, joining policies).
  - [libs/omni-fiber/DESIGN.md](../../libs/omni-fiber/DESIGN.md) - Internal design specs (scheduling, state machines, symmetric transfer).
- **libs/omni-timetravel**:
  - [libs/omni-timetravel/README.md](../../libs/omni-timetravel/README.md) - Public API reference (time virtualization, event loop integration).
  - [libs/omni-timetravel/DESIGN.md](../../libs/omni-timetravel/DESIGN.md) - Internal design specs (time namespaces, robust IPC protocol, Stop-Warp-Continue model).
- **src/interface**:
  - [src/interface/README.md](../../src/interface/README.md) - Public C++23 platform interface (`PlatformInterface`, `PlatformInterfaceWin32`), shared types, callbacks, and CMake integration.
  - [src/interface/DESIGN.md](../../src/interface/DESIGN.md) - Internal design specs for dependency layering, opaque handles, conditional Win32 inheritance, DLL visibility, and build-time version injection.
- **src/base**:
  - [src/base/README.md](../../src/base/README.md) - ServiceBase subclassing interface and thread-safety details.
  - [src/base/DESIGN.md](../../src/base/DESIGN.md) - Internal design details and ServiceContextPtr race protection.
- **src/core**:
  - [src/core/README.md](../../src/core/README.md) - Public APIs and abstractions for the core network modules including Endpoints, Pipelines, Filters, and PacketBuilder.
  - [src/core/DESIGN.md](../../src/core/DESIGN.md) - Internal architectures, dynamic multiplexing protocol, state machines, and implementation details.
- **src/core/windows**:
  - [src/core/windows/README.md](../../src/core/windows/README.md) - Public APIs and integration guidelines for Windows WinDivert packet capture.
  - [src/core/windows/DESIGN.md](../../src/core/windows/DESIGN.md) - Internal architecture of the Windows WinDivert module, detailing packet filter rules and asynchronous integration.
- **src/application**:
  - [src/application/README.md](../../src/application/README.md) - Public APIs and integration guidelines for connection tracking, VPN server, and multi-channel VPN client.
  - [src/application/DESIGN.md](../../src/application/DESIGN.md) - Internal architecture of the application module, detailing ConnectionTracker tables, timeouts, and ICMP matching.
- **src/windows**:
  - [src/windows/README.md](../../src/windows/README.md) - Public FFI bindings, Rust-CXX specifications, and integration instructions.
  - [src/windows/DESIGN.md](../../src/windows/DESIGN.md) - Threading model, wrapper classes, memory management, and roadmap for the bridge.
- **src/windows/flow**:
  - [src/windows/flow/README.md](../../src/windows/flow/README.md) - Public APIs and interface guidelines for Windows WinDivert flow sniffer.
  - [src/windows/flow/DESIGN.md](../../src/windows/flow/DESIGN.md) - Internal design, cancellation handling, and flow parsing algorithms.
- **src/windows/policy**:
  - [src/windows/policy/README.md](../../src/windows/policy/README.md) - Public FFI APIs and integration guidelines for routing policy engine.
  - [src/windows/policy/DESIGN.md](../../src/windows/policy/DESIGN.md) - Internal design, process tree tracking, flow cache mapping, and policy resolution algorithms.
- **src/windows/network**:
  - [src/windows/network/README.md](../../src/windows/network/README.md) - Public APIs and usage guidelines for Windows interface and IP address monitoring.
  - [src/windows/network/DESIGN.md](../../src/windows/network/DESIGN.md) - Internal design, IP Helper integration, fiber event queue bridging, and state caching algorithms.
- **src/windows/dns**:
  - [src/windows/dns/README.md](../../src/windows/dns/README.md) - Public APIs and integration guidelines for Windows WinDivert DNS glue (`WinDivertDnsBridge`).
  - [src/windows/dns/DESIGN.md](../../src/windows/dns/DESIGN.md) - Internal architecture for `dnscache` `SplitRoute` handling, per-process `ProcessPolicy::Dns` `FullNat` redirection, and `DnsForwarder` lifecycle coordination.
- **src/windows/utils**:
  - [src/windows/utils/README.md](../../src/windows/utils/README.md) - Public APIs and usage guidelines for Windows utility helpers (AutoHandle, Process, Strings).
  - [src/windows/utils/DESIGN.md](../../src/windows/utils/DESIGN.md) - Internal design specs for AutoHandle RAII handle wrapper and process/string utilities.
- **src/resolvers**:
  - [src/resolvers/README.md](../../src/resolvers/README.md) - Public APIs and usage guidelines for DNS and endpoint resolvers.
  - [src/resolvers/DESIGN.md](../../src/resolvers/DESIGN.md) - Internal design specs for c-ares wrapper, RunChannel implementation, and event loop integration.
- **src/dns**:
  - [src/dns/README.md](../../src/dns/README.md) - Public APIs and usage guidelines for multi-client DNS Forwarder service.
  - [src/dns/DESIGN.md](../../src/dns/DESIGN.md) - Internal architecture design specs for DNS packet parser, router, per-client fixed local port binding, cache, and validator.
- **src/dns/tools**:
  - [src/dns/tools/README.md](../../src/dns/tools/README.md) - Usage, configuration, and build guidelines for the standalone DNS forwarder tool.
- **src/android**:
  - [src/android/README.md](../../src/android/README.md) - Android CMake targets, dependency/workflow build instructions, and JNI contract reference.
  - [src/android/DESIGN.md](../../src/android/DESIGN.md) - Internal layering between `great-hole-android` (`PlatformImpl`) and `androidhole_dataplane` (`JniSession`), threading, and lifecycle.

# GreatHole Android Module — Internal Design

This document describes the internal architecture of `src/android` (`great-hole-android` and `androidhole_dataplane`).

---

## 1. Layering & Separation of Concerns

`src/android` is split into two CMake targets so the JNI layer stays decoupled from internal `application`/`core`/`omni-fiber` types:

1. **`great-hole-android` (`Interface.cpp`)**:
   - Implements `gh::Interface::PlatformImpl` (inheriting `PlatformInterface`, which inherits `PlatformInterfaceAndroid` on `__ANDROID__`) and `gh::Interface::CreatePlatform()`.
   - Owns a `boost::asio::io_context`, a dedicated worker `std::thread` running `Omni::Fiber::Manager`, and an `Omni::Fiber::ExternalQueue<BridgeTask>`.
   - Marshals synchronous `PlatformInterface` / `PlatformInterfaceAndroid` calls onto the fiber event loop using `std::promise`/`std::future`.
   - Adapts `VpnPolicyResolverCallback` (`ConnectionTracker::ConnectionKey`) to `gh::Interface::FlowPolicyResolver::ResolveFlow(...)` via `PolicyResolverAdapter`, and constructs `gh::VpnClient` with a `gh::RoutingModeAndroid` (`RoutingModeAndroid.hpp/.cpp`, inheriting `RoutingModeTun` and managing Android's `tunFd` lifecycle for `Start` and `MigrateTun`).
   - Stubs `StartVpn(addresses, ...)` and DNS forwarder methods (`StartDnsForwarder`, `StopDnsForwarder`, `GetDnsForwarderConfiguration`) with `std::errc::not_supported` / empty config, as Android uses `StartVpnWithFd` and `MigrateTun`.

2. **`androidhole_dataplane` (`JniTunnelDataPlaneNative.cpp`)**:
   - Depends only on `great-hole-interface` (via `great-hole-android`), `Boost::log` (for `AndroidLogBackend` routing logs to `__android_log_write`), `c-ares` (`ares_library_init_jvm` / `ares_library_init_android`), and JNI.
   - `JniSession` implements `Interface::DataPlaneCallbacks` and `Interface::FlowPolicyResolver`, holds `std::shared_ptr<Interface::PlatformInterface>`, and maintains a mutex-guarded `_EndpointMap` mapping `jlong` endpoint handles to `Interface::VpnEndpoint` (`std::weak_ptr`).

---

## 2. Lifecycle & Threading

- `JNI_OnLoad` caches `JavaVM*`, initializes `AndroidLogBackend`, calls `ares_library_init_jvm(jvm)`, and resolves `TunnelDataPlaneCallbacks` method IDs.
- `GetVersion` is a stateless JNI entry point that returns `gh::Interface::PlatformInterface::GetVersion()` as a `jstring` without requiring a `JniSession`.
- `nativeCreate` constructs `JniSession`, which calls `ares_library_init_android(connectivityManager)`, creates `_Platform = Interface::CreatePlatform(*this)`, registers `*this` as the `FlowPolicyResolver`, and calls `_Platform->StartEngine()`.
- `nativeAddEndpoint` calls `AddEndpoint` followed immediately by `StartEndpoint` to preserve the existing JNI contract where `nativeStartEndpoint` and `nativeStopEndpoint` are no-ops.
- `nativeStop` / `nativeDestroy` idempotently call `StopVpn()` and `StopEngine()`, then release `_Platform` and JNI global references.

# GreatHole Android Module

`src/android` provides the Android `gh::Interface::PlatformInterface` implementation (`great-hole-android`) and the JNI shared library (`libandroidhole_dataplane.so`) consumed by the Android VPN application (`AndroidHole`).

---

## 1. CMake Targets

- **`great-hole-android`** (`STATIC`): Implements `gh::Interface::CreatePlatform()` and `PlatformInterface` / `PlatformInterfaceAndroid` in [Interface.cpp](Interface.cpp), bridging synchronous `PlatformInterface` calls onto `TunnelDataPlane` (`great-hole-application`). Exposes `great-hole-interface` as a `PUBLIC` dependency.
- **`androidhole_dataplane`** (`SHARED`, outputs `libandroidhole_dataplane.so`): Thin JNI wrapper ([JniTunnelDataPlaneNative.cpp](JniTunnelDataPlaneNative.cpp)) that links `great-hole-android` and exports only `JNI_OnLoad`, `JNI_OnUnload`, and `Java_*` symbols via [androidhole_dataplane.map](androidhole_dataplane.map).

---

## 2. Building Dependencies & Shared Library

1. Cross-compile `c-ares` and `Boost` for Android ABIs using [build_deps.sh](build_deps.sh):
   ```bash
   src/android/build_deps.sh
   ```
2. Build via the predefined CMake workflows:
   ```bash
   cmake --workflow --preset android-arm64-v8a-debug
   cmake --workflow --preset android-arm64-v8a-release
   cmake --workflow --preset android-x86_64-debug
   cmake --workflow --preset android-x86_64-release
   ```

---

## 3. JNI Contract

The Java/Kotlin JNI contract, handle lifecycle, `tunFd` ownership rules, and `TunnelDataPlaneCallbacks` signatures are documented in [data-plane-jni.md](data-plane-jni.md).

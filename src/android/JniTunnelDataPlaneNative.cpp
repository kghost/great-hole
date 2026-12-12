#include "info_kghost_android_hole_vpn_dataplane_JniTunnelDataPlaneNative.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#include <android/log.h>
#include <ares.h>
#include <boost/log/core.hpp>
#include <boost/log/sinks/basic_sink_backend.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/trivial.hpp>
#include <boost/make_shared.hpp>
#include <jni.h>

#include "Interface.hpp"
#include "InterfaceCommonTypes.hpp"

static JavaVM* g_JavaVM = nullptr;
static jclass g_CallbacksClass = nullptr;
static jmethodID g_MidFindTunnelForFlow = nullptr;
static jmethodID g_MidOnTunnelStateChanged = nullptr;
static jmethodID g_MidOnVpnStateChanged = nullptr;

namespace gh {

namespace {

auto ToMappedV6Bytes(const Interface::IpAddress& addr) -> std::array<uint8_t, 16> {
  if (const auto* v4 = std::get_if<Interface::Ip4Address>(&addr)) {
    std::array<uint8_t, 16> mapped{};
    mapped[10] = 0xFF;
    mapped[11] = 0xFF;
    std::copy(v4->Bytes.begin(), v4->Bytes.end(), mapped.begin() + 12);
    return mapped;
  }
  return std::get<Interface::Ip6Address>(addr).Bytes;
}

} // namespace

class JniSession : public Interface::DataPlaneCallbacks, public Interface::FlowPolicyResolver {
public:
  explicit JniSession(JNIEnv* env, jobject callbacks, jobject connectivityManager);
  ~JniSession() override;

  JniSession(const JniSession&) = delete;
  auto operator=(const JniSession&) -> JniSession& = delete;
  JniSession(JniSession&&) = delete;
  auto operator=(JniSession&&) -> JniSession& = delete;

  static auto GetEnv() -> JNIEnv* {
    JNIEnv* env = nullptr;
    jint res = g_JavaVM->GetEnv((void**)&env, JNI_VERSION_1_6);
    if (res == JNI_EDETACHED) {
      g_JavaVM->AttachCurrentThreadAsDaemon(&env, nullptr);
    }
    return env;
  }

  void Start(int tunFd, int mtu, std::span<uint8_t> encryptionKey);
  void MigrateTun(int tunFd);
  void Stop();
  auto AddEndpoint(const Interface::PlatformInterface::PskType& psk, const std::string& address) -> jlong;
  void RemoveEndpoint(jlong handle);
  void StartEndpoint(jlong handle);
  void StopEndpoint(jlong handle);

  void OnVpnStateChanged(Interface::TunnelState state, const std::string& message) override;
  void OnEndpointStateChanged(Interface::VpnEndpoint endpoint, Interface::TunnelState state,
                              const std::string& error) override;

  auto ResolveFlow(uint8_t protocol, const Interface::IpAddress& localAddress, uint16_t localPort,
                   const Interface::IpAddress& remoteAddress, uint16_t remotePort)
      -> Interface::PolicyRule::RoutingAction override;

  auto GetTrafficStats(jlong endpointHandle) -> std::optional<Interface::VpnTrafficStats>;

private:
  auto FindEndpoint(const VpnClientSession* ptr) const -> Interface::VpnEndpoint;

  jobject _Callbacks = nullptr;
  jobject _ConnectivityManager = nullptr;
  std::shared_ptr<Interface::PlatformInterface> _Platform;

  mutable std::mutex _EndpointMutex;
  std::unordered_map<const VpnClientSession*, Interface::VpnEndpoint> _EndpointMap;

  std::atomic<bool> _Stopped{false};
};

JniSession::JniSession(JNIEnv* env, jobject callbacks, jobject connectivityManager)
    : _Callbacks(env->NewGlobalRef(callbacks)), _ConnectivityManager(env->NewGlobalRef(connectivityManager)) {
  int res = ares_library_init_android(_ConnectivityManager);
  if (res != ARES_SUCCESS) {
    BOOST_LOG_TRIVIAL(warning) << "ares_library_init_android failed: " << res;
  }

  _Platform = Interface::CreatePlatform();
  _Platform->SetFlowPolicyResolver(*this);
  if (auto err = _Platform->StartEngine(*this)) {
    BOOST_LOG_TRIVIAL(error) << "Failed to start PlatformInterface engine: " << err.message();
  }
}

JniSession::~JniSession() {
  Stop();
  _Platform.reset();
  JNIEnv* env = GetEnv();
  env->DeleteGlobalRef(_Callbacks);
  env->DeleteGlobalRef(_ConnectivityManager);
}

void JniSession::Start(int tunFd, int mtu, std::span<uint8_t> encryptionKey) {
  auto err = _Platform->StartVpnWithFd(tunFd, mtu, encryptionKey);
  if (err) {
    BOOST_LOG_TRIVIAL(error) << "Failed to start VPN: " << err.message();
  }
}

void JniSession::MigrateTun(int tunFd) {
  if (auto err = _Platform->MigrateTun(tunFd)) {
    BOOST_LOG_TRIVIAL(error) << "Failed to migrate TUN: " << err.message();
  }
}

void JniSession::Stop() {
  bool expected = false;
  if (!_Stopped.compare_exchange_strong(expected, true)) {
    return;
  }
  if (_Platform) {
    if (auto err = _Platform->StopVpn()) {
      BOOST_LOG_TRIVIAL(error) << "Failed to stop VPN: " << err.message();
    }
    if (auto err = _Platform->StopEngine()) {
      BOOST_LOG_TRIVIAL(error) << "Failed to stop engine: " << err.message();
    }
  }
}

auto JniSession::AddEndpoint(const Interface::PlatformInterface::PskType& psk, const std::string& address) -> jlong {
  auto endpoint = _Platform->AddEndpoint(psk, address);
  auto session = endpoint.lock();
  assert(session);
  {
    std::lock_guard lock(_EndpointMutex);
    _EndpointMap[session.get()] = endpoint;
  }
  _Platform->StartEndpoint(endpoint);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  return reinterpret_cast<jlong>(session.get());
}

void JniSession::RemoveEndpoint(jlong handle) {
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast, performance-no-int-to-ptr)
  auto* ptr = reinterpret_cast<VpnClientSession*>(handle);
  Interface::VpnEndpoint endpoint;
  {
    std::lock_guard lock(_EndpointMutex);
    auto iterator = _EndpointMap.find(ptr);
    if (iterator == _EndpointMap.end()) {
      return;
    }
    endpoint = iterator->second;
    _EndpointMap.erase(iterator);
  }
  _Platform->StopEndpoint(endpoint);
  _Platform->RemoveEndpoint(endpoint);
}

void JniSession::StartEndpoint(jlong /*handle*/) {
  // Negotiation is automatically started on setup
}

void JniSession::StopEndpoint(jlong /*handle*/) {
  // Managed by remove or stop
}

auto JniSession::FindEndpoint(const VpnClientSession* ptr) const -> Interface::VpnEndpoint {
  std::lock_guard lock(_EndpointMutex);
  auto iter = _EndpointMap.find(ptr);
  return iter != _EndpointMap.end() ? iter->second : Interface::VpnEndpoint{};
}

auto JniSession::ResolveFlow(uint8_t protocol, const Interface::IpAddress& localAddress, uint16_t localPort,
                             const Interface::IpAddress& remoteAddress, uint16_t remotePort)
    -> Interface::PolicyRule::RoutingAction {
  JNIEnv* env = GetEnv();
  jbyteArray localBytes = env->NewByteArray(16);
  if ((localBytes == nullptr) || (env->ExceptionCheck() != 0U)) {
    BOOST_LOG_TRIVIAL(warning) << "JNI exception or allocation failure for localBytes in ResolveFlow";
    if (env->ExceptionCheck() != 0U) {
      env->ExceptionClear();
    }
    return Interface::PolicyRule::DiscardRoute{};
  }
  auto v6Local = ToMappedV6Bytes(localAddress);
  env->SetByteArrayRegion(localBytes, 0, 16, reinterpret_cast<const jbyte*>(v6Local.data()));

  jbyteArray remoteBytes = env->NewByteArray(16);
  if ((remoteBytes == nullptr) || (env->ExceptionCheck() != 0U)) {
    BOOST_LOG_TRIVIAL(warning) << "JNI exception or allocation failure for remoteBytes in ResolveFlow";
    if (env->ExceptionCheck() != 0U) {
      env->ExceptionClear();
    }
    env->DeleteLocalRef(localBytes);
    return Interface::PolicyRule::DiscardRoute{};
  }
  auto v6Remote = ToMappedV6Bytes(remoteAddress);
  env->SetByteArrayRegion(remoteBytes, 0, 16, reinterpret_cast<const jbyte*>(v6Remote.data()));

  jlong endpointHandle =
      env->CallLongMethod(_Callbacks, g_MidFindTunnelForFlow, static_cast<jint>(protocol), localBytes,
                          static_cast<jint>(localPort), remoteBytes, static_cast<jint>(remotePort));
  if (env->ExceptionCheck() != 0U) {
    BOOST_LOG_TRIVIAL(warning) << "JNI exception in ResolveFlow (findTunnelForFlow) for protocol "
                               << static_cast<int>(protocol);
    env->ExceptionDescribe();
    env->ExceptionClear();
    endpointHandle = 0;
  }

  env->DeleteLocalRef(localBytes);
  env->DeleteLocalRef(remoteBytes);

  if (endpointHandle != 0) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast, performance-no-int-to-ptr)
    auto endpoint = FindEndpoint(reinterpret_cast<const VpnClientSession*>(endpointHandle));
    if (auto sharedSession = endpoint.lock()) {
      return Interface::PolicyRule::EndpointRoute{endpoint};
    }
  }
  return Interface::PolicyRule::DiscardRoute{};
}

void JniSession::OnVpnStateChanged(Interface::TunnelState state, const std::string& message) {
  if (_Callbacks == nullptr) {
    return;
  }
  JNIEnv* env = GetEnv();
  jstring msgStr = !message.empty() ? env->NewStringUTF(message.c_str()) : nullptr;
  if (env->ExceptionCheck() != 0U) {
    BOOST_LOG_TRIVIAL(warning) << "JNI exception in OnVpnStateChanged (NewStringUTF)";
    env->ExceptionClear();
  }
  env->CallVoidMethod(_Callbacks, g_MidOnVpnStateChanged, static_cast<jint>(state), msgStr);
  if (env->ExceptionCheck() != 0U) {
    BOOST_LOG_TRIVIAL(warning) << "JNI exception in OnVpnStateChanged (onVpnStateChanged)";
    env->ExceptionDescribe();
    env->ExceptionClear();
  }
  if (msgStr != nullptr) {
    env->DeleteLocalRef(msgStr);
  }
}

void JniSession::OnEndpointStateChanged(Interface::VpnEndpoint endpoint, Interface::TunnelState state,
                                        const std::string& error) {
  if (_Callbacks == nullptr) {
    return;
  }
  JNIEnv* env = GetEnv();
  jstring errStr = !error.empty() ? env->NewStringUTF(error.c_str()) : nullptr;
  if (env->ExceptionCheck() != 0U) {
    BOOST_LOG_TRIVIAL(warning) << "JNI exception in OnEndpointStateChanged (NewStringUTF)";
    env->ExceptionClear();
  }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  env->CallVoidMethod(_Callbacks, g_MidOnTunnelStateChanged, reinterpret_cast<jlong>(endpoint.lock().get()),
                      static_cast<jint>(std::to_underlying(state)), errStr);
  if (env->ExceptionCheck() != 0U) {
    BOOST_LOG_TRIVIAL(warning) << "JNI exception in OnEndpointStateChanged (onTunnelStateChanged)";
    env->ExceptionDescribe();
    env->ExceptionClear();
  }
  if (errStr != nullptr) {
    env->DeleteLocalRef(errStr);
  }
}

auto JniSession::GetTrafficStats(jlong endpointHandle) -> std::optional<Interface::VpnTrafficStats> {
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast, performance-no-int-to-ptr)
  auto endpoint = FindEndpoint(reinterpret_cast<const VpnClientSession*>(endpointHandle));
  if (endpoint.expired()) {
    return std::nullopt;
  }
  return _Platform->GetTrafficStats(endpoint);
}

} // namespace gh

namespace {

// NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast, performance-no-int-to-ptr)
auto GetSession(jlong handle) -> gh::JniSession* { return reinterpret_cast<gh::JniSession*>(handle); }

class AndroidLogBackend
    : public boost::log::sinks::basic_formatted_sink_backend<char, boost::log::sinks::synchronized_feeding> {
public:
  static void consume(const boost::log::record_view& rec, const string_type& formattedMessage) {
    android_LogPriority priority = ANDROID_LOG_INFO;
    if (auto severity = rec[boost::log::trivial::severity]) {
      switch (*severity) {
      case boost::log::trivial::trace:
        priority = ANDROID_LOG_VERBOSE;
        break;
      case boost::log::trivial::debug:
        priority = ANDROID_LOG_DEBUG;
        break;
      case boost::log::trivial::info:
        priority = ANDROID_LOG_INFO;
        break;
      case boost::log::trivial::warning:
        priority = ANDROID_LOG_WARN;
        break;
      case boost::log::trivial::error:
        priority = ANDROID_LOG_ERROR;
        break;
      case boost::log::trivial::fatal:
        priority = ANDROID_LOG_FATAL;
        break;
      }
    }
    __android_log_write(priority, "GreatHoleNDK", formattedMessage.c_str());
  }
};

void SetupLogging() {
  using SinkType = boost::log::sinks::synchronous_sink<AndroidLogBackend>;
  auto sink = boost::make_shared<SinkType>();
  boost::log::core::get()->add_sink(sink);
}

} // namespace

JNIEXPORT auto JNICALL JNI_OnLoad(JavaVM* jvm, void* /*reserved*/) -> jint {
  g_JavaVM = jvm;
  JNIEnv* env = nullptr;
  if (jvm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
    return JNI_ERR;
  }

  SetupLogging();

  ares_library_init_jvm(jvm);

  jclass localCallbacksClass = env->FindClass("info/kghost/android_hole/vpn/dataplane/TunnelDataPlaneCallbacks");
  if (localCallbacksClass == nullptr) {
    return JNI_ERR;
  }
  g_CallbacksClass = (jclass)env->NewGlobalRef(localCallbacksClass);

  g_MidFindTunnelForFlow = env->GetMethodID(g_CallbacksClass, "findTunnelForFlow", "(I[BI[BI)J");
  g_MidOnTunnelStateChanged = env->GetMethodID(g_CallbacksClass, "onTunnelStateChanged", "(JILjava/lang/String;)V");
  g_MidOnVpnStateChanged = env->GetMethodID(g_CallbacksClass, "onVpnStateChanged", "(ILjava/lang/String;)V");

  if ((g_MidFindTunnelForFlow == nullptr) || (g_MidOnTunnelStateChanged == nullptr) ||
      (g_MidOnVpnStateChanged == nullptr)) {
    return JNI_ERR;
  }

  return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM* jvm, void* /*reserved*/) {
  JNIEnv* env = nullptr;
  if (jvm->GetEnv((void**)&env, JNI_VERSION_1_6) == JNI_OK) {
    if (g_CallbacksClass != nullptr) {
      env->DeleteGlobalRef(g_CallbacksClass);
    }
  }
}

extern "C" {

JNIEXPORT jstring JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_GetVersion(
    JNIEnv* env, jclass /*clazz*/) {
  auto version = gh::Interface::PlatformInterface::GetVersion();
  return env->NewStringUTF(version.c_str());
}

JNIEXPORT jlong JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeCreate(
    JNIEnv* env, jclass /*clazz*/, jobject callbacks, jobject connectivityManager) {
  auto* session = new gh::JniSession(env, callbacks, connectivityManager);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  return reinterpret_cast<jlong>(session);
}

JNIEXPORT void JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeStart(
    JNIEnv* env, jclass /*clazz*/, jlong sessionHandle, jint tunFd, jint mtu, jbyteArray encryptionKey) {
  auto* session = GetSession(sessionHandle);
  if (session != nullptr) {
    if (encryptionKey == nullptr) {
      BOOST_LOG_TRIVIAL(error) << "nativeStart: encryptionKey is null";
      ::close(tunFd);
      return;
    }
    jsize len = env->GetArrayLength(encryptionKey);
    std::vector<uint8_t> key(len);
    env->GetByteArrayRegion(encryptionKey, 0, len, reinterpret_cast<jbyte*>(key.data()));
    session->Start(tunFd, mtu, key);
  } else {
    ::close(tunFd);
  }
}

JNIEXPORT void JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeMigrateTun(
    JNIEnv* /*env*/, jclass /*clazz*/, jlong sessionHandle, jint tunFd) {
  auto* session = GetSession(sessionHandle);
  if (session != nullptr) {
    session->MigrateTun(tunFd);
  } else {
    ::close(tunFd);
  }
}

JNIEXPORT jlong JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeAddEndpoint(
    JNIEnv* env, jclass /*clazz*/, jlong sessionHandle, jbyteArray psk, jstring address) {
  auto* session = GetSession(sessionHandle);
  if (session != nullptr) {
    if (psk == nullptr) {
      BOOST_LOG_TRIVIAL(error) << "nativeAddEndpoint: psk is null";
      return 0;
    }

    gh::Interface::PlatformInterface::PskType pskArray{};
    jsize len = env->GetArrayLength(psk);
    if (len == static_cast<jsize>(gh::Interface::PlatformInterface::kPskSize)) {
      env->GetByteArrayRegion(psk, 0, len, reinterpret_cast<jbyte*>(pskArray.data()));
    } else {
      BOOST_LOG_TRIVIAL(error) << "Invalid PSK length: " << len << " (expected "
                               << gh::Interface::PlatformInterface::kPskSize << ")";
      return 0;
    }

    const char* addressChars = env->GetStringUTFChars(address, nullptr);
    std::string addressStr(addressChars);
    env->ReleaseStringUTFChars(address, addressChars);

    return session->AddEndpoint(pskArray, addressStr);
  }
  return 0;
}

JNIEXPORT void JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeRemoveEndpoint(
    JNIEnv* /*env*/, jclass /*clazz*/, jlong sessionHandle, jlong endpointHandle) {
  auto* session = GetSession(sessionHandle);
  if (session != nullptr) {
    session->RemoveEndpoint(endpointHandle);
  }
}

JNIEXPORT void JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeStartEndpoint(
    JNIEnv* /*env*/, jclass /*clazz*/, jlong sessionHandle, jlong endpointHandle) {
  auto* session = GetSession(sessionHandle);
  if (session != nullptr) {
    session->StartEndpoint(endpointHandle);
  }
}

JNIEXPORT void JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeStopEndpoint(
    JNIEnv* /*env*/, jclass /*clazz*/, jlong sessionHandle, jlong endpointHandle) {
  auto* session = GetSession(sessionHandle);
  if (session != nullptr) {
    session->StopEndpoint(endpointHandle);
  }
}

JNIEXPORT jboolean JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeGetTrafficStats(
    JNIEnv* env, jclass /*clazz*/, jlong sessionHandle, jlong endpointHandle, jobject stats) {
  auto* session = GetSession(sessionHandle);
  if ((session == nullptr) || (stats == nullptr)) {
    return JNI_FALSE;
  }

  auto res = session->GetTrafficStats(endpointHandle);
  if (!res.has_value()) {
    return JNI_FALSE;
  }

  jclass statsClass = env->GetObjectClass(stats);
  if (statsClass == nullptr) {
    return JNI_FALSE;
  }

  jfieldID txBytesField = env->GetFieldID(statsClass, "txBytes", "J");
  jfieldID rxBytesField = env->GetFieldID(statsClass, "rxBytes", "J");
  jfieldID txPacketsField = env->GetFieldID(statsClass, "txPackets", "J");
  jfieldID rxPacketsField = env->GetFieldID(statsClass, "rxPackets", "J");
  jfieldID rttMsField = env->GetFieldID(statsClass, "rttMs", "J");
  if ((txBytesField == nullptr) || (rxBytesField == nullptr) || (txPacketsField == nullptr) ||
      (rxPacketsField == nullptr) || (rttMsField == nullptr)) {
    return JNI_FALSE;
  }

  env->SetLongField(stats, txBytesField, static_cast<jlong>(res->ForwardBytes));
  env->SetLongField(stats, rxBytesField, static_cast<jlong>(res->BackwardBytes));
  env->SetLongField(stats, txPacketsField, static_cast<jlong>(res->ForwardPackets));
  env->SetLongField(stats, rxPacketsField, static_cast<jlong>(res->BackwardPackets));
  env->SetLongField(stats, rttMsField, static_cast<jlong>(res->RttMs));
  return JNI_TRUE;
}

JNIEXPORT void JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeStop(
    JNIEnv* /*env*/, jclass /*clazz*/, jlong sessionHandle) {
  auto* session = GetSession(sessionHandle);
  if (session != nullptr) {
    session->Stop();
  }
}

JNIEXPORT void JNICALL Java_info_kghost_android_1hole_vpn_dataplane_JniTunnelDataPlaneNative_nativeDestroy(
    JNIEnv* /*env*/, jclass /*clazz*/, jlong sessionHandle) {
  auto* session = GetSession(sessionHandle);
  if (session != nullptr) {
    session->Stop();
    delete session;
  }
}

} // extern "C"

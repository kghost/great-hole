# CMakeLists.txt for Android Platform Implementation and JNI Tunnel Data Plane Native Library

add_library(great-hole-android STATIC
  Interface.cpp
  RoutingModeAndroid.cpp
)

target_include_directories(great-hole-android PRIVATE
  ${CMAKE_SOURCE_DIR}/src/base
  ${CMAKE_SOURCE_DIR}/src/core
  ${CMAKE_SOURCE_DIR}/src/application
  ${CMAKE_SOURCE_DIR}/src/resolvers
  ${CMAKE_SOURCE_DIR}/libs/omni-fiber
)

target_link_libraries(great-hole-android
  PUBLIC
    great-hole-interface
  PRIVATE
    Boost::log
    great-hole-application
    great-hole-core
    omni-base
    omni-fiber
)

add_library(androidhole_dataplane SHARED
  JniTunnelDataPlaneNative.cpp
)

set_target_properties(androidhole_dataplane PROPERTIES
  C_VISIBILITY_PRESET hidden
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)

target_include_directories(androidhole_dataplane PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_options(androidhole_dataplane PRIVATE
  "-Wl,--gc-sections"
  "-Wl,--exclude-libs,ALL"
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/androidhole_dataplane.map"
)

if(CMAKE_BUILD_TYPE STREQUAL "Release")
  target_link_options(androidhole_dataplane PRIVATE "-Wl,--strip-all")
endif()

target_link_libraries(androidhole_dataplane PRIVATE
  great-hole-android
  Boost::log
  PkgConfig::CARES
  log
)

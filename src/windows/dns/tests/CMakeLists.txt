include(GoogleTest)

add_executable(windows_dns_bridge_test
  TestWinDivertDnsBridge.cpp
)

target_link_libraries(windows_dns_bridge_test PRIVATE
  great-hole-windows-dns-asan
  omni-fiber-asan
  great-hole-application-asan
  great-hole-interface-asan
  GTest::gtest_main
)

target_compile_options(windows_dns_bridge_test PRIVATE -fsanitize=address)
target_link_options(windows_dns_bridge_test PRIVATE -fsanitize=address)

gtest_discover_tests(windows_dns_bridge_test DISCOVERY_MODE PRE_TEST)

include(GoogleTest)

add_executable(windows_routing_mode_test
  TestRoutingModeWinDivert.cpp
  ../RoutingModeWinDivert.cpp
)
target_include_directories(windows_routing_mode_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_link_libraries(windows_routing_mode_test PRIVATE
  Boost::log
  omni-fiber-asan
  omni-dns-asan
  great-hole-core-asan
  great-hole-application-asan
  great-hole-windows-policy-asan
  great-hole-windows-network-asan
  great-hole-windows-dns-asan
  great-hole-windows-utils-asan
  GTest::gtest_main
)
target_compile_options(windows_routing_mode_test PRIVATE -fsanitize=address)
target_link_options(windows_routing_mode_test PRIVATE -fsanitize=address)
add_custom_command(TARGET windows_routing_mode_test POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "$<TARGET_FILE:fake_windivert>"
    "$<TARGET_FILE_DIR:windows_routing_mode_test>/WinDivert.dll"
)
gtest_discover_tests(windows_routing_mode_test)

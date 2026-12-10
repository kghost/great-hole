include(GoogleTest)

add_executable(vpn_connection_tracker_test TestConnectionTracker.cpp)
target_link_libraries(vpn_connection_tracker_test PRIVATE great-hole-application-asan great-hole-core-asan omni-timetravel-asan GTest::gtest)
target_compile_options(vpn_connection_tracker_test PRIVATE -fsanitize=address)
target_link_options(vpn_connection_tracker_test PRIVATE -fsanitize=address)
gtest_discover_tests(vpn_connection_tracker_test DISCOVERY_MODE PRE_TEST)

add_executable(vpn_client_test TestVpnClient.cpp)
target_link_libraries(vpn_client_test PRIVATE great-hole-application-asan great-hole-core-asan omni-timetravel-asan GTest::gtest)
target_compile_options(vpn_client_test PRIVATE -fsanitize=address)
target_link_options(vpn_client_test PRIVATE -fsanitize=address)
gtest_discover_tests(vpn_client_test DISCOVERY_MODE PRE_TEST)

add_executable(vpn_routing_mode_test TestRoutingMode.cpp)
target_link_libraries(vpn_routing_mode_test PRIVATE great-hole-application-asan great-hole-core-asan GTest::gtest_main)
target_compile_options(vpn_routing_mode_test PRIVATE -fsanitize=address)
target_link_options(vpn_routing_mode_test PRIVATE -fsanitize=address)
if(WIN32)
  add_custom_command(TARGET vpn_routing_mode_test POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "$<TARGET_FILE:fake_windivert>"
      "$<TARGET_FILE_DIR:vpn_routing_mode_test>/WinDivert.dll"
  )
endif()
gtest_discover_tests(vpn_routing_mode_test)

add_executable(vpn_udp_packet_codec_test TestUdpPacketCodec.cpp)
target_link_libraries(vpn_udp_packet_codec_test PRIVATE great-hole-application-asan great-hole-core-asan GTest::gtest_main)
target_compile_options(vpn_udp_packet_codec_test PRIVATE -fsanitize=address)
target_link_options(vpn_udp_packet_codec_test PRIVATE -fsanitize=address)
gtest_discover_tests(vpn_udp_packet_codec_test)

if(NOT WIN32)
add_executable(vpn_server_test TestVpnServer.cpp)
target_link_libraries(vpn_server_test PRIVATE great-hole-application-asan great-hole-core-asan GTest::gtest_main)
target_compile_options(vpn_server_test PRIVATE -fsanitize=address)
target_link_options(vpn_server_test PRIVATE -fsanitize=address)
gtest_discover_tests(vpn_server_test)
endif()
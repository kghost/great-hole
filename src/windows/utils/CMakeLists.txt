foreach(suffix "" "-asan")
  if(suffix STREQUAL "-asan" AND SKIP_ASAN)
    continue()
  endif()
  if(suffix STREQUAL "" AND SKIP_NON_ASAN)
    continue()
  endif()

  set(target "great-hole-windows-utils${suffix}")

  set(sources
    AutoHandle.cpp
    DnsCacheUtils.cpp
    Process.cpp
    Strings.cpp
    WfpInspector.cpp
    WinDivertDriver.cpp
    WindowsService.cpp
  )

  add_library(${target} STATIC ${sources})
  target_include_directories(${target} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(${target} PUBLIC
    great-hole-interface${suffix}
  )
  target_link_libraries(${target} PRIVATE
    advapi32
    fwpuclnt
  )

  if(suffix STREQUAL "-asan")
    target_compile_options(${target} PRIVATE -fsanitize=address)
    target_link_options(${target} PRIVATE -fsanitize=address)
  endif()
endforeach()

add_subdirectory(tools)

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()

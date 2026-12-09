foreach(suffix "" "-asan")
  if(suffix STREQUAL "-asan" AND SKIP_ASAN)
    continue()
  endif()
  if(suffix STREQUAL "" AND SKIP_NON_ASAN)
    continue()
  endif()

  set(target "wfp-list${suffix}")

  add_executable(${target} WfpListTool.cpp)

  target_link_libraries(${target} PRIVATE
    great-hole-windows-utils${suffix}
  )

  if(MSVC)
    target_link_options(${target} PRIVATE "/MANIFESTUAC:level='asInvoker' uiAccess='false'")
  endif()

  if(suffix STREQUAL "-asan")
    target_compile_options(${target} PRIVATE -fsanitize=address)
    target_link_options(${target} PRIVATE -fsanitize=address)
  endif()
endforeach()

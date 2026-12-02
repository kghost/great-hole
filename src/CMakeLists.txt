add_subdirectory(interface)
add_subdirectory(base)
add_subdirectory(resolvers)
add_subdirectory(core)
add_subdirectory(application)

if(NOT ANDROID)
  add_subdirectory(dns)
endif()

if(ANDROID)
  add_subdirectory(android)
endif()

if(NOT ANDROID AND NOT WIN32)
  add_subdirectory(lua)
endif()

if(WIN32)
  add_subdirectory(windows)
endif()

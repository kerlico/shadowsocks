# kerlico/shadowsocks — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.21)
project(kerlico-shadowsocks LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

if(NOT TARGET kerlico-blake3)
  add_subdirectory(third_party/blake3)
endif()
add_library(kerlico-shadowsocks STATIC
  src/ss2022.cpp
  src/inbound.cpp
  src/module.cpp)
target_include_directories(kerlico-shadowsocks PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-shadowsocks PUBLIC kerlico-module kerlico-blake3 PRIVATE kerlico-crypto pthread)
kerlico_add_protocol(NAME shadowsocks TARGET kerlico-shadowsocks)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-shadowsocks-server)
endif()

if(KERLICO_BUILD_TESTS)
  kerlico_add_test(ss2022 SOURCES tests/ss2022.cpp LIBS kerlico-shadowsocks kerlico-crypto)
  kerlico_add_test(ss2022_inbound SOURCES tests/inbound.cpp LIBS kerlico-shadowsocks kerlico-crypto)
  kerlico_add_test(ss2022_landing SOURCES tests/landing.cpp LIBS kerlico-shadowsocks kerlico-crypto)
  kerlico_add_test(ss2022_shutdown SOURCES tests/shutdown.cpp LIBS kerlico-shadowsocks kerlico-crypto)
endif()

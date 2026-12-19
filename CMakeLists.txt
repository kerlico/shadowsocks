add_library(kerlico-ss2022 STATIC
  ss2022.cpp
  inbound.cpp
)
target_link_libraries(kerlico-ss2022
  PUBLIC kerlico-blake3
  PRIVATE kerlico-crypto pthread PUBLIC kerlico-outbound)
target_include_directories(kerlico-ss2022
  PUBLIC ${CMAKE_SOURCE_DIR}/third_party/boringssl/include
  PUBLIC ${CMAKE_SOURCE_DIR}/src)

add_executable(ss2022_tests tests/ss2022.cpp)
target_link_libraries(ss2022_tests PRIVATE kerlico-ss2022 kerlico-crypto)
add_test(NAME ss2022 COMMAND ss2022_tests)

add_executable(ss2022_inbound_tests tests/inbound.cpp)
target_link_libraries(ss2022_inbound_tests PRIVATE kerlico-ss2022 kerlico-crypto kerlico-outbound)
add_test(NAME ss2022_inbound COMMAND ss2022_inbound_tests)

add_executable(ss2022_landing_tests tests/landing.cpp)
target_link_libraries(ss2022_landing_tests PRIVATE kerlico-ss2022 kerlico-crypto kerlico-outbound)
add_test(NAME ss2022_landing COMMAND ss2022_landing_tests)

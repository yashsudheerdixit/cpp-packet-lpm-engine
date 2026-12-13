cmake_minimum_required(VERSION 3.16)
project(cpp_packet_lpm_engine VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

add_library(lpm_warnings INTERFACE)
target_compile_options(lpm_warnings INTERFACE
  -Wall
  -Wextra
  -Wpedantic
  -Werror
)

if(ENABLE_SANITIZERS)
  target_compile_options(lpm_warnings INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer -g)
  target_link_options(lpm_warnings INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

add_library(lpm_core STATIC
  src/radix_trie.cpp
  src/pcap_parser.cpp
  src/packet_router.cpp
)
target_include_directories(lpm_core PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(lpm_core PUBLIC lpm_warnings)

add_executable(lpm_cli src/main.cpp)
target_link_libraries(lpm_cli PRIVATE lpm_core)

add_executable(lpm_bench src/benchmark.cpp)
target_link_libraries(lpm_bench PRIVATE lpm_core)

include(CTest)
if(BUILD_TESTING)
  add_executable(lpm_tests tests/test_main.cpp)
  target_link_libraries(lpm_tests PRIVATE lpm_core)
  add_test(NAME lpm_unit_tests COMMAND lpm_tests)
endif()

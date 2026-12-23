cmake_minimum_required(VERSION 3.16)
project(wardfix_sdk VERSION 1.0.0 LANGUAGES C CXX)

if(NOT WIN32)
    message(FATAL_ERROR "The Wardfix C++ SDK uses WinHTTP and BCrypt and builds on Windows only for now (README.md, 'Systems').")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(WARDFIX_BUILD_TESTS "Build the unit tests, the conformance driver and the example" ON)

# Monocypher 4.0.3 (Ed25519, X25519, ChaCha20-Poly1305), vendored: see README.md.
add_library(wardfix_monocypher STATIC
    third_party/monocypher/monocypher.c
    third_party/monocypher/monocypher-ed25519.c)
target_include_directories(wardfix_monocypher PUBLIC third_party/monocypher)
set_target_properties(wardfix_monocypher PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_library(wardfix STATIC
    src/client.cpp
    src/crypto.cpp
    src/http.cpp
    src/json.cpp
    src/protocol.cpp
    src/state.cpp
    src/system.cpp)
target_include_directories(wardfix
    PUBLIC include
    PRIVATE src third_party)
find_package(Threads REQUIRED)
target_link_libraries(wardfix PRIVATE wardfix_monocypher PUBLIC winhttp bcrypt crypt32 iphlpapi advapi32 Threads::Threads)
target_compile_definitions(wardfix PRIVATE UNICODE _UNICODE _WIN32_WINNT=0x0601)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(wardfix PRIVATE -Wall -Wextra)
endif()
if(MINGW AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    # A program built with MinGW then needs no MinGW DLL next to it.
    target_link_options(wardfix INTERFACE -static -static-libgcc -static-libstdc++)
endif()

if(WARDFIX_BUILD_TESTS)
    enable_testing()

    add_executable(wardfix_tests tests/unit_tests.cpp)
    target_include_directories(wardfix_tests PRIVATE src third_party)
    target_link_libraries(wardfix_tests PRIVATE wardfix wardfix_monocypher ws2_32)
    add_test(NAME unit_tests COMMAND wardfix_tests)
    set_tests_properties(unit_tests PROPERTIES TIMEOUT 300)

    add_executable(wardfix_driver driver/conformance_driver.cpp)
    target_include_directories(wardfix_driver PRIVATE src third_party)
    target_link_libraries(wardfix_driver PRIVATE wardfix wardfix_monocypher)

    add_executable(wardfix_example examples/example.cpp)
    target_link_libraries(wardfix_example PRIVATE wardfix)
endif()

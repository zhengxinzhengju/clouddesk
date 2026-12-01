cmake_minimum_required(VERSION 3.20)
project(clouddesk-client-desktop LANGUAGES CXX)

# ---------------------------------------------------------------------------
# CloudDesk desktop control client (skeleton).
#
# NOT COMPILED IN THIS ENVIRONMENT: the development machine has no C++ toolchain
# (Go / Node / Python only). This file documents the intended build contract;
# see README.md for prerequisites.
#
# Architecture rules enforced here:
#   * minirtc is consumed exclusively through src/engine_bridge.h (the C++
#     mirror of the Go `engine` anti-corruption layer). No other translation
#     unit may include minirtc headers (RK-08).
#   * the wire protocol mirrors the Go `proto` package (16-byte little-endian
#     header, categories 0x01xx..0x08xx).
# ---------------------------------------------------------------------------

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

add_executable(clouddesk-client
  src/main.cpp
  src/engine_bridge.cpp
)

target_include_directories(clouddesk-client PRIVATE src)

# The real engine library is injected by the packaging job once the legal gate
# (G0, LGPL linking form) is decided. Keep it behind a cache variable so no
# hard-coded path ends up in the repository.
set(MINIRTC_ROOT "" CACHE PATH "Path to the minirtc SDK (resolved by packaging)")
if(MINIRTC_ROOT)
  target_include_directories(clouddesk-client PRIVATE ${MINIRTC_ROOT}/include)
  target_link_libraries(clouddesk-client PRIVATE minirtc)
else()
  message(STATUS "MINIRTC_ROOT not set: building against the bridge stub implementation")
endif()

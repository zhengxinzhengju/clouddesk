cmake_minimum_required(VERSION 3.20)
project(clouddesk-agent LANGUAGES CXX)

# ---------------------------------------------------------------------------
# CloudDesk instance agent (skeleton) - not compiled in this environment.
#
# Two entry points are planned from the same core:
#   * clouddesk-agent-service.exe : Windows service (SCM, auto start, FR-23)
#   * clouddesk-agent             : Linux foreground process under systemd
#
# Capture and injection live behind include/screen_capture.h and
# include/input_inject.h so platform code never leaks into the session logic.
# ---------------------------------------------------------------------------

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

add_executable(clouddesk-agent src/agent_service_win.cpp)
target_include_directories(clouddesk-agent PRIVATE include)

if(WIN32)
  target_compile_definitions(clouddesk-agent PRIVATE CLOUDDESK_PLATFORM_WINDOWS=1)
  target_link_libraries(clouddesk-agent PRIVATE advapi32 user32)
else()
  target_compile_definitions(clouddesk-agent PRIVATE CLOUDDESK_PLATFORM_POSIX=1)
  target_link_libraries(clouddesk-agent PRIVATE pthread X11 Xtst)
endif()

# Same packaging contract as the client: minirtc arrives via -DMINIRTC_ROOT.
set(MINIRTC_ROOT "" CACHE PATH "Path to the minirtc SDK (resolved by packaging)")
if(MINIRTC_ROOT)
  target_include_directories(clouddesk-agent PRIVATE ${MINIRTC_ROOT}/include)
  target_link_libraries(clouddesk-agent PRIVATE minirtc)
else()
  message(STATUS "MINIRTC_ROOT not set: agent builds against the bridge stub")
endif()

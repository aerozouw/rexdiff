# Builds the fake title the way a ReXGlue project is laid out: generated code in
# an OBJECT library whose PCH is the project's <project>_pch.h, then rexdiff on top.
cmake_minimum_required(VERSION 3.20)
project(rexdiff_e2e CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(FAKE_VARIANT GOOD CACHE STRING "GOOD, BUG or CRASH")
option(FAKE_REXDIFF "instrument with rexdiff" ON)

include(${CMAKE_CURRENT_SOURCE_DIR}/../../cmake/rexdiff.cmake)

add_library(fake_recompiled OBJECT fake_recomp.cpp)
target_include_directories(fake_recompiled PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(fake_recompiled PRIVATE FAKE_${FAKE_VARIANT})
target_precompile_headers(fake_recompiled PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/fake_pch.h)
if (FAKE_REXDIFF)
  rexdiff_enable(fake_recompiled PCH ${CMAKE_CURRENT_SOURCE_DIR}/fake_pch.h)
endif ()

find_package(Threads REQUIRED)
add_executable(fake_game fake_main.cpp)
target_include_directories(fake_game PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(fake_game PRIVATE fake_recompiled Threads::Threads)

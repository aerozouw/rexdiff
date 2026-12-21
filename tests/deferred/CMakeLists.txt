# Mirrors how a ReXGlue 0.15 project is configured (cmake/rexglue_project.cmake and
# cmake/rexglue_codegen.cmake in the SDK): codegen runs during the build, so on the first
# configure sources.cmake is empty and no <project>_recompiled target exists yet. Codegen then
# writes the sources and sources.cmake, sources.cmake is a configure dependency, and Ninja
# regenerates the build files before compiling. rexdiff_enable() must not fail on the first pass
# and must instrument the target on the second.
cmake_minimum_required(VERSION 3.20)
project(rexdiff_deferred CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(${CMAKE_CURRENT_SOURCE_DIR}/../../cmake/rexdiff.cmake)
set(FIXTURE ${CMAKE_CURRENT_SOURCE_DIR}/../e2e)

# rexglue_project(): read sources.cmake, writing an empty one on a fresh tree.
set(GEN ${CMAKE_CURRENT_BINARY_DIR}/generated)
set(SOURCE_LIST ${GEN}/sources.cmake)
if (NOT EXISTS ${SOURCE_LIST})
  file(WRITE ${SOURCE_LIST} "set(GENERATED_SOURCES)\n")
endif ()
include(${SOURCE_LIST})
set_property(GLOBAL PROPERTY REXGLUE_PROJECT_NAME deferred)
set(REXGLUE_ENTRYPOINT_GENERATED_SOURCES ${GENERATED_SOURCES})   # unset while the list is empty
set(REXGLUE_ENTRYPOINT_INCLUDE_DIR ${GEN})

# rexglue_add_codegen(): the build step that writes the code and sources.cmake.
set(STAMP ${GEN}/codegen.build.stamp)
add_custom_command(
  OUTPUT ${STAMP} ${SOURCE_LIST} ${REXGLUE_ENTRYPOINT_GENERATED_SOURCES}
  COMMAND ${CMAKE_COMMAND} -DGEN=${GEN} -DFIXTURE=${FIXTURE} -P ${CMAKE_CURRENT_SOURCE_DIR}/codegen.cmake
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/codegen.cmake ${FIXTURE}/fake_recomp.cpp
  VERBATIM)
add_custom_target(deferred_codegen DEPENDS ${STAMP})
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${SOURCE_LIST})

# rexglue_setup_target(): the OBJECT library exists only once there are generated sources.
find_package(Threads REQUIRED)
add_executable(deferred_game ${FIXTURE}/fake_main.cpp)
target_include_directories(deferred_game PRIVATE ${FIXTURE})
target_link_libraries(deferred_game PRIVATE Threads::Threads)
add_dependencies(deferred_game deferred_codegen)
if (REXGLUE_ENTRYPOINT_GENERATED_SOURCES)
  add_library(deferred_recompiled OBJECT ${REXGLUE_ENTRYPOINT_GENERATED_SOURCES})
  target_include_directories(deferred_recompiled PRIVATE ${FIXTURE})
  target_compile_definitions(deferred_recompiled PRIVATE FAKE_GOOD)
  target_precompile_headers(deferred_recompiled PRIVATE ${FIXTURE}/fake_pch.h)
  add_dependencies(deferred_recompiled deferred_codegen)
  target_link_libraries(deferred_game PRIVATE deferred_recompiled)
endif ()

# The project's own call, written as in the README: after rexglue_setup_target().
rexdiff_enable(deferred_recompiled)

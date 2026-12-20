# rexdiff CMake integration for ReXGlue projects.
#
#   include(path/to/rexdiff/cmake/rexdiff.cmake)
#   ...
#   rexglue_setup_target(my_game)          # creates <project>_recompiled
#   rexdiff_enable(<project>_recompiled)   # instruments every generated function
#
# Gate it behind an option so release builds stay untouched:
#
#   option(MYGAME_REXDIFF "Instrument recompiled code with rexdiff" OFF)
#   if (MYGAME_REXDIFF)
#     rexdiff_enable(mygame_recompiled)
#   endif ()
#
# SPDX-License-Identifier: BSD-3-Clause

set(REXDIFF_ROOT "${CMAKE_CURRENT_LIST_DIR}/.." CACHE PATH "rexdiff source root")
set(REXDIFF_INCLUDE_DIR "${REXDIFF_ROOT}/include")

# rexdiff_enable(<target> [PCH <path to <project>_pch.h>])
#
# The prologue header has to come after the project PCH. ReXGlue attaches the
# PCH with target_precompile_headers(), and CMake includes a target's PCH
# headers in the order they were added, so appending ours is enough. When
# precompiled headers are disabled, both headers are force-included instead,
# in the same order. That fallback needs the PCH path (taken from the ReXGlue
# REXGLUE_ENTRYPOINT_* variables when PCH is not given).
function (rexdiff_enable target)
  cmake_parse_arguments(_rexdiff "" "PCH" "" ${ARGN})
  if (NOT TARGET ${target})
    message(FATAL_ERROR "rexdiff_enable: target '${target}' does not exist. "
                        "Call it after rexglue_setup_target().")
  endif ()

  target_include_directories(${target} PRIVATE "${REXDIFF_INCLUDE_DIR}")
  target_compile_definitions(${target} PRIVATE REXDIFF_ENABLED=1)

  set(_prologue "${REXDIFF_INCLUDE_DIR}/rexdiff/rex_prologue.h")

  if (CMAKE_DISABLE_PRECOMPILE_HEADERS)
    set(_pch "${_rexdiff_PCH}")
    if (NOT _pch AND DEFINED REXGLUE_ENTRYPOINT_INCLUDE_DIR AND DEFINED REXGLUE_ENTRYPOINT_PREFIX)
      set(_pch "${REXGLUE_ENTRYPOINT_INCLUDE_DIR}/${REXGLUE_ENTRYPOINT_PREFIX}_pch.h")
    endif ()
    if (NOT _pch)
      message(FATAL_ERROR "rexdiff_enable: precompiled headers are disabled; "
                          "pass PCH <path to <project>_pch.h>.")
    endif ()
    if (MSVC AND NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
      target_compile_options(${target} PRIVATE "/FI${_pch}" "/FI${_prologue}")
    else ()
      target_compile_options(${target} PRIVATE "SHELL:-include \"${_pch}\""
                                               "SHELL:-include \"${_prologue}\"")
    endif ()
  else ()
    target_precompile_headers(${target} PRIVATE "${_prologue}")
  endif ()

  # The runtime spawns a dump thread.
  find_package(Threads QUIET)
  if (Threads_FOUND)
    target_link_libraries(${target} PRIVATE Threads::Threads)
  endif ()

  message(STATUS "rexdiff: instrumenting ${target}")
endfunction ()

// rexdiff hook for ReXGlue generated code.
//
// Every generated function starts with REX_FUNC_PROLOGUE(). This header must be
// seen AFTER the project's <project>_pch.h: it replaces that macro with one that
// records the call and then keeps the original base-alignment assumption.
//
// cmake/rexdiff.cmake arranges the order for you (it appends this header to the
// precompiled headers of <project>_recompiled). Nothing in ReXGlue or in the
// generated sources needs to change.
//
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "rexdiff/rexdiff.h"

#ifdef REX_FUNC_PROLOGUE
#undef REX_FUNC_PROLOGUE
#endif

#if defined(__clang__)
#define REXDIFF_BASE_ASSUME() __builtin_assume((reinterpret_cast<size_t>(base) & 0x1F) == 0)
#elif defined(__GNUC__)
#define REXDIFF_BASE_ASSUME()                         \
  do {                                                \
    if ((reinterpret_cast<size_t>(base) & 0x1F) != 0) \
      __builtin_unreachable();                        \
  } while (0)
#else
#define REXDIFF_BASE_ASSUME() ((void)0)
#endif

#define REX_FUNC_PROLOGUE() \
  REXDIFF_HIT(ctx);         \
  REXDIFF_BASE_ASSUME()

#define REXDIFF_REX_PROLOGUE_ACTIVE 1

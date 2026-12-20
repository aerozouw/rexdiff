// rexdiff hook for XenonRecomp generated code (PPC_FUNC_PROLOGUE).
// Include it after ppc_recomp_shared.h / ppc_context.h, for example through the
// same precompiled-header or force-include ordering cmake/rexdiff.cmake uses.
//
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include "rexdiff/rexdiff.h"

#ifdef PPC_FUNC_PROLOGUE
#undef PPC_FUNC_PROLOGUE
#endif

#if defined(__clang__)
#define PPC_FUNC_PROLOGUE() \
  REXDIFF_HIT(ctx);         \
  __builtin_assume(((size_t)base & 0x1F) == 0)
#else
#define PPC_FUNC_PROLOGUE() REXDIFF_HIT(ctx)
#endif

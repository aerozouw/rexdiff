// Minimal stand-in for a ReXGlue <project>_pch.h: same context field names,
// same DEFINE_REX_FUNC shape (non-alias variant) and the same prologue macro.
#pragma once
#include <cstddef>
#include <cstdint>

namespace rex { using u8 = uint8_t; using u64 = uint64_t; }
using rex::u8;
using rex::u64;

union Register {
  int32_t s32;
  uint32_t u32;
  int64_t s64;
  uint64_t u64;
  double f64;
};

struct PPCContext {
  Register r3, r4, r5, r6;
  u64 lr;
};

#define DEFINE_REX_FUNC(name)                                                  \
  extern "C" void __imp__##name(PPCContext& __restrict, u8*);                  \
  extern "C" __attribute__((weak, noinline)) void name(PPCContext& __restrict ctx, u8* base) { \
    return __imp__##name(ctx, base);                                           \
  }                                                                            \
  extern "C" void __imp__##name([[maybe_unused]] PPCContext& __restrict ctx, u8* base)

#if defined(__clang__)
#define REX_FUNC_PROLOGUE() __builtin_assume((reinterpret_cast<size_t>(base) & 0x1F) == 0)
#else
#define REX_FUNC_PROLOGUE() ((void)0)
#endif

#define DECLARE_REX_FUNC(name) extern "C" void name(PPCContext& __restrict ctx, u8* base)

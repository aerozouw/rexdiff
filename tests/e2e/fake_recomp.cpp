// Plays the part of a generated <project>_recomp.N.cpp. Variants:
//   -DFAKE_BUG    sub_82000300 takes the wrong branch from frame 20 on
//   -DFAKE_CRASH  sub_82000400 writes through a null pointer on frame 30
#include "fake_funcs.h"

// Sets lr to a return address inside the caller, then calls, like `bl`.
#define CALL(fn, ret) (ctx.lr = (ret), fn(ctx, base))

DEFINE_REX_FUNC(sub_82000400) {
  REX_FUNC_PROLOGUE();
#ifdef FAKE_CRASH
  if (ctx.r3.u32 == 30) {
    volatile int* p = nullptr;
    *p = 1;
  }
#endif
  ctx.r3.u64 += 1;
}

DEFINE_REX_FUNC(sub_82000500) {
  REX_FUNC_PROLOGUE();
  ctx.r3.u64 += 2;
}

DEFINE_REX_FUNC(sub_82000300) {
  REX_FUNC_PROLOGUE();
  const uint32_t frame = ctx.r3.u32;
#ifdef FAKE_BUG
  const bool wrong = frame >= 20;
#else
  const bool wrong = false;
#endif
  if (!wrong)
    CALL(sub_82000400, 0x82000318);
  else
    CALL(sub_82000500, 0x82000328);
  ctx.r3.u64 = frame;
}

DEFINE_REX_FUNC(sub_82000200) {
  REX_FUNC_PROLOGUE();
  CALL(sub_82000300, 0x82000214);
}

DEFINE_REX_FUNC(sub_82000600) {
  REX_FUNC_PROLOGUE();
  ctx.r3.u64 = ctx.r3.u64 * 3 + ctx.r4.u64;
}

DEFINE_REX_FUNC(sub_82000700) {
  REX_FUNC_PROLOGUE();
  for (uint64_t i = 0; i < 40; ++i) {
    ctx.r3.u64 = i;
    ctx.r4.u64 = 7;
    CALL(sub_82000600, 0x82000724);
  }
}

DEFINE_REX_FUNC(GameMain) {
  REX_FUNC_PROLOGUE();
  for (uint32_t frame = 0; frame < 50; ++frame) {
    ctx.r3.u64 = frame;
    CALL(sub_82000200, 0x82000140);
  }
}

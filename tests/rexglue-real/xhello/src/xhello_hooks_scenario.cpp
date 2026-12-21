// xhello - ReXGlue Recompiled Project

#include "generated/default/xhello_funcs.h"

#include <rex/ppc/hook.h>

// rexdiff scenario: a hook that changes behaviour on one call. Calls 1, 2 and 4+ run the
// original; call 3 returns 0 without running it, as a broken hook might.
REX_HOOK_RAW(sub_8204CE78) {
  static int calls = 0;
  if (++calls == 3) {
    ctx.r3.u64 = 0;
    return;
  }
  __imp__sub_8204CE78(ctx, base);
}

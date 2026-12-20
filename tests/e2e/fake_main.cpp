// Host side: one "main" guest thread and one worker guest thread.
#include <thread>
#include "fake_funcs.h"

alignas(64) static u8 g_memory[4096];

int main() {
  std::thread worker([] {
    PPCContext ctx{};
    ctx.lr = 0x82000910;
    sub_82000700(ctx, g_memory);
  });
  worker.join();  // deterministic order keeps the e2e assertions simple
  PPCContext ctx{};
  ctx.lr = 0x82000900;
  GameMain(ctx, g_memory);
  return 0;
}

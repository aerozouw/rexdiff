# Test results

## Real ReXGlue build (2026-12-21)

**Setup.** ReXGlue v0.15.0 (commit `0a5135f`), Clang 20.1.2, Ubuntu 24.04 x86-64. The title is
xsdk `hello` (SHA-256 `607bb43f…`), built from xenosworks/xsdk commit `9e6de98`. Codegen produced 4
recompiled source files. The program ran under Xvfb with `--gpu.driver=null`. Procedure and
files are in [tests/rexglue-real](tests/rexglue-real).

| Check | Result |
|---|---|
| `rexdiff_enable(xhello_recompiled)` | PASS. CMake's `cmake_pch.hxx` includes `xhello_pch.h`, then `rexdiff/rex_prologue.h`. ReXGlue and the generated sources are unchanged |
| Build | PASS, no warnings from rexdiff |
| Capture | 109 guest functions, 912 calls, 1 guest thread, until the title stops (see the limitation below) |
| Crash dump with ReXGlue's own crash handling | PASS. rexdiff dumps on SIGABRT, then ReXGlue's crash report prints as before |
| `rexdiff tail` | PASS. The last call is `sub_82061230`, the function that holds `0x82061238` from ReXGlue's message `Unresolved call from 0x82061238` |
| Same binary run twice, `rexdiff seq` | PASS. No divergence, also with `--args` |
| Changed hook, `rexdiff seq` | PASS. A `REX_HOOK_RAW` hook skips the 3rd call of `sub_8204CE78`. rexdiff reports the first divergence at call #460, which is that 3rd call, with the call site `sub_82031090+0x1F8`. It shows the caller taking its error path, and the resync 3 and 6 calls later |
| Symbols from `xhello_init.cpp` | PASS. Names, `function+offset` call sites, and the entry point as `xstart` |

**Bugs found and fixed by this test:**

1. A run that crashed before its first periodic dump had no `counts.tsv`, and therefore
   no function names. The runtime now dumps on SIGABRT by default (`REXDIFF_ABORT_HANDLER`). ReXGlue's
   crash path ends in `abort()`.
2. `seq.rxs` could not be read without `counts.tsv`. The sequence format is now version 2 and
   names its own slots, so the CLI reads a run from its sequence file alone.

**Limitation.** The title stops when it first calls newlib's `printf`. That is a ReXGlue
analysis problem with GCC code that has no `.pdata`, and not a rexdiff problem: GCC splits that
function into blocks that codegen can't stitch back together. `threadtest` runs the same start-up and stops
at the same place before it creates a second thread. Multi-thread pairing on real
recompiled code is therefore still untested. The synthetic end-to-end test covers two threads.

**ReXGlue observations** (for its maintainers, all with GCC-built titles only):

- Codegen stops on a XEX without `.pdata` (`Exception DataDirectory not found`).
- `isync` has no builder and becomes `REX_UNIMPLEMENTED`.
- The XEX entry point is not registered as a function unless `.pdata` lists it.
- A fall-through into a renamed function calls it by its default `sub_` name, so the link fails.

## Real Xenia Canary trace (2026-12-21)

**Setup.** xenia-canary `1abdb0b` built on Linux (Clang 20, release), with the POSIX trace writer
from [tests/xenia](tests/xenia). The same xsdk `hello` ran with `--gpu=null` to its normal end
("Title exited to the dashboard") with `--trace_functions`. The result was one 32 MiB chunk,
`hello.0`.

| Check | Result |
|---|---|
| Reader | PASS. 178 records, 1907 calls, zero-filled tail handled |
| `rexdiff cov` Xenia vs the recompiled run | PASS after the fixes below. 93 functions in common, 4 frontier functions, 51 downstream, 23 boundary differences, 22 import thunks, crash note pointing to `tail` |

**Found on real data and fixed:**

1. Xenia's caller history holds values such as `0x5A4968C0` that are not guest addresses. 164
   of them were turned into bogus callers. rexdiff now drops values outside guest code and uses
   the static call graph from the generated sources instead (`[static]`).
2. Xenia records import thunks as functions. A ReXGlue port doesn't instrument them, so they
   flooded *missing*. They have their own section now.
3. Xenia and ReXGlue pick different starts for the same code. Xenia's record carries an end
   address, and rexdiff matches by range (and by starts up to 8 instructions apart). Such
   functions are listed as boundary differences.
4. Xenia's `type` field was 0 for every record, so imports are recognised by name from the
   codegen sources.

## Not yet tested

- A retail title (needs a lawfully owned dump).
- Windows / MSVC-ABI Clang.
- A trace from Xenia Canary **on Windows**: the chunk files come from Xenia's own writer there,
  not from the Linux patch.
- Android / arm64.

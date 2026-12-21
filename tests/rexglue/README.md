# End-to-end test against real ReXGlue output

`run_e2e.sh` (run by `.github/workflows/rexglue-e2e.yml`) checks rexdiff on real ReXGlue v0.15.0
codegen, with no game content:

1. `probe.c`, a small xsdk homebrew title (MIT SDK, BSD-3 probe), is built and packed into a XEX.
2. `rexglue init` makes a project; the ELF's functions go into its manifest; `rexdiff_enable()`
   goes into its `CMakeLists.txt`.
3. ReXGlue codegen runs as part of the build, then the native Linux program is built with rexdiff.
4. The program runs headless: once with instrumentation switched off (baseline), then a normal
   run, then a run whose `diverge.txt` sends iteration 10 down another path.
5. `rexdiff info`, `tail`, `cov` and `seq` must find that divergence.

## What a GCC-built title needs that ReXGlue 0.15 does not do

Found while bringing this test up. Retail titles (built with Microsoft's compiler) are not
affected by any of these, which is why they are worked around here rather than in rexdiff.

| Symptom | Cause | Here |
|---|---|---|
| codegen: `Exception DataDirectory not found (size=0)` | ReXGlue starts its analysis from the PE exception directory (`.pdata`), which GCC does not emit | `xex_with_pdata.py` adds one entry per ELF function and the data directory, around xsdk's unchanged `elf2xex.py` |
| link: `undefined symbol: guest_KeQuerySystemTime`, `guest_NetDll_*` | xsdk's import thunks were named in the manifest, so ReXGlue treated them as code | `elf_functions.py` skips every name in xsdk's `imports/imports.txt` |
| link: `undefined symbol: guest_xsdk_start`, then `sub_<entry>` | ReXGlue defines the entry point as `xstart` (`FunctionNode::GetDefinedSymbol`) but calls to it use `GetSymbol`, which has no entry point case | the entry point gets no name, and the project's hooks file defines `sub_<entry>` forwarding to `xstart` |
| start-up: `module 'rexui' failed to init, the app needs a window` | `TitleApp` requires a window and input; CI has neither | the probe app overrides `GetRequirements()` |
| run: `Call to invalid or unregistered function at guest address ...` inside a function | GCC's PowerPC jump tables hold table-relative offsets (`lwzx`, `add` base, `mtctr`, `bctr`); `DetectJumpTable` reads `lwzx` tables as absolute addresses | all guest code, the toolchain's libraries included, is built with `-fno-jump-tables` |
| run: same message at a function start | hand-written assembly without `.size` was left out of the function list | `elf_functions.py` sizes such a symbol up to the next symbol or the end of its section |
| run: `uncaught std::runtime_error: Unimplemented PPC instruction: isync` | ReXGlue codegen has no `isync` (GCC's acquire barrier in atomics) and no `mfspr` for the time base (GCC's spelling of `mftb` for Cell) | `xex_with_pdata.py` rewrites `isync` to `sync` (stronger) and time base `mfspr` to `mftb`, in code sections only |

The entry point, jump table and `isync`/`mfspr` items are ReXGlue issues worth reporting upstream; the others are
about how a homebrew ELF is presented to it.

On the rexdiff side the test found two bugs, both fixed: `rexdiff_enable()` failed on the first
configure of a fresh ReXGlue 0.15 tree (codegen runs at build time, so the `<project>_recompiled`
target does not exist yet), and `rexdiff info` did not accept `--symbols`. `tests/deferred`
reproduces the first in the ordinary test suite.

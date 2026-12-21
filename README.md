# rexdiff

**Find the first place your Xbox 360 recompilation stops behaving like the original.**

rexdiff is a trace-and-diff tool for statically recompiled Xbox 360 code
([ReXGlue](https://github.com/rexglue/rexglue-sdk), and the
[XenonRecomp](https://github.com/hedge-dev/XenonRecomp) lineage it comes from).
It records which guest functions your port calls, in what order and from where. Then it compares that against a **reference**:

- an earlier build of your port that still worked (after a config change, a jump table fix or a hook);
- or the same game running in **Xenia Canary** (call counts and callers).

It answers the question every porter asks after an hour of staring at a black screen:
*where exactly did it go wrong?*

```
$ rexdiff seq runs/good runs/broken -s out/
== thread ref T1 / target T1  (151 vs 151 calls)
  FIRST DIVERGENCE at call #63 (ref) / #63 (target)
  last common calls:
   #61      sub_82000200          from GameMain (82000100)+0x40   r3=14 r4=0 r5=0
   #62      sub_82000300          from sub_82000200+0x14          r3=14 r4=0 r5=0
  reference continues:
 > #63      sub_82000400          from sub_82000300+0x18          r3=14 r4=0 r5=0
  target continues:
 > #63      sub_82000500          from sub_82000300+0x28          r3=14 r4=0 r5=0
```

In this example `sub_82000300` took a different branch on frame 20 (`r3=14`). The call site
`+0x28` points at the exact `bl` in the guest code.

## Why

Static recompilation fails quietly. A jump table that is slightly wrong, a missed
function boundary, a mid-asm hook in the wrong place or a stubbed import does not crash
where the mistake is. It shows up minutes later as a hang, a wrong texture or a
crash deep in unrelated code. Today the usual tools are logging and guesswork.

rexdiff turns that into a diff:

| Command | Needs | Tells you |
|---|---|---|
| `rexdiff seq REF TARGET` | two rexdiff runs with `REXDIFF_SEQ=head` | first call where each guest thread diverges, with context on both sides and a resync point |
| `rexdiff cov REF TARGET` | rexdiff runs **or Xenia traces** | functions the target never reached, and the **frontier**: missing functions whose callers *did* run, so the split happened right there |
| `rexdiff tail RUN` | one run with `REXDIFF_SEQ=tail` | the last N calls of every thread, dumped even on a crash |
| `rexdiff info RUN` | any run | summary and busiest functions (names with `-s`) |
| `rexdiff symbols DIR [GHIDRA.csv]` | codegen output, optionally a Ghidra export | `address<TAB>name` table |

Every analysis command can also write `--json` (for scripts and CI) and a self-contained `--html` report you can attach to an issue.

## How it works

ReXGlue starts every generated function with `REX_FUNC_PROLOGUE()`. rexdiff adds one
header **after** your project's `<project>_pch.h` that redefines that macro:

```cpp
#define REX_FUNC_PROLOGUE() REXDIFF_HIT(ctx); REXDIFF_BASE_ASSUME()
```

`REXDIFF_HIT` owns a constant-initialized static slot per function (no guard check, lazy
registration on first call). On every call it bumps a counter, records the caller
(`ctx.lr`) and optionally appends `{function, lr, r3, r4, r5}` to a per-thread buffer.

**ReXGlue and the generated sources stay untouched.** You do not need to re-run codegen. Turning rexdiff on or off is a CMake option.

## Quick start (ReXGlue project)

1. Add rexdiff to your project (submodule or copy):

   ```sh
   git submodule add https://github.com/aerozouw/rexdiff thirdparty/rexdiff
   ```

2. In your `CMakeLists.txt`, after `rexglue_setup_target()`:

   ```cmake
   include(thirdparty/rexdiff/cmake/rexdiff.cmake)

   option(MYGAME_REXDIFF "Instrument recompiled code with rexdiff" OFF)
   if (MYGAME_REXDIFF)
     rexdiff_enable(mygame_recompiled)   # <project>_recompiled, created by ReXGlue
   endif ()
   ```

   `rexdiff_enable` appends the hook to the target's precompiled headers, so it comes after
   the project PCH. With `CMAKE_DISABLE_PRECOMPILE_HEADERS` it force-includes both headers in
   the same order instead.

   ReXGlue 0.15+ runs codegen during the build, so on the first configure of a fresh tree
   `<project>_recompiled` does not exist yet. `rexdiff_enable` then only prints a note; the build
   runs codegen, regenerates (Ninja, as in ReXGlue's presets) and instruments the target then.

3. Build with `-DMYGAME_REXDIFF=ON` and run twice:

   ```sh
   REXDIFF_OUT=runs/good   REXDIFF_SEQ=head ./mygame   # build that works
   REXDIFF_OUT=runs/broken REXDIFF_SEQ=head ./mygame   # build after your change
   ```

4. Diff:

   ```sh
   pip install git+https://github.com/aerozouw/rexdiff   # or: python -m rexdiff from a checkout
   rexdiff seq runs/good runs/broken -s out/ --html divergence.html
   ```

   `-s out/` points at the codegen output directory. rexdiff reads `<project>_init.cpp` /
   `<project>_register.cpp` to name functions and to turn return addresses into
   `function+offset`.

### Crash triage

```sh
REXDIFF_OUT=runs/crash REXDIFF_SEQ=tail REXDIFF_FAULT_HANDLER=1 ./mygame
rexdiff tail runs/crash -s out/ -n 40
```

Tail mode keeps the last `REXDIFF_TAIL` calls of every thread in a ring buffer and writes them
on exit, every `REXDIFF_DUMP_INTERVAL` ms, and at the moment of a crash. ReXGlue reports an
unhandled error (an unresolved call, an unimplemented instruction, an uncaught exception) and then
calls `abort()`, which rexdiff catches by default. `REXDIFF_FAULT_HANDLER=1` adds hardware faults.

> **Fault handler caveat.** ReXGlue installs its own fault handlers (SEH emulation, memory
> access handling, crash reporting). rexdiff's SIGSEGV/SIGBUS/SIGILL/SIGFPE handler is therefore
> **off by default** (its SIGABRT handler is on, and ReXGlue's crash report still prints after it). When
> enabled, it dumps once, restores the previous handler and returns, so the fault re-runs under
> its real owner. If your title relies on access-violation handling during normal play, the
> first handled fault will trigger the dump. Use the periodic dump instead in that case.

## Comparing against Xenia Canary

Xenia Canary can write per-function call statistics on Windows:

```
xenia_canary.exe --trace_functions --trace_function_data_path=D:\traces\game.trace game.xex
```

It writes chunk files `game.0`, `game.1`, ... rexdiff reads them directly:

```sh
rexdiff cov D:/traces/game.0 runs/port -s out/ --html coverage.html
```

```
FRONTIER - ran in reference, never in target, but a caller did run in target (1)
  This is where control flow split. Start here.
  sub_82000400                             ref calls       40   called from sub_82000300
```

Xenia's trace carries counts and a range per function, not call order, so `seq` is not
available against Xenia. Two things seen on a real trace (TESTING.md):

- **Xenia's caller history is not guest addresses** in current Canary builds. rexdiff ignores values
  outside guest code and takes callers from the codegen call graph instead (the `// bl` comments in
  the generated sources), marked `[static]`. So pass `-s <codegen output dir>`.
- **Function starts differ** between Xenia and ReXGlue's analysis. rexdiff matches functions by
  Xenia's recorded range and lists them under *Boundary differences*, not as missing. Import
  thunks, which Xenia counts and a ReXGlue port doesn't instrument, get a section of their own.

On Linux, Xenia doesn't write traces yet; [tests/xenia](tests/xenia) has a patch that adds the
writer. Use `cov` to find the frontier, then `seq` between port builds to pin down the exact call.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `REXDIFF_OUT` | `rexdiff_out` | output directory |
| `REXDIFF_SEQ` | `off` | `head` (stream from start), `tail` (ring of last calls), `off` (counts only) |
| `REXDIFF_SEQ_MAX` | `5000000` | head mode: total events written (32 bytes each) |
| `REXDIFF_TAIL` | `65536` | tail mode: calls kept per thread |
| `REXDIFF_FLUSH_EVERY` | `256` | head mode: per-thread buffer size before a write |
| `REXDIFF_DUMP_INTERVAL` | `2000` | ms between periodic dumps (`0` = exit only) |
| `REXDIFF_ABORT_HANDLER` | `1` | dump on SIGABRT, which is how ReXGlue's crash path ends; `0` turns it off |
| `REXDIFF_FAULT_HANDLER` | `0` | also dump on SIGSEGV/SIGBUS/SIGILL/SIGFPE (POSIX only) |
| `REXDIFF_DISABLE` | `0` | turn the instrumentation off without rebuilding |

Output files: `counts.tsv` (always), `seq.rxs` or `tail.rxs`, and `meta.txt`.
The formats are documented in [docs/FORMATS.md](docs/FORMATS.md).

## Overhead

Measured with a single trivial guest function called 50M times (`-O2`, x86-64, clang 18):

| Mode | ns per guest call |
|---|---|
| not instrumented | 0.6 |
| counts only (`REXDIFF_SEQ=off`) | 7.9 |
| tail ring buffer | 13.6 |
| head stream, capped | 11.0 |
| head stream, writing 1.6 GB to disk | 29.8 |

This is a debug build feature. Keep it behind a CMake option, and cap head mode with
`REXDIFF_SEQ_MAX` to the window you care about.

## Tips

- **Keep `skip_lr = false`** in your codegen config while tracing. Caller sites come from `ctx.lr`. With
  `skip_lr`, it is not maintained.
- **Make runs deterministic** where you can: same save, same inputs, same frame pacing.
  Differences caused by timing show up as divergences too. `--window` controls how far rexdiff looks
  to resync after a divergence, and `--max N` lists the next ones.
- **Threads are paired by the functions they start with**, not by creation order, because thread
  start-up races between runs.
- `--args` also compares `r3`/`r4`/`r5`. Heap pointers usually differ between runs, so it is off by default.
  It is most useful for small integer state such as frame counters, enums and flags.
- **Bring names from Ghidra.** Pass a Ghidra export to `--symbols` (or to `rexdiff symbols` to merge it
  into one table) and reports show `FMOD::System::init (82A75558)` instead of `sub_82A75558`. Accepted:
  a CSV saved from the Symbol Table or Functions window, any CSV with an address column and a name
  column, or a `.txt` in the `ImportSymbolsScript` layout (`name address [f|l]`). Namespaces are joined,
  only `Function` rows are kept, and Ghidra's own `FUN_xxxxxxxx` names never replace a real name.
- **Label code regions.** `--regions FILE` (on `cov`, `seq`, `tail`, `info`) tags every function with
  the address range it sits in, such as `sub_82A6A200 [audio middleware]`, and `cov` adds a
  BY REGION table counting frontier, missing and extra functions per range. In a large title most
  of `.text` is libraries, so this says at a glance whether a split is in game code, middleware or
  the SDK. FILE can be a CSV (`start,end,label`, or one `range` column like `0x82A5A020-0x82AFBDF7`),
  a text file with `START-END LABEL` lines, or a Markdown report: rows of its tables whose first
  range cell is followed by a label are read, the rest is ignored. Ends are inclusive and the
  narrowest region wins where ranges overlap.
- Function boundaries in Xenia and in ReXGlue's analysis can differ. A function "missing"
  in one may be split or merged in the other. The frontier list is the most reliable starting point.

## Status and limitations

rexdiff 0.1 is new. Please read this before relying on it.

- **Tested on a real ReXGlue v0.15.0 build** of xsdk homebrew (see [TESTING.md](TESTING.md)):
  CMake integration, capture, crash dump next to ReXGlue's crash report, `tail` naming the
  crashing function, no false divergence between identical runs, and `seq` locating a changed
  hook to the exact call.
- **Also tested:** the runtime with GCC 13 and Clang 18 on Linux x86-64, through CMake with both PCH and
  `CMAKE_DISABLE_PRECOMPILE_HEADERS`, against a test program that reproduces ReXGlue's
  `DEFINE_REX_FUNC` / `REX_FUNC_PROLOGUE` / `PPCContext` layout (`tests/e2e`). The test suite
  locates an injected logic bug, finds the crashing call, and checks the Xenia reader against the
  documented record layout.
- **Compile-checked** against the real headers: `rex_prologue.h` with ReXGlue's
  `include/rex/ppc/context.h` (Clang 18, C++23), and `xenon_prologue.h` with XenonRecomp's
  `XenonUtils/ppc_context.h`; both record correctly.
- **Tested against a real Xenia Canary trace** of the same title (Linux build with the writer
  patch in tests/xenia).
- **Not yet tested on a retail title, with several guest threads on real recompiled code, on
  Windows/MSVC-ABI Clang, on Android, or with a trace from Xenia Canary on Windows.** The Xenia reader follows `xenia/cpu/function_trace_data.h` and the chunk naming in
  `mapped_memory_win.cc`. Reports from real projects are very welcome.
- Tail snapshots taken while threads run are best effort: an event being written at that instant may be torn.
- XenonRecomp output uses `PPC_FUNC_PROLOGUE()` instead. Include
  `rexdiff/xenon_prologue.h` after `ppc_recomp_shared.h` (with
  `rexdiff_enable(<target> PCH ppc_recomp_shared.h)` and precompiled headers off, or your own force-include).
  Its `PPCContext` field names match the defaults.

## Development

```sh
python -m unittest discover -s tests     # unit + end-to-end (needs cmake and a C++ compiler)
```

The CLI is pure Python 3.8+ with no dependencies. The runtime is a single header (C++20,
`constinit` used when available).

## Credits

rexdiff builds on the work of the [ReXGlue](https://github.com/rexglue/rexglue-sdk),
[XenonRecomp](https://github.com/hedge-dev/XenonRecomp) and
[Xenia](https://github.com/xenia-canary/xenia-canary) projects. It is not affiliated with Microsoft or Xbox.

## License

BSD 3-Clause, see [LICENSE](LICENSE).

---

### Ringkasan (Bahasa Indonesia)

rexdiff mencatat fungsi guest yang dipanggil oleh hasil recompile Xbox 360 (ReXGlue): urutannya, siapa
pemanggilnya, dan argumen r3–r5. Catatan itu lalu dibandingkan dengan build lama yang masih benar
atau dengan Xenia Canary, sehingga kamu langsung melihat **panggilan pertama yang menyimpang**,
fungsi yang tidak pernah tercapai, dan panggilan terakhir sebelum crash. Pemasangannya cukup satu
baris CMake (`rexdiff_enable(<project>_recompiled)`), tanpa mengubah ReXGlue atau kode hasil codegen.
Nama fungsi hasil analisis Ghidra (CSV dari jendela Symbol Table atau Functions) bisa dipakai lewat
`--symbols`, jadi laporan menampilkan `FMOD::System::init` alih-alih `sub_82A75558`.
Peta wilayah kode (misalnya tabel rentang alamat di laporan riset `.md`, CSV, atau teks
`START-END LABEL`) bisa dipakai lewat `--regions`, sehingga setiap fungsi diberi label wilayahnya
(`[FMOD Ex]`, `[Engine + game]`) dan `cov` menampilkan jumlah perbedaan per wilayah.

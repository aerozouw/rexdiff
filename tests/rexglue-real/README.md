# Testing rexdiff on a real ReXGlue build

This folder reproduces the test in [TESTING.md](../../TESTING.md): an xsdk homebrew title
recompiled with ReXGlue v0.15.0 and instrumented with rexdiff. No game files are involved.
xsdk (github.com/xenosworks/xsdk) is MIT licensed homebrew with no Microsoft material.
`.xex` files are not in Git: build them with xsdk or use your own copies.

## Why the extra tooling

ReXGlue finds functions through `.pdata`, the function table that Microsoft's compiler writes.
xsdk titles are built with GCC and have none, so:

- `rexglue-v0.15.0-test-harness.patch` makes codegen warn instead of stopping when `.pdata` is
  missing, and maps `isync` (which GCC emits in atomics) to a full fence.
- `seed_functions.py` runs codegen in a loop. It adds the XEX entry point (named `xstart`), every
  branch target the validator reports and every `bl` target as a function start. It also keeps
  import thunks out of the manifest (`import_thunks.txt`).
- `runtime_seed.sh` runs the title, adds each function that the runtime reports as unregistered
  (reached only through a pointer), rebuilds, and repeats.

Retail titles have `.pdata` and need none of this.

## Steps (Linux, Ubuntu 24.04)

```sh
# 1. ReXGlue v0.15.0 with the harness patch (needs clang-20, lld-20, g++-13 and the packages in
#    ReXGlue's getting-started guide)
git clone --recursive --branch v0.15.0 https://github.com/rexglue/rexglue-sdk
cd rexglue-sdk && git apply path/to/rexglue-v0.15.0-test-harness.patch
cmake --preset linux-amd64 -DCMAKE_C_COMPILER=clang-20 -DCMAKE_CXX_COMPILER=clang++-20 \
  -DCMAKE_CONFIGURATION_TYPES=Release -DREXGLUE_BUILD_TESTS=OFF
cmake --build out/build/linux-amd64 --config Release --target install
export PATH=$PWD/out/install/linux-amd64/bin:$PATH

# 2. A project for xsdk hello
rexglue init --project-name xhello --project-root xhello
cp hello/default.xex xhello/assets/
# either take the function list found in the test (this folder's xhello/ files):
cp path/to/rexdiff/tests/rexglue-real/xhello/{xhello_manifest.toml,import_thunks.txt} xhello/
# or seed it from scratch:
python3 seed_functions.py xhello && ./runtime_seed.sh xhello xhello

# 3. rexdiff in the project's CMakeLists.txt, after rexglue_setup_target (see CMakeLists.txt.example)
cmake --preset linux-amd64 && cmake --build out/build/linux-amd64 --config RelWithDebInfo

# 4. Run without a display or GPU
export SDL_AUDIO_DRIVER=dummy
REXDIFF_OUT=runs/a REXDIFF_SEQ=head xvfb-run -a ./out/build/linux-amd64/RelWithDebInfo/xhello \
  --title.game_root=assets --gpu.driver=null --ui.fullscreen=false
```

`src/xhello_hooks_scenario.cpp` is the hook used for the "changed hook" scenario. Append it to
`src/xhello_hooks.cpp` in a copy of the project to build the target run.

Codegen reruns only when its inputs change. After changing the SDK, pass `--ignore-stamp`.

# Xenia Canary traces on Linux

Xenia Canary writes `--trace_function_data_path` traces only on Windows: on POSIX,
`ChunkedMappedMemoryWriter::Open` is a TODO that returns nothing, so tracing turns itself off.
`xenia-canary-posix-trace-writer.patch` (against xenia-canary `1abdb0b`) adds a POSIX writer that
mirrors the Windows one: chunk files `<stem>.0`, `<stem>.1`, ... mapped shared, below 4 GiB
(`MAP_32BIT`), because the x64 emitter addresses trace data with 32-bit displacements. The records
themselves are written by Xenia's own JIT code, unchanged.

```sh
git apply xenia-canary-posix-trace-writer.patch
./xb setup && ./xb build --config release --target xenia-app
xenia_canary --gpu=null --apu=nop --hid=nop \
  --trace_functions=true --trace_function_data_path=/tmp/t/game.trace default.xex
rexdiff cov /tmp/t/game.0 runs/port -s generated/default
```

Shader compilation needs `spirv-opt` 2026.1 or newer (build SPIRV-Tools from GitHub if your
distribution's is older) and `spirv-dis`, `spirv-as`, `spirv-val`, `spirv-link` next to it, with
`VULKAN_SDK` pointing at their parent folder.

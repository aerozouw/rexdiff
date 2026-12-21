# rexdiff file formats

All binary values are little-endian. Every file is written by `include/rexdiff/rexdiff.h`.

## `counts.tsv`

UTF-8 text, one line per instrumented function that was called at least once. Lines starting with `#` are comments.

```
# rexdiff counts v1
# id	address	name	calls	thread_mask	callers
0	82000700	sub_82000700	1	1	82000910,00000000,00000000,00000000
2	00000000	GameMain	1	2	82000900,00000000,00000000,00000000
```

| Column | Meaning |
|---|---|
| `id` | slot id, referenced by sequence events; only valid within this run |
| `address` | guest address parsed from a `sub_XXXXXXXX` name, `00000000` for named functions (resolve with `--symbols`) |
| `name` | C++ symbol without the `__imp__` prefix |
| `calls` | number of calls |
| `thread_mask` | bit `n % 64` set when thread index `n` called it |
| `callers` | last four `ctx.lr` values seen at entry (guest return addresses) |

The file is rewritten atomically (`counts.tsv.tmp` then rename).

## `seq.rxs` (head mode) and `tail.rxs` (tail mode)

```
header   u32 magic = 0x53445852 ("RXDS")
         u32 version = 2 (1 has no name blocks)
         u32 mode    = 1 (head) | 2 (tail)
         u32 reserved
blocks   repeated until end of file:
         u32 thread_index
         u32 count
         count x event
name     block with thread_index = 0xFFFFFFFF; count is then the payload size in bytes:
         u32 slot
         u32 address (0 for a named function)
         name, NUL-terminated, zero-padded to a multiple of 4
event    u32 slot   (id in counts.tsv and in the name blocks)
         u32 lr     (guest return address)
         u64 r3
         u64 r4
         u64 r5     (32 bytes total)
```

A slot's name block is written before its first event, so a sequence file can be read without
`counts.tsv`, as after a crash. Tail files carry the name blocks of every slot first.

Blocks of different threads are interleaved in the order they were flushed. Events of one thread are always in call order. In tail mode the blocks of each thread run oldest to newest. A file cut short by a hard kill is valid up to its last complete event.

Thread indices are assigned in order of each host thread's first guest call. They race between runs, so `rexdiff seq` pairs threads by their first calls.

## `meta.txt`

`key=value` lines: `version`, `seq`, `functions`, `threads`, `events`, `dropped`, and `crash_signal` when the fault handler fired.

## Xenia Canary trace (read only)

Written by Xenia Canary on Windows with `--trace_functions --trace_function_data_path=<path>`. The file is split into 32 MiB memory-mapped chunks named `<stem>.0`, `<stem>.1`, ... Each chunk holds back-to-back records and is zero-filled after the last one:

```
+0   u32 data_size        size of this record, header included
+4   u32 start_address
+8   u32 end_address
+12  u32 type
+16  u64 function_thread_use   bitmask of guest thread ids
+24  u64 function_call_count
+32  u32 function_caller_history[4]
+48  u64 instruction_execute_count[...]   only with --trace_function_coverage
```

Observed on xenia-canary `1abdb0b`: `type` is 0 for every record, and
`function_caller_history` does not hold guest addresses, so rexdiff ignores values outside guest
code.

Source: `src/xenia/cpu/function_trace_data.h` and `src/xenia/base/mapped_memory_win.cc` in xenia-canary.

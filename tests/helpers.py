"""Writers for synthetic runs, mirroring the formats the runtime and Xenia produce."""

import struct
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

Event = Tuple[int, int, int, int, int]  # slot, lr, r3, r4, r5


def write_rexdiff_run(
    directory: Path,
    slots: Sequence[Tuple[int, str]],  # (address or 0, name), index = slot id
    calls: Dict[int, int] = None,
    callers: Dict[int, List[int]] = None,
    threads: Dict[int, List[Event]] = None,
    mode: str = "head",
    meta: Dict[str, str] = None,
    block: int = 3,
    counts_file: bool = True,
    version: int = 2,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    calls = dict(calls or {})
    callers = callers or {}
    if threads and not calls:
        for events in threads.values():
            for ev in events:
                calls[ev[0]] = calls.get(ev[0], 0) + 1
    lines = ["# rexdiff counts v1", "# id\taddress\tname\tcalls\tthread_mask\tcallers"]
    for slot, (addr, name) in enumerate(slots):
        cs = (callers.get(slot, []) + [0, 0, 0, 0])[:4]
        lines.append(
            f"{slot}\t{addr:08X}\t{name}\t{calls.get(slot, 0)}\t1\t" + ",".join(f"{c:08X}" for c in cs)
        )
    if counts_file:
        (directory / "counts.tsv").write_text("\n".join(lines) + "\n")
    if threads is not None:
        name = "seq.rxs" if mode == "head" else "tail.rxs"
        with open(directory / name, "wb") as f:
            f.write(struct.pack("<IIII", 0x53445852, version, 1 if mode == "head" else 2, 0))
            if version >= 2:
                for slot, (addr, nm) in enumerate(slots):
                    raw = nm.encode() + b"\0"
                    raw += b"\0" * (-len(raw) % 4)
                    f.write(struct.pack("<IIII", 0xFFFFFFFF, 8 + len(raw), slot, addr) + raw)
            # Interleave blocks of `block` events across threads like the runtime does.
            pos = {t: 0 for t in threads}
            while any(pos[t] < len(threads[t]) for t in threads):
                for t, events in threads.items():
                    chunk = events[pos[t]: pos[t] + block]
                    if not chunk:
                        continue
                    f.write(struct.pack("<II", t, len(chunk)))
                    for s, lr, r3, r4, r5 in chunk:
                        f.write(struct.pack("<IIQQQ", s, lr, r3, r4, r5))
                    pos[t] += len(chunk)
    if meta:
        (directory / "meta.txt").write_text("".join(f"{k}={v}\n" for k, v in meta.items()))
    return directory


def xenia_record(start: int, calls: int, callers: Iterable[int] = (), thread_use: int = 1,
                 coverage_insns: int = 0) -> bytes:
    cs = (list(callers) + [0, 0, 0, 0])[:4]
    size = 48 + coverage_insns * 8
    end = start + max(0, coverage_insns - 1) * 4
    return struct.pack("<IIIIQQ4I", size, start, end, 0, thread_use, calls, *cs) + b"\0" * (coverage_insns * 8)


def write_xenia_trace(stem: Path, chunks: List[List[bytes]], pad_to: int = 4096) -> None:
    stem.parent.mkdir(parents=True, exist_ok=True)
    for i, records in enumerate(chunks):
        data = b"".join(records)
        data += b"\0" * max(0, pad_to - len(data))  # chunks are zero-filled mappings
        (stem.parent / f"{stem.name}.{i}").write_bytes(data)

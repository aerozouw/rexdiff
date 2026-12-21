"""Readers for rexdiff runs and Xenia Canary function trace data.

A *run* is what one execution produced. It can be:

* a rexdiff output directory (``counts.tsv`` plus optional ``seq.rxs`` /
  ``tail.rxs``), written by ``include/rexdiff/rexdiff.h``;
* a Xenia Canary trace written with ``--trace_functions
  --trace_function_data_path=<file>``. Xenia splits it into ``<stem>.0``,
  ``<stem>.1``, ... chunk files of back-to-back ``FunctionTraceData`` records.
  Pass any chunk, the stem, or a directory holding them.

Every function is keyed by its guest address when one is known, otherwise by
``"name:<symbol>"``. ``Symbols`` (see symbols.py) turns names into addresses.
"""

from __future__ import annotations

import re
import struct
import sys
from array import array
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

Key = Union[int, str]

SEQ_MAGIC = 0x53445852  # "RXDS"
NAME_BLOCK = 0xFFFFFFFF  # v2: {u32 slot, u32 address, name NUL, pad} records
EVENT_SIZE = 32
XENIA_HEADER = struct.Struct("<IIIIQQ4I")  # 48 bytes, see xenia/cpu/function_trace_data.h


class FormatError(Exception):
    pass


@dataclass
class FuncStat:
    key: Key
    address: int  # 0 when unknown
    name: str
    calls: int
    thread_mask: int = 0
    callers: List[int] = field(default_factory=list)  # guest return addresses
    end: int = 0  # last instruction address, when the source records it (Xenia)


@dataclass
class ThreadStream:
    """Ordered calls of one guest thread. Columns are parallel arrays."""

    tidx: int
    keys: List[Key] = field(default_factory=list)
    lr: array = field(default_factory=lambda: array("I"))
    r3: array = field(default_factory=lambda: array("Q"))
    r4: array = field(default_factory=lambda: array("Q"))
    r5: array = field(default_factory=lambda: array("Q"))

    def __len__(self) -> int:
        return len(self.keys)


@dataclass
class Run:
    path: Path
    kind: str  # "rexdiff" or "xenia"
    funcs: Dict[Key, FuncStat] = field(default_factory=dict)
    seq_mode: Optional[str] = None  # "head", "tail" or None
    threads: Dict[int, ThreadStream] = field(default_factory=dict)
    meta: Dict[str, str] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return str(self.path)

    @property
    def crashed(self) -> bool:
        return "crash_signal" in self.meta


def make_key(address: int, name: str) -> Key:
    return address if address else f"name:{name}"


# --------------------------------------------------------------------------- rexdiff


def _read_counts(path: Path) -> Dict[int, FuncStat]:
    """Returns slot id -> FuncStat."""
    by_id: Dict[int, FuncStat] = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 6:
                raise FormatError(f"{path}:{lineno}: expected 6 columns, got {len(parts)}")
            slot = int(parts[0])
            address = int(parts[1], 16)
            name = parts[2]
            callers = [int(c, 16) for c in parts[5].split(",") if c]
            by_id[slot] = FuncStat(
                key=make_key(address, name),
                address=address,
                name=name,
                calls=int(parts[3]),
                thread_mask=int(parts[4], 16),
                callers=[c for c in callers if c],
            )
    return by_id


def _read_meta(path: Path) -> Dict[str, str]:
    meta: Dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                meta[k.strip()] = v.strip()
    return meta


def read_seq_names(path: Path) -> Dict[int, Tuple[int, str]]:
    """Slot id -> (address, name) from the name records of a v2 sequence file."""
    data = path.read_bytes()
    names: Dict[int, Tuple[int, str]] = {}
    if len(data) < 16 or struct.unpack_from("<I", data, 0)[0] != SEQ_MAGIC:
        return names
    off, n = 16, len(data)
    while off + 8 <= n:
        tidx, count = struct.unpack_from("<II", data, off)
        off += 8
        if tidx == NAME_BLOCK:
            if off + count > n or count < 8:
                break
            slot, addr = struct.unpack_from("<II", data, off)
            raw = data[off + 8: off + count]
            names[slot] = (addr, raw.split(b"\0", 1)[0].decode("utf-8", "replace"))
            off += count
        else:
            off += count * EVENT_SIZE
    return names


def read_seq(path: Path, slot_keys: Dict[int, Key]) -> Dict[int, ThreadStream]:
    data = path.read_bytes()
    if len(data) < 16:
        raise FormatError(f"{path}: too short")
    magic, version, _mode, _ = struct.unpack_from("<IIII", data, 0)
    if magic != SEQ_MAGIC:
        raise FormatError(f"{path}: not a rexdiff sequence file")
    if version not in (1, 2):
        raise FormatError(f"{path}: unsupported version {version}")
    threads: Dict[int, ThreadStream] = {}
    off = 16
    n_bytes = len(data)
    while off + 8 <= n_bytes:
        tidx, count = struct.unpack_from("<II", data, off)
        off += 8
        if tidx == NAME_BLOCK:
            off += count
            continue
        end = off + count * EVENT_SIZE
        if end > n_bytes:
            # Truncated by a hard kill: keep the whole events that made it.
            count = (n_bytes - off) // EVENT_SIZE
            end = off + count * EVENT_SIZE
        words = array("I")
        words.frombytes(data[off:end])
        if words.itemsize != 4:
            raise FormatError("platform array('I') is not 32-bit")
        if sys.byteorder != "little":
            words.byteswap()
        stream = threads.get(tidx)
        if stream is None:
            stream = threads[tidx] = ThreadStream(tidx)
        slots = words[0::8]
        stream.keys.extend(slot_keys.get(s, f"slot:{s}") for s in slots)
        stream.lr.extend(words[1::8])
        for reg, lo, hi in ((stream.r3, 2, 3), (stream.r4, 4, 5), (stream.r5, 6, 7)):
            reg.extend(l | (h << 32) for l, h in zip(words[lo::8], words[hi::8]))
        off = end
    return threads


def _seq_file(directory: Path) -> Optional[Tuple[Path, str]]:
    for name, mode in (("seq.rxs", "head"), ("tail.rxs", "tail")):
        if (directory / name).exists():
            return directory / name, mode
    return None


def load_rexdiff(directory: Path) -> Run:
    counts = directory / "counts.tsv"
    seq = _seq_file(directory)
    if counts.exists():
        by_id = _read_counts(counts)
    elif seq is not None:
        # The run died before its first dump; the sequence file names its own slots (v2).
        by_id = {
            slot: FuncStat(key=make_key(addr, name), address=addr, name=name, calls=0)
            for slot, (addr, name) in read_seq_names(seq[0]).items()
        }
        if not by_id:
            raise FormatError(f"{directory}: no counts.tsv, and {seq[0].name} carries no names (v1 file)")
    else:
        raise FormatError(f"{directory}: no counts.tsv (is this a rexdiff output directory?)")
    run = Run(path=directory, kind="rexdiff", meta=_read_meta(directory / "meta.txt"))
    if not counts.exists():
        run.meta.setdefault("note", "no counts.tsv; counts rebuilt from the sequence")
    for stat in by_id.values():
        prev = run.funcs.get(stat.key)
        if prev is None:
            run.funcs[stat.key] = stat
        else:  # the same guest function linked twice (variants): merge
            prev.calls += stat.calls
            prev.thread_mask |= stat.thread_mask
            prev.callers.extend(stat.callers)
    slot_keys = {slot: stat.key for slot, stat in by_id.items()}
    if seq is not None:
        run.seq_mode = seq[1]
        run.threads = read_seq(seq[0], slot_keys)
        if not counts.exists():
            for stream in run.threads.values():
                for key, lr in zip(stream.keys, stream.lr):
                    stat = run.funcs.get(key)
                    if stat is not None:
                        stat.calls += 1
                        if lr and lr not in stat.callers[-4:]:
                            stat.callers = (stat.callers + [lr])[-4:]
    return run


# --------------------------------------------------------------------------- xenia

_CHUNK_RE = re.compile(r"^(?P<stem>.*)\.(?P<idx>\d+)$")


def xenia_chunks(path: Path) -> List[Path]:
    """Finds the chunk files of a Xenia trace given a chunk, stem or directory."""
    if path.is_dir():
        found = sorted(
            (p for p in path.iterdir() if p.is_file() and _CHUNK_RE.match(p.name)),
            key=lambda p: (p.name.rsplit(".", 1)[0], int(p.name.rsplit(".", 1)[1])),
        )
        return found
    m = _CHUNK_RE.match(path.name)
    stem = m.group("stem") if m and path.exists() else path.with_suffix("").name
    parent = path.parent
    chunks = []
    i = 0
    while (parent / f"{stem}.{i}").exists():
        chunks.append(parent / f"{stem}.{i}")
        i += 1
    if not chunks and path.is_file():
        chunks = [path]
    return chunks


def parse_xenia_chunk(data: bytes) -> List[FuncStat]:
    stats: List[FuncStat] = []
    off = 0
    n = len(data)
    while off + XENIA_HEADER.size <= n:
        (size, start, end, _type, thread_use, calls, c0, c1, c2, c3) = XENIA_HEADER.unpack_from(
            data, off
        )
        if size == 0:
            break  # zero-filled tail of a 32 MiB chunk
        if size < XENIA_HEADER.size or off + size > n:
            raise FormatError(f"corrupt Xenia trace record at offset {off} (size {size})")
        if calls:
            stats.append(
                FuncStat(
                    key=start,
                    address=start,
                    name=f"sub_{start:08X}",
                    calls=calls,
                    thread_mask=thread_use,
                    callers=[c for c in (c0, c1, c2, c3) if c],
                    end=end,
                )
            )
        off += size
    return stats


def load_xenia(path: Path) -> Run:
    chunks = xenia_chunks(path)
    if not chunks:
        raise FormatError(f"{path}: no Xenia trace chunks found")
    run = Run(path=path, kind="xenia")
    for chunk in chunks:
        for stat in parse_xenia_chunk(chunk.read_bytes()):
            prev = run.funcs.get(stat.key)
            if prev is None:
                run.funcs[stat.key] = stat
            else:  # Xenia can retranslate a function
                prev.calls += stat.calls
                prev.thread_mask |= stat.thread_mask
                prev.callers.extend(stat.callers)
    return run


# --------------------------------------------------------------------------- dispatch


def load_run(path: Union[str, Path], kind: str = "auto") -> Run:
    p = Path(path)
    if kind in ("auto", "rexdiff") and p.is_file() and p.name == "counts.tsv":
        return load_rexdiff(p.parent)
    looks_rexdiff = p.is_dir() and ((p / "counts.tsv").exists() or _seq_file(p) is not None)
    if kind == "rexdiff" or (kind == "auto" and looks_rexdiff):
        return load_rexdiff(p)
    if kind in ("auto", "xenia"):
        return load_xenia(p)
    raise FormatError(f"unknown run kind {kind!r}")

"""Comparisons between a reference run and a target run.

``coverage``   which guest functions ran in one run but not the other, which of
               the missing ones sit on the *frontier* (their reference callers
               did run in the target, so control flow split right there), and
               which call counts moved the most.
``divergence`` the first point where each guest thread's ordered call stream
               stops matching, with context on both sides and a resync.
``tail``       the last calls of every thread (crash triage).
"""

from __future__ import annotations

import bisect
import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .formats import FuncStat, Key, Run, ThreadStream
from .symbols import Namer

# --------------------------------------------------------------------------- coverage


@dataclass
class MissingFunc:
    key: Key
    ref_calls: int
    callers: List[Key]  # functions that called it (in the run where it ran)
    frontier: bool  # at least one of those callers ran in the other run
    caller_source: str = ""  # "runtime", "static" (codegen call graph) or ""


@dataclass
class CountShift:
    key: Key
    ref_calls: int
    target_calls: int

    @property
    def log2_ratio(self) -> float:
        return math.log2(self.target_calls / self.ref_calls)


@dataclass
class BoundaryMatch:
    """The same code under a different function start in each run."""

    ref_key: Key
    target_key: Key
    ref_calls: int
    target_calls: int


@dataclass
class CoverageReport:
    ref_label: str
    target_label: str
    ref_total: int
    target_total: int
    common: int
    missing: List[MissingFunc]  # ran in reference only
    extra: List[MissingFunc]  # ran in target only (callers from the target)
    shifts: List[CountShift]
    unresolved_ref: int = 0  # functions known only by name in one run
    unresolved_target: int = 0
    imports: List[MissingFunc] = field(default_factory=list)  # import thunks, one side only
    boundaries: List[BoundaryMatch] = field(default_factory=list)
    ignored_callers: int = 0  # recorded caller values outside guest code
    target_crashed: bool = False
    ref_crashed: bool = False

    @property
    def frontier(self) -> List[MissingFunc]:
        return [m for m in self.missing if m.frontier]


# A return address farther than this past the last known function start is not guest code.
_CODE_SLACK = 0x100000
# Function starts this close (8 instructions) are taken as the same function.
_PROLOGUE_SLACK = 0x20


class _Context:
    def __init__(self, ref: Run, target: Run, namer: Namer) -> None:
        self.namer = namer
        self.symbols = namer.symbols
        starts = sorted(
            {s.address for r in (ref, target) for s in r.funcs.values() if s.address}
            | set(self.symbols.addr_to_name if self.symbols else ())
        )
        self.lo = starts[0] if starts else 0
        self.hi = (starts[-1] + _CODE_SLACK) if starts else 0
        self.ignored = 0

    def valid_site(self, lr: int) -> bool:
        return self.lo <= lr <= self.hi

    def is_import(self, key: Key) -> bool:
        return isinstance(key, int) and self.symbols is not None and self.symbols.is_import(key)

    def callers(self, stat: FuncStat) -> Tuple[List[Key], str]:
        seen: List[Key] = []
        for lr in stat.callers:
            if not self.valid_site(lr):
                self.ignored += 1
                continue
            start = self.namer.containing(lr)
            key: Key = start if start is not None else lr
            if key not in seen:
                seen.append(key)
        if seen:
            return seen, "runtime"
        if self.symbols is not None and isinstance(stat.key, int):
            static = sorted(self.symbols.static_callers.get(stat.key, ()))
            if static:
                return list(static), "static"
        return [], ""


def _ran(run: Run, key: Key) -> bool:
    stat = run.funcs.get(key)
    return stat is not None and stat.calls > 0


def _overlap(stat: FuncStat, other: Run, other_starts: List[int]) -> Optional[Key]:
    """A function of `other` that covers the same code as `stat`: one that starts
    inside stat's recorded range, or whose start lies just before stat's start
    with no other function in between."""
    if not isinstance(stat.key, int):
        return None
    if stat.end > stat.address:
        i = bisect.bisect_left(other_starts, stat.address)
        while i < len(other_starts) and other_starts[i] <= stat.end:
            if other_starts[i] != stat.address:
                return other_starts[i]
            i += 1
    for o in other.funcs.values():
        if o.calls and o.end > o.address and o.address < stat.address <= o.end:
            return o.key
    # A start a few instructions earlier (one side counts a short prologue or
    # stub as part of the function, the other doesn't).
    i = bisect.bisect_left(other_starts, stat.address) - 1
    if i >= 0 and 0 < stat.address - other_starts[i] <= _PROLOGUE_SLACK:
        return other_starts[i]
    i = bisect.bisect_right(other_starts, stat.address)
    if i < len(other_starts) and 0 < other_starts[i] - stat.address <= _PROLOGUE_SLACK:
        return other_starts[i]
    return None


def _missing(a: Run, b: Run, ctx: _Context, boundaries: List[BoundaryMatch], a_is_ref: bool):
    b_starts = sorted(k for k, s in b.funcs.items() if isinstance(k, int) and s.calls)
    missing, imports = [], []
    for key, stat in a.funcs.items():
        if stat.calls == 0 or _ran(b, key):
            continue
        callers, source = ctx.callers(stat)
        frontier = any(_ran(b, c) for c in callers)
        entry = MissingFunc(key, stat.calls, callers, frontier, source)
        if ctx.is_import(key):
            imports.append(entry)
            continue
        twin = _overlap(stat, b, b_starts)
        if twin is not None and _ran(b, twin):
            if a_is_ref:
                boundaries.append(BoundaryMatch(key, twin, stat.calls, b.funcs[twin].calls))
            else:
                boundaries.append(BoundaryMatch(twin, key, b.funcs[twin].calls, stat.calls))
            continue
        missing.append(entry)
    # Frontier first, then the most-called (most visible) ones.
    missing.sort(key=lambda m: (not m.frontier, -m.ref_calls, str(m.key)))
    imports.sort(key=lambda m: -m.ref_calls)
    return missing, imports


def coverage(ref: Run, target: Run, namer: Namer, min_calls: int = 8) -> CoverageReport:
    ran_ref = {k for k, s in ref.funcs.items() if s.calls}
    ran_target = {k for k, s in target.funcs.items() if s.calls}
    ctx = _Context(ref, target, namer)
    shifts = []
    for key in ran_ref & ran_target:
        rc, tc = ref.funcs[key].calls, target.funcs[key].calls
        if max(rc, tc) >= min_calls and rc != tc:
            shifts.append(CountShift(key, rc, tc))
    shifts.sort(key=lambda s: (-abs(s.log2_ratio), -max(s.ref_calls, s.target_calls)))
    boundaries: List[BoundaryMatch] = []
    missing, imports_ref = _missing(ref, target, ctx, boundaries, True)
    extra, imports_target = _missing(target, ref, ctx, boundaries, False)
    unique: Dict[Tuple[Key, Key], BoundaryMatch] = {}
    for b in boundaries:
        unique.setdefault((b.ref_key, b.target_key), b)
    return CoverageReport(
        ref_label=ref.label,
        target_label=target.label,
        ref_total=len(ran_ref),
        target_total=len(ran_target),
        common=len(ran_ref & ran_target),
        missing=missing,
        extra=extra,
        shifts=shifts,
        unresolved_ref=sum(1 for k in ran_ref if isinstance(k, str)),
        unresolved_target=sum(1 for k in ran_target if isinstance(k, str)),
        imports=imports_ref + imports_target,
        boundaries=sorted(unique.values(), key=lambda b: str(b.ref_key)),
        ignored_callers=ctx.ignored,
        target_crashed=target.crashed,
        ref_crashed=ref.crashed,
    )


# --------------------------------------------------------------------------- divergence


@dataclass
class Divergence:
    ref_index: int
    target_index: int
    kind: str  # "call", "args", "ref-ended", "target-ended"
    resync: Optional[Tuple[int, int]] = None  # indices where the streams match again


@dataclass
class ThreadDiff:
    ref_tidx: Optional[int]
    target_tidx: Optional[int]
    ref_len: int
    target_len: int
    matched_prefix: int  # events equal before the first divergence
    divergences: List[Divergence] = field(default_factory=list)

    @property
    def first(self) -> Optional[Divergence]:
        return self.divergences[0] if self.divergences else None


@dataclass
class DivergenceReport:
    ref_label: str
    target_label: str
    threads: List[ThreadDiff]
    compare_args: bool


def _signature(stream: ThreadStream, n: int = 8) -> Tuple[Key, ...]:
    return tuple(stream.keys[:n])


def match_threads(
    ref: Dict[int, ThreadStream], target: Dict[int, ThreadStream]
) -> List[Tuple[Optional[ThreadStream], Optional[ThreadStream]]]:
    """Pairs threads across runs.

    Thread indices are handed out in order of first guest call, which races
    between threads. So threads are paired by the functions they start with
    first, and by index order only among the ones left over.
    """
    ref_left = [ref[k] for k in sorted(ref)]
    target_left = [target[k] for k in sorted(target)]
    pairs: List[Tuple[Optional[ThreadStream], Optional[ThreadStream]]] = []
    for depth in (8, 3, 1):
        for r in list(ref_left):
            sig = _signature(r, depth)
            for t in target_left:
                if _signature(t, depth) == sig:
                    pairs.append((r, t))
                    ref_left.remove(r)
                    target_left.remove(t)
                    break
    for r, t in zip(ref_left, target_left):
        pairs.append((r, t))
    for r in ref_left[len(target_left):]:
        pairs.append((r, None))
    for t in target_left[len(ref_left):]:
        pairs.append((None, t))
    pairs.sort(key=lambda p: (p[0].tidx if p[0] else 1 << 30, p[1].tidx if p[1] else 1 << 30))
    return pairs


def _same(a: ThreadStream, i: int, b: ThreadStream, j: int, compare_args: bool) -> bool:
    if a.keys[i] != b.keys[j]:
        return False
    if compare_args:
        return a.r3[i] == b.r3[j] and a.r4[i] == b.r4[j] and a.r5[i] == b.r5[j]
    return True


def _resync(
    a: ThreadStream, i: int, b: ThreadStream, j: int, window: int, anchor: int, compare_args: bool
) -> Optional[Tuple[int, int]]:
    """Smallest (di + dj) such that `anchor` events match again after (i+di, j+dj)."""
    na, nb = len(a), len(b)
    for total in range(1, 2 * window + 1):
        for di in range(max(0, total - window), min(total, window) + 1):
            dj = total - di
            ii, jj = i + di, j + dj
            if ii + anchor > na or jj + anchor > nb:
                continue
            if all(_same(a, ii + k, b, jj + k, compare_args) for k in range(anchor)):
                return ii, jj
    return None


def diff_streams(
    a: Optional[ThreadStream],
    b: Optional[ThreadStream],
    compare_args: bool = False,
    window: int = 64,
    anchor: int = 4,
    max_divergences: int = 1,
) -> ThreadDiff:
    td = ThreadDiff(
        ref_tidx=a.tidx if a else None,
        target_tidx=b.tidx if b else None,
        ref_len=len(a) if a else 0,
        target_len=len(b) if b else 0,
        matched_prefix=0,
    )
    if a is None or b is None:
        td.divergences.append(Divergence(0, 0, "target-ended" if b is None else "ref-ended"))
        return td
    i = j = 0
    na, nb = len(a), len(b)
    first = True
    while len(td.divergences) < max_divergences:
        while i < na and j < nb and _same(a, i, b, j, compare_args):
            i += 1
            j += 1
        if first:
            td.matched_prefix = i
            first = False
        if i >= na and j >= nb:
            break
        if i >= na:
            td.divergences.append(Divergence(i, j, "ref-ended"))
            break
        if j >= nb:
            td.divergences.append(Divergence(i, j, "target-ended"))
            break
        kind = "args" if a.keys[i] == b.keys[j] else "call"
        sync = _resync(a, i, b, j, window, anchor, compare_args)
        td.divergences.append(Divergence(i, j, kind, sync))
        if sync is None:
            break
        i, j = sync
    return td


def divergence(
    ref: Run,
    target: Run,
    compare_args: bool = False,
    window: int = 64,
    anchor: int = 4,
    max_divergences: int = 1,
) -> DivergenceReport:
    if not ref.threads or not target.threads:
        missing = ref.label if not ref.threads else target.label
        raise ValueError(
            f"{missing} has no call sequence. Re-run it with REXDIFF_SEQ=head "
            "(Xenia traces only carry counts; use `rexdiff cov` for those)."
        )
    threads = [
        diff_streams(r, t, compare_args, window, anchor, max_divergences)
        for r, t in match_threads(ref.threads, target.threads)
    ]
    # Threads that diverge come first, earliest divergence first.
    threads.sort(key=lambda td: (td.first is None, td.matched_prefix))
    return DivergenceReport(ref.label, target.label, threads, compare_args)


# --------------------------------------------------------------------------- tail


@dataclass
class TailThread:
    tidx: int
    total: int
    events: List[Tuple[Key, int, int, int, int]]  # key, lr, r3, r4, r5


def tail(run: Run, count: int = 30) -> List[TailThread]:
    if not run.threads:
        raise ValueError(
            f"{run.label} has no call sequence. Re-run it with REXDIFF_SEQ=tail "
            "(and REXDIFF_FAULT_HANDLER=1 to dump on a crash)."
        )
    out = []
    for tidx in sorted(run.threads):
        s = run.threads[tidx]
        start = max(0, len(s) - count)
        events = [(s.keys[k], s.lr[k], s.r3[k], s.r4[k], s.r5[k]) for k in range(start, len(s))]
        out.append(TailThread(tidx, len(s), events))
    return out


def stream_window(stream: ThreadStream, center: int, before: int, after: int) -> Sequence[int]:
    return range(max(0, center - before), min(len(stream), center + after))

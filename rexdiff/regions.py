"""Address-range labels ("regions") for reports.

A large title is mostly library code: middleware, the platform SDK, the C runtime. When a
frontier or a crash lands in ``sub_82A6A200``, knowing that the address sits in the audio
middleware block, or in the game's own code, already says where to look. Reverse engineering
notes usually have such a map of ``.text``; ``--regions`` brings it into rexdiff reports.

Accepted files:

* CSV with a start and an end column (``start``/``begin``/``from`` and ``end``/``stop``/
  ``to``/``last``) and a label column (``label``/``region``/``name``/``content``/
  ``subsystem``/``library``), or a single ``range`` column such as ``0x82A5A020-0x82AFBDF7``;
* plain text, one region per line: ``START END LABEL`` or ``START-END LABEL``
  (``#`` starts a comment);
* a Markdown table in notes (``.md`` or any text file): in each ``| ... |`` row the first
  cell holding a range is used, and the cell after it is the label. Other lines are ignored,
  so a whole report can be passed as is.

Ends are inclusive, as written in most notes (``0x82A5A020-0x82AFBDF7``). Addresses may carry
``0x``, a Ghidra space prefix (``ram:82a5a020``) or neither. When regions overlap, the
narrowest one wins, so a map can name a sub-block inside a larger library range.
"""

from __future__ import annotations

import bisect
import csv
import io
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

_ADDR = r"(?:[A-Za-z_][\w.]*:)?(?:0x)?[0-9A-Fa-f]{1,8}"
_ADDR_RE = re.compile(rf"^\s*({_ADDR})\s*$")
# Hyphen, en dash, em dash, "..", or "to" between the two ends.
_RANGE_RE = re.compile(rf"^\s*({_ADDR})\s*(?:-|\u2013|\u2014|\.\.|to)\s*({_ADDR})\s*$", re.I)
_TEXT_LINE_RE = re.compile(
    rf"^\s*({_ADDR})\s*(?:(?:-|\u2013|\u2014|\.\.)\s*|\s+)({_ADDR})\s+(.+?)\s*$")

_START_COLUMNS = ("start", "begin", "from", "startaddress", "low", "first")
_END_COLUMNS = ("end", "stop", "to", "endaddress", "last", "high", "endinclusive")
_RANGE_COLUMNS = ("range", "addressrange", "rentang")
_LABEL_COLUMNS = ("label", "region", "name", "content", "contents", "subsystem", "library",
                  "module", "group", "isi")


def _key(h: str) -> str:
    return re.sub(r"[\s_\-()]", "", h.strip().lower())


def _column(header: Sequence[str], wanted: Iterable[str]) -> Optional[int]:
    keys = [_key(h) for h in header]
    for w in wanted:
        if w in keys:
            return keys.index(w)
    return None


def _addr(text: str) -> Optional[int]:
    m = _ADDR_RE.match(text)
    if not m:
        return None
    raw = m.group(1).rsplit(":", 1)[-1]
    return int(raw, 16)


def _clean_label(text: str) -> str:
    # Markdown emphasis from notes copied into a CSV.
    return re.sub(r"\s+", " ", text.replace("**", "").replace("`", "")).strip()


@dataclass(frozen=True)
class Region:
    start: int
    end: int  # inclusive
    label: str

    def __contains__(self, address: int) -> bool:
        return self.start <= address <= self.end

    @property
    def size(self) -> int:
        return self.end - self.start + 1


class Regions:
    def __init__(self, regions: Iterable[Region] = ()) -> None:
        self._regions: List[Region] = []
        self._starts: List[int] = []
        self._cache: Dict[int, Optional[Region]] = {}
        for r in regions:
            self.add(r.start, r.end, r.label)

    def __len__(self) -> int:
        return len(self._regions)

    def __iter__(self):
        return iter(self._regions)

    def add(self, start: int, end: int, label: str) -> None:
        label = _clean_label(label)
        if not label:
            return
        if end < start:
            start, end = end, start
        self._regions.append(Region(start, end, label))
        self._regions.sort(key=lambda r: (r.start, -r.end))
        self._starts = [r.start for r in self._regions]
        self._cache.clear()

    def find(self, address: int) -> Optional[Region]:
        """The narrowest region holding ``address``."""
        if address in self._cache:
            return self._cache[address]
        best: Optional[Region] = None
        i = bisect.bisect_right(self._starts, address)
        # Regions are few (tens); scanning back over every earlier start keeps overlaps right.
        for r in self._regions[:i]:
            if address in r and (best is None or r.size < best.size):
                best = r
        self._cache[address] = best
        return best

    def label(self, address: int) -> Optional[str]:
        r = self.find(address)
        return r.label if r else None

    # ------------------------------------------------------------------ loading

    def add_csv(self, text: str) -> int:
        before = len(self)
        rows = list(csv.reader(io.StringIO(text.lstrip("\ufeff"))))
        if not rows:
            return 0
        header = rows[0]
        lab = _column(header, _LABEL_COLUMNS)
        s = _column(header, _START_COLUMNS)
        e = _column(header, _END_COLUMNS)
        rng = _column(header, _RANGE_COLUMNS)
        if lab is None or ((s is None or e is None) and rng is None):
            return 0
        for row in rows[1:]:
            if lab >= len(row):
                continue
            span: Optional[Tuple[int, int]] = None
            if s is not None and e is not None and max(s, e) < len(row):
                a, b = _addr(row[s]), _addr(row[e])
                if a is not None and b is not None:
                    span = (a, b)
            if span is None and rng is not None and rng < len(row):
                m = _RANGE_RE.match(row[rng])
                if m:
                    a, b = _addr(m.group(1)), _addr(m.group(2))
                    if a is not None and b is not None:
                        span = (a, b)
            if span is not None:
                self.add(span[0], span[1], row[lab])
        return len(self) - before

    def add_text(self, text: str) -> int:
        before = len(self)
        for line in text.splitlines():
            if line.lstrip().startswith("|"):
                self._add_markdown_row(line)
                continue
            line = line.split("#", 1)[0]
            m = _TEXT_LINE_RE.match(line)
            if m:
                a, b = _addr(m.group(1)), _addr(m.group(2))
                if a is not None and b is not None:
                    self.add(a, b, m.group(3))
        return len(self) - before

    def _add_markdown_row(self, line: str) -> None:
        # | 0x82A5A020-0x82AFBDF7 | **Audio middleware** | 647 KiB | ... : first range cell, then its label.
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        for i, cell in enumerate(cells[:-1]):
            m = _RANGE_RE.match(cell.replace("`", ""))
            if m:
                a, b = _addr(m.group(1)), _addr(m.group(2))
                if a is not None and b is not None:
                    self.add(a, b, cells[i + 1])
                return

    def add_file(self, path: Path) -> int:
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix.lower() == ".csv":
            return self.add_csv(text)
        return self.add_text(text)

    @classmethod
    def load(cls, paths: Iterable[Path]) -> "Regions":
        regions = cls()
        for path in paths:
            path = Path(path)
            if not path.exists():
                raise FileNotFoundError(path)
            regions.add_file(path)
        return regions


def tally(regions: Optional[Regions], keys: Iterable, unknown: str = "(no region)") -> List[Tuple[str, int]]:
    """Counts keys per region label, largest first. Keys without an address count as unknown."""
    if regions is None or not len(regions):
        return []
    c: Counter = Counter()
    for k in keys:
        label = regions.label(k) if isinstance(k, int) else None
        c[label or unknown] += 1
    return sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))

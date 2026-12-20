"""Symbol maps from recompiler output.

Sources understood (all plain text, scanned with regular expressions):

* ReXGlue ``<project>_init.cpp``      ``{ 0x82010000, sub_82010000 },``
* ReXGlue ``<project>_register.cpp``  ``registrar->SetFunction(0x82010000, Name);``
* XenonRecomp ``ppc_func_mapping.cpp`` ``{ 0x82010000, sub_82010000 },``
* a ``symbols.tsv`` written by ``rexdiff symbols`` (``address<TAB>name``)

Point ``--symbols`` at the codegen output directory or at one of these files.
"""

from __future__ import annotations

import bisect
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from .formats import FuncStat, Key, Run, make_key

_MAPPING_RE = re.compile(r"\{\s*(0x[0-9A-Fa-f]+)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}")
_SETFUNC_RE = re.compile(r"SetFunction\(\s*(0x[0-9A-Fa-f]+)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_SOURCE_GLOBS = ("*_init.cpp", "*_register.cpp", "ppc_func_mapping.cpp", "symbols.tsv")


class Symbols:
    def __init__(self) -> None:
        self.name_to_addr: Dict[str, int] = {}
        self.addr_to_name: Dict[int, str] = {}
        self._starts: List[int] = []

    def __len__(self) -> int:
        return len(self.addr_to_name)

    def add(self, address: int, name: str) -> None:
        if not address or name in ("nullptr", "NULL"):
            return
        self.name_to_addr.setdefault(name, address)
        # Prefer a real name over the generic sub_ form.
        current = self.addr_to_name.get(address)
        if current is None or (current.startswith("sub_") and not name.startswith("sub_")):
            self.addr_to_name[address] = name
        self._starts = []

    def add_text(self, text: str) -> int:
        before = len(self.addr_to_name)
        for rx in (_MAPPING_RE, _SETFUNC_RE):
            for m in rx.finditer(text):
                self.add(int(m.group(1), 16), m.group(2))
        for line in text.splitlines():
            parts = line.split("\t")
            if len(parts) == 2 and re.fullmatch(r"(0x)?[0-9A-Fa-f]{8}", parts[0]):
                self.add(int(parts[0], 16), parts[1].strip())
        return len(self.addr_to_name) - before

    @classmethod
    def load(cls, paths: Iterable[Path]) -> "Symbols":
        sym = cls()
        for path in paths:
            path = Path(path)
            files: List[Path] = []
            if path.is_dir():
                for pattern in _SOURCE_GLOBS:
                    files.extend(sorted(path.glob(pattern)))
                    files.extend(sorted(path.glob(f"*/{pattern}")))
            elif path.exists():
                files.append(path)
            else:
                raise FileNotFoundError(path)
            for f in files:
                sym.add_text(f.read_text(encoding="utf-8", errors="replace"))
        return sym

    # ----------------------------------------------------------------- queries

    def name(self, address: int) -> Optional[str]:
        return self.addr_to_name.get(address)

    def containing(self, address: int) -> Optional[int]:
        """Start of the function holding ``address`` (nearest lower start)."""
        if not self._starts:
            self._starts = sorted(self.addr_to_name)
        i = bisect.bisect_right(self._starts, address) - 1
        return self._starts[i] if i >= 0 else None

    def write_tsv(self, path: Path) -> None:
        with open(path, "w", encoding="utf-8") as f:
            for addr in sorted(self.addr_to_name):
                f.write(f"{addr:08X}\t{self.addr_to_name[addr]}\n")


def resolve_run(run: Run, symbols: Optional[Symbols]) -> None:
    """Rewrites ``name:`` keys to addresses where the symbols know the name."""
    if symbols is None or not len(symbols):
        return
    remap: Dict[Key, Key] = {}
    merged: Dict[Key, FuncStat] = {}
    for key, stat in run.funcs.items():
        if isinstance(key, str) and key.startswith("name:"):
            addr = symbols.name_to_addr.get(stat.name)
            if addr:
                stat.address = addr
                stat.key = addr
                remap[key] = addr
        prev = merged.get(stat.key)
        if prev is None:
            merged[stat.key] = stat
        else:
            prev.calls += stat.calls
            prev.thread_mask |= stat.thread_mask
            prev.callers.extend(stat.callers)
    run.funcs = merged
    if remap:
        for stream in run.threads.values():
            stream.keys = [remap.get(k, k) for k in stream.keys]


class Namer:
    """Formats keys and addresses for humans, using symbols when available."""

    def __init__(self, symbols: Optional[Symbols], *runs: Run) -> None:
        self.symbols = symbols
        self.names: Dict[int, str] = {}
        for run in runs:
            for stat in run.funcs.values():
                if stat.address and not stat.name.startswith("sub_"):
                    self.names.setdefault(stat.address, stat.name)
        self._starts: List[int] = sorted(
            set(self.names)
            | set(symbols.addr_to_name if symbols else ())
            | {s.address for r in runs for s in r.funcs.values() if s.address}
        )

    def key(self, key: Key) -> str:
        if isinstance(key, int):
            name = self.names.get(key) or (self.symbols.name(key) if self.symbols else None)
            if name and name != f"sub_{key:08X}":
                return f"{name} ({key:08X})"
            return f"sub_{key:08X}"
        if key.startswith("name:"):
            return key[5:]
        return key

    def containing(self, address: int) -> Optional[int]:
        i = bisect.bisect_right(self._starts, address) - 1
        return self._starts[i] if i >= 0 else None

    def site(self, address: int) -> str:
        """A guest code address as 'function+offset'."""
        if not address:
            return "-"
        start = self.containing(address)
        if start is None:
            return f"{address:08X}"
        return f"{self.key(start)}+0x{address - start:X}"



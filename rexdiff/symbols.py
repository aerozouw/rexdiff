"""Symbol maps from recompiler output.

Sources understood (all plain text, scanned with regular expressions):

* ReXGlue ``<project>_init.cpp``      ``{ 0x82010000, sub_82010000 },``
* ReXGlue ``<project>_register.cpp``  ``registrar->SetFunction(0x82010000, Name);``
* XenonRecomp ``ppc_func_mapping.cpp`` ``{ 0x82010000, sub_82010000 },``
* a ``symbols.tsv`` written by ``rexdiff symbols`` (``address<TAB>name``)
* Ghidra exports, so reports show names recovered by reverse engineering
  (``FMOD::System::init`` instead of ``sub_82A75558``):

  - a ``.csv`` saved from the Symbol Table or Functions window ("Export > CSV"), or any
    CSV with an address column (``Location``, ``Address``, ``Entry Point``...) and a name
    column (``Name``, ``Label``, ``Symbol``...). A ``Namespace`` column is joined into the
    name, and when a ``Type`` column is present only ``Function`` rows are kept;
  - a ``.txt`` in the ``ImportSymbolsScript`` layout, ``name address [f|l]`` per line.

  Ghidra's generated names (``FUN_82A75558``, ``thunk_FUN_...``) are kept as function
  starts but never replace a real name.

Point ``--symbols`` at the codegen output directory or at one of these files.
"""

from __future__ import annotations

import bisect
import csv
import io
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from .formats import FuncStat, Key, Run, make_key

_MAPPING_RE = re.compile(r"\{\s*(0x[0-9A-Fa-f]+)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}")
_SETFUNC_RE = re.compile(r"SetFunction\(\s*(0x[0-9A-Fa-f]+)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_SOURCE_GLOBS = ("*_init.cpp", "*_register.cpp", "ppc_func_mapping.cpp", "symbols.tsv")
_RECOMP_GLOBS = ("*_recomp.*.cpp", "ppc_recomp.*.cpp")
_DEFINE_RE = re.compile(r"^(?:DEFINE_REX_FUNC|PPC_FUNC_IMPL|PPC_WEAK_FUNC)\((?:__imp__)?([A-Za-z_][A-Za-z0-9_]*)\)", re.M)
_BL_RE = re.compile(r"// bl 0x([0-9A-Fa-f]{1,8})\b")

# Ghidra export columns, compared lower-case with spaces and underscores removed.
_ADDR_COLUMNS = ("location", "address", "entrypoint", "entry", "start", "startaddress", "addr", "va")
_NAME_COLUMNS = ("name", "label", "symbol", "symbolname", "function", "functionname")
_GHIDRA_GENERATED = re.compile(r"^(?:thunk_)?(?:FUN|SUB|LAB)_([0-9A-Fa-f]{8})$")
_GHIDRA_ADDR = re.compile(r"^(?:[A-Za-z_][\w.]*:)?(?:0x)?([0-9A-Fa-f]{1,16})$")
_LOOKS_LIKE_ADDRESS = re.compile(r"^(?:[A-Za-z_][\w.]*:)?0x[0-9A-Fa-f]+$|^[0-9A-Fa-f]{8}$")
_IMPORT_SYMBOLS_LINE = re.compile(r"^\s*(\S+)\s+(?:0x)?([0-9A-Fa-f]{8})(?:\s+([fl]))?\s*$")


def _column(header: List[str], wanted: Iterable[str]) -> Optional[int]:
    keys = [h.strip().lower().replace(" ", "").replace("_", "") for h in header]
    for w in wanted:
        if w in keys:
            return keys.index(w)
    return None


def _ghidra_address(text: str) -> Optional[int]:
    m = _GHIDRA_ADDR.match(text.strip())
    if not m:
        return None
    value = int(m.group(1), 16)
    return value if 0 < value <= 0xFFFFFFFF else None


class Symbols:
    def __init__(self) -> None:
        self.name_to_addr: Dict[str, int] = {}
        self.addr_to_name: Dict[int, str] = {}
        self._starts: List[int] = []
        # Static call graph from generated sources: callee start -> caller starts.
        self.static_callers: Dict[int, set] = {}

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

    def add_ghidra_name(self, address: int, name: str) -> None:
        name = name.strip()
        if not name or _LOOKS_LIKE_ADDRESS.match(name):
            # Empty, or an address in a column that only looked like a name column
            # (RE scripts often call a column of addresses "function").
            return
        if _GHIDRA_GENERATED.match(name):
            # A function start without a real name: generic, never overrides one.
            self.add(address, f"sub_{address:08X}")
        else:
            self.add(address, name)

    def add_ghidra_csv(self, text: str) -> int:
        """Ghidra Symbol Table / Functions window CSV, or any CSV with address+name columns."""
        before = len(self.addr_to_name)
        rows = list(csv.reader(io.StringIO(text.lstrip("\ufeff"))))
        if not rows:
            return 0
        header = rows[0]
        a = _column(header, _ADDR_COLUMNS)
        n = _column(header, _NAME_COLUMNS)
        if a is None or n is None:
            return 0
        ns = _column(header, ("namespace", "parentnamespace"))
        ty = _column(header, ("type", "symboltype"))
        for row in rows[1:]:
            if len(row) <= max(a, n):
                continue
            if ty is not None and ty < len(row) and row[ty].strip() and row[ty].strip().lower() != "function":
                continue
            address = _ghidra_address(row[a])
            if address is None:
                continue
            name = row[n].strip()
            if ns is not None and ns < len(row):
                space = row[ns].strip()
                if space and space.lower() not in ("global", "<global>") and not name.startswith(space + "::"):
                    name = f"{space}::{name}"
            self.add_ghidra_name(address, name)
        return len(self.addr_to_name) - before

    def add_import_symbols(self, text: str) -> int:
        """Ghidra ImportSymbolsScript layout: ``name address [f|l]``; labels (l) are skipped."""
        before = len(self.addr_to_name)
        for line in text.splitlines():
            if line.lstrip().startswith(("#", "//")):
                continue
            m = _IMPORT_SYMBOLS_LINE.match(line)
            if m and m.group(3) != "l":
                self.add_ghidra_name(int(m.group(2), 16), m.group(1))
        return len(self.addr_to_name) - before

    def add_file(self, path: Path) -> int:
        text = path.read_text(encoding="utf-8", errors="replace")
        suffix = path.suffix.lower()
        if suffix == ".csv":
            return self.add_ghidra_csv(text)
        if suffix == ".txt":
            return self.add_text(text) + self.add_import_symbols(text)
        return self.add_text(text)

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
                sym.add_file(f)
            if path.is_dir():
                recomp: List[Path] = []
                for pattern in _RECOMP_GLOBS:
                    recomp.extend(sorted(path.glob(pattern)))
                    recomp.extend(sorted(path.glob(f"*/{pattern}")))
                for f in recomp:
                    sym.add_call_graph(f.read_text(encoding="utf-8", errors="replace"))
        return sym

    def add_call_graph(self, text: str) -> None:
        """Records `bl` edges of generated C++ (ReXGlue and XenonRecomp keep the
        disassembly as comments), attributed to the function they sit in."""
        defs = [(m.start(), m.group(1)) for m in _DEFINE_RE.finditer(text)]
        for i, (pos, name) in enumerate(defs):
            caller = self.name_to_addr.get(name) or _sub_address(name)
            if not caller:
                continue
            end = defs[i + 1][0] if i + 1 < len(defs) else len(text)
            for m in _BL_RE.finditer(text, pos, end):
                self.static_callers.setdefault(int(m.group(1), 16), set()).add(caller)

    def is_import(self, address: int) -> bool:
        name = self.addr_to_name.get(address, "")
        return name.startswith("__imp__")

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


def _sub_address(name: str) -> int:
    m = re.fullmatch(r"sub_([0-9A-Fa-f]{8})", name)
    return int(m.group(1), 16) if m else 0


class Namer:
    """Formats keys and addresses for humans, using symbols when available."""

    def __init__(self, symbols: Optional[Symbols], *runs: Run, regions=None) -> None:
        self.symbols = symbols
        self.regions = regions if regions is not None and len(regions) else None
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

    def region(self, key: Key) -> Optional[str]:
        if self.regions is None or not isinstance(key, int):
            return None
        return self.regions.label(key)

    def key(self, key: Key) -> str:
        if isinstance(key, int):
            name = self.names.get(key) or (self.symbols.name(key) if self.symbols else None)
            if name and name != f"sub_{key:08X}":
                text = f"{name} ({key:08X})"
            else:
                text = f"sub_{key:08X}"
            region = self.region(key)
            return f"{text} [{region}]" if region else text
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



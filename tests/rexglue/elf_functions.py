"""Function starts and sizes from a homebrew title's ELF, shared by functions_from_elf.py and
xex_with_pdata.py.

* Code symbols (nm types T, t, W) are listed once per address.
* A symbol with no size (hand-written assembly without .size, as in newlib's PowerPC routines)
  runs to the next code symbol or the end of its code section, so functions reached only
  through pointers are still known.
* xsdk's kernel/XAM import thunks, named in imports/imports.txt, hold import records rather than
  code. ReXGlue resolves them from the XEX import table, so they are left out.
"""

import struct
import subprocess
from typing import Iterable, List, Optional, Set, Tuple

MAX_UNSIZED_BYTES = 0x10000  # an unsized symbol farther than this from the next one is skipped


def import_names(imports_txt: Optional[str]) -> Set[str]:
    names: Set[str] = set()
    if imports_txt:
        with open(imports_txt, encoding="utf-8") as f:
            for line in f:
                fields = line.split("#", 1)[0].split()
                if len(fields) >= 3:
                    names.add(fields[2])
    return names


def code_symbols(nm: str, elf: str) -> List[Tuple[int, int, str]]:
    out = subprocess.run([nm, "-S", "-n", "--defined-only", elf], check=True, capture_output=True, text=True).stdout
    symbols = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ("T", "t", "W"):          # address size type name
            symbols.append((int(parts[0], 16), int(parts[1], 16), parts[3]))
        elif len(parts) == 3 and parts[1] in ("T", "t", "W"):        # address type name: no size
            symbols.append((int(parts[0], 16), 0, parts[2]))
    return symbols


def code_section_ends(elf: str) -> List[Tuple[int, int]]:
    """(start, end) of each executable section of a 32-bit big-endian ELF."""
    data = open(elf, "rb").read()
    shoff = struct.unpack_from(">I", data, 32)[0]
    shentsize, shnum = struct.unpack_from(">HH", data, 46)
    ranges = []
    for i in range(shnum):
        _, _, flags, addr, _, size = struct.unpack_from(">IIIIII", data, shoff + i * shentsize)
        if flags & 0x4 and size:   # SHF_EXECINSTR
            ranges.append((addr, addr + size))
    return ranges


def elf_functions(nm: str, elf: str, skip: Iterable[str] = ()) -> List[Tuple[int, int, str]]:
    """Sorted (address, size, name), one per address; sizes are multiples of 4 and at least 4."""
    skip = set(skip)
    symbols = code_symbols(nm, elf)
    starts = sorted({a for a, _, _ in symbols})
    sections = code_section_ends(elf)
    found = {}
    for address, size, name in symbols:
        if name in skip or address in found or address % 4:
            continue
        if size == 0:
            section_end = next((e for b, e in sections if b <= address < e), None)
            limits = [s for s in starts if s > address][:1] + ([section_end] if section_end else [])
            if not limits or min(limits) - address > MAX_UNSIZED_BYTES:
                continue
            size = min(limits) - address
        size &= ~3
        if size >= 4:
            found[address] = (size, name)
    # Leave out the thunks' addresses even when another name sits on them.
    thunks = {a for a, _, n in symbols if n in skip}
    return [(a, s, n) for a, (s, n) in sorted(found.items()) if a not in thunks]

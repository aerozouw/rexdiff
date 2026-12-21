"""Writes a ReXGlue [entrypoint.functions] table from the ELF a XEX was packed from.

A GCC-built homebrew XEX has no .pdata, so ReXGlue codegen finds only the functions it can reach
through direct calls. Thread entries and other functions reached through pointers stay unknown.
The ELF's symbol table has every function start, size and name, so this lists them all.

    python functions_from_elf.py NM ELF [IMPORTS] >> project_manifest.toml

NM is the cross toolchain's nm (powerpc-xsdk-elf-nm). IMPORTS is xsdk's imports/imports.txt: the
kernel and XAM import thunks xsdk generates are named after those imports and hold import records,
not code. ReXGlue resolves them as imports from the XEX import table, so they are left out here.

The entry point gets no name either. ReXGlue 0.15 always defines that function as xstart but
refers to it by its configured name from other functions, so naming it breaks the link
("undefined symbol: guest_xsdk_start").
"""

import re
import struct
import subprocess
import sys


def import_names(path: str) -> set:
    names = set()
    for line in open(path, encoding="utf-8"):
        fields = line.split("#", 1)[0].split()
        if len(fields) >= 3:
            names.add(fields[2])
    return names


def main() -> int:
    if len(sys.argv) not in (3, 4):
        print(__doc__, file=sys.stderr)
        return 2
    nm, elf = sys.argv[1:3]
    imports = import_names(sys.argv[3]) if len(sys.argv) == 4 else set()
    with open(elf, "rb") as f:
        entry = struct.unpack_from(">I", f.read(28), 24)[0]  # e_entry of a 32-bit big-endian ELF
    out = subprocess.run([nm, "-S", "--defined-only", elf], check=True, capture_output=True, text=True).stdout
    seen = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 4 or parts[2] not in ("T", "t", "W"):
            continue
        address, size, name = int(parts[0], 16), int(parts[1], 16), parts[3]
        if size == 0 or address in seen or name in imports:
            continue
        # ReXGlue names become C++ identifiers. The guest_ prefix keeps names such as main or memcpy
        # from clashing with the host's.
        name = f"guest_{name}" if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and address != entry else ""
        seen[address] = (size, name)
    print("\n[entrypoint.functions]")
    for address in sorted(seen):
        size, name = seen[address]
        extra = f', name = "{name}"' if name else ""
        print(f"0x{address:08X} = {{ size = 0x{size:X}{extra} }}")
    print(f"functions_from_elf: {len(seen)} functions", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

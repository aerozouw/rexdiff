"""Writes a ReXGlue [entrypoint.functions] table from the ELF a XEX was packed from.

A GCC-built homebrew XEX has no .pdata of its own, so the ELF's symbol table is the source of
every function start, size and name (see elf_functions.py for how symbols are chosen).

    python functions_from_elf.py NM ELF [IMPORTS] >> project_manifest.toml

NM is the cross toolchain's nm (powerpc-xsdk-elf-nm). IMPORTS is xsdk's imports/imports.txt; the
import thunks named there are left to ReXGlue's import handling.

The entry point gets no name. ReXGlue 0.15 always defines that function as xstart but refers to
it by its configured name from other functions, so naming it breaks the link
("undefined symbol: guest_xsdk_start").
"""

import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_functions import elf_functions, import_names  # noqa: E402


def main() -> int:
    if len(sys.argv) not in (3, 4):
        print(__doc__, file=sys.stderr)
        return 2
    nm, elf = sys.argv[1:3]
    skip = import_names(sys.argv[3] if len(sys.argv) == 4 else None)
    with open(elf, "rb") as f:
        entry = struct.unpack_from(">I", f.read(28), 24)[0]  # e_entry of a 32-bit big-endian ELF
    funcs = elf_functions(nm, elf, skip)
    print("\n[entrypoint.functions]")
    for address, size, name in funcs:
        # ReXGlue names become C++ identifiers. The guest_ prefix keeps names such as main or memcpy
        # from clashing with the host's.
        named = re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and address != entry
        extra = f', name = "guest_{name}"' if named else ""
        print(f"0x{address:08X} = {{ size = 0x{size:X}{extra} }}")
    print(f"functions_from_elf: {len(funcs)} functions", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

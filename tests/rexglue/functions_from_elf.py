"""Writes a ReXGlue [entrypoint.functions] table from the ELF a XEX was packed from.

A GCC-built homebrew XEX has no .pdata, so ReXGlue codegen finds only the functions it can reach
through direct calls. Thread entries and other functions reached through pointers stay unknown.
The ELF's symbol table has every function start, size and name, so this lists them all.

    python functions_from_elf.py NM ELF >> project_manifest.toml

NM is the cross toolchain's nm (powerpc-xsdk-elf-nm).
"""

import re
import subprocess
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    nm, elf = sys.argv[1:]
    out = subprocess.run([nm, "-S", "--defined-only", elf], check=True, capture_output=True, text=True).stdout
    seen = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 4 or parts[2] not in ("T", "t", "W"):
            continue
        address, size, name = int(parts[0], 16), int(parts[1], 16), parts[3]
        if size == 0 or address in seen:
            continue
        # ReXGlue names become C++ identifiers. The guest_ prefix keeps names such as main or memcpy
        # from clashing with the host's.
        name = f"guest_{name}" if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) else ""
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

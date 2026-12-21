"""Packs a homebrew ELF into a XEX that carries a .pdata exception directory.

ReXGlue codegen (v0.15) requires the PE exception directory (.pdata) that every retail title has
and starts its analysis from it; it stops with "Exception DataDirectory not found (size=0)"
otherwise. A GCC-built xsdk title has none, so this runs xsdk's own tools/elf2xex.py unchanged
and adds two things around it:

* a read-only ``.pdata`` section on its own page after the image, holding one big-endian
  RUNTIME_FUNCTION entry per function in the ELF symbol table, sorted by address:
  ``begin`` and ``(1 << 30) | (instructions << 8)`` (type 1, a normal function with no handler,
  no prologue count), the layout ReXGlue decodes in include/rex/ppc/image.h;
* the PE exception data directory pointing at it (RVA from the image base, size in bytes).

xsdk's kernel/XAM import thunks (named in imports/imports.txt) hold import records, not code, and
get no entry.

    python xex_with_pdata.py XSDK NM ELF XEX [elf2xex options...]

XSDK is an xsdk checkout, NM the cross toolchain's nm (powerpc-xsdk-elf-nm).
"""

import importlib.util
import struct
import subprocess
import sys
from pathlib import Path

PE_FILE_HEADER_BYTES = 20
PE_OPTIONAL_DIRECTORIES_OFFSET = 96   # PE32: standard (28) + ImageBase (4) + Windows fields (64)
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
TYPE_NO_HANDLER = 1


def import_names(xsdk: str) -> set:
    names = set()
    for line in (Path(xsdk) / "imports" / "imports.txt").read_text().splitlines():
        fields = line.split("#", 1)[0].split()
        if len(fields) >= 3:
            names.add(fields[2])
    return names


def functions(nm: str, elf: str, skip: set):
    out = subprocess.run([nm, "-S", "--defined-only", elf], check=True, capture_output=True, text=True).stdout
    found = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ("T", "t", "W") and parts[3] not in skip:
            address, size = int(parts[0], 16), int(parts[1], 16)
            if size >= 4 and address not in found:
                found[address] = size
    return sorted(found.items())


def main() -> int:
    if len(sys.argv) < 5:
        print(__doc__, file=sys.stderr)
        return 2
    xsdk, nm, elf, xex, *options = sys.argv[1:]
    spec = importlib.util.spec_from_file_location("elf2xex", Path(xsdk) / "tools" / "elf2xex.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    funcs = functions(nm, elf, import_names(xsdk))
    table = b"".join(struct.pack(">II", a, (TYPE_NO_HANDLER << 30) | ((size // 4) << 8)) for a, size in funcs)
    placed = {}

    read_elf, pe_headers = mod.read_elf, mod.pe_headers

    def read_elf_with_pdata(data):
        entry, sections = read_elf(data)
        loaded = [s for s in sections if s["flags"] & mod.SHF_ALLOC and s["size"]]
        end = max(s["address"] + s["size"] for s in loaded)
        address = mod.align(end, mod.PAGE_BYTES)
        sections.append({"name": ".pdata", "kind": 1, "flags": mod.SHF_ALLOC, "address": address,
                         "data": table, "size": len(table)})
        placed["address"] = address
        return entry, sections

    def pe_headers_with_pdata(image, runs, entry, stack_bytes, base):
        end = pe_headers(image, runs, entry, stack_bytes, base)
        pe = struct.unpack_from("<I", image, 0x3C)[0]
        directory = pe + 4 + PE_FILE_HEADER_BYTES + PE_OPTIONAL_DIRECTORIES_OFFSET + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8
        struct.pack_into("<II", image, directory, placed["address"] - base, len(table))
        return end

    mod.read_elf, mod.pe_headers = read_elf_with_pdata, pe_headers_with_pdata
    sys.argv = ["elf2xex.py", *options, elf, xex]
    mod.main()
    print(f"xex_with_pdata: {len(funcs)} functions in .pdata at 0x{placed['address']:08X}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

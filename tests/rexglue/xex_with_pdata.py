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

Functions are chosen as in elf_functions.py (import thunks left out, unsized symbols included).

It also rewrites, in executable sections only, two instructions GCC emits that ReXGlue 0.15 codegen
leaves unimplemented (they throw at run time) into equivalent ones it implements:

* ``isync`` (acquire barrier after lwarx/stwcx. loops) -> ``sync``, a stronger barrier;
* ``mfspr rD, 268`` / ``mfspr rD, 269`` (time base read, GCC's spelling for Cell) -> ``mftb`` with
  the same register and time base register, which ReXGlue decodes as mftb / mftbu.

    python xex_with_pdata.py XSDK NM ELF XEX [elf2xex options...]

XSDK is an xsdk checkout, NM the cross toolchain's nm (powerpc-xsdk-elf-nm).
"""

import importlib.util
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_functions import elf_functions, import_names  # noqa: E402

PE_FILE_HEADER_BYTES = 20
PE_OPTIONAL_DIRECTORIES_OFFSET = 96   # PE32: standard (28) + ImageBase (4) + Windows fields (64)
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
TYPE_NO_HANDLER = 1
SHF_EXECINSTR = 0x4
ISYNC = 0x4C00012C
SYNC = 0x7C0004AC
XO_MASK = 0xFC0007FE
MFSPR = 0x7C0002A6   # primary 31, XO 339
MFTB = 0x7C0002E6    # primary 31, XO 371
TIME_BASE_SPRS = (268, 269)


def rewrite_code(data: bytes):
    """isync -> sync and time base mfspr -> mftb in big-endian code; returns (data, isyncs, mfsprs)."""
    words = list(struct.unpack(f">{len(data) // 4}I", data[: len(data) // 4 * 4]))
    isyncs = mfsprs = 0
    for i, w in enumerate(words):
        if w == ISYNC:
            words[i] = SYNC
            isyncs += 1
        elif w & XO_MASK == MFSPR:
            spr = ((w >> 16) & 0x1F) | (((w >> 11) & 0x1F) << 5)
            if spr in TIME_BASE_SPRS:
                words[i] = (w & ~XO_MASK & 0xFFFFFFFF) | MFTB
                mfsprs += 1
    out = struct.pack(f">{len(words)}I", *words) + data[len(words) * 4:]
    return out, isyncs, mfsprs


def main() -> int:
    if len(sys.argv) < 5:
        print(__doc__, file=sys.stderr)
        return 2
    xsdk, nm, elf, xex, *options = sys.argv[1:]
    spec = importlib.util.spec_from_file_location("elf2xex", Path(xsdk) / "tools" / "elf2xex.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    funcs = elf_functions(nm, elf, import_names(str(Path(xsdk) / "imports" / "imports.txt")))
    table = b"".join(struct.pack(">II", a, (TYPE_NO_HANDLER << 30) | ((size // 4) << 8)) for a, size, _ in funcs)
    placed = {}

    read_elf, pe_headers = mod.read_elf, mod.pe_headers

    def read_elf_with_pdata(data):
        entry, sections = read_elf(data)
        for section in sections:
            if section["flags"] & SHF_EXECINSTR and section["data"] and section["address"] % 4 == 0:
                section["data"], isyncs, mfsprs = rewrite_code(section["data"])
                placed["isync"] = placed.get("isync", 0) + isyncs
                placed["mfspr"] = placed.get("mfspr", 0) + mfsprs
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
    print(f"xex_with_pdata: {len(funcs)} functions in .pdata at 0x{placed['address']:08X}; rewrote "
          f"{placed.get('isync', 0)} isync and {placed.get('mfspr', 0)} time base mfspr", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

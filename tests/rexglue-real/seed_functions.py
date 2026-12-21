#!/usr/bin/env python3
"""Test-harness helper: run codegen, add every unresolved branch target the
validator reports to [entrypoint.functions], repeat until analysis passes.

Usage: seed_functions.py <project_dir> [max_rounds]
Set REXGLUE to the rexglue binary when it is not on PATH.

Needed only for titles without .pdata (GCC-built homebrew such as xsdk), together
with rexglue-v0.15.0-test-harness.patch. Retail titles have .pdata.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

proj = Path(sys.argv[1]).resolve()
rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 30
manifest = next(proj.glob("*_manifest.toml"))
rx = re.compile(r"^\s+0x([0-9A-Fa-f]{8}) from 0x[0-9A-Fa-f]{8}: (bl?|b) ", re.M)

def load_existing(text):
    return {int(m, 16) for m in re.findall(r"^0x([0-9A-Fa-f]{8})\s*=", text, re.M)}

def xex_entry(path):
    import struct
    d = path.read_bytes()
    count = struct.unpack(">I", d[20:24])[0]
    for i in range(count):
        k, v = struct.unpack(">II", d[24 + 8 * i: 32 + 8 * i])
        if k == 0x00010100:
            return v
    return None

# The entry point has no .pdata entry to come from either.
xex = proj / re.search(r'file_path\s*=\s*"([^"]+)"', manifest.read_text()).group(1)
entry = xex_entry(xex)
text = manifest.read_text()
if entry and entry not in load_existing(text):
    if "[entrypoint.functions]" not in text:
        text = text.rstrip() + "\n\n[entrypoint.functions]\n"
    manifest.write_text(text.rstrip() + f"\n0x{entry:08X} = {{ name = \"xstart\" }}\n")
    print(f"added XEX entry point 0x{entry:08X}")

for r in range(rounds):
    out = subprocess.run([os.environ.get("REXGLUE", "rexglue"), "codegen", "--ignore-stamp", str(manifest)], cwd=proj, capture_output=True, text=True)
    log = out.stdout + out.stderr
    targets = sorted({int(a, 16) for a, _ in rx.findall(log)})
    if out.returncode == 0:
        # Every `bl` target is a function entry in GCC output. Codegen turns a bl into a goto when
        # its target lies inside the caller's (guessed) extent, so seed them all as starts.
        gen = proj / "generated"
        bl = set()
        for cpp in gen.rglob("*_recomp.*.cpp"):
            bl |= {int(a, 16) for a in re.findall(r"// bl 0x([0-9A-Fa-f]{8})", cpp.read_text())}
        text = manifest.read_text()
        # Import thunks belong to the SDK; a manifest entry would rename them to sub_XXXXXXXX.
        imports = {int(a, 16) for a in re.findall(r"functions 0x([0-9A-Fa-f]{8}) outranked by import", log)}
        # Also: a manifest entry that codegen declared but gave no body is an import thunk.
        defined = set()
        for cpp in gen.rglob("*_recomp.*.cpp"):
            defined |= {int(a, 16) for a in re.findall(r"DEFINE_REX_FUNC\(sub_([0-9A-Fa-f]{8})\)", cpp.read_text())}
        imports |= {a for a in load_existing(text) if a not in defined}
        imports.discard(entry)  # emitted as `xstart`, not as sub_XXXXXXXX
        known = proj / "import_thunks.txt"
        if known.exists():
            imports |= {int(l, 16) for l in known.read_text().split()}
        known.write_text("".join(f"{a:08X}\n" for a in sorted(imports)))
        if imports:
            kept = [l for l in text.splitlines()
                    if not (re.match(r"^0x[0-9A-Fa-f]{8}\s*=", l) and int(l[2:10], 16) in imports)]
            if len(kept) != len(text.splitlines()):
                manifest.write_text("\n".join(kept) + "\n")
                print(f"round {r}: removed {len(imports)} import thunks from the manifest")
                continue
        new = sorted(bl - load_existing(text) - imports)
        if not new:
            print(f"round {r}: analysis passed, every bl target is a function")
            (proj / "codegen.log").write_text(log)
            sys.exit(0)
        if "[entrypoint.functions]" not in text:
            text = text.rstrip() + "\n\n[entrypoint.functions]\n"
        manifest.write_text(text.rstrip() + "\n" + "".join(f"0x{t:08X} = {{}}\n" for t in new))
        print(f"round {r}: added {len(new)} bl targets")
        continue
    if not targets:
        print(log[-3000:])
        sys.exit(f"round {r}: codegen failed with no branch targets to add")
    text = manifest.read_text()
    have = load_existing(text)
    new = [t for t in targets if t not in have]
    if not new:
        print(log[-3000:])
        sys.exit(f"round {r}: targets already listed, can't make progress")
    if "[entrypoint.functions]" not in text:
        text = text.rstrip() + "\n\n[entrypoint.functions]\n"
    text = text.rstrip() + "\n" + "".join(f"0x{t:08X} = {{}}\n" for t in new)
    manifest.write_text(text)
    print(f"round {r}: added {len(new)} functions")
sys.exit("too many rounds")

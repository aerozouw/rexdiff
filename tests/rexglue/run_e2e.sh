#!/usr/bin/env bash
# End-to-end test of rexdiff against real ReXGlue output, with no game content:
#   probe.c --xsdk--> default.xex (+ .pdata) --rexglue codegen--> C++ --clang + rexdiff--> native program,
# run twice (normal, then with diverge.txt), then rexdiff seq/cov/info/tail on the two runs.
#
# Usage: run_e2e.sh <work-dir>
# Environment:
#   XSDK          xsdk checkout with build/libxsdk.a built
#   XSDK_GCC      toolchain prefix (bin/powerpc-xsdk-elf-gcc inside)
#   REXGLUE       ReXGlue install prefix (bin/rexglue inside)
#   REXDIFF       rexdiff checkout (default: this repository)
set -euo pipefail

work="$(mkdir -p "${1:?usage: $0 <work-dir>}" && cd "$1" && pwd)"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rexdiff="${REXDIFF:-$(cd "$here/../.." && pwd)}"
xsdk="${XSDK:?set XSDK}"
tc="${XSDK_GCC:?set XSDK_GCC}/bin/powerpc-xsdk-elf-"
rexglue="${REXGLUE:?set REXGLUE}"
export PATH="$rexglue/bin:$PATH"
export PYTHONPATH="$rexdiff${PYTHONPATH:+:$PYTHONPATH}"

step() { echo; echo "== $*"; }

step "1. probe title -> default.xex"
mkdir -p "$work/xex"
"${tc}gcc" -mcpu=cell -fno-pic -std=gnu17 -O2 -g -Wall -Wextra -Werror -I"$xsdk/include" \
  -c "$here/probe.c" -o "$work/xex/probe.o"
"${tc}gcc" -static -nostdlib -T "$xsdk/src/xsdk.ld" -o "$work/xex/probe.elf" "$work/xex/probe.o" \
  -Wl,--start-group -lstdc++ "$xsdk/build/libxsdk.a" -lc -lm -lgcc -Wl,--end-group
# xsdk's elf2xex, plus the .pdata exception directory that ReXGlue codegen requires and that
# GCC does not emit (see xex_with_pdata.py).
python3 "$here/xex_with_pdata.py" "$xsdk" "${tc}nm" "$work/xex/probe.elf" "$work/xex/default.xex" \
  --title-name "rexdiff probe"
ls -la "$work/xex/default.xex"

step "2. ReXGlue project"
proj="$work/probe"
rm -rf "$proj"
rexglue init --project-name probe --project-root "$proj"
mkdir -p "$proj/assets"
cp "$work/xex/default.xex" "$proj/assets/default.xex"
python3 "$here/functions_from_elf.py" "${tc}nm" "$work/xex/probe.elf" "$xsdk/imports/imports.txt" \
  >> "$proj/probe_manifest.toml"
# ReXGlue 0.15 (and main as of 2026-12-21) defines the entry point function as xstart, but guest
# code that calls or branches to it refers to sub_<entry> (FunctionNode::GetSymbol has no entry
# point case), which is then undefined at link time. xsdk's start-up code has such a branch.
entry=$(python3 -c 'import struct,sys; print("%08X" % struct.unpack_from(">I", open(sys.argv[1], "rb").read(28), 24)[0])' \
  "$work/xex/probe.elf")
cat >> "$proj/src/probe_hooks.cpp" <<EOF

// Workaround for ReXGlue 0.15: calls to the entry point use sub_$entry, the definition is xstart.
extern "C" REX_FUNC(sub_$entry) { xstart(ctx, base); }
EOF
# CI has no display or input device. TitleApp requires a window and input
# (TitleApp::GetRequirements), so the probe app overrides that, which is the SDK's own hook for it.
python3 - "$proj/src/main.cpp" <<'PY'
import re, sys
path = sys.argv[1]
text = open(path).read()
override = """
  // rexdiff e2e: headless run, no window and no input device.
  rex::AppSysRequirements GetRequirements() const override {
    rex::AppSysRequirements needs = rex::app::TitleApp::GetRequirements();
    needs.ui = false;
    needs.input = false;
    return needs;
  }
"""
text, n = re.subn(r"(GetRecompiledModule\(\)\) \{\}\n)", lambda m: m.group(1) + override, text)
if n != 1:
    sys.exit(f"main.cpp: constructor line not found in {path}")
open(path, "w").write(text)
PY
cat >> "$proj/CMakeLists.txt" <<EOF

# rexdiff end-to-end test
include("$rexdiff/cmake/rexdiff.cmake")
rexdiff_enable(probe_recompiled)
EOF
grep -c ' = { size' "$proj/probe_manifest.toml"

step "3. codegen + build (Release)"
cd "$proj"
# Full logs are kept; only their ends are printed, and more of them when a step fails.
logged() { # logged <log> <command...>
  local log=$1; shift
  if "$@" > "$log" 2>&1; then tail -8 "$log"; else tail -80 "$log"; echo "FAILED: $* (log: $log)"; exit 1; fi
}
logged "$work/configure.log" cmake --preset linux-amd64 -DCMAKE_PREFIX_PATH="$rexglue"
grep -a 'rexdiff:' "$work/configure.log" || true
logged "$work/build.log" cmake --build out/build/linux-amd64 --config Release
grep -a 'rexdiff:' "$work/build.log" || true
exe=$(find out/build/linux-amd64 -type f -name probe -perm -u+x | head -1)
gen=$(dirname "$(find . -name 'probe_init.cpp' -not -path './out/*' | head -1)")
echo "program: $exe"
echo "codegen: $gen ($(ls "$gen" | wc -l) files)"

run() { # run <name> <seq-mode> [VAR=value...]
  local name=$1 mode=$2
  shift 2
  local out="$work/runs/$name"
  rm -rf "$out"
  mkdir -p "$out"
  echo "-- run $name (REXDIFF_SEQ=$mode${*:+ $*})"
  set +e
  env REXDIFF_OUT="$out" REXDIFF_SEQ="$mode" SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy "$@" \
    timeout 180 "$exe" --title.game_root=assets --gpu.driver=null --ui.sdl.video_driver=dummy \
    --kernel.headless=true > "$out.log" 2>&1
  local rc=$?
  set -e
  echo "   exit code $rc"
  grep -a 'probe:' "$out.log" | head -5 || true
  if [ $rc -eq 0 ]; then
    tail -5 "$out.log"
  else
    # The first error lines and the crash report say why; the end is mostly the backtrace.
    # What the runtime logged before failing, then the top of the crash report.
    sed -n '1,/crash report/p' "$out.log" | tail -40
    sed -n '/crash report/,/end of crash report/p' "$out.log" | sed -n '2,4p'
    tail -5 "$out.log"
    # For "invalid or unregistered function at guest address X": the ELF symbols around X.
    for a in $(grep -aoE 'function at guest address 0x[0-9A-Fa-f]+' "$out.log" | grep -oE '0x[0-9A-Fa-f]+$' | sort -u); do
      python3 - "$a" "${tc}nm" "$work/xex/probe.elf" "$proj/probe_manifest.toml" <<'PY'
import re, subprocess, sys
addr = int(sys.argv[1], 16)
rows = []
for line in subprocess.run([sys.argv[2], "-n", "-S", sys.argv[3]], capture_output=True, text=True).stdout.splitlines():
    p = line.split()
    if p and re.fullmatch(r"[0-9a-fA-F]{8}", p[0]):
        rows.append((int(p[0], 16), line))
before = [r for r in rows if r[0] <= addr][-4:]
after = [r for r in rows if r[0] > addr][:2]
listed = re.search(rf"^0x{addr:08X} =", open(sys.argv[4]).read(), re.M | re.I) is not None
print(f"   ELF symbols around {addr:#010x} (in manifest: {'yes' if listed else 'no'}):")
for _, line in before + after:
    print("     " + line)
PY
    done
  fi
  ls "$out"
  return 0
}

step "4. run normal, then diverged"
rm -f assets/diverge.txt
# Baseline with the instrumentation switched off at run time: tells a rexdiff fault from a
# runtime or title one.
run baseline head REXDIFF_DISABLE=1
run good head
touch assets/diverge.txt
run broken head
run broken-tail tail
rm -f assets/diverge.txt

step "5. rexdiff"
cd "$work"
mkdir -p reports
python3 -m rexdiff info runs/good -s "$proj/$gen" --top 200 | tee reports/info.txt
python3 -m rexdiff tail runs/broken-tail -s "$proj/$gen" -n 8 | tee reports/tail.txt
python3 -m rexdiff cov runs/good runs/broken -s "$proj/$gen" --html reports/cov.html | tee reports/cov.txt
set +e
# The diverged run first differs where it opens diverge.txt (fopen succeeds), then at iteration
# 10 of the main loop, so more than one divergence is reported.
python3 -m rexdiff seq runs/good runs/broken -s "$proj/$gen" --fail-on-divergence --max 4 \
  --html reports/seq.html --json reports/seq.json | tee reports/seq.txt
seq_rc=${PIPESTATUS[0]}
set -e

step "6. checks"
fail=0
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
check "good run recorded calls"          "grep -q 'guest_probe_worker\|guest_main' reports/info.txt"
check "seq exits 1 on divergence"        "[ $seq_rc -eq 1 ]"
check "first divergence opens the file"  "grep -m1 -A12 'FIRST DIVERGENCE' reports/seq.txt | grep -q 'openat'"
check "seq names the diverged path"      "grep -q 'guest_probe_path_diverged' reports/seq.txt"
check "cov lists the extra function"     "grep -q 'guest_probe_path_diverged' reports/cov.txt"
check "worker threads were traced"       "grep -q 'guest_probe_worker' reports/info.txt"
check "html report written"              "[ -s reports/seq.html ]"
exit $fail

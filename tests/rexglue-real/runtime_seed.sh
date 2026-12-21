#!/usr/bin/env bash
# Test harness (titles without .pdata): run the title, add each "unregistered function" address to the
# manifest, rebuild, repeat. Usage: runtime_seed.sh <project_dir> <exe_name> [rounds] [seconds]
set -u
proj=$1; exe=$2; rounds=${3:-25}; secs=${4:-12}
export SDL_AUDIO_DRIVER=dummy XDG_RUNTIME_DIR=/tmp/xdg; mkdir -p /tmp/xdg
here=$(cd "$(dirname "$0")" && pwd); cd "$proj"; man=$(ls *_manifest.toml)
for r in $(seq 1 "$rounds"); do
  timeout -s INT "$secs" xvfb-run -a -s "-screen 0 1280x720x24" "./out/build/linux-amd64/RelWithDebInfo/$exe" \
    --title.game_root=assets --gpu.driver=null --ui.fullscreen=false ${RUN_ARGS:-} > run.log 2>&1
  rc=$?
  a=$(grep -oE "(unregistered function at guest address|No function registered at|Unresolved (call|branch) from 0x[0-9A-Fa-f]{8} to) (0x)?[0-9A-Fa-f]{8}" run.log | head -1 | grep -oE "[0-9A-Fa-f]{8}$" | tr a-f A-F)
  if [ -z "$a" ]; then echo "round $r: rc=$rc, no missing function"; exit 0; fi
  if grep -q "^0x$a" "$man"; then echo "round $r: 0x$a already listed, stuck"; exit 1; fi
  echo "0x$a = {}" >> "$man"; echo "round $r: rc=$rc, added 0x$a"
  python3 "$here/seed_functions.py" . > cg.log 2>&1 || { echo "codegen failed"; tail -20 cg.log; exit 1; }
  cmake --build out/build/linux-amd64 --config RelWithDebInfo > build.log 2>&1 || { echo "build failed"; grep error build.log | sort -u | head; exit 1; }
done
echo "out of rounds"

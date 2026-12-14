#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-/tmp/crucible-window.png}"
LOG="${TMPDIR:-/tmp}/crucible-tauri-dev.log"
setsid npm run tauri dev >"$LOG" 2>&1 &
APP_PID=$!
cleanup() {
  kill -- -"$APP_PID" 2>/dev/null || true
  wait "$APP_PID" 2>/dev/null || true
}
trap cleanup EXIT
deadline=$((SECONDS + 240))
address=""
while [ "$SECONDS" -lt "$deadline" ]; do
  address=$(hyprctl clients -j 2>/dev/null | jq -r '.[] | select(.title == "Crucible") | .address' | head -1)
  [ -n "$address" ] && break
  sleep 1
done
if [ -z "$address" ]; then
  printf '%s\n' "Crucible window did not appear; see $LOG" >&2
  exit 1
fi
geometry=$(hyprctl clients -j | jq -r --arg a "$address" '.[] | select(.address == $a) | "\(.at[0]),\(.at[1]) \(.size[0])x\(.size[1])"')
while [ "$SECONDS" -lt "$deadline" ]; do
  grim -g "$geometry" "$OUT"
  text=$(tesseract "$OUT" stdout 2>/dev/null || true)
  if printf '%s' "$text" | grep -qE 'Home|Doctor|Scratch|Toolbox'; then
    printf '%s\n' "$OUT"
    exit 0
  fi
  sleep 1
done
printf '%s\n' "Crucible window stayed blank; see $LOG" >&2
exit 1

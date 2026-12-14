#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

python3 scripts/guards.py

npm run lint &
lint=$!
npm test -- --run &
test=$!

failed=0
env --default-signal=INT cargo test --manifest-path src-tauri/Cargo.toml --lib || failed=1
wait "$lint" || failed=1
wait "$test" || failed=1

if [ "$failed" -ne 0 ]; then
  exit 1
fi
printf '%s\n' "fast checks passed"

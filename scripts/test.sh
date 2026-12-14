#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/guards.py --self-test
python3 scripts/guards.py
if [ -d node_modules ]; then
  npm run lint --if-present
  npm test --if-present
else
  printf '%s\n' "frontend checks skipped: run npm install"
fi
if [ -f src-tauri/Cargo.toml ]; then
  cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
  cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
  cargo test --manifest-path src-tauri/Cargo.toml
fi
if [ -d content/tests ]; then
  python3 -m pytest content/tests
fi
printf '%s\n' "all checks passed"

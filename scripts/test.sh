#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

python3 scripts/guards.py --self-test
python3 scripts/guards.py

if [ ! -d node_modules ]; then
  printf '%s\n' "frontend checks need dependencies: run npm install" >&2
  exit 1
fi

npm run lint
npm test -- --run
npm run build

cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml

scripts/models.sh

printf '%s\n' "all checks passed"

#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cargo test --release --manifest-path src-tauri/Cargo.toml --lib bench_backend_commands -- --ignored --nocapture

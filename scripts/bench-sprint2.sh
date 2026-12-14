#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cargo test --release --manifest-path src-tauri/Cargo.toml --test jobs bench_job_tail -- --ignored --nocapture
cargo test --release --manifest-path src-tauri/Cargo.toml --test terminal bench_terminal_open_close -- --ignored --nocapture
cargo test --release --manifest-path src-tauri/Cargo.toml --test jobs bench_job_history -- --ignored --nocapture

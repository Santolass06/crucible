#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v cargo >/dev/null 2>&1 || ! cargo mutants --version >/dev/null 2>&1; then
  printf '%s\n' "mutation: SKIP: cargo-mutants is not installed; no Rust diff was mutation-tested."
  printf '%s\n' "mutation: install with cargo install cargo-mutants --locked"
  printf '%s\n' "mutation: then run scripts/mutation.sh [base-ref] (default origin/main)."
  exit 0
fi

base="${1:-}"

if [ -z "$base" ]; then
  if git rev-parse --verify --quiet refs/remotes/origin/main >/dev/null; then
    base="origin/main"
  elif git rev-parse --verify --quiet refs/heads/main >/dev/null; then
    base="main"
  else
    base="$(git rev-list --max-parents=0 HEAD | tail -n 1)"
  fi
fi

diff_file="$(mktemp)"
trap 'rm -f "$diff_file"' EXIT

git diff --no-color --no-ext-diff "$base" -- src-tauri >"$diff_file"

if [ ! -s "$diff_file" ]; then
  printf '%s\n' "mutation: no Rust changes against $base; nothing to mutate."
  exit 0
fi

cargo mutants --manifest-path src-tauri/Cargo.toml --in-place --in-diff "$diff_file"
printf '%s\n' "mutation: cargo-mutants finished; review every survivor before merging."

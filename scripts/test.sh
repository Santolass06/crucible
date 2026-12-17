#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

python3 scripts/guards.py --self-test
python3 scripts/guards.py

if [ ! -d node_modules ]; then
  printf '%s\n' "frontend checks need dependencies: run npm install" >&2
  exit 1
fi

python3 scripts/license_audit.py --self-test
python3 scripts/license_audit.py
python3 scripts/package_audit.py --self-test
python3 scripts/package_audit.py
python3 scripts/sign_update.py --self-test
python3 scripts/update_audit.py --self-test
python3 scripts/update_audit.py

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

run() {
  local name="$1"
  shift
  local status=0
  "$@" >"$tmp/$name.log" 2>&1 || status=$?
  printf '%s\n' "$status" >"$tmp/$name.status"
  return "$status"
}

frontend() {
  local status=0
  npm run lint >"$tmp/frontend-lint.log" 2>&1 &
  local lint=$!
  npm test -- --run >"$tmp/frontend-test.log" 2>&1 &
  local test=$!
  wait "$lint" || status=1
  wait "$test" || status=1
  npm run build >"$tmp/frontend-build.log" 2>&1 || status=1
  if grep -q '(!)' "$tmp/frontend-build.log"; then
    printf '%s\n' "frontend build emitted a warning" >>"$tmp/frontend-build.log"
    status=1
  fi
  cat "$tmp"/frontend-lint.log "$tmp"/frontend-test.log "$tmp"/frontend-build.log >"$tmp/frontend.log" 2>/dev/null || true
  return "$status"
}

rust() {
  cargo fmt --manifest-path src-tauri/Cargo.toml -- --check &&
    cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings &&
    env --default-signal=INT cargo test --manifest-path src-tauri/Cargo.toml
}

run frontend frontend &
frontend_pid=$!
run models scripts/models.sh &
models_pid=$!

run rust rust || true

failed=0
wait "$frontend_pid" || failed=1
wait "$models_pid" || failed=1

for name in frontend rust models; do
  status="$(cat "$tmp/$name.status" 2>/dev/null || printf '1')"
  if [ "$status" != "0" ]; then
    printf '%s\n' "--- $name failed ---"
    cat "$tmp/$name.log"
    failed=1
  else
    printf '%s\n' "$name: ok"
  fi
done

if [ "$failed" -ne 0 ]; then
  exit 1
fi
printf '%s\n' "all checks passed"

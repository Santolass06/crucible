#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -d "$HOME/.elan/bin" ]; then
  PATH="$HOME/.elan/bin:$PATH"
fi

if command -v lake >/dev/null 2>&1 && [ -f proofs/lakefile.lean ]; then
  lake --dir proofs build
  printf '%s\n' "models: ok via lake"
  exit 0
fi

if command -v lean >/dev/null 2>&1; then
  for file in proofs/*.lean; do
    [ -e "$file" ] || continue
    lean "$file"
  done
  printf '%s\n' "models: ok via lean"
  exit 0
fi

printf '%s\n' "models: SKIP: no usable Lean 4 toolchain found (lean, or lake with proofs/lakefile.lean)."
printf '%s\n' "models: install Lean 4 from https://lean-lang.org/install/ and rerun scripts/models.sh."
printf '%s\n' "models: Sprint 1 records this explicit skip; CI does not install Lean yet."
exit 0

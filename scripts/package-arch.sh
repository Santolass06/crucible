#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
allow_dirty=0
for argument in "$@"; do
  case "$argument" in
    --allow-dirty) allow_dirty=1 ;;
    *)
      printf '%s\n' "usage: scripts/package-arch.sh [--allow-dirty]" >&2
      exit 2
      ;;
  esac
done
version="$(python3 -c 'import tomllib; print(tomllib.load(open("src-tauri/Cargo.toml", "rb"))["package"]["version"])')"
if [ "$allow_dirty" -eq 0 ] && [ -n "$(git status --porcelain)" ]; then
  printf '%s\n' "working tree is dirty; commit first or pass --allow-dirty" >&2
  exit 1
fi
mkdir -p "$root/artifacts"
stage="$(mktemp -d "$root/artifacts/.package.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
archive="$stage/crucible-$version.tar.gz"
if [ "$allow_dirty" -eq 1 ]; then
  git ls-files -co --exclude-standard -z >"$stage/files"
  tar -C "$root" --null --files-from="$stage/files" --transform "s,^,crucible-$version/," -czf "$archive"
else
  git archive --format=tar.gz --prefix="crucible-$version/" -o "$archive" HEAD
fi
sha="$(sha256sum "$archive" | awk '{print $1}')"
python3 - "$root/packaging/arch/PKGBUILD" "$stage/PKGBUILD" "$sha" "$version" <<'PY'
import sys
from pathlib import Path
source, destination, digest, version = sys.argv[1:]
text = Path(source).read_text(encoding="utf-8")
text = text.replace("REPLACE_WITH_SOURCE_SHA256", digest)
text = text.replace("pkgver=0.1.0", f"pkgver={version}", 1)
Path(destination).write_text(text, encoding="utf-8")
PY
(cd "$stage" && makepkg --noconfirm --force)
package="$(find "$stage" -maxdepth 1 -name "crucible-$version-*.pkg.tar.zst" -print -quit)"
if [ -z "$package" ]; then
  printf '%s\n' "makepkg did not produce a package" >&2
  exit 1
fi
cp "$package" "$root/artifacts/"
name="$(basename "$package")"
(cd "$root/artifacts" && sha256sum "$name" > "$name.sha256")
printf '%s\n' "package: $root/artifacts/$name"
cat "$root/artifacts/$name.sha256"

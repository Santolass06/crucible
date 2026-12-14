#!/usr/bin/env python3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cve_pack import validate_content, write_index

ROOT = Path(__file__).resolve().parent.parent


def main():
    arguments = sys.argv[1:]
    if arguments and arguments[0] not in ("--check", "--write"):
        print("usage: scripts/build_cve_pack.py [--check|--write]", file=sys.stderr)
        return 2
    if arguments and arguments[0] == "--check":
        errors = validate_content(ROOT)
        if errors:
            for error in errors:
                print(f"cve-pack: {error}", file=sys.stderr)
            return 1
        print("cve-pack: ok")
        return 0
    errors = write_index(ROOT)
    if errors:
        for error in errors:
            print(f"cve-pack: {error}", file=sys.stderr)
        return 1
    print("cve-pack: wrote content/cve-pack/index.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PERMISSIVE_TERMS = {
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "0BSD",
    "ISC",
    "Zlib",
    "Unlicense",
    "CC0-1.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "BSL-1.0",
}
WEAK_COPYLEFT_TERMS = {"MPL-2.0"}
FORBIDDEN_TERMS = {
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "SSPL-1.0",
    "BUSL-1.1",
    "Commons-Clause",
}
NOTICE_TOKENS = (
    "GNU General Public License v3.0",
    "Attribution",
    "KU Leuven",
    "CC BY 4.0",
    "Natural Earth",
    "Public domain",
    "ed25519-dalek",
    "tauri",
    "GPL-3.0",
)
WEAK_NOTICE_TOKENS = (
    "MPL-2.0",
    "cssparser",
    "selectors",
    "dtoa-short",
    "option-ext",
)


GRADE_ORDER = {"permissive": 0, "weak": 1, "forbidden": 2}


def tokenize(expression):
    normalized = re.sub(r"\s+", " ", expression.strip())
    normalized = normalized.replace("Apache-2.0 WITH LLVM-exception", "Apache-2.0_WITH_LLVM-exception")
    normalized = normalized.replace("/", " OR ")
    normalized = normalized.replace("(", " ( ").replace(")", " ) ")
    return normalized.split()


def classify_token(token):
    if token in PERMISSIVE_TERMS:
        return "permissive"
    if token in WEAK_COPYLEFT_TERMS:
        return "weak"
    return "forbidden"


def classify_license(expression):
    if not expression:
        return "missing"
    tokens = tokenize(expression)
    position = 0

    def parse_or():
        nonlocal position
        grade = parse_and()
        while position < len(tokens) and tokens[position] == "OR":
            position += 1
            other = parse_and()
            if GRADE_ORDER[other] < GRADE_ORDER[grade]:
                grade = other
        return grade

    def parse_and():
        nonlocal position
        grade = parse_atom()
        while position < len(tokens) and tokens[position] == "AND":
            position += 1
            other = parse_atom()
            if GRADE_ORDER[other] > GRADE_ORDER[grade]:
                grade = other
        return grade

    def parse_atom():
        nonlocal position
        if position >= len(tokens):
            return "forbidden"
        token = tokens[position]
        position += 1
        if token == "(":
            grade = parse_or()
            if position < len(tokens) and tokens[position] == ")":
                position += 1
            return grade
        if token == "Apache-2.0_WITH_LLVM-exception":
            return "permissive"
        if token in ("WITH", ")"):
            return "forbidden"
        return classify_token(token)

    grade = parse_or()
    if position != len(tokens):
        return "forbidden"
    return grade


def cargo_metadata(root):
    result = subprocess.run(
        ["cargo", "metadata", "--manifest-path", str(root / "src-tauri/Cargo.toml"), "--format-version", "1", "--locked"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"cargo metadata failed: {result.stderr.strip()[:400]}")
    return json.loads(result.stdout)


def direct_cargo_dependencies(root):
    manifest = tomllib.loads((root / "src-tauri/Cargo.toml").read_text(encoding="utf-8"))
    names = set()
    for section in ("dependencies", "build-dependencies"):
        for name, spec in manifest.get(section, {}).items():
            package = spec.get("package") if isinstance(spec, dict) else None
            names.add(package or name)
    return names


def direct_frontend_dependencies(root):
    manifest = json.loads((root / "package.json").read_text(encoding="utf-8"))
    return manifest.get("dependencies", {})


def audit(root):
    errors = []
    metadata = cargo_metadata(root)
    packages = metadata["packages"]
    weak = set()
    counts = {"permissive": 0, "weak": 0}
    for package in packages:
        license_expression = package.get("license")
        if package["name"] == "crucible":
            if license_expression != "GPL-3.0-only":
                errors.append("workspace crate must declare license = GPL-3.0-only")
            continue
        kind = classify_license(license_expression)
        if kind in counts:
            counts[kind] += 1
            if kind == "weak":
                weak.add(package["name"])
        elif kind == "missing":
            errors.append(f"cargo package {package['name']} {package['version']} has no license")
        else:
            errors.append(
                f"cargo package {package['name']} {package['version']} has incompatible or unknown license {license_expression!r}"
            )
    if len(packages) != len(metadata["packages"]):
        errors.append("workspace crate must declare license = GPL-3.0-only")
    notices_text = (root / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")
    for name in sorted(direct_cargo_dependencies(root)):
        if name not in notices_text:
            errors.append(f"direct cargo dependency {name} is missing from THIRD-PARTY-NOTICES.md")
    for name in sorted(weak):
        if name not in notices_text:
            errors.append(f"weak-copyleft crate {name} is missing from THIRD-PARTY-NOTICES.md")
    for token in NOTICE_TOKENS:
        if token not in notices_text:
            errors.append(f"THIRD-PARTY-NOTICES.md is missing {token!r}")
    for token in WEAK_NOTICE_TOKENS:
        if token not in notices_text:
            errors.append(f"THIRD-PARTY-NOTICES.md is missing weak-copyleft notice {token!r}")
    license_text = (root / "LICENSE").read_text(encoding="utf-8")
    if "GNU GENERAL PUBLIC LICENSE" not in license_text or "Version 3" not in license_text:
        errors.append("LICENSE is not GPL-3.0")
    attribution = (root / "ATTRIBUTION.md").read_text(encoding="utf-8")
    for token in ("StrykerOSS", "zalexdev/strykerapp", "GNU General Public License v3.0", "7590566"):
        if token not in attribution:
            errors.append(f"ATTRIBUTION.md is missing {token!r}")
    frontend = direct_frontend_dependencies(root)
    for name in sorted(frontend):
        package_path = root / "node_modules" / name / "package.json"
        if not package_path.is_file():
            errors.append(f"frontend dependency {name} is not installed; run npm install")
            continue
        manifest = json.loads(package_path.read_text(encoding="utf-8"))
        kind = classify_license(manifest.get("license"))
        if kind not in ("permissive", "weak"):
            errors.append(f"frontend dependency {name} has incompatible or unknown license {manifest.get('license')!r}")
        if name not in notices_text:
            errors.append(f"frontend dependency {name} is missing from THIRD-PARTY-NOTICES.md")
    content_checks = (
        (root / "content/cve-pack/pack.json", "GPL-3.0-or-later"),
        (root / "content/ble/fastpair_models.json", "CC-BY-4.0"),
    )
    for path, expected in content_checks:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("license") != expected:
            errors.append(f"{path.relative_to(root)}: license must be {expected}")
    if not (root / "docs/release-notes.md").is_file():
        errors.append("docs/release-notes.md is missing")
    print(
        f"license audit: {counts['permissive']} permissive cargo packages, {counts['weak']} weak-copyleft, "
        f"{len(frontend)} frontend runtime packages, content licenses checked"
    )
    return errors


def self_test():
    assert classify_license("MIT OR Apache-2.0") == "permissive"
    assert classify_license("MIT/Apache-2.0") == "permissive"
    assert classify_license("MIT OR Apache-2.0 OR LGPL-2.1-or-later") == "permissive"
    assert classify_license("BSD-3-Clause") == "permissive"
    assert classify_license("MPL-2.0") == "weak"
    assert classify_license("(MIT OR Apache-2.0) AND Unicode-3.0") == "permissive"
    assert classify_license("GPL-3.0-only") == "forbidden"
    assert classify_license("AGPL-3.0-or-later") == "forbidden"
    assert classify_license("MIT AND GPL-3.0-only") == "forbidden"
    assert classify_license(None) == "missing"
    print("license audit self-test: ok")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    if "--write-notices" in sys.argv:
        print("notices are maintained manually; audit only")
        return 2
    errors = audit(ROOT)
    if errors:
        for error in errors:
            print(f"license-audit: {error}", file=sys.stderr)
        return 1
    print("license audit: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

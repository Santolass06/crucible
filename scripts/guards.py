#!/usr/bin/env python3
import json
import os
import re
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def iter_files(root, suffixes):
    for path in root.rglob("*"):
        if path.is_file() and path.suffix in suffixes:
            yield path


def read(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def rel(path, root):
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)



PII_TOKENS = (
    "andres" + "antos",
    "up2024" + "03962",
    "edu.fe.up" + ".pt",
    "Andr" + "é Santos",
    "Andr" + "é Miguel",
)


def check_pii(root):
    errors = []
    for path in root.rglob("*"):
        if not path.is_file() or any(part in (".git", "node_modules", "target", "dist") for part in path.parts):
            continue
        if path.parent == root / "scripts" and path.name == "guards.py":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for token in PII_TOKENS:
            if token in text:
                errors.append(f"{rel(path, root)}: personal identifier found")
                break
    if (root / ".git").exists():
        import subprocess
        result = subprocess.run(
            ["git", "log", "--format=%ae", "--all"],
            cwd=root, capture_output=True, text=True, check=False,
        )
        for email in result.stdout.splitlines():
            if email and not email.endswith("users.noreply.github.com"):
                errors.append(f"git history: non-noreply author email {email}")
                break
    return errors


def check_markdown_links(root):
    errors = []
    link = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    for path in list(root.glob("*.md")) + list((root / "plan").glob("*.md")) + list((root / "research").glob("*.md")):
        if not path.is_file():
            continue
        for target in link.findall(read(path)):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = target.split("#", 1)[0].strip()
            if not target:
                continue
            candidate = (path.parent / target).resolve()
            if not candidate.exists():
                errors.append(f"{rel(path, root)}: broken link {target}")
    return errors


def check_use_effect(root):
    errors = []
    allowed = {
        (root / "src/platform/effects.ts").resolve(),
        (root / "src/platform/terminal-effects.ts").resolve(),
    }
    for path in iter_files(root / "src", {".ts", ".tsx"}):
        if path.resolve() in allowed:
            continue
        for number, line in enumerate(read(path).splitlines(), 1):
            if re.search(r"\buseEffect\s*\(", line):
                errors.append(
                    f"{rel(path, root)}:{number}: useEffect is banned outside src/platform/effects.ts and src/platform/terminal-effects.ts"
                )
    return errors


def check_cve_variant(meta_path, variant, root, errors):
    name = variant.get("id", "?")
    where = f"{rel(meta_path, root)}:{name}"
    mode = variant.get("mode")
    if mode not in ("safe", "intrusive", "destructive"):
        errors.append(f"{where}: mode must be safe or destructive")
    if mode == "destructive" and not variant.get("warning"):
        errors.append(f"{where}: destructive variant needs a warning")
    entrypoint = variant.get("entrypoint")
    if not isinstance(entrypoint, str) or not entrypoint:
        errors.append(f"{where}: entrypoint missing")
    elif not (meta_path.parent / entrypoint).is_file():
        errors.append(f"{where}: entrypoint not found: {entrypoint}")


def check_cve_entries(root, required=("id", "title", "severity", "cvss", "module", "kind", "mode", "variants", "references", "probe", "false_positive", "timeout_ms")):
    errors = []
    cve_dir = root / "content/cve-pack"
    if not cve_dir.exists():
        return errors
    for meta_path in cve_dir.glob("*/meta.json"):
        try:
            meta = json.loads(read(meta_path))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel(meta_path, root)}: invalid JSON: {exc}")
            continue
        for key in required:
            if key not in meta:
                errors.append(f"{rel(meta_path, root)}: missing {key}")
        if meta.get("mode") not in ("safe", "intrusive", "destructive"):
            errors.append(f"{rel(meta_path, root)}: mode must be safe or destructive")
        refs = meta.get("references", [])
        if not isinstance(refs, list) or not refs:
            errors.append(f"{rel(meta_path, root)}: references must be a non-empty list")
        else:
            for ref in refs:
                if not isinstance(ref, str) or not ref.startswith(("https://", "http://")):
                    errors.append(f"{rel(meta_path, root)}: reference is not a URL: {ref!r}")
        variants = meta.get("variants")
        if not isinstance(variants, list) or not variants:
            errors.append(f"{rel(meta_path, root)}: variants must be a non-empty list")
        else:
            for variant in variants:
                if isinstance(variant, dict):
                    check_cve_variant(meta_path, variant, root, errors)
                else:
                    errors.append(f"{rel(meta_path, root)}: variant must be an object")
        timeout = meta.get("timeout_ms")
        if not isinstance(timeout, int) or timeout <= 0 or timeout > 300000:
            errors.append(f"{rel(meta_path, root)}: timeout_ms must be 1..300000")
    return errors


def check_arsenal(root):
    errors = []
    directory = root / "content/arsenal"
    if not directory.exists():
        return errors
    for path in directory.glob("*.json"):
        try:
            item = json.loads(read(path))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel(path, root)}: invalid JSON: {exc}")
            continue
        if item.get("mode") not in ("safe", "intrusive", "destructive"):
            errors.append(f"{rel(path, root)}: mode must be safe or destructive")
        if item.get("mode") == "destructive" and not item.get("warning"):
            errors.append(f"{rel(path, root)}: destructive entry needs a warning")
        for key in ("name", "description", "command", "references"):
            if key not in item:
                errors.append(f"{rel(path, root)}: missing {key}")
    return errors


def check_shell_runner(root):
    errors = []
    for path in iter_files(root / "src-tauri/src", {".rs"}):
        text = read(path)
        for number, line in enumerate(text.splitlines(), 1):
            if re.search(r'Command::new\(\s*"(?:sh|bash|zsh|fish)"\s*\)', line):
                errors.append(f"{rel(path, root)}:{number}: shell process is forbidden")
            if re.search(r'"(?:sh|bash|zsh|fish)"\s*,\s*"-c"', line):
                errors.append(f"{rel(path, root)}:{number}: shell -c is forbidden")
    return errors


def check_fixed_waits(root):
    errors = []
    patterns = (
        (root / "src", {".ts", ".tsx"}, re.compile(r"\b(?:setTimeout|setInterval)\s*\(")),
        (root / "src-tauri/src", {".rs"}, re.compile(r"\b(?:thread::sleep|time::sleep)\s*\(")),
    )
    for base, suffixes, pattern in patterns:
        if not base.exists():
            continue
        for path in iter_files(base, suffixes):
            for number, line in enumerate(read(path).splitlines(), 1):
                if pattern.search(line):
                    errors.append(f"{rel(path, root)}:{number}: fixed wait is forbidden")
    return errors


def check_unsafe_safety(root):
    errors = []
    for path in iter_files(root / "src-tauri/src", {".rs"}):
        lines = read(path).splitlines()
        for index, line in enumerate(lines):
            if re.search(r"\bunsafe\b", line) and not re.search(r"\bunsafe\s*\{", line):
                continue
            if re.search(r"\bunsafe\s*\{", line):
                window = "\n".join(lines[max(0, index - 2):index + 1])
                if "SAFETY:" not in window:
                    errors.append(f"{rel(path, root)}:{index + 1}: unsafe block needs // SAFETY:")
    return errors


def check_boundary(root):
    errors = []
    for path in iter_files(root / "src", {".ts", ".tsx"}):
        for number, line in enumerate(read(path).splitlines(), 1):
            if re.search(r"from\s+['\"][^'\"]*src-tauri", line) or re.search(r"require\(['\"][^'\"]*src-tauri", line):
                errors.append(f"{rel(path, root)}:{number}: frontend must not import src-tauri")
    return errors


def check_licenses(root):
    errors = []
    license_text = read(root / "LICENSE")
    if "GNU GENERAL PUBLIC LICENSE" not in license_text:
        errors.append("LICENSE: GPL text missing")
    if not (root / "THIRD-PARTY-NOTICES.md").is_file():
        errors.append("THIRD-PARTY-NOTICES.md: missing")
    terms = read(root / "TERMS.md")
    if "authorized" not in terms.lower():
        errors.append("TERMS.md: authorized-use notice missing")
    if "Destructive" not in terms or "Lab" not in terms:
        errors.append("TERMS.md: Lab/Destructive mode notice missing")
    return errors


def check_no_comments(root):
    errors = []
    allowed = ("// SAFETY:", "/// <reference", "# type:", "# noqa", "#!/usr/bin/env", "https://", "http://")
    for base, suffixes in ((root / "src", {".ts", ".tsx"}), (root / "src-tauri/src", {".rs"}),(root / "scripts", {".py"})):
        if not base.exists():
            continue
        for path in iter_files(base, suffixes):
            for number, line in enumerate(read(path).splitlines(), 1):
                stripped = line.lstrip()
                if not stripped:
                    continue
                if path.suffix in {".ts", ".tsx"} and stripped.startswith("//"):
                    if not any(token in stripped for token in allowed):
                        errors.append(f"{rel(path, root)}:{number}: comment in code")
                if path.suffix == ".rs" and stripped.startswith("//"):
                    if not any(token in stripped for token in allowed):
                        errors.append(f"{rel(path, root)}:{number}: comment in code")
                if path.suffix == ".py" and stripped.startswith("#"):
                    if not any(token in stripped for token in allowed):
                        errors.append(f"{rel(path, root)}:{number}: comment in code")
    return errors


def check_single_doctor_source(root):
    errors = []
    app = root / "src/App.tsx"
    if app.is_file():
        text = read(app)
        for name in ("listTools", "listAdapters"):
            if name in text:
                errors.append(
                    f"src/App.tsx: boot must use doctor as the single readings source, not {name}"
                )
    return errors


def check_helper_no_generic_run(root):
    errors = []
    helper = root / "src-tauri/src/helper.rs"
    if not helper.is_file():
        return errors
    text = read(helper)
    for token in ("ALLOWED_TOOLS", "Verb::Run"):
        if token in text:
            errors.append(
                f"src-tauri/src/helper.rs: generic root execution is forbidden ({token})"
            )
    return errors


def check_terminal_shell(root):
    path = root / "src-tauri/src/terminal.rs"
    if not path.is_file():
        return []
    text = read(path)
    if "CommandBuilder::new" not in text:
        return []
    errors = []
    if "SHELL" not in text:
        errors.append("src-tauri/src/terminal.rs: shell must come from $SHELL")
    if "/bin/bash" not in text:
        errors.append("src-tauri/src/terminal.rs: shell fallback must be /bin/bash")
    if "kill_tree" not in text or "killpg" not in text:
        errors.append("src-tauri/src/terminal.rs: closing a terminal must kill its process tree")
    return errors


def check_job_log_quota(root):
    path = root / "src-tauri/src/jobs.rs"
    if not path.is_file():
        return []
    text = read(path)
    if "MAX_LOG_BYTES" not in text or "truncated" not in text:
        return ["src-tauri/src/jobs.rs: job logs must have a byte quota"]
    return []


def check_test_signal(root):
    errors = []
    for name in ("scripts/test.sh", "scripts/test-fast.sh"):
        path = root / name
        if path.is_file() and "--default-signal=INT" not in read(path):
            errors.append(f"{name}: tests must run with SIGINT default")
    return errors


def check_ci_gate(root):
    errors = []
    path = root / ".github/workflows/ci.yml"
    if path.is_file() and "scripts/test.sh" not in read(path):
        errors.append(".github/workflows/ci.yml: CI must run scripts/test.sh")
    return errors


def check_csp(root):
    errors = []
    config = root / "src-tauri/tauri.conf.json"
    if config.is_file():
        try:
            data = json.loads(read(config))
        except json.JSONDecodeError as exc:
            errors.append(f"src-tauri/tauri.conf.json: invalid JSON: {exc}")
            data = {}
        security = data.get("app", {}).get("security", {})
        csp = security.get("csp")
        if not isinstance(csp, str) or "default-src 'self'" not in csp:
            errors.append("src-tauri/tauri.conf.json: strict CSP is missing")
        if security.get("freezePrototype"):
            errors.append(
                "src-tauri/tauri.conf.json: freezePrototype breaks xterm 6 and must stay off"
            )
        if isinstance(csp, str) and (
            "unsafe-eval" in csp or re.search(r"script-src[^;]*(https?:|\*)", csp)
        ):
            errors.append("src-tauri/tauri.conf.json: CSP allows unsafe or remote scripts")
    capabilities = root / "src-tauri/capabilities/default.json"
    if capabilities.is_file():
        try:
            data = json.loads(read(capabilities))
        except json.JSONDecodeError as exc:
            errors.append(f"src-tauri/capabilities/default.json: invalid JSON: {exc}")
            data = {}
        permissions = data.get("permissions", [])
        if any(str(permission).startswith("opener:") for permission in permissions):
            errors.append(
                "src-tauri/capabilities/default.json: opener permission is unused and must stay removed"
            )
    return errors


def check_features_proof(root):
    path = root / "plan/features.md"
    if not path.is_file():
        return []
    errors = []
    for number, line in enumerate(read(path).splitlines(), 1):
        if not line.startswith("| ") or line.startswith("|---") or line.startswith("| Feature") or line.startswith("| Scope"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 4:
            continue
        status = cells[-1].lower()
        if status in {"planned", "building"} and not cells[-2]:
            errors.append(f"{rel(path, root)}:{number}: feature has no proof")
    return errors


CHECKS = (
    check_markdown_links,
    check_use_effect,
    check_cve_entries,
    check_arsenal,
    check_shell_runner,
    check_fixed_waits,
    check_unsafe_safety,
    check_boundary,
    check_licenses,
    check_no_comments,
    check_single_doctor_source,
    check_helper_no_generic_run,
    check_terminal_shell,
    check_job_log_quota,
    check_test_signal,
    check_ci_gate,
    check_csp,
    check_features_proof,
    check_pii,
)


def run(root):
    errors = []
    for check in CHECKS:
        errors.extend(check(root))
    return errors


def self_test():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "src").mkdir()
        (root / "src/App.tsx").write_text('import { useEffect } from "react";\nuseEffect(() => {}, []);\n')
        (root / "src-tauri/src").mkdir(parents=True)
        (root / "src-tauri/src/main.rs").write_text('fn main() { let _ = std::process::Command::new("sh").arg("-c").arg("id"); }\n')
        (root / "src/PII.txt").write_text("andres" + "antos\n")
        (root / "content/cve-pack/TEST").mkdir(parents=True)
        (root / "content/cve-pack/TEST/meta.json").write_text(json.dumps({
            "id": "TEST", "mode": "destructive",
            "variants": [{"id": "crash", "mode": "destructive", "entrypoint": "crash.py"}],
        }))
        (root / "LICENSE").write_text("GNU GENERAL PUBLIC LICENSE\n")
        (root / "TERMS.md").write_text("authorized testing. Lab and Destructive Mode.\n")
        (root / "THIRD-PARTY-NOTICES.md").write_text("notices\n")
        errors = run(root)
        expected = ("useEffect", "shell process", "destructive variant needs a warning", "missing title", "personal identifier found")
        for needle in expected:
            if not any(needle in error for error in errors):
                raise AssertionError(f"self-test did not catch {needle}")
        clean = Path(temp) / "clean"
        (clean / "src").mkdir(parents=True)
        (clean / "src/App.tsx").write_text("export function App() { return null; }\n")
        (clean / "src-tauri/src").mkdir(parents=True)
        (clean / "src-tauri/src/main.rs").write_text("fn main() {}\n")
        (clean / "LICENSE").write_text("GNU GENERAL PUBLIC LICENSE\n")
        (clean / "TERMS.md").write_text("authorized testing. Lab and Destructive Mode.\n")
        (clean / "THIRD-PARTY-NOTICES.md").write_text("notices\n")
        if run(clean):
            raise AssertionError(f"clean fixture failed: {run(clean)}")


def main():
    if "--self-test" in sys.argv:
        self_test()
        print("guards self-test: ok")
        return 0
    errors = run(ROOT)
    if errors:
        for error in errors:
            print(f"guard: {error}", file=sys.stderr)
        return 1
    print("guards: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

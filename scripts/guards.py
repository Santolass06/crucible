#!/usr/bin/env python3
import csv
import json
import os
import re
import shutil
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
    for path in (
        list(root.glob("*.md"))
        + list((root / "plan").glob("*.md"))
        + list((root / "research").glob("*.md"))
        + list((root / "docs").glob("*.md"))
    ):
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


def check_cve_pack(root):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from cve_pack import validate_content
    return validate_content(root)


ARSENAL_VARIABLES = {"IP", "PORT", "MAC", "GW", "MASK", "USER"}
ARSENAL_COMMANDS = {"nmap", "nuclei", "hydra", "cameradar"}
ARSENAL_RISKS = {"read-only", "credential", "disruption"}


def arsenal_placeholders(argument):
    found = []
    rest = argument
    while rest:
        if "{" in rest:
            before, after = rest.split("{", 1)
            if "}" in before or "}" not in after:
                raise ValueError("unbalanced placeholder")
            name, rest = after.split("}", 1)
            found.append(name)
        else:
            if "}" in rest:
                raise ValueError("unbalanced placeholder")
            break
    return found


def check_arsenal(root):
    errors = []
    directory = root / "content/arsenal"
    module = root / "src-tauri/src/arsenal_templates.rs"
    module_text = read(module) if module.is_file() else ""
    embedded = re.findall(r'include_str!\("\.\./\.\./content/arsenal/([a-z0-9-]+\.json)"\)', module_text)
    if directory.exists():
        for path in sorted(directory.glob("*.json")):
            try:
                item = json.loads(read(path))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel(path, root)}: invalid JSON: {exc}")
                continue
            if item.get("schema") != "crucible.arsenal/v1":
                errors.append(f"{rel(path, root)}: schema must be crucible.arsenal/v1")
            if item.get("id") != path.stem:
                errors.append(f"{rel(path, root)}: id must match the file stem")
            if item.get("mode") not in ("safe", "intrusive", "destructive"):
                errors.append(f"{rel(path, root)}: mode must be safe, intrusive or destructive")
            if item.get("mode") == "destructive" and not item.get("warning"):
                errors.append(f"{rel(path, root)}: destructive entry needs a warning")
            if item.get("command") not in ARSENAL_COMMANDS:
                errors.append(f"{rel(path, root)}: command must be one of {sorted(ARSENAL_COMMANDS)}")
            if item.get("risk") not in ARSENAL_RISKS:
                errors.append(f"{rel(path, root)}: risk must be one of {sorted(ARSENAL_RISKS)}")
            for key in ("name", "description"):
                if not isinstance(item.get(key), str) or not item.get(key, "").strip():
                    errors.append(f"{rel(path, root)}: missing {key}")
            args = item.get("args")
            variables = item.get("variables")
            if not isinstance(args, list) or not args or not all(isinstance(arg, str) and arg for arg in args):
                errors.append(f"{rel(path, root)}: args must be a non-empty string array")
                args = []
            if not isinstance(variables, list) or not variables or not all(isinstance(v, str) for v in variables):
                errors.append(f"{rel(path, root)}: variables must be a non-empty string array")
                variables = []
            if len(set(variables)) != len(variables):
                errors.append(f"{rel(path, root)}: duplicate variable")
            for variable in variables:
                if variable not in ARSENAL_VARIABLES:
                    errors.append(f"{rel(path, root)}: unsupported variable {variable}")
            used = []
            try:
                for argument in args:
                    used.extend(arsenal_placeholders(argument))
            except ValueError as exc:
                errors.append(f"{rel(path, root)}: {exc}")
            if set(used) != set(variables):
                errors.append(f"{rel(path, root)}: variables must match the placeholders in args")
            requires = item.get("requires")
            if not isinstance(requires, list) or item.get("command") not in requires:
                errors.append(f"{rel(path, root)}: requires must include the command")
            timeout = item.get("timeoutMs")
            if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1000 <= timeout <= 3600000:
                errors.append(f"{rel(path, root)}: timeoutMs must be 1000..3600000")
            references = item.get("references")
            if not isinstance(references, list) or not references or not all(
                isinstance(ref, str) and ref.startswith(("https://", "http://")) for ref in references
            ):
                errors.append(f"{rel(path, root)}: references must be http(s) URLs")
            if path.name not in embedded:
                errors.append(f"{rel(path, root)}: template is not embedded in arsenal_templates.rs")
        for name in embedded:
            if not (directory / name).is_file():
                errors.append(f"src-tauri/src/arsenal_templates.rs: embedded template {name} is missing")
    elif embedded:
        errors.append("src-tauri/src/arsenal_templates.rs: embedded templates have no content directory")
    return errors


MSF_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MSF_REFERENCE = re.compile(r"^https?://\S+$")
MSF_DIFFICULTIES = {"T0", "T1", "T2", "T3", "T4"}


def msf_printable_string(value):
    return isinstance(value, str) and bool(value.strip()) and value.isprintable()


def msf_command_list(value):
    return (
        isinstance(value, list)
        and bool(value)
        and all(msf_printable_string(command) for command in value)
    )


def msf_reference_list(value):
    return (
        isinstance(value, list)
        and bool(value)
        and all(
            msf_printable_string(reference) and MSF_REFERENCE.match(reference)
            for reference in value
        )
    )


def validate_msf_presets(path, data, root, errors):
    label = rel(path, root)
    if not isinstance(data, dict):
        errors.append(f"{label}: top-level must be a JSON object")
        return
    if data.get("schema") != "crucible.msf-presets/v1":
        errors.append(f"{label}: schema must be crucible.msf-presets/v1")
    presets = data.get("presets")
    if not isinstance(presets, list) or not presets:
        errors.append(f"{label}: presets must be a non-empty array")
        presets = []
    seen = set()
    for index, preset in enumerate(presets):
        item = f"{label}: presets[{index}]"
        if not isinstance(preset, dict):
            errors.append(f"{item}: preset must be an object")
            continue
        preset_id = preset.get("id")
        if not isinstance(preset_id, str) or not MSF_ID.match(preset_id):
            errors.append(f"{item}: id must be 1..64 ascii letters, digits, dash or underscore")
        elif preset_id in seen:
            errors.append(f"{item}: duplicate id {preset_id}")
        else:
            seen.add(preset_id)
        for key in ("name", "category", "description"):
            if not msf_printable_string(preset.get(key)):
                errors.append(f"{item}: {key} must be a non-empty printable string")
        if not msf_command_list(preset.get("commands")):
            errors.append(f"{item}: commands must be a non-empty array of non-empty printable strings")
        if not msf_reference_list(preset.get("references")):
            errors.append(f"{item}: references must be non-empty http(s) URLs")


def validate_msf_exercises(path, data, root, errors):
    label = rel(path, root)
    if not isinstance(data, dict):
        errors.append(f"{label}: top-level must be a JSON object")
        return
    if data.get("schema") != "crucible.msf-lab/v1":
        errors.append(f"{label}: schema must be crucible.msf-lab/v1")
    exercises = data.get("exercises")
    if not isinstance(exercises, list) or not exercises:
        errors.append(f"{label}: exercises must be a non-empty array")
        exercises = []
    seen = set()
    for index, exercise in enumerate(exercises):
        item = f"{label}: exercises[{index}]"
        if not isinstance(exercise, dict):
            errors.append(f"{item}: exercise must be an object")
            continue
        exercise_id = exercise.get("id")
        if not isinstance(exercise_id, str) or not MSF_ID.match(exercise_id):
            errors.append(f"{item}: id must be 1..64 ascii letters, digits, dash or underscore")
        elif exercise_id in seen:
            errors.append(f"{item}: duplicate id {exercise_id}")
        else:
            seen.add(exercise_id)
        if exercise.get("difficulty") not in MSF_DIFFICULTIES:
            errors.append(f"{item}: difficulty must be one of {sorted(MSF_DIFFICULTIES)}")
        for key in ("title", "objective", "targetLabel", "resetNote"):
            if not msf_printable_string(exercise.get(key)):
                errors.append(f"{item}: {key} must be a non-empty printable string")
        steps = exercise.get("steps")
        if not isinstance(steps, list) or not steps:
            errors.append(f"{item}: steps must be a non-empty array")
            steps = []
        for step_index, step in enumerate(steps):
            step_label = f"{item}: steps[{step_index}]"
            if not isinstance(step, dict):
                errors.append(f"{step_label}: step must be an object")
                continue
            for key in ("title", "instruction"):
                if not msf_printable_string(step.get(key)):
                    errors.append(f"{step_label}: {key} must be a non-empty printable string")
            if not msf_command_list(step.get("commands")):
                errors.append(f"{step_label}: commands must be a non-empty array of non-empty printable strings")
            if not msf_printable_string(step.get("expected")):
                errors.append(f"{step_label}: expected must be a non-empty printable string")
        if not msf_reference_list(exercise.get("references")):
            errors.append(f"{item}: references must be non-empty http(s) URLs")


def check_msf_content(root):
    errors = []
    directory = root / "content/msf"
    module = root / "src-tauri/src/msf.rs"
    if not directory.exists() and not module.exists():
        return errors
    module_rel = "src-tauri/src/msf.rs"
    module_text = read(module) if module.is_file() else ""
    embedded = re.findall(
        r'include_str!\("\.\./\.\./content/msf/([^"]+)"\)',
        module_text,
    )
    if not module.is_file():
        errors.append(f"{module_rel}: module embedding content/msf is missing")
    else:
        for name in ("presets.json", "exercises.json"):
            if name not in embedded:
                errors.append(f'{module_rel}: missing include_str!("../../content/msf/{name}")')
    for name in embedded:
        if not (directory / name).is_file():
            errors.append(f"{module_rel}: embedded file content/msf/{name} is missing")
    if directory.exists():
        presets_path = directory / "presets.json"
        exercises_path = directory / "exercises.json"
        for path, validator in (
            (presets_path, validate_msf_presets),
            (exercises_path, validate_msf_exercises),
        ):
            if not path.is_file():
                errors.append(f"{rel(path, root)}: missing")
                continue
            try:
                data = json.loads(read(path))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel(path, root)}: invalid JSON: {exc}")
                continue
            validator(path, data, root, errors)
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            name = path.relative_to(directory).as_posix()
            if name not in embedded:
                errors.append(f"{rel(path, root)}: file is not embedded in {module_rel}")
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


def check_audit_wiring(root):
    path = root / "src-tauri/src/audit/mod.rs"
    if not path.is_file():
        return []
    text = read(path)
    errors = []
    for token, message in (
        ("scope::resolve(", "audit scope must be resolved by the single scope guard"),
        ("run_variant_guarded_cancel(", "audit checks must use the live Safety Mode and cancellation gate"),
        ("policy::variant_permitted(", "audit checks must use the shared variant policy gate"),
        ("LinkMonitor::start(", "audit scans must start the link-loss monitor"),
        ("no reviewed destructive home-audit checks are shipped", "destructive audit content must stay refused until reviewed"),
    ):
        if token not in text:
            errors.append(f"src-tauri/src/audit/mod.rs: {message} ({token})")
    return errors


def product_rust_text(path):
    text = read(path)
    index = text.find("\n#[cfg(test)]")
    return text[:index] if index >= 0 else text


def check_wifi_isolation(root):
    errors = []
    forbidden = (
        ("airmon-ng check kill", "airmon-ng check kill is forbidden"),
        ("rfkill unblock all", "global rfkill unblock is forbidden"),
        ('"pkill"', "global pkill is forbidden"),
        ('"killall"', "global killall is forbidden"),
        ("pkill wpa_supplicant", "killing host wpa_supplicant is forbidden"),
        ("killall wpa_supplicant", "killing host wpa_supplicant is forbidden"),
    )
    monitor_wlo1 = re.compile(r"wlo1[^\n]{0,120}(?:monitor|set\s+type)|(?:monitor|set\s+type\s+monitor)[^\n]{0,120}wlo1")
    netdev_move = re.compile(r'"link"\s*,\s*"[^"]*"\s*,\s*"netns"')
    reg_set = re.compile(r'"reg"\s*,\s*"set"')
    for path in iter_files(root / "src-tauri/src", {".rs"}):
        text = product_rust_text(path)
        for number, line in enumerate(text.splitlines(), 1):
            for token, message in forbidden:
                if token in line:
                    errors.append(f"{rel(path, root)}:{number}: {message}")
            if monitor_wlo1.search(line):
                errors.append(f"{rel(path, root)}:{number}: protected wlo1 must never enter monitor mode")
            if netdev_move.search(line):
                errors.append(f"{rel(path, root)}:{number}: use iw phy set netns name, never netdev netns move")
            if reg_set.search(line) and path.name != "ops.rs":
                errors.append(f"{rel(path, root)}:{number}: only the helper may restore the previous regulatory domain")
    for path in iter_files(root / "src", {".ts", ".tsx"}):
        if path.name.endswith(".test.ts") or path.name.endswith(".test.tsx"):
            continue
        text = read(path)
        for number, line in enumerate(text.splitlines(), 1):
            for token, message in forbidden:
                if token in line:
                    errors.append(f"{rel(path, root)}:{number}: {message}")
    ops_path = root / "src-tauri/src/wifi/ops.rs"
    if ops_path.is_file():
        text = product_rust_text(ops_path)
        for token in ('"phy"', '"set"', '"netns"', '"name"', '"setpriv"', '"--ambient-caps"', '"--bounding-set"'):
            if token not in text:
                errors.append(
                    f"src-tauri/src/wifi/ops.rs: missing required isolation primitive {token}"
                )
        if '"NET_RAW"' not in text and "'NET_RAW'" not in text:
            errors.append("src-tauri/src/wifi/ops.rs: capability list must stay explicit")
    mod_path = root / "src-tauri/src/wifi/mod.rs"
    if mod_path.is_file():
        text = product_rust_text(mod_path)
        for token in (
            "deauth requires the global Safety Mode to be Destructive",
            "WPS requires the global Safety Mode to be Destructive",
            "NetnsStop",
            "NetnsRecover",
        ):
            if token not in text:
                errors.append(f"src-tauri/src/wifi/mod.rs: missing WiFi gate or lifecycle step ({token})")
    settings_path = root / "src-tauri/src/settings.rs"
    if settings_path.is_file() and "stop_for_safety_drop" not in read(settings_path):
        errors.append("src-tauri/src/settings.rs: lowering Safety Mode must stop active WiFi actions")
    return errors


LAB_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
LAB_DIGEST = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
LAB_DESTRUCTIVE = {"none", "availability", "integrity", "execution", "secret_read"}
LAB_TRACKS = {
    "Web & API",
    "Memory & Binary",
    "Systems & Kernel",
    "Crypto & Identity",
    "Network & Infrastructure",
    "Wireless & Hardware",
    "Cloud, Container & CI/CD",
    "AI/LLM & Agentic",
    "Detection & Response",
    "Foundations",
}
LAB_TESTS = {"T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8"}


def lab_nonempty_string(value):
    return isinstance(value, str) and bool(value.strip()) and value.isprintable()


def lab_expected_checks(root):
    return (root / "content/lab").is_dir() or (root / "src-tauri/src/lab_content.rs").is_file()


def check_lab_package_wiring(root):
    errors = []
    module = root / "src-tauri/src/lab_package.rs"
    if not module.is_file():
        if not (root / "content/lab").is_dir():
            return errors
        errors.append("src-tauri/src/lab_package.rs: package module is missing")
        return errors
    text = product_rust_text(module)
    for token, message in (
        ("crucible.lab-package/v1", "package manifest schema is required"),
        ("MAX_ENTRY_BYTES", "package entries must be size-capped"),
        ("MAX_TOTAL_BYTES", "package expansion must be capped"),
        ("MAX_ENTRIES", "package entry count must be capped"),
        ("checksums.sha256", "packages must verify SHA-256 checksums"),
        ("signature.ed25519", "packages must support Ed25519 signatures"),
        ("VerifyingKey", "packages must verify Ed25519 signatures with a verifying key"),
        (".verify(checksums", "signature must cover the checksums file"),
        ("verify_package_signature(", "package signature verifier is required"),
        ("symlink", "packages must reject symlink entries"),
        ('".."', "packages must reject traversal entries"),
        ("create_new(true)", "installed package files must use create_new"),
        (".mode(0o600)", "installed package files must be private 0600"),
        ("pin_lab_trusted_key(", "signed packages must pin unknown signer keys explicitly"),
        ("allow_unsigned_lab_packages", "unsigned packages must require the global policy or one-time trust"),
        ("trust_unsigned", "one-time unsigned trust must be explicit"),
        ("nothing is started automatically", "import must never start a lab"),
        ("lab_author_create", "lab authoring command is required"),
        ("lab_author_save_file", "authored files must be validated and saved"),
        ("lab_export_package", "package export command is required"),
        ("lab_package_preview", "package preview/validation command is required"),
        ("lab_package_import", "package import command is required"),
        ("load_or_create_signing_key", "local author signing key management is required"),
        ("signing.key", "local author signing key must live in a private file"),
    ):
        if token not in text:
            errors.append(f"src-tauri/src/lab_package.rs: {message} ({token})")
    for forbidden in ("Command::new", "std::process", "upload", "reqwest"):
        if forbidden in text:
            errors.append(f"src-tauri/src/lab_package.rs: package handling must not exec or upload ({forbidden})")
    for name, tokens in (
        ("src-tauri/src/storage.rs", ("lab_packages", "lab_trusted_keys", "lab_media_acks")),
        ("src-tauri/src/settings.rs", ("allow_unsigned_lab_packages", "set_lab_package_policy")),
        ("src-tauri/src/lib.rs", ("lab_package::lab_package_import", "lab::lab_acknowledge_media")),
    ):
        path = root / name
        if path.is_file():
            content = read(path)
            for token in tokens:
                if token not in content:
                    errors.append(f"{name}: missing {token}")
    page = root / "src/pages/LabPage.tsx"
    if page.is_file():
        text = read(page)
        for token in (
            "Authoring and .crucible packages",
            "Create authored lab",
            "Export .crucible",
            "Inspect package",
            "Install selected labs",
            "Acknowledge licence and local media",
            "Validate and save file",
            "User-supplied media",
            "Trust this unsigned package once",
            "Pin this signer key",
            "never uploaded or started automatically",
        ):
            if token not in text:
                errors.append(f"src/pages/LabPage.tsx: missing {token}")
    settings = root / "src/pages/SettingsPage.tsx"
    if settings.is_file():
        text = read(settings)
        en_text = read(root / "src/i18n/en.ts") if (root / "src/i18n/en.ts").is_file() else ""
        if "Allow unsigned packages globally" not in text + en_text:
            errors.append("src/pages/SettingsPage.tsx: missing Allow unsigned packages globally")
        if "onLabPackagePolicyChange" not in text:
            errors.append("src/pages/SettingsPage.tsx: missing onLabPackagePolicyChange")
    return errors


def check_lab_content(root):
    if not lab_expected_checks(root):
        return []
    errors = []
    directory = root / "content/lab"
    module = root / "src-tauri/src/lab_content.rs"
    module_text = read(module) if module.is_file() else ""
    if not directory.is_dir():
        return ["content/lab: content directory is missing"]
    catalog_path = directory / "catalog.json"
    if not catalog_path.is_file():
        errors.append("content/lab/catalog.json: missing")
        catalog = {}
    else:
        try:
            catalog = json.loads(read(catalog_path))
        except json.JSONDecodeError as exc:
            errors.append(f"content/lab/catalog.json: invalid JSON: {exc}")
            catalog = {}
    if catalog:
        if catalog.get("schema") != "crucible.lab-catalog/v1":
            errors.append("content/lab/catalog.json: schema must be crucible.lab-catalog/v1")
        paths = catalog.get("paths")
        if not isinstance(paths, list) or not paths:
            errors.append("content/lab/catalog.json: paths must be a non-empty array")
            paths = []
        lab_ids = {path.parent.name for path in directory.glob("*/lab.json")}
        seen_paths = set()
        for path in paths:
            if not isinstance(path, dict):
                errors.append("content/lab/catalog.json: path must be an object")
                continue
            path_id = path.get("id", "")
            if not isinstance(path_id, str) or not LAB_SLUG.match(path_id) or path_id in seen_paths:
                errors.append(f"content/lab/catalog.json: invalid or duplicate path id {path_id!r}")
            seen_paths.add(path_id)
            if path.get("track") not in LAB_TRACKS:
                errors.append(f"content/lab/catalog.json: path {path_id} has unknown track")
            labs = path.get("labs")
            if not isinstance(labs, list) or not labs:
                errors.append(f"content/lab/catalog.json: path {path_id} needs labs")
                continue
            for lab_id in labs:
                if lab_id not in lab_ids:
                    errors.append(f"content/lab/catalog.json: path {path_id} references unknown lab {lab_id}")
    lab_dirs = sorted(path for path in directory.iterdir() if path.is_dir())
    if len(lab_dirs) != 29:
        errors.append(f"content/lab: expected 29 embedded labs, found {len(lab_dirs)}")
    required_labs = {
        "reflected-xss", "stored-xss", "dom-xss", "csrf", "sql-injection",
        "auth-idor", "ssrf", "deserialization",
        "nextjs-middleware", "tomcat-partial-put", "struts2-s2-045",
        "ofbiz-auth-bypass", "gitlab-file-read", "teamcity-bypass",
        "weblogic-console", "sambacry", "heartbleed", "erlang-ssh",
        "wordpress-wp2shell", "tomcat-tribes",
    }
    for missing in sorted(required_labs - {path.name for path in lab_dirs}):
        errors.append(f"content/lab: missing required lab {missing}")
    embedded = re.findall(r'include_str!\(\s*"\.\./\.\./content/lab/([^"]+)"\s*\)', module_text)
    embedded_set = {f"content/lab/{name}" for name in embedded}
    if module.is_file():
        for name in embedded:
            if not (directory / name).is_file():
                errors.append(f"src-tauri/src/lab_content.rs: embedded file content/lab/{name} is missing")
    for folder in lab_dirs:
        slug = folder.name
        if not LAB_SLUG.match(slug):
            errors.append(f"{rel(folder, root)}: lab directory name must be a lowercase slug")
        manifest_path = folder / "lab.json"
        expected_path = folder / "expected.json"
        if not manifest_path.is_file():
            errors.append(f"{rel(folder, root)}: lab.json is missing")
            continue
        try:
            manifest = json.loads(read(manifest_path))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel(manifest_path, root)}: invalid JSON: {exc}")
            continue
        if not isinstance(manifest, dict):
            errors.append(f"{rel(manifest_path, root)}: top-level must be an object")
            continue
        label = rel(manifest_path, root)
        if manifest.get("schema") != "crucible.lab/v1":
            errors.append(f"{label}: schema must be crucible.lab/v1")
        if manifest.get("id") != slug:
            errors.append(f"{label}: id must match the lab directory")
        for key in ("title", "conceptId", "summary", "blastRadius"):
            if not lab_nonempty_string(manifest.get(key)):
                errors.append(f"{label}: missing {key}")
        if manifest.get("track") not in LAB_TRACKS:
            errors.append(f"{label}: unknown track")
        if manifest.get("tier") not in {"T0", "T1", "T2", "T3", "T4"}:
            errors.append(f"{label}: tier must be T0..T4")
        if manifest.get("catalogTier") not in (1, 2, 3):
            errors.append(f"{label}: catalogTier must be 1..3")
        if manifest.get("difficulty") not in {"beginner", "intermediate", "advanced"}:
            errors.append(f"{label}: invalid difficulty")
        if manifest.get("effort") not in {"S", "M", "L"}:
            errors.append(f"{label}: invalid effort")
        if not isinstance(manifest.get("timeMinutes"), int) or not 1 <= manifest["timeMinutes"] <= 480:
            errors.append(f"{label}: timeMinutes must be 1..480")
        cves = manifest.get("cves")
        if not isinstance(cves, list) or any(not isinstance(cve, str) or not cve.startswith("CVE-") for cve in cves):
            errors.append(f"{label}: cves must be a CVE id array")
        destructive = manifest.get("destructive")
        if destructive not in LAB_DESTRUCTIVE:
            errors.append(f"{label}: invalid destructive class")
        warning = manifest.get("warning")
        if destructive != "none" and not lab_nonempty_string(warning):
            errors.append(f"{label}: destructive labs need a warning")
        crash = manifest.get("crashExpected")
        if not isinstance(crash, bool):
            errors.append(f"{label}: crashExpected must be boolean")
        tests = manifest.get("tests")
        if not isinstance(tests, list) or not all(test in LAB_TESTS for test in tests):
            errors.append(f"{label}: tests must be T1..T8 ids")
            tests = []
        for required in ("T1", "T2", "T3", "T4", "T5", "T7"):
            if required not in tests:
                errors.append(f"{label}: missing required test {required}")
        if "T8" in tests:
            errors.append(f"{label}: T8 is VM-only and not allowed in M4B")
        if crash and (destructive not in {"availability", "execution"} or "T6" not in tests):
            errors.append(f"{label}: crashExpected requires availability/execution and T6")
        if destructive == "availability" and "T6" not in tests:
            errors.append(f"{label}: availability labs require T6")
        policy = manifest.get("licensePolicy")
        licenses = manifest.get("licenses")
        if policy not in {"original", "compat-gpl3", "link-only"}:
            errors.append(f"{label}: invalid licensePolicy")
        if not isinstance(licenses, dict):
            errors.append(f"{label}: licenses must be an object")
            licenses = {}
        for key in ("target", "exploit"):
            if not lab_nonempty_string(licenses.get(key)):
                errors.append(f"{label}: licenses.{key} is required")
        if not isinstance(licenses.get("redistributable"), bool):
            errors.append(f"{label}: licenses.redistributable must be boolean")
        if policy == "link-only" and licenses.get("redistributable"):
            errors.append(f"{label}: link-only content cannot be redistributable")
        license_text = " ".join(str(licenses.get(key, "")) for key in ("target", "exploit", "notes")).lower()
        if "cc by-nc-sa" in license_text or "cc-by-nc-sa" in license_text:
            errors.append(f"{label}: CC BY-NC-SA content is forbidden in GPL")
        requires = manifest.get("requires")
        if requires is None:
            requires = {"userSuppliedMedia": False, "licenseNotice": None}
        if not isinstance(requires, dict):
            errors.append(f"{label}: requires must be an object")
            requires = {"userSuppliedMedia": False, "licenseNotice": None}
        user_media = requires.get("userSuppliedMedia")
        notice = requires.get("licenseNotice")
        if not isinstance(user_media, bool):
            errors.append(f"{label}: requires.userSuppliedMedia must be boolean")
            user_media = False
        if user_media:
            if licenses.get("redistributable") is not False:
                errors.append(f"{label}: user-supplied media must not be redistributable")
            if not lab_nonempty_string(notice) or len(notice) > 500:
                errors.append(f"{label}: user-supplied media requires a licence notice")
        else:
            if licenses.get("redistributable") is False:
                errors.append(f"{label}: non-redistributable targets must be declared user-supplied media")
            if notice is not None:
                errors.append(f"{label}: licenseNotice requires userSuppliedMedia")
        network = manifest.get("network")
        if not isinstance(network, dict):
            errors.append(f"{label}: network must be an object")
            network = {}
        if (
            network.get("internal") is not True
            or network.get("egress") != "deny"
            or network.get("publish") != "loopback"
            or network.get("dns") is not False
            or network.get("subnetPool") != "10.42.0.0/16"
        ):
            errors.append(
                f"{label}: network must be internal, egress deny, loopback publish, DNS off and subnetPool 10.42.0.0/16"
            )
        limits = manifest.get("limits")
        if not isinstance(limits, dict):
            errors.append(f"{label}: limits must be an object")
            limits = {}
        try:
            cpus = float(limits.get("cpus", 0))
            min_cpus = float(limits.get("minCpus", 0))
        except (TypeError, ValueError):
            cpus = min_cpus = 0.0
        if not 0 < min_cpus <= cpus <= 8:
            errors.append(f"{label}: CPU limits require 0 < minCpus <= cpus <= 8")
        memory = limits.get("memoryMb")
        min_memory = limits.get("minMemoryMb")
        swap = limits.get("memorySwapMb")
        if not all(isinstance(value, int) and not isinstance(value, bool) for value in (memory, min_memory, swap)):
            errors.append(f"{label}: memory limits must be integers")
        else:
            if min_memory < 64 or memory < 64 or min_memory > memory or swap != memory:
                errors.append(f"{label}: memory limits require min <= memory and memorySwapMb == memoryMb")
        int_fields = ("pids", "nofile", "diskMb", "runtimeMaxSec", "stopTimeoutSec")
        if any(not isinstance(limits.get(field), int) or isinstance(limits.get(field), bool) for field in int_fields):
            errors.append(f"{label}: limits {', '.join(int_fields)} must be integers")
        else:
            if limits["pids"] < 16 or limits["nofile"] < 64 or limits["diskMb"] < 16:
                errors.append(f"{label}: invalid pids/nofile/disk limits")
            if not 60 <= limits["runtimeMaxSec"] <= 14400 or not 1 <= limits["stopTimeoutSec"] <= 60:
                errors.append(f"{label}: invalid runtime or stop timeout")
            if (destructive == "availability" or crash) and limits["runtimeMaxSec"] > 900:
                errors.append(f"{label}: destructive availability labs must stop within 900 s")
        attacker = manifest.get("attacker")
        if not isinstance(attacker, dict):
            errors.append(f"{label}: attacker must be an object")
            attacker = {}
        if not isinstance(attacker.get("image"), str) or not LAB_DIGEST.match(attacker.get("image", "")):
            errors.append(f"{label}: attacker image must be pinned by sha256 digest")
        command = attacker.get("command")
        if not isinstance(command, list) or not command or not all(lab_nonempty_string(item) for item in command):
            errors.append(f"{label}: attacker command must be a non-empty argv array")
        reset = manifest.get("reset")
        if not isinstance(reset, dict):
            errors.append(f"{label}: reset must be an object")
            reset = {}
        if reset.get("strategy") != "recreate" or reset.get("wipeVolumes") is not True:
            errors.append(f"{label}: reset must use recreate and wipeVolumes")
        verify = reset.get("verify")
        for required in ("no_containers", "no_network", "no_ports", "no_volumes", "no_processes"):
            if not isinstance(verify, list) or required not in verify:
                errors.append(f"{label}: reset verify missing {required}")
        target = manifest.get("target")
        if not isinstance(target, dict):
            errors.append(f"{label}: target must be an object")
            target = {}
        if target.get("type") != "container" or target.get("runtime") != "podman":
            errors.append(f"{label}: target must be a rootless podman container")
        arch = target.get("arch")
        if not isinstance(arch, list) or not arch or any(item not in {"amd64", "arm64"} for item in arch):
            errors.append(f"{label}: target arch must be amd64/arm64")
        if target.get("containerfile") != "target/Containerfile":
            errors.append(f"{label}: target containerfile must be target/Containerfile")
        if not (folder / "target/Containerfile").is_file():
            errors.append(f"{rel(folder, root)}: target/Containerfile is missing")
        health = target.get("health")
        if not isinstance(health, dict):
            errors.append(f"{label}: target health must be an object")
            health = {}
        if health.get("type") not in {"http", "tcp"}:
            errors.append(f"{label}: health type must be http or tcp")
        if health.get("type") == "http" and not (isinstance(health.get("path"), str) and health["path"].startswith("/")):
            errors.append(f"{label}: http health path must start with /")
        if not isinstance(health.get("expectStatus"), int) or not 100 <= health["expectStatus"] <= 599:
            errors.append(f"{label}: invalid health expectStatus")
        if not isinstance(health.get("timeoutSec"), int) or not 5 <= health["timeoutSec"] <= 180:
            errors.append(f"{label}: health timeoutSec must be 5..180")
        shell = target.get("shell")
        if not isinstance(shell, list) or not shell or not isinstance(shell[0], str) or not shell[0].startswith("/"):
            errors.append(f"{label}: target shell must start with an absolute path")
        if not isinstance(target.get("containerPort"), int) or not 1 <= target["containerPort"] <= 65535:
            errors.append(f"{label}: invalid containerPort")
        kind = target.get("kind")
        if kind == "image":
            if not isinstance(target.get("image"), str) or not LAB_DIGEST.match(target.get("image", "")):
                errors.append(f"{label}: vulnerable target image must be pinned by sha256 digest")
            if target.get("baseImage") is not None or target.get("patchedBaseImage") is not None:
                errors.append(f"{label}: image labs cannot define build bases")
            if user_media and target.get("kind") != "image":
                errors.append(f"{label}: user-supplied media requires an image target")
            patched = target.get("patchedImage")
            recipe = target.get("patchedRecipe")
            if patched is not None:
                if not isinstance(patched, str) or not LAB_DIGEST.match(patched):
                    errors.append(f"{label}: patched image must be pinned by sha256 digest")
                if recipe is not None:
                    errors.append(f"{label}: patchedImage and patchedRecipe are mutually exclusive")
            elif recipe not in {"patch.md", "target/Containerfile"}:
                errors.append(f"{label}: image labs need a patchedImage or a patchedRecipe")
        elif kind == "build":
            if not isinstance(target.get("baseImage"), str) or not LAB_DIGEST.match(target.get("baseImage", "")):
                errors.append(f"{label}: build baseImage must be pinned by sha256 digest")
            patched_base = target.get("patchedBaseImage")
            if patched_base is not None:
                if not isinstance(patched_base, str) or not LAB_DIGEST.match(patched_base):
                    errors.append(f"{label}: patchedBaseImage must be pinned by sha256 digest")
                containerfile = folder / "target/Containerfile"
                if not containerfile.is_file() or "ARG BASE_IMAGE" not in read(containerfile):
                    errors.append(f"{label}: patchedBaseImage requires ARG BASE_IMAGE in the Containerfile")
            for key in ("buildArgs", "patchedBuildArgs"):
                args = target.get(key)
                if not isinstance(args, dict) or not args or not all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in args.items()):
                    errors.append(f"{label}: {key} must be a non-empty string map")
        else:
            errors.append(f"{label}: target kind must be image or build")
        files = {
            "README.md": (folder / "README.md", 120),
            "patch.md": (folder / "patch.md", 80),
            "detect.md": (folder / "detect.md", 80),
            "exploit/exploit.py": (folder / "exploit/exploit.py", 120),
        }
        for name, (path, minimum) in files.items():
            if not path.is_file() or len(read(path).strip()) < minimum:
                errors.append(f"{rel(folder / name, root)}: missing or too short")
        exploit_path = folder / "exploit/exploit.py"
        exploit = read(exploit_path) if exploit_path.is_file() else ""
        for token in ("assert_target_allowed", "CRUCIBLE_LAB_TOKEN", "CRUCIBLE_LAB_CIDR", "CRUCIBLE_LAB_TARGET_IP"):
            if token not in exploit:
                errors.append(f"{rel(exploit_path, root)}: missing target guard token {token}")
        if not expected_path.is_file():
            errors.append(f"{rel(expected_path, root)}: expected.json is missing")
        else:
            try:
                expected = json.loads(read(expected_path))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel(expected_path, root)}: invalid JSON: {exc}")
                expected = {}
            label_e = rel(expected_path, root)
            if not isinstance(expected, dict):
                errors.append(f"{label_e}: top-level must be an object")
            else:
                vulnerable = expected.get("vulnerable") if isinstance(expected.get("vulnerable"), dict) else {}
                marker = vulnerable.get("marker")
                if not lab_nonempty_string(marker) or len(marker) > 200:
                    errors.append(f"{label_e}: vulnerable marker is required")
                if not isinstance(vulnerable.get("maxAttempts"), int) or not 1 <= vulnerable["maxAttempts"] <= 5:
                    errors.append(f"{label_e}: maxAttempts must be 1..5")
                if not isinstance(vulnerable.get("timeoutSec"), int) or not 5 <= vulnerable["timeoutSec"] <= 300:
                    errors.append(f"{label_e}: timeoutSec must be 5..300")
                patched = expected.get("patched") if isinstance(expected.get("patched"), dict) else {}
                if patched.get("markerAbsent") is not True or patched.get("targetHealthy") is not True:
                    errors.append(f"{label_e}: patched control must require markerAbsent and targetHealthy")
                reset_e = expected.get("reset") if isinstance(expected.get("reset"), dict) else {}
                for key in ("portsClosed", "containersGone", "networkGone", "volumesGone"):
                    if reset_e.get(key) is not True:
                        errors.append(f"{label_e}: reset.{key} must be true")
                limits_e = expected.get("limits") if isinstance(expected.get("limits"), dict) else {}
                if isinstance(memory, int) and limits_e.get("memoryMb") != memory:
                    errors.append(f"{label_e}: limits.memoryMb must match the manifest")
                if isinstance(limits.get("pids"), int) and limits_e.get("pids") != limits.get("pids"):
                    errors.append(f"{label_e}: limits.pids must match the manifest")
                host_load = limits_e.get("hostLoadMax")
                if not isinstance(host_load, (int, float)) or isinstance(host_load, bool) or host_load <= 0:
                    errors.append(f"{label_e}: limits.hostLoadMax must be positive")
        if module.is_file():
            for required in (
                f"content/lab/{slug}/lab.json",
                f"content/lab/{slug}/README.md",
                f"content/lab/{slug}/patch.md",
                f"content/lab/{slug}/detect.md",
                f"content/lab/{slug}/expected.json",
                f"content/lab/{slug}/exploit/exploit.py",
                f"content/lab/{slug}/target/Containerfile",
            ):
                if required not in embedded_set:
                    errors.append(f"src-tauri/src/lab_content.rs: missing embedded file {required}")
    if module.is_file():
        for path in directory.rglob("*"):
            if path.is_file() and path.name != "catalog.json":
                relative = str(path.relative_to(directory))
                if f"content/lab/{relative}" not in embedded_set:
                    errors.append(f"{rel(path, root)}: lab file is not embedded in lab_content.rs")
    return errors


def check_lab_wiring(root):
    errors = []
    for name in ("src-tauri/src/lab.rs", "src-tauri/src/lab_content.rs"):
        path = root / name
        if not path.is_file():
            continue
        text = product_rust_text(path)
        if "SettingsStore" in text or "safety_mode" in text:
            errors.append(f"{name}: the lab is a separate surface and must not be gated by Safety Mode")
    lab_path = root / "src-tauri/src/lab.rs"
    if lab_path.is_file():
        text = product_rust_text(lab_path)
        for token, message in (
            ('"--internal"', "lab networks must be created --internal"),
            ('"--disable-dns"', "lab networks must disable DNS"),
            ('"--pull=never"', "lab runs must never pull silently"),
            ('"--cap-drop"', "lab containers must drop capabilities"),
            ('"--security-opt"', "lab containers must set security options"),
            ("no-new-privileges", "lab containers must set no-new-privileges"),
            ('"--sysctl"', "lab containers must allow low in-container ports without adding capabilities"),
            ("net.ipv4.ip_unprivileged_port_start=0", "lab sysctl must stay inside the container network namespace"),
            ('"--memory-swap"', "lab memory swap must equal memory"),
            ('"--pids-limit"', "lab containers must set a PID limit"),
            ('"--cpus"', "lab containers must set a CPU limit"),
            ('"127.0.0.1::', "lab ports must be published to loopback only"),
            ("169.254.0.0/16 drop", "nft guard must drop link-local egress"),
            ("validate_lab_target(", "lab runner must validate targets"),
            ("LAB_GUARD_MESSAGE", "lab runner must carry the target guard message"),
            ("cleanup_session_resources(", "lab runner must clean up session resources"),
            ("cleanup_orphans(", "lab runner must clean up orphans"),
            ("inspect_fields_guard(", "lab runner must inspect container isolation"),
            ("wait_for_health(", "lab runner must poll health instead of sleeping"),
            ("--no-cache", "build labs must rebuild variants without stale cache"),
            ("patched_base_image", "build labs must support per-variant pinned base images"),
            ("user_supplied_media", "lab runner must gate user-supplied media"),
            ("is_lab_media_acknowledged", "user-supplied media must require an explicit licence acknowledgement"),
            ("never pulled or redistributed", "user-supplied media must never be pulled or redistributed"),
            ("BASE_IMAGE", "patched base builds must pass the selected base image"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/lab.rs: {message} ({token})")
        for forbidden in ("--privileged", '"--network", "host"', "safety_mode"):
            if forbidden in text:
                errors.append(f"src-tauri/src/lab.rs: forbidden lab flag or gate token {forbidden}")
    lab_ui = root / "src/pages/LabPage.tsx"
    if lab_ui.is_file():
        text = read(lab_ui)
        for token, message in (
            ("Safety Mode", "Lab UI must state Safety Mode separation"),
            ("destructive", "Lab UI must show destructive badge/copy"),
            ("startLab", "Lab UI must wire start"),
            ("resetLab", "Lab UI must wire reset"),
            ("replayLab", "Lab UI must wire replay"),
        ):
            if token not in text:
                errors.append(f"src/pages/LabPage.tsx: {message} ({token})")
    return errors


def check_ble_content(root):
    errors = []
    directory = root / "content/ble"
    models_path = directory / "fastpair_models.json"
    csv_path = directory / "model_ids.csv"
    module = root / "src-tauri/src/ble/models.rs"
    module_text = read(module) if module.is_file() else ""
    for required in (
        "../../../content/ble/fastpair_models.json",
        "../../../content/ble/model_ids.csv",
    ):
        if required not in module_text:
            errors.append(f"src-tauri/src/ble/models.rs: missing embedded file {required}")
    if not models_path.is_file():
        errors.append("content/ble/fastpair_models.json: missing")
    else:
        try:
            data = json.loads(read(models_path))
        except json.JSONDecodeError as exc:
            errors.append(f"content/ble/fastpair_models.json: invalid JSON: {exc}")
            data = {}
        label = "content/ble/fastpair_models.json"
        if not isinstance(data, dict):
            errors.append(f"{label}: top-level must be an object")
        else:
            if data.get("schema") != "crucible.fastpair-models/v1":
                errors.append(f"{label}: schema must be crucible.fastpair-models/v1")
            if data.get("license") != "CC-BY-4.0":
                errors.append(f"{label}: license must be CC-BY-4.0")
            attribution = data.get("attribution")
            if not isinstance(attribution, str) or "WhisperPair" not in attribution or "KU Leuven" not in attribution:
                errors.append(f"{label}: attribution must credit the KU Leuven WhisperPair artifact")
            source = data.get("source")
            if not isinstance(source, str) or not source.startswith("https://"):
                errors.append(f"{label}: source must be an https URL")
            models = data.get("models")
            if not isinstance(models, list) or len(models) < 20:
                errors.append(f"{label}: models must contain at least 20 keyed entries")
                models = []
            seen = set()
            for index, model in enumerate(models):
                item = f"{label}: models[{index}]"
                if not isinstance(model, dict):
                    errors.append(f"{item}: model must be an object")
                    continue
                model_id = model.get("modelId")
                if not isinstance(model_id, int) or isinstance(model_id, bool) or not 0 <= model_id <= 0xFFFFFF:
                    errors.append(f"{item}: modelId must be a 24-bit integer")
                elif model_id in seen:
                    errors.append(f"{item}: duplicate modelId {model_id}")
                else:
                    seen.add(model_id)
                for key in ("name", "vendor", "deviceType", "source"):
                    value = model.get(key)
                    if not isinstance(value, str) or not value.strip():
                        errors.append(f"{item}: {key} must be a non-empty string")
                features = model.get("features")
                if not isinstance(features, list) or not all(isinstance(value, str) for value in features):
                    errors.append(f"{item}: features must be a string array")
                public_key = model.get("publicKey")
                if not isinstance(public_key, str) or not re.fullmatch(r"[0-9a-f]{128}", public_key):
                    errors.append(f"{item}: publicKey must be 64 bytes of lowercase hex (x||y)")
                if model.get("license") != "CC-BY-4.0":
                    errors.append(f"{item}: license must be CC-BY-4.0")
    if not csv_path.is_file():
        errors.append("content/ble/model_ids.csv: missing")
    else:
        rows = list(csv.reader(read(csv_path).splitlines()))
        label = "content/ble/model_ids.csv"
        if not rows or rows[0][:1] != ["Model ID"]:
            errors.append(f"{label}: header must start with Model ID")
        seen_ids = set()
        valid_rows = 0
        for number, row in enumerate(rows[1:], 2):
            if len(row) != 6:
                errors.append(f"{label}:{number}: expected 6 fields")
                continue
            try:
                model_id = int(row[0])
            except ValueError:
                errors.append(f"{label}:{number}: model ID is not an integer")
                continue
            if not 0 <= model_id <= 0xFFFFFF:
                errors.append(f"{label}:{number}: model ID is outside 24 bits")
            if model_id in seen_ids:
                errors.append(f"{label}:{number}: duplicate model ID {model_id}")
            seen_ids.add(model_id)
            valid_rows += 1
        if valid_rows < 2800:
            errors.append(f"{label}: expected at least 2800 model ID rows, found {valid_rows}")
    notices = read(root / "THIRD-PARTY-NOTICES.md")
    for token in ("WhisperPair", "KU Leuven", "CC BY 4.0", "bluer", "p256", "aes", "zeroize"):
        if token not in notices:
            errors.append(f"THIRD-PARTY-NOTICES.md: missing {token} attribution")
    return errors


def check_ble_wiring(root):
    errors = []
    ble_dir = root / "src-tauri/src/ble"
    paths = {
        name: ble_dir / f"{name}.rs"
        for name in ("mod", "engine", "transport", "sim", "crypto", "models", "adv", "bluez", "observation")
    }
    for name, path in paths.items():
        if path.is_file() and "flood" in read(path).lower():
            errors.append(f"src-tauri/src/ble/{name}.rs: account-key flooding must not exist")
    ungated = ("engine", "transport", "sim", "crypto", "models", "adv", "observation")
    for name in ungated:
        path = paths[name]
        if not path.is_file():
            continue
        text = product_rust_text(path)
        for token in ("SettingsStore", "safety_mode"):
            if token in text:
                errors.append(f"src-tauri/src/ble/{name}.rs: Safety Mode gating belongs in ble/mod.rs, not the protocol layer")
    mod_path = paths["mod"]
    if mod_path.is_file():
        text = product_rust_text(mod_path)
        for token, message in (
            ("check_safety_for_kind(", "BLE runs must pass the Safety Mode gate"),
            ("LabScope::verify_only()", "active probe must use verification-only scope"),
            ("LabScope::lab_chain()", "lab chain must use the lab scope"),
            ("require_lab_focus(", "lab chain must require one named lab target"),
            ("pub fn ble_lab_focus(", "lab target binding command is required"),
            ("pub fn drop_for_safety(", "lowering Safety Mode must cancel BLE operations and clear the lab target"),
            ("Intrusive or Destructive Safety Mode", "probe gate must name the required mode"),
            ("Destructive Safety Mode", "lab chain gate must require Destructive mode"),
            ("verification fails closed and no write was sent", "missing model key must fail closed"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/ble/mod.rs: {message} ({token})")
    engine_path = paths["engine"]
    if engine_path.is_file():
        text = product_rust_text(engine_path)
        for token, message in (
            ("guarded_write(", "engine writes must pass the single scope gateway"),
            ("build_initial_kbp_request(", "probe must send a valid public-key KBP request"),
            ("decrypt_kbp_response(", "probe must decrypt and validate the KBP response"),
            ("AccountKey::generate()", "lab chain must generate a fresh account key in memory"),
            ("Verdict::Completed", "lab chain must report completion evidence"),
            ("PASSKEY_PROVIDER", "lab chain must compare the provider passkey"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/ble/engine.rs: {message} ({token})")
        if "transport.write(" in text or ".write(KBP_UUID" in text or ".write(ACCOUNT_KEY_UUID" in text:
            errors.append("src-tauri/src/ble/engine.rs: writes must go through guarded_write, not transport.write directly")
        if len(re.findall(r"guarded_write\([^;]*ACCOUNT_KEY_UUID", text)) != 1:
            errors.append("src-tauri/src/ble/engine.rs: account key must be written exactly once through guarded_write")
        if len(re.findall(r"guarded_write\([^;]*PASSKEY_UUID", text)) != 1:
            errors.append("src-tauri/src/ble/engine.rs: passkey characteristic may be written only once")
        if "Store" in text or "insert_ble_run" in text:
            errors.append("src-tauri/src/ble/engine.rs: protocol engine must not persist anything")
    transport_path = paths["transport"]
    if transport_path.is_file():
        text = product_rust_text(transport_path)
        for token, message in (
            ("pub fn allows_write", "LabScope must decide characteristic writes"),
            ("pub async fn guarded_write(", "single write gateway is required"),
            ("PermissionDenied", "blocked writes must return PermissionDenied"),
            ("ACCOUNT_KEY_UUID", "account key characteristic must be guarded"),
            ("pub fn verify_only()", "verification scope must exist"),
            ("pub fn lab_chain()", "lab chain scope must exist"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/ble/transport.rs: {message} ({token})")
        if "scope.allows_write" not in text:
            errors.append("src-tauri/src/ble/transport.rs: guarded_write must call scope.allows_write")
    sim_path = paths["sim"]
    if sim_path.is_file():
        text = product_rust_text(sim_path)
        for token, message in (
            ('"write_ack_only"', "simulator must include write-ACK-only mode"),
            ('"requires_bond"', "simulator must include requires-bond mode"),
            ('"patched"', "simulator must include patched mode"),
            ('"extended_response"', "simulator must include extended-response mode"),
            ("open_account_key_block(", "simulator must validate account-key blocks without storing them"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/ble/sim.rs: {message} ({token})")
        if re.search(r"\bStore\b", text) or "insert_" in text:
            errors.append("src-tauri/src/ble/sim.rs: simulator must not persist account keys")
    ble_page = root / "src/pages/BlePage.tsx"
    if ble_page.is_file():
        text = read(ble_page)
        for token, message in (
            ("Safety Mode", "BLE page must show the Safety Mode rules"),
            ("Run passive verification", "BLE page must expose passive verification"),
            ("Run active KBP probe", "BLE page must expose the gated active probe"),
            ("Run lab chain", "BLE page must expose the destructive lab chain"),
            ("Simulator lab chain", "BLE page must expose the gated simulator lab chain"),
            ("maskMac", "BLE page must mask addresses"),
            ("allBleAck", "all-BLE scan must require privacy acknowledgement"),
            ("Model public key unavailable", "BLE page must explain fail-closed model key handling"),
        ):
            if token not in text:
                errors.append(f"src/pages/BlePage.tsx: {message} ({token})")
    return errors


def check_hfp_wiring(root):
    errors = []
    hfp_path = root / "src-tauri/src/ble/hfp.rs"
    if hfp_path.is_file():
        text = product_rust_text(hfp_path)
        for token, message in (
            ('"pw-record"', "HFP capture must use pw-record with fixed argv"),
            ('"--target"', "pw-record must target the verified source node"),
            ('"--channels"', "pw-record must record mono"),
            ('"--format"', "pw-record must fix the sample format"),
            ('"s16"', "pw-record must record s16 PCM"),
            ("verify_hfp_source(", "HFP capture must verify the source belongs to the target"),
            ('"bluez_input."', "HFP capture must require a bluez_input source node"),
            ("host microphone", "HFP capture must refuse the host microphone explicitly"),
            ("create_private_dir(", "HFP capture files must live in private directories"),
            ("create_new(true)", "HFP capture files must never overwrite existing files"),
            (".mode(0o600)", "HFP capture files must be private 0600"),
            ("MAX_CAPTURE_SECONDS: u64 = 60", "HFP capture must be capped at 60 seconds"),
            ("remove_file(", "HFP capture must delete discarded files"),
            ("persist_capture_file(", "kept recordings must be persisted through the privacy-aware helper"),
            ("load_or_create_recording_key(", "privacy level B/C must encrypt recordings with a local key"),
            ("encrypt_recording_bytes(", "privacy level B/C must encrypt recordings at rest"),
            ("hmac_sha256(", "encrypted recordings must be authenticated with HMAC-SHA256"),
            ('"--upload-file"', "HFP upload must use fixed curl upload args"),
            ('"--proto"', "HFP upload must constrain curl to HTTPS"),
            ('"=https"', "HFP upload must constrain curl to HTTPS"),
            ("validate_upload_request(", "HFP upload must validate privacy level, mode, confirmation and HTTPS"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/ble/hfp.rs: {message} ({token})")
        if "account_key" in text.lower() or "session_key" in text.lower():
            errors.append("src-tauri/src/ble/hfp.rs: HFP code must not touch account or session keys")
        if re.search(r'Command::new\(\s*"(?:sh|bash|zsh|fish)"', text) or '"pw-record",' in text:
            errors.append("src-tauri/src/ble/hfp.rs: HFP capture must not build a shell or hand-built argv")
    storage_text = read(root / "src-tauri/src/storage.rs")
    table_start = storage_text.find("CREATE TABLE IF NOT EXISTS ble_hfp_recordings")
    if table_start >= 0:
        table_end = storage_text.find(");", table_start)
        table = storage_text[table_start:table_end]
        for forbidden in ("account_key", "session_key", "key_material"):
            if forbidden in table.lower():
                errors.append(
                    f"src-tauri/src/storage.rs: ble_hfp_recordings must not persist {forbidden}"
                )
        for required in ("privacy_level", "upload_status", "sha256", "deleted", "encrypted"):
            if required not in table:
                errors.append(
                    f"src-tauri/src/storage.rs: ble_hfp_recordings missing column {required}"
                )
    mod_path = root / "src-tauri/src/ble/mod.rs"
    if mod_path.is_file():
        text = product_rust_text(mod_path)
        for token, message in (
            ("check_hfp_capture_scope(", "HFP capture must pass the privacy/Safety Mode/lab scope gate"),
            ("ble_hfp_start", "HFP start command is required"),
            ("ble_hfp_stop", "HFP stop command is required"),
            ("ble_hfp_diagnostics", "HFP diagnostics command is required"),
            ("ble_hfp_delete", "HFP delete action is required"),
            ("ble_hfp_upload", "HFP explicit upload command is required"),
            ("validate_upload_request(", "HFP upload command must validate level C, Destructive mode, confirmation and HTTPS"),
            ("run_capture_session(", "HFP capture must run through the bounded capture session"),
            ("on_privacy_level_change(", "changing BLE privacy level must stop active HFP capture"),
            ("stop_tx.send(Some(false))", "Safety Mode drop and privacy changes must cancel HFP capture"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/ble/mod.rs: {message} ({token})")
    bluez_path = root / "src-tauri/src/ble/bluez.rs"
    if bluez_path.is_file():
        text = product_rust_text(bluez_path)
        for token, message in (
            ("request_default: false", "pairing agent must never become the default agent"),
            ("request_pin_code: Some(", "pairing agent must explicitly reject pin-code requests"),
            ("request_passkey: Some(", "pairing agent must explicitly reject passkey entry"),
            ("request_authorization: Some(", "pairing agent must explicitly reject authorization"),
            ("authorize_service: Some(", "pairing agent must explicitly reject service authorization"),
            ("register_agent(", "real BlueZ pairing must register a scoped agent"),
            ("is_paired()", "lab chain must refuse an already-paired device before pairing"),
            ("already paired", "already-paired refusal must be explicit"),
            ("validate_pairing_confirmation(", "agent confirmation must validate the target address and passkey"),
            ("confirm_pairing(", "pairing confirmation must be wired to the agent reply"),
            ("task.abort()", "pairing cleanup must abort the pending BlueZ pair task"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/ble/bluez.rs: {message} ({token})")
    pairing_path = root / "src-tauri/src/ble/pairing.rs"
    if pairing_path.is_file():
        text = product_rust_text(pairing_path)
        for token, message in (
            ("validate_pairing_confirmation(", "pairing confirmation validator is required"),
            ("WrongDevice", "agent must reject devices other than the lab target"),
            ("InvalidPasskey", "agent must reject invalid passkeys"),
            ("999_999", "agent passkey must be bounded to six digits"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/ble/pairing.rs: {message} ({token})")
    settings_path = root / "src-tauri/src/settings.rs"
    if settings_path.is_file():
        settings_text = read(settings_path)
        for token, message in (
            ("BlePrivacyLevel", "settings must persist the BLE privacy level"),
            ("set_ble_privacy_level", "BLE privacy level command is required"),
            ("on_privacy_level_change(", "changing privacy level must cancel active HFP capture"),
        ):
            if token not in settings_text:
                errors.append(f"src-tauri/src/settings.rs: {message} ({token})")
    ble_page = root / "src/pages/BlePage.tsx"
    if ble_page.is_file():
        text = read(ble_page)
        for token, message in (
            ("Start HFP AG capture", "BLE page must expose HFP capture"),
            ("HFP recording timer", "BLE page must show a visible recording timer"),
            ("Stop and discard", "BLE page must stop and discard HFP capture"),
            ("Stop and keep", "BLE page must stop and keep HFP capture"),
            ("HTTPS endpoint", "BLE page must require a user-provided HTTPS upload endpoint"),
            ("Upload recording", "BLE page must expose explicit per-run upload"),
            ("host microphone is never recorded", "BLE page must state the host microphone is never recorded"),
            ("maskMac", "BLE page must mask HFP addresses"),
        ):
            if token not in text:
                errors.append(f"src/pages/BlePage.tsx: {message} ({token})")
    settings_page = root / "src/pages/SettingsPage.tsx"
    if settings_page.is_file():
        text = read(settings_page)
        en_text = read(root / "src/i18n/en.ts") if (root / "src/i18n/en.ts").is_file() else ""
        pt_text = read(root / "src/i18n/pt-PT.ts") if (root / "src/i18n/pt-PT.ts").is_file() else ""
        for token, message in (
            ("BLE_LEVEL_KEYS", "Settings BLE page must expose privacy levels A/B/C"),
            ("onBlePrivacyChange", "Settings BLE page must save privacy level changes"),
            ("settings.ble.neverKey", "Settings BLE page must state account keys are never persisted"),
        ):
            if token not in text:
                errors.append(f"src/pages/SettingsPage.tsx: {message} ({token})")
        if "never persisted, logged, exported or uploaded at any privacy level" not in en_text:
            errors.append("src/i18n/en.ts: Settings BLE page must state account keys are never persisted")
        if "nunca são guardadas, registadas, exportadas ou enviadas" not in pt_text:
            errors.append("src/i18n/pt-PT.ts: pt-PT BLE page must state account keys are never persisted")
    return errors


def check_geomac_wiring(root):
    errors = []
    path = root / "src-tauri/src/geomac.rs"
    if path.is_file():
        text = product_rust_text(path)
        for token, message in (
            ('"--proto"', "WLoc lookup must constrain curl to HTTPS"),
            ('"=https"', "WLoc lookup must constrain curl to HTTPS"),
            ('"--data-binary"', "WLoc lookup must send the request from a file without a shell"),
            ("create_new(true)", "export and request files must not overwrite existing files"),
            (".mode(0o600)", "export and request files must be private 0600"),
            ("xml_escape(", "KML export must escape XML"),
            ("csv_field(", "CSV export must escape fields and formula prefixes"),
            ("include_addresses.unwrap_or(false)", "address inclusion must default to off"),
            ("mask_mac(", "exports and views must mask BSSIDs by default"),
            ("build_kml(", "KML export builder is required"),
            ("build_csv(", "CSV export builder is required"),
            ("parse_wloc_response(", "WLoc response parser is required"),
            ("normalize_wloc_bssid(", "WLoc BSSID validation is required"),
            ("no pin was created", "failed WLoc lookup must not create a pin"),
            ("geomac_import_json_inner(", "JSON import must validate before inserting rows"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/geomac.rs: {message} ({token})")
    page = root / "src/pages/GeomacPage.tsx"
    if page.is_file():
        text = read(page)
        for token, message in (
            ("gs-loc.apple.com", "GeoMac page must disclose the external WLoc endpoint"),
            ("Include full BSSIDs", "full BSSID export must be an explicit opt-in"),
            ("Addresses masked", "default export state must show masked addresses"),
            ("validatePinForm", "manual pins must be validated before submit"),
            ("validateWlocInput", "WLoc lookup must validate the BSSID"),
            ("features/geomac/world", "GeoMac map must use the bundled offline world geometry"),
            ("World map with GeoMac pins", "GeoMac map must be labelled for accessibility"),
        ):
            if token not in text:
                errors.append(f"src/pages/GeomacPage.tsx: {message} ({token})")
        if "tile.openstreetmap" in text or "http://" in text:
            errors.append("src/pages/GeomacPage.tsx: remote map tiles are not allowed")
    model = root / "src/features/geomac/model.ts"
    if model.is_file():
        text = read(model)
        for token in ("maskBssid", "filterGeomacPins", "projectToMap", "validatePinForm"):
            if token not in text:
                errors.append(f"src/features/geomac/model.ts: missing {token}")
    return errors


def check_msf_wiring(root):
    errors = []
    msf_path = root / "src-tauri/src/msf.rs"
    if msf_path.is_file():
        text = product_rust_text(msf_path)
        if "SettingsStore" in text or "safety_mode" in text:
            errors.append(
                "src-tauri/src/msf.rs: Metasploit must not be gated by Safety Mode"
            )
        for token, message in (
            ("MODULE_WARNING", "module install must carry an explicit warning"),
            ("does not filter, sandbox", "module warning must say the app does not filter or control user modules"),
            ("never runs them", "module install must state that installing never runs a module"),
            ("open_console_with_binary(", "raw msfconsole must use the fixed-argv PTY opener"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/msf.rs: {message} ({token})")
    lab_path = root / "src-tauri/src/msf_lab.rs"
    if lab_path.is_file():
        text = product_rust_text(lab_path)
        for token, message in (
            ("validate_lab_host(", "lab profile must validate the managed loopback host"),
            ("validate_lab_target(", "lab profile must validate the managed target port"),
            ("reset_state(", "lab reset must clear disposable target state"),
            ("reset_at = Some(now)", "lab reset must keep the session record and mark reset time"),
        ):
            if token not in text:
                errors.append(f"src-tauri/src/msf_lab.rs: {message} ({token})")
    return errors


def check_packaging(root):
    errors = []
    pkgbuild_path = root / "packaging/arch/PKGBUILD"
    if not pkgbuild_path.is_file():
        return errors
    pkgbuild = read(pkgbuild_path)
    required = (
        "pkgname=crucible",
        "license=('GPL-3.0-only')",
        "REPLACE_WITH_SOURCE_SHA256",
        "options=(!lto !debug)",
        'src-tauri/target/release/crucible-helper "$pkgdir/usr/lib/crucible/crucible-helper"',
        "packaging/crucible.desktop",
        "packaging/polkit/com.santolass.crucible.helper.policy",
        "packaging/sudoers/crucible-helper.example",
        "packaging/udev/70-crucible-rfkill-uaccess.rules",
        "LICENSE",
        "THIRD-PARTY-NOTICES.md",
        "ATTRIBUTION.md",
        "docs/install.md",
        "docs/first-run.md",
        "docs/adapter-isolation.md",
        "docs/cve-pack-authoring.md",
        "docs/safety.md",
        "docs/release-notes.md",
    )
    for token in required:
        if token not in pkgbuild:
            errors.append(f"packaging/arch/PKGBUILD: missing {token}")
    if "sudo " in pkgbuild:
        errors.append("packaging/arch/PKGBUILD: must not call sudo")
    if "/etc/sudoers.d" in pkgbuild:
        errors.append("packaging/arch/PKGBUILD: optional sudoers rule must not be installed by default")
    if "/usr/lib/udev" in pkgbuild or "/etc/udev" in pkgbuild:
        errors.append("packaging/arch/PKGBUILD: optional udev rule must not be installed into an active directory")
    desktop_path = root / "packaging/crucible.desktop"
    if not desktop_path.is_file():
        errors.append("packaging/crucible.desktop: missing")
    else:
        desktop = read(desktop_path)
        for token in ("Type=Application", "Exec=crucible", "Icon=crucible", "Terminal=false", "Categories=System;Security;", "Name[pt_PT]=Crucible", "StartupWMClass=crucible"):
            if token not in desktop:
                errors.append(f"packaging/crucible.desktop: missing {token}")
        if "sh -c" in desktop:
            errors.append("packaging/crucible.desktop: Exec must not use a shell")
    policy_path = root / "packaging/polkit/com.santolass.crucible.helper.policy"
    if not policy_path.is_file():
        errors.append("packaging/polkit/com.santolass.crucible.helper.policy: missing")
    else:
        policy = read(policy_path)
        for token in (
            'action id="com.santolass.crucible.helper"',
            '<allow_any>no</allow_any>',
            '<allow_inactive>no</allow_inactive>',
            '<allow_active>auth_admin_keep</allow_active>',
            'org.freedesktop.policykit.exec.path">/usr/lib/crucible/crucible-helper',
            'xml:lang="pt"',
        ):
            if token not in policy:
                errors.append(f"packaging polkit policy: missing {token}")
    sudoers_path = root / "packaging/sudoers/crucible-helper.example"
    if not sudoers_path.is_file():
        errors.append("packaging/sudoers/crucible-helper.example: missing")
    else:
        active = [line.strip() for line in read(sudoers_path).splitlines() if line.strip() and not line.strip().startswith("#")]
        if len(active) != 1 or "NOPASSWD:" not in active[0] or active[0].split("NOPASSWD:", 1)[1].strip() != "/usr/lib/crucible/crucible-helper":
            errors.append("packaging sudoers example must allow only the exact helper path with NOPASSWD")
    udev_path = root / "packaging/udev/70-crucible-rfkill-uaccess.rules"
    if not udev_path.is_file():
        errors.append("packaging/udev/70-crucible-rfkill-uaccess.rules: missing")
    else:
        udev = read(udev_path)
        if 'KERNEL=="rfkill"' not in udev or 'TAG+="uaccess"' not in udev:
            errors.append("packaging udev example must grant uaccess only for rfkill")
    package_script = root / "scripts/package-arch.sh"
    if package_script.is_file():
        script_text = read(package_script)
        if "root/artifacts" not in script_text:
            errors.append("scripts/package-arch.sh: missing root/artifacts output directory")
        if "dist/" in script_text:
            errors.append("scripts/package-arch.sh: package artifacts must not use the frontend dist directory")
    for relative in (
        "packaging/icons/crucible.svg",
        "packaging/icons/crucible-32.png",
        "packaging/icons/crucible-128.png",
        "packaging/icons/crucible-512.png",
        "packaging/com.santolass.crucible.metainfo.xml",
        "packaging/sudoers/crucible-helper.example",
        "scripts/package-arch.sh",
        "scripts/package_audit.py",
        "scripts/license_audit.py",
    ):
        if not (root / relative).is_file():
            errors.append(f"{relative}: missing")
    for relative in (
        "docs/install.md",
        "docs/first-run.md",
        "docs/adapter-isolation.md",
        "docs/cve-pack-authoring.md",
        "docs/safety.md",
        "docs/release-notes.md",
    ):
        if not (root / relative).is_file() or len(read(root / relative).strip()) < 200:
            errors.append(f"{relative}: missing or too short")
    return errors


def check_i18n_wiring(root):
    errors = []
    if not (root / "src/i18n").is_dir():
        return errors
    for relative in ("src/i18n/en.ts", "src/i18n/pt-PT.ts", "src/i18n/index.tsx", "src/i18n/catalog.test.ts"):
        if not (root / relative).is_file():
            errors.append(f"{relative}: missing")
    en = read(root / "src/i18n/en.ts") if (root / "src/i18n/en.ts").is_file() else ""
    pt = read(root / "src/i18n/pt-PT.ts") if (root / "src/i18n/pt-PT.ts").is_file() else ""
    en_keys = set(re.findall(r'^\s*"([^"]+)":', en, flags=re.MULTILINE))
    pt_keys = set(re.findall(r'^\s*"([^"]+)":', pt, flags=re.MULTILINE))
    if not en_keys:
        errors.append("src/i18n/en.ts: no catalog keys found")
    if en_keys != pt_keys:
        errors.append("src/i18n: en and pt-PT catalogs have different keys")
    app = read(root / "src/App.tsx") if (root / "src/App.tsx").is_file() else ""
    for token in ("I18nProvider", "makeTranslator", "handleLanguageChange", "setLanguage"):
        if token not in app:
            errors.append(f"src/App.tsx: missing {token}")
    settings_page = read(root / "src/pages/SettingsPage.tsx") if (root / "src/pages/SettingsPage.tsx").is_file() else ""
    for token in ("useI18n", "onLanguageChange", "languageSaving", "settings.language"):
        if token not in settings_page:
            errors.append(f"src/pages/SettingsPage.tsx: missing {token}")
    settings_rs = read(root / "src-tauri/src/settings.rs") if (root / "src-tauri/src/settings.rs").is_file() else ""
    for token in ("enum Language", "pub language: Language", "pub fn set_language", "pt-PT"):
        if token not in settings_rs:
            errors.append(f"src-tauri/src/settings.rs: missing {token}")
    lib = read(root / "src-tauri/src/lib.rs") if (root / "src-tauri/src/lib.rs").is_file() else ""
    if "settings::set_language" not in lib:
        errors.append("src-tauri/src/lib.rs: set_language command is not registered")
    api = read(root / "src/platform/api.ts") if (root / "src/platform/api.ts").is_file() else ""
    for token in ("export type Language", "language: Language", "export async function setLanguage"):
        if token not in api:
            errors.append(f"src/platform/api.ts: missing {token}")
    return errors


def check_test_patience(root):
    errors = []
    config = root / "vitest.config.ts"
    if config.is_file():
        text = read(config)
        match = re.search(r"testTimeout:\s*(\d+)", text)
        if not match or int(match.group(1)) < 15000:
            errors.append("vitest.config.ts: tests need a shared generous testTimeout for cold builds")
    script = root / "scripts/test.sh"
    if script.is_file() and "(!)" not in read(script):
        errors.append("scripts/test.sh: frontend build must fail on Vite warnings")
    return errors


def check_update_wiring(root):
    errors = []
    updates = read(root / "src-tauri/src/updates.rs")
    cve = read(root / "src-tauri/src/cve/mod.rs")
    sign_script = read(root / "scripts/sign_update.py")
    audit_script = read(root / "scripts/update_audit.py")
    panel = read(root / "src/features/settings/CvePackUpdatePanel.tsx")
    hook = read(root / "src/features/settings/useSettingsLifecycle.ts")
    test_script = read(root / "scripts/test.sh")
    for name, text in (("src-tauri/src/updates.rs", updates), ("src-tauri/src/cve/mod.rs", cve)):
        if not text:
            errors.append(f"{name}: missing")
    if not re.search(r'UPDATE_PUBLIC_KEY_HEX:\s*&str\s*=\s*"\s*[0-9a-f]{64}\s*"', updates):
        errors.append("src-tauri/src/updates.rs: pinned UPDATE_PUBLIC_KEY_HEX is missing")
    for token in (
        "crucible.signed-update/v1",
        "crucible.release/v1",
        "payload_sha256",
        "VerifyingKey",
        "Signature::from_bytes",
        "RELEASE_MANIFEST_URL",
        "release_curl_args",
        '"--proto"',
        '"=https"',
        '"--fail"',
        '"--max-filesize"',
        "compare_versions",
        "app_update_check",
    ):
        if token not in updates:
            errors.append(f"src-tauri/src/updates.rs: missing {token}")
    updates_code = updates.split("#[cfg(test)]")[0]
    for banned in ("--insecure", '"-k"', "Command::new(\"sh\")", "Command::new(\"bash\")"):
        if banned in updates_code:
            errors.append(f"src-tauri/src/updates.rs: forbidden {banned}")
    if re.search(r"/releases/latest", updates_code):
        errors.append("src-tauri/src/updates.rs: release check must use the fixed signed manifest URL")
    for token in (
        "CVE pack update install requires explicit confirmation",
        "confirmed: bool",
        "verify_signed_payload",
        "MAX_CVE_UPDATE_ENVELOPE_BYTES",
        "create_new(true)",
        "mode(0o600)",
        "cve_pack_update_preview",
        "cve_pack_update_install",
        "cve_pack_update_reset",
        "active_pack",
    ):
        if token not in cve:
            errors.append(f"src-tauri/src/cve/mod.rs: missing {token}")
    if any(token in cve.split("#[cfg(test)]")[0] for token in ("Command::new", "capture_argv", 'locate_binary("curl")', "TcpStream")):
        errors.append("src-tauri/src/cve/mod.rs: CVE pack updates must not fetch over the network")
    if "pkeyutl" not in sign_script or "-rawin" not in sign_script or "ED25519" not in sign_script:
        errors.append("scripts/sign_update.py: must sign payloads with openssl Ed25519 rawin")
    if "verify_payload" not in audit_script or "pinned_key_hex" not in audit_script:
        errors.append("scripts/update_audit.py: must verify the signed release manifest against the pinned key")
    if "update_audit.py" not in test_script:
        errors.append("scripts/test.sh: must run the signed update audit")
    for path in ("packaging/update/release.json", "packaging/update/release.payload.json", "packaging/update/release.pub.pem"):
        if not (root / path).is_file():
            errors.append(f"{path}: signed release manifest file is missing")
    for token in ("settings.cveUpdates.confirm", "cvePackUpdateInstall", "confirmed"):
        if token not in panel and token not in hook:
            errors.append(f"settings update UI: missing {token}")
    if "cvePackUpdateInstall(trimmed, true)" not in hook:
        errors.append("useSettingsLifecycle.ts: CVE pack install must send confirmed: true only after explicit UI confirmation")
    if "disabled={!canInstall}" not in panel or "settings.cveUpdates.reset" not in panel:
        errors.append("CvePackUpdatePanel.tsx: install/reset controls are not confirmation-gated")
    return errors


def check_data_cleanup_wiring(root):
    errors = []
    data = read(root / "src-tauri/src/data.rs")
    storage = read(root / "src-tauri/src/storage.rs")
    settings = read(root / "src-tauri/src/settings.rs")
    runner = read(root / "src-tauri/src/runner.rs")
    panel = read(root / "src/features/settings/DataCleanupPanel.tsx")
    hook = read(root / "src/features/settings/useSettingsLifecycle.ts")
    if not data:
        errors.append("src-tauri/src/data.rs: missing")
    for token in (
        'DELETE_CONFIRMATION: &str = "DELETE"',
        "confirm.trim() != DELETE_CONFIRMATION",
        "store.wipe_all()",
        "remove_entries",
        "is_symlink()",
        "reset_to_defaults",
        "create_private_dir",
        "ensure_idle",
        "runner.active_count()",
        "audit_gate.is_running()",
        "cve_gate.is_running()",
    ):
        if token not in data:
            errors.append(f"src-tauri/src/data.rs: missing {token}")
    for banned in ("remove_dir_all", "Command::new", "pacman", "sudo"):
        if banned in data:
            errors.append(f"src-tauri/src/data.rs: forbidden {banned}")
    if "DELETE FROM search_fts" not in storage or "DELETE FROM cve_pack_updates" not in storage:
        errors.append("src-tauri/src/storage.rs: wipe_all must clear search and CVE update rows")
    if "VACUUM" not in storage or "seed_scratch(connection)" not in storage:
        errors.append("src-tauri/src/storage.rs: wipe_all must vacuum and reseed scratch")
    if "pub fn reset_to_defaults" not in settings or "*guard = Settings::default()" not in settings:
        errors.append("src-tauri/src/settings.rs: reset_to_defaults must reset in-memory settings")
    if "pub(crate) fn active_count" not in runner:
        errors.append("src-tauri/src/runner.rs: active job count guard is missing")
    for token in ('confirm.trim() === "DELETE"', "acknowledged", "disabled={!canDelete}", "deleteAllData(confirm)", "settings.cleanup.ack"):
        if token not in panel:
            errors.append(f"DataCleanupPanel.tsx: missing {token}")
    if "dataDeleteAll(confirm)" not in hook or "await options.onDataDeleted()" not in hook:
        errors.append("useSettingsLifecycle.ts: cleanup must call dataDeleteAll and await the reset callback")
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
    check_cve_pack,
    check_arsenal,
    check_msf_content,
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
    check_audit_wiring,
    check_wifi_isolation,
    check_msf_wiring,
    check_ble_content,
    check_ble_wiring,
    check_hfp_wiring,
    check_geomac_wiring,
    check_lab_content,
    check_lab_wiring,
    check_lab_package_wiring,
    check_packaging,
    check_i18n_wiring,
    check_test_patience,
    check_update_wiring,
    check_data_cleanup_wiring,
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
        (root / "content/cve-pack").mkdir(parents=True)
        (root / "content/cve-pack/pack.json").write_text(json.dumps({
            "schema": "crucible.cve-pack/v1",
            "packVersion": "2026.1.1",
            "minAppVersion": "0.1.0",
            "publishedAt": "2026-01-01",
            "sourcesFetchedAt": "2026-01-01",
            "license": "GPL-3.0-or-later",
        }))
        (root / "content/cve-pack/entries").mkdir()
        (root / "content/cve-pack/entries/TEST.json").write_text(json.dumps({
            "id": "TEST", "title": "Test", "severity": "high",
            "cvss": {"version": "3.1", "score": 8.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "test"},
            "kev": False, "published": "2026-01-01", "module": "web", "deviceClass": "web",
            "audit": {"fingerprintAny": [str(index) for index in range(9)], "exposure": "lan", "fragile": True},
            "affected": {"vendor": "t", "product": "t", "versions": "t", "fixed": "t"},
            "market": {"wave": "widely-used-catalog", "installedBase": "low", "stillSupported": "true", "prevalence": "test", "prevalenceScore": 1, "qualityScore": 1, "rankScore": 3},
            "evidence": "behavioral", "remediation": "test", "falsePositive": "test control text", "patchedControl": "test control text",
            "references": [{"type": "test", "url": "https://example.invalid/test"}],
            "variants": [{"id": "crash", "title": "Crash", "mode": "destructive", "kind": "http-baseline-diff", "timeoutMs": 5000, "maxRequests": 2, "description": "test", "notSent": ["none"], "probe": {"baseline": {"method": "GET", "path": "/a", "headers": []}, "baselineExpect": {"status": [200]}, "request": {"method": "GET", "path": "/%50rogramExport", "headers": []}, "expect": {"status": [200]}, "negative": {"status": [404]}}}],
            "fixtures": {"vulnerable": "fixtures/TEST/vulnerable.json", "patched": "fixtures/TEST/patched.json", "ambiguous": "fixtures/TEST/ambiguous.json"},
        }))
        fixture_payload = json.dumps({"description": "fixture", "routes": [{"path": "/a", "status": 200, "headers": {}, "body": "a"}]})
        for name in ("vulnerable", "patched", "ambiguous"):
            fixture_path = root / "content/cve-pack/fixtures/TEST" / f"{name}.json"
            fixture_path.parent.mkdir(parents=True, exist_ok=True)
            fixture_path.write_text(fixture_payload)
        (root / "LICENSE").write_text("GNU GENERAL PUBLIC LICENSE\n")
        (root / "TERMS.md").write_text("authorized testing. Lab and Destructive Mode.\n")
        (root / "THIRD-PARTY-NOTICES.md").write_text("notices\n")
        errors = run(root)
        expected = (
            "useEffect",
            "shell process",
            "destructive variant needs",
            "personal identifier found",
            "path is unsafe",
            "audit fingerprintAny",
        )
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
        (clean / "THIRD-PARTY-NOTICES.md").write_text(
            "WhisperPair KU Leuven CC BY 4.0 bluer p256 aes zeroize\n"
        )
        clean_ble = clean / "content/ble"
        clean_ble.mkdir(parents=True, exist_ok=True)
        (clean_ble / "model_ids.csv").write_text(
            "Model ID,Device name,Manufacturer,Device type,Display name (internal),Supports tracking\n"
            + "".join(f"{index},Device {index},Vendor,HEADPHONES,Device {index},FALSE\n" for index in range(2800))
        )
        (clean_ble / "fastpair_models.json").write_text(json.dumps({
            "schema": "crucible.fastpair-models/v1",
            "version": "test",
            "source": "https://example.invalid/whisperpair",
            "license": "CC-BY-4.0",
            "attribution": "KU Leuven WhisperPair test fixture",
            "models": [
                {
                    "modelId": index,
                    "name": f"Device {index}",
                    "vendor": "Vendor",
                    "deviceType": "HEADPHONES",
                    "features": [],
                    "publicKey": "ab" * 64,
                    "source": "test",
                    "license": "CC-BY-4.0",
                }
                for index in range(20)
            ],
        }))
        (clean / "src-tauri/src/ble").mkdir(parents=True, exist_ok=True)
        (clean / "src-tauri/src/ble/models.rs").write_text(
            'const A: &str = include_str!("../../../content/ble/fastpair_models.json");\n'
            'const B: &str = include_str!("../../../content/ble/model_ids.csv");\n'
        )
        source_pack = ROOT / "content/cve-pack"
        if source_pack.is_dir():
            shutil.copytree(source_pack, clean / "content/cve-pack")
        for relative in (
            "src-tauri/src/updates.rs",
            "src-tauri/src/data.rs",
            "src-tauri/src/storage.rs",
            "src-tauri/src/settings.rs",
            "src-tauri/src/runner.rs",
            "src/features/settings/CvePackUpdatePanel.tsx",
            "src/features/settings/DataCleanupPanel.tsx",
            "src/features/settings/useSettingsLifecycle.ts",
            "scripts/sign_update.py",
            "scripts/update_audit.py",
            "scripts/test.sh",
            "packaging/update/release.json",
            "packaging/update/release.payload.json",
            "packaging/update/release.pub.pem",
        ):
            source = ROOT / relative
            target = clean / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(source, target)
        if not (clean / "src-tauri/src/cve").exists():
            (clean / "src-tauri/src/cve").mkdir(parents=True)
        shutil.copy(ROOT / "src-tauri/src/cve/mod.rs", clean / "src-tauri/src/cve/mod.rs")
        if run(clean):
            raise AssertionError(f"clean fixture failed: {run(clean)}")
        bad_wifi = clean / "src-tauri/src/wifi_bad.rs"
        bad_wifi.write_text('fn bad() { let _ = "airmon-ng check kill"; let _ = "iw dev wlo1 set type monitor"; let _ = ("ip", "link", "wlan1", "netns"); }\n')
        wifi_errors = check_wifi_isolation(clean)
        for needle in ("airmon-ng check kill", "wlo1", "netdev netns move"):
            if not any(needle in error for error in wifi_errors):
                raise AssertionError(f"wifi guard self-test did not catch {needle}: {wifi_errors}")
        bad_wifi.unlink()
        bad_arsenal = clean / "content/arsenal/bad.json"
        bad_arsenal.parent.mkdir(parents=True, exist_ok=True)
        bad_arsenal.write_text(json.dumps({
            "schema": "crucible.arsenal/v1",
            "id": "bad",
            "name": "Bad",
            "description": "Bad template",
            "mode": "destructive",
            "command": "nmap",
            "args": ["-p", "{PORT}", "{IP}"],
            "variables": ["IP"],
            "requires": ["nmap"],
            "risk": "disruption",
            "timeoutMs": 60000,
            "references": ["https://example.invalid/ref"],
        }))
        arsenal_errors = check_arsenal(clean)
        for needle in ("destructive entry needs a warning", "variables must match"):
            if not any(needle in error for error in arsenal_errors):
                raise AssertionError(f"arsenal guard self-test did not catch {needle}: {arsenal_errors}")
        bad_arsenal.unlink()
        bad_msf = clean / "content/msf/presets.json"
        bad_msf.parent.mkdir(parents=True, exist_ok=True)
        bad_msf.write_text(json.dumps({
            "schema": "crucible.msf-wrong/v1",
            "presets": [{
                "id": "bad preset!",
                "name": "Bad",
                "category": "Test",
                "description": "Bad preset",
                "commands": [],
                "references": ["ftp://example.invalid/ref"],
            }],
        }))
        msf_errors = check_msf_content(clean)
        for needle in (
            "schema must be crucible.msf-presets/v1",
            "commands must be a non-empty array",
        ):
            if not any(needle in error for error in msf_errors):
                raise AssertionError(f"msf guard self-test did not catch {needle}: {msf_errors}")
        bad_msf.unlink()
        bad_msf.parent.rmdir()
        bad_msf_rs = clean / "src-tauri/src/msf.rs"
        bad_msf_rs.write_text(
            'use crate::settings::SettingsStore;\nfn safety_mode() {}\n'
            'const MODULE_WARNING: &str = "never runs them";\n'
            'fn open_console_with_binary() {}\n'
        )
        msf_wiring = check_msf_wiring(clean)
        if not any("must not be gated by Safety Mode" in error for error in msf_wiring):
            raise AssertionError(f"msf wiring self-test did not catch Safety Mode gating: {msf_wiring}")
        bad_msf_rs.unlink()
        bad_lab_rs = clean / "src-tauri/src/msf_lab.rs"
        bad_lab_rs.write_text("fn start() {}\n")
        lab_wiring = check_msf_wiring(clean)
        for needle in ("loopback host", "managed target port"):
            if not any(needle in error for error in lab_wiring):
                raise AssertionError(f"msf wiring self-test did not catch {needle}: {lab_wiring}")
        bad_lab_rs.unlink()
        bad_lab = clean / "content/lab/bad-lab/lab.json"
        bad_lab.parent.mkdir(parents=True, exist_ok=True)
        bad_lab.write_text(json.dumps({
            "schema": "crucible.lab/v1",
            "id": "bad-lab",
            "title": "Bad",
            "conceptId": "test",
            "track": "Web & API",
            "tier": "T1",
            "catalogTier": 1,
            "difficulty": "beginner",
            "effort": "S",
            "timeMinutes": 30,
            "recommended": False,
            "prerequisites": [],
            "cves": [],
            "cvss": None,
            "kev": False,
            "category": "web",
            "summary": "Bad lab",
            "destructive": "none",
            "crashExpected": False,
            "warning": None,
            "blastRadius": "Target only",
            "licensePolicy": "original",
            "licenses": {"target": "GPL-3.0", "exploit": "GPL-3.0", "redistributable": True, "notes": "original"},
            "tests": ["T1", "T2", "T3", "T4", "T5", "T7"],
            "target": {
                "type": "container", "runtime": "podman", "arch": ["amd64"], "kind": "image",
                "image": "docker.io/library/php@sha256:" + "a" * 64,
                "patchedImage": None, "patchedRecipe": "patch.md", "baseImage": None,
                "containerfile": "target/Containerfile", "buildArgs": None, "patchedBuildArgs": None,
                "containerPort": 80, "health": {"type": "tcp", "path": "/", "expectStatus": 200, "timeoutSec": 30},
                "shell": ["/bin/sh"],
            },
            "network": {"internal": False, "egress": "deny", "publish": "loopback", "dns": False, "subnetPool": "10.42.0.0/16"},
            "limits": {"cpus": 0.5, "minCpus": 0.25, "memoryMb": 128, "minMemoryMb": 96, "memorySwapMb": 128, "pids": 64, "nofile": 512, "diskMb": 64, "runtimeMaxSec": 600, "stopTimeoutSec": 2},
            "attacker": {"image": "docker.io/library/python@sha256:" + "b" * 64, "command": ["python3", "-"], "cpus": 0.5, "memoryMb": 128, "pids": 64, "timeoutSec": 30},
            "reset": {"strategy": "recreate", "wipeVolumes": True, "verify": ["no_containers", "no_network", "no_ports", "no_volumes", "no_processes"]},
        }))
        lab_errors = check_lab_content(clean)
        if not any("network must be internal" in error for error in lab_errors):
            raise AssertionError(f"lab guard self-test did not catch network isolation: {lab_errors}")
        bad_manifest = json.loads(bad_lab.read_text())
        bad_manifest["requires"] = {"userSuppliedMedia": True, "licenseNotice": None}
        bad_lab.write_text(json.dumps(bad_manifest))
        user_media_errors = check_lab_content(clean)
        for needle in ("user-supplied media must not be redistributable", "requires a licence notice"):
            if not any(needle in error for error in user_media_errors):
                raise AssertionError(f"lab guard self-test did not catch {needle}: {user_media_errors}")
        bad_manifest["licenses"]["redistributable"] = False
        bad_manifest["requires"] = {"userSuppliedMedia": False, "licenseNotice": None}
        bad_lab.write_text(json.dumps(bad_manifest))
        if not any("non-redistributable targets must be declared user-supplied media" in error for error in check_lab_content(clean)):
            raise AssertionError("lab guard self-test did not catch non-redistributable without user media")
        bad_lab.unlink()
        bad_lab.parent.rmdir()
        bad_lab_rs = clean / "src-tauri/src/lab.rs"
        bad_lab_rs.write_text("use crate::settings::SettingsStore;\nfn safety_mode() {}\n")
        lab_wiring = check_lab_wiring(clean)
        for needle in ("must not be gated by Safety Mode", "--internal", "validate_lab_target"):
            if not any(needle in error for error in lab_wiring):
                raise AssertionError(f"lab wiring self-test did not catch {needle}: {lab_wiring}")
        bad_lab_rs.unlink()
        bad_package = clean / "src-tauri/src/lab_package.rs"
        bad_package.write_text("fn export() {}\n")
        package_errors = check_lab_package_wiring(clean)
        for needle in ("size-capped", "Ed25519", "create_new", "allow_unsigned_lab_packages"):
            if not any(needle in error for error in package_errors):
                raise AssertionError(f"lab package guard self-test did not catch {needle}: {package_errors}")
        bad_package.unlink()
        ble_models = clean / "content/ble/fastpair_models.json"
        ble_models.parent.mkdir(parents=True, exist_ok=True)
        ble_rows = ["Model ID,Device name,Manufacturer,Device type,Display name (internal),Supports tracking"]
        for index in range(2800):
            ble_rows.append(f"{index},Device {index},Vendor,HEADPHONES,Device {index},FALSE")
        (clean / "content/ble/model_ids.csv").write_text("\n".join(ble_rows) + "\n")
        clean_models = {
            "schema": "crucible.fastpair-models/v1",
            "version": "test",
            "source": "https://example.invalid/whisperpair",
            "license": "CC-BY-4.0",
            "attribution": "KU Leuven WhisperPair test fixture",
            "models": [
                {
                    "modelId": index,
                    "name": f"Device {index}",
                    "vendor": "Vendor",
                    "deviceType": "HEADPHONES",
                    "features": [],
                    "publicKey": "ab" * 64,
                    "source": "test",
                    "license": "CC-BY-4.0",
                }
                for index in range(20)
            ],
        }
        ble_models.write_text(json.dumps(clean_models))
        (clean / "src-tauri/src/ble").mkdir(parents=True, exist_ok=True)
        (clean / "src-tauri/src/ble/models.rs").write_text(
            'const A: &str = include_str!("../../../content/ble/fastpair_models.json");\n'
            'const B: &str = include_str!("../../../content/ble/model_ids.csv");\n'
        )
        notices = clean / "THIRD-PARTY-NOTICES.md"
        notices.write_text(
            "WhisperPair KU Leuven CC BY 4.0 bluer p256 aes zeroize\n"
        )
        if check_ble_content(clean):
            raise AssertionError(f"ble guard self-test rejected clean fixture: {check_ble_content(clean)}")
        bad_models = json.loads(json.dumps(clean_models))
        bad_models["models"][0]["publicKey"] = "zz"
        ble_models.write_text(json.dumps(bad_models))
        ble_errors = check_ble_content(clean)
        if not any("publicKey" in error for error in ble_errors):
            raise AssertionError(f"ble guard self-test did not catch a bad public key: {ble_errors}")
        ble_models.write_text(json.dumps(clean_models))
        bad_engine = clean / "src-tauri/src/ble/engine.rs"
        bad_engine.write_text("fn run() { transport.write(KBP_UUID, data); let safety_mode = 1; }\n")
        ble_wiring = check_ble_wiring(clean)
        for needle in ("guarded_write", "protocol layer"):
            if not any(needle in error for error in ble_wiring):
                raise AssertionError(f"ble wiring self-test did not catch {needle}: {ble_wiring}")
        bad_engine.unlink()
        bad_mod = clean / "src-tauri/src/ble/mod.rs"
        bad_mod.write_text("fn ble_status() {}\n")
        ble_wiring = check_ble_wiring(clean)
        if not any("Safety Mode gate" in error for error in ble_wiring):
            raise AssertionError(f"ble wiring self-test did not catch missing Safety Mode gate: {ble_wiring}")
        bad_mod.unlink()
        bad_sim = clean / "src-tauri/src/ble/sim.rs"
        bad_sim.write_text("fn sim() { let flood = 1; }\n")
        ble_wiring = check_ble_wiring(clean)
        if not any("flooding" in error for error in ble_wiring):
            raise AssertionError(f"ble wiring self-test did not catch flooding: {ble_wiring}")
        bad_sim.unlink()
        bad_hfp = clean / "src-tauri/src/ble/hfp.rs"
        bad_hfp.write_text('fn capture() { let _ = Command::new("sh"); let account_key = 1; }\n')
        hfp_errors = check_hfp_wiring(clean)
        for needle in ("pw-record", "verify the source", "create_new", "60 seconds", "HTTPS", "host microphone", "account or session keys"):
            if not any(needle in error for error in hfp_errors):
                raise AssertionError(f"HFP guard self-test did not catch {needle}: {hfp_errors}")
        bad_hfp.unlink()
        bad_hfp_storage = clean / "src-tauri/src/storage.rs"
        bad_hfp_storage.write_text(
            "CREATE TABLE IF NOT EXISTS ble_hfp_recordings (\n"
            "    id TEXT PRIMARY KEY,\n"
            "    account_key TEXT\n"
            ");\n"
        )
        hfp_errors = check_hfp_wiring(clean)
        if not any("must not persist account_key" in error for error in hfp_errors):
            raise AssertionError(f"HFP guard self-test did not catch account key storage: {hfp_errors}")
        bad_hfp_storage.unlink()
        bad_hfp_mod = clean / "src-tauri/src/ble/mod.rs"
        bad_hfp_mod.write_text("fn ble_hfp_start() {}\n")
        hfp_errors = check_hfp_wiring(clean)
        for needle in ("privacy/Safety Mode/lab scope gate", "ble_hfp_upload", "cancel HFP capture"):
            if not any(needle in error for error in hfp_errors):
                raise AssertionError(f"HFP guard self-test did not catch {needle}: {hfp_errors}")
        bad_hfp_mod.unlink()
        bad_bluez = clean / "src-tauri/src/ble/bluez.rs"
        bad_bluez.write_text("async fn pair() {}\n")
        hfp_errors = check_hfp_wiring(clean)
        for needle in ("default agent", "scoped agent", "already-paired", "validate the target"):
            if not any(needle in error for error in hfp_errors):
                raise AssertionError(f"HFP guard self-test did not catch {needle}: {hfp_errors}")
        bad_bluez.unlink()
        bad_pairing = clean / "src-tauri/src/ble/pairing.rs"
        bad_pairing.write_text("fn pair() {}\n")
        hfp_errors = check_hfp_wiring(clean)
        if not any("reject devices other than the lab target" in error for error in hfp_errors):
            raise AssertionError(f"HFP guard self-test did not catch pairing scope: {hfp_errors}")
        bad_pairing.unlink()
        geomac_rs = clean / "src-tauri/src/geomac.rs"
        geomac_rs.write_text("fn export() {}\n")
        geomac_errors = check_geomac_wiring(clean)
        for needle in ("HTTPS", "create_new", "default to off"):
            if not any(needle in error for error in geomac_errors):
                raise AssertionError(f"geomac guard self-test did not catch {needle}: {geomac_errors}")
        geomac_rs.unlink()
        geomac_page = clean / "src/pages/GeomacPage.tsx"
        geomac_page.parent.mkdir(parents=True, exist_ok=True)
        geomac_page.write_text('const url = "http://tile.openstreetmap.org";\n')
        geomac_errors = check_geomac_wiring(clean)
        if not any("remote map tiles" in error for error in geomac_errors):
            raise AssertionError(f"geomac guard self-test did not catch remote tiles: {geomac_errors}")
        geomac_page.unlink()
        pkgbuild = clean / "packaging/arch/PKGBUILD"
        pkgbuild.parent.mkdir(parents=True, exist_ok=True)
        pkgbuild.write_text("pkgname=crucible\nlicense=('GPL-3.0-only')\n")
        packaging_errors = check_packaging(clean)
        if not any("missing" in error for error in packaging_errors):
            raise AssertionError(f"packaging guard self-test did not catch missing tokens: {packaging_errors}")
        pkgbuild.write_text(
            "pkgname=crucible\nlicense=('GPL-3.0-only')\nsudo pacman\n/etc/sudoers.d/crucible-helper\n"
        )
        packaging_errors = check_packaging(clean)
        for needle in ("must not call sudo", "must not be installed by default"):
            if not any(needle in error for error in packaging_errors):
                raise AssertionError(f"packaging guard self-test did not catch {needle}: {packaging_errors}")
        pkgbuild.unlink()
        pkgbuild.parent.rmdir()
        bad_updates = clean / "src-tauri/src/updates.rs"
        bad_updates.write_text('fn f() { let _ = Command::new("sh"); let url = "/releases/latest"; }\n')
        bad_cve = clean / "src-tauri/src/cve/mod.rs"
        bad_cve.write_text('fn cve_pack() { let _ = Command::new("curl"); }\n')
        update_errors = check_update_wiring(clean)
        for needle in ("UPDATE_PUBLIC_KEY_HEX", "verify_signed_payload", "--proto", "forbidden", "network"):
            if not any(needle in error for error in update_errors):
                raise AssertionError(f"update guard self-test did not catch {needle}: {update_errors}")
        bad_updates.unlink()
        bad_cve.unlink()
        bad_data = clean / "src-tauri/src/data.rs"
        bad_data.write_text('fn delete_all() { let _ = Command::new("pacman"); std::fs::remove_dir_all("x"); }\n')
        cleanup_errors = check_data_cleanup_wiring(clean)
        for needle in ("DELETE_CONFIRMATION", "wipe_all", "forbidden"):
            if not any(needle in error for error in cleanup_errors):
                raise AssertionError(f"cleanup guard self-test did not catch {needle}: {cleanup_errors}")
        bad_data.unlink()
        i18n_dir = clean / "src/i18n"
        i18n_dir.mkdir(parents=True, exist_ok=True)
        (i18n_dir / "en.ts").write_text('export const en = {\n  "a": "A",\n};\n')
        (i18n_dir / "pt-PT.ts").write_text('export const ptPT = {\n  "a": "A",\n  "b": "B",\n};\n')
        i18n_errors = check_i18n_wiring(clean)
        if not any("different keys" in error for error in i18n_errors):
            raise AssertionError(f"i18n guard self-test did not catch key mismatch: {i18n_errors}")
        shutil.rmtree(i18n_dir)
        if source_pack.is_dir():
            entry_path = clean / "content/cve-pack/entries/CVE-2017-7921.json"
            entry = json.loads(entry_path.read_text())
            entry["title"] = entry["title"] + " changed"
            entry_path.write_text(json.dumps(entry))
            stale = run(clean)
            if not any("stale" in error for error in stale):
                raise AssertionError(f"stale index was not caught: {stale}")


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

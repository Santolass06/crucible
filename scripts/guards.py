#!/usr/bin/env python3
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
        (clean / "THIRD-PARTY-NOTICES.md").write_text("notices\n")
        source_pack = ROOT / "content/cve-pack"
        if source_pack.is_dir():
            shutil.copytree(source_pack, clean / "content/cve-pack")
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

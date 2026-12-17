#!/usr/bin/env python3
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HELPER_PATH = "/usr/lib/crucible/crucible-helper"
POLICY_ID = "com.santolass.crucible.helper"
DESKTOP_ID = "com.santolass.crucible"
REQUIRED_DOCS = (
    "docs/install.md",
    "docs/first-run.md",
    "docs/adapter-isolation.md",
    "docs/cve-pack-authoring.md",
    "docs/safety.md",
    "docs/release-notes.md",
    "docs/updates.md",
)
ICON_SIZES = {
    "packaging/icons/crucible-32.png": 32,
    "packaging/icons/crucible-48.png": 48,
    "packaging/icons/crucible-64.png": 64,
    "packaging/icons/crucible-128.png": 128,
    "packaging/icons/crucible-256.png": 256,
    "packaging/icons/crucible-512.png": 512,
}


def read(path):
    return Path(path).read_text(encoding="utf-8")


def version_problems(root):
    errors = []
    cargo = tomllib.loads(read(root / "src-tauri/Cargo.toml"))
    cargo_version = cargo["package"]["version"]
    package = json.loads(read(root / "package.json"))
    tauri = json.loads(read(root / "src-tauri/tauri.conf.json"))
    pkgbuild = read(root / "packaging/arch/PKGBUILD")
    versions = {
        "Cargo.toml": cargo_version,
        "package.json": package.get("version"),
        "tauri.conf.json": tauri.get("version"),
        "PKGBUILD": next((line.split("=", 1)[1] for line in pkgbuild.splitlines() if line.startswith("pkgver=")), None),
    }
    if len(set(versions.values())) != 1:
        errors.append(f"version mismatch across manifests: {versions}")
    if cargo["package"].get("license") != "GPL-3.0-only":
        errors.append("src-tauri/Cargo.toml must declare license = GPL-3.0-only")
    if package.get("license") != "GPL-3.0-only":
        errors.append("package.json must declare license GPL-3.0-only")
    if tauri.get("identifier") != DESKTOP_ID:
        errors.append(f"tauri identifier must be {DESKTOP_ID}")
    return errors


def pkgbuild_problems(text, version):
    errors = []
    required = [
        "pkgname=crucible",
        f"pkgver={version}",
        "license=('GPL-3.0-only')",
        "depends=('webkit2gtk-4.1' 'gtk3' 'libsoup3' 'polkit')",
        "sha256sums=('REPLACE_WITH_SOURCE_SHA256')",
        "options=(!lto !debug)",
        f'install -Dm755 src-tauri/target/release/crucible-helper "$pkgdir{HELPER_PATH}"',
        'install -Dm755 src-tauri/target/release/crucible "$pkgdir/usr/bin/crucible"',
        'install -Dm644 packaging/crucible.desktop "$pkgdir/usr/share/applications/com.santolass.crucible.desktop"',
        'install -Dm644 packaging/polkit/com.santolass.crucible.helper.policy "$pkgdir/usr/share/polkit-1/actions/com.santolass.crucible.helper.policy"',
        'install -Dm644 packaging/sudoers/crucible-helper.example "$pkgdir/usr/share/crucible/sudoers/crucible-helper.example"',
        'install -Dm644 packaging/udev/70-crucible-rfkill-uaccess.rules "$pkgdir/usr/share/crucible/udev/70-crucible-rfkill-uaccess.rules"',
        'install -Dm644 packaging/com.santolass.crucible.metainfo.xml "$pkgdir/usr/share/metainfo/com.santolass.crucible.metainfo.xml"',
        'install -Dm644 packaging/icons/crucible.svg "$pkgdir/usr/share/icons/hicolor/scalable/apps/crucible.svg"',
        'install -Dm644 LICENSE "$pkgdir/usr/share/licenses/crucible/LICENSE"',
        'install -Dm644 THIRD-PARTY-NOTICES.md "$pkgdir/usr/share/doc/crucible/THIRD-PARTY-NOTICES.md"',
        'install -Dm644 ATTRIBUTION.md "$pkgdir/usr/share/doc/crucible/ATTRIBUTION.md"',
        'install -Dm644 TERMS.md "$pkgdir/usr/share/doc/crucible/TERMS.md"',
    ]
    for token in required:
        if token not in text:
            errors.append(f"PKGBUILD missing {token}")
    for icon, size in ICON_SIZES.items():
        if icon not in text:
            errors.append(f"PKGBUILD missing icon install for {icon}")
    if "sudo " in text:
        errors.append("PKGBUILD must not call sudo")
    if "/etc/sudoers.d" in text:
        errors.append("PKGBUILD must not install the optional sudoers rule into /etc/sudoers.d")
    if "/usr/lib/udev" in text or "/etc/udev" in text:
        errors.append("PKGBUILD must not install the optional udev rule into an active udev directory")
    if "npx tauri build --no-bundle" not in text or "npm ci" not in text:
        errors.append("PKGBUILD must build the release binary with npm ci and npx tauri build --no-bundle")
    for doc in REQUIRED_DOCS:
        if f'install -Dm644 {doc} "$pkgdir/usr/share/doc/crucible/' not in text:
            errors.append(f"PKGBUILD missing documentation install for {doc}")
    return errors


def desktop_problems(text):
    errors = []
    parsed = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            parsed[key] = value
    expected = {
        "Type": "Application",
        "Name": "Crucible",
        "Name[pt_PT]": "Crucible",
        "Exec": "crucible",
        "Icon": "crucible",
        "Terminal": "false",
        "StartupWMClass": "crucible",
    }
    for key, value in expected.items():
        if parsed.get(key) != value:
            errors.append(f"desktop entry {key} must be {value}")
    categories = parsed.get("Categories", "")
    if "Security" not in categories or "System" not in categories:
        errors.append("desktop Categories must include System;Security")
    for key in ("GenericName[pt_PT]", "Comment[pt_PT]", "Keywords"):
        if not parsed.get(key):
            errors.append(f"desktop entry missing {key}")
    return errors


def polkit_problems(path):
    errors = []
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as error:
        return [f"polkit policy is invalid XML: {error}"]
    actions = root.findall("action")
    if len(actions) != 1:
        return ["polkit policy must define exactly one action"]
    action = actions[0]
    if action.get("id") != POLICY_ID:
        errors.append(f"polkit action id must be {POLICY_ID}")
    defaults = action.find("defaults")
    if defaults is None:
        errors.append("polkit action needs defaults")
    else:
        for tag, value in (("allow_any", "no"), ("allow_inactive", "no"), ("allow_active", "auth_admin_keep")):
            element = defaults.find(tag)
            if element is None or (element.text or "").strip() != value:
                errors.append(f"polkit {tag} must be {value}")
    annotations = action.findall("annotate")
    exec_paths = [item.text for item in annotations if item.get("key") == "org.freedesktop.policykit.exec.path"]
    if exec_paths != [HELPER_PATH]:
        errors.append(f"polkit exec.path must be {HELPER_PATH}")
    descriptions = [item for item in action.findall("description")]
    messages = [item for item in action.findall("message")]
    if not descriptions or not messages:
        errors.append("polkit action needs description and message")
    if not any(item.get("{http://www.w3.org/XML/1998/namespace}lang") == "pt" for item in descriptions):
        errors.append("polkit action needs a pt description")
    if root.find("vendor") is None or root.find("vendor_url") is None:
        errors.append("polkit policy needs vendor and vendor_url")
    return errors


def metainfo_problems(path, version):
    errors = []
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as error:
        return [f"AppStream metadata is invalid XML: {error}"]
    if root.get("type") != "desktop-application":
        errors.append("metainfo type must be desktop-application")
    expected = {
        "id": DESKTOP_ID,
        "project_license": "GPL-3.0-only",
        "metadata_license": "CC0-1.0",
    }
    for tag, value in expected.items():
        element = root.find(tag)
        if element is None or (element.text or "").strip() != value:
            errors.append(f"metainfo {tag} must be {value}")
    launchable = root.find("launchable")
    if launchable is None or (launchable.text or "").strip() != f"{DESKTOP_ID}.desktop":
        errors.append("metainfo launchable must reference the desktop file")
    release = root.find("releases/release")
    if release is None or release.get("version") != version:
        errors.append(f"metainfo must list release {version}")
    return errors


def sudoers_problems(text):
    errors = []
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    if len(lines) != 1:
        return ["sudoers example must contain exactly one active rule"]
    line = lines[0]
    if "NOPASSWD:" not in line:
        errors.append("sudoers example must use NOPASSWD")
    if HELPER_PATH not in line:
        errors.append(f"sudoers example must name {HELPER_PATH}")
    command = line.split("NOPASSWD:", 1)[1].strip() if "NOPASSWD:" in line else ""
    if command != HELPER_PATH:
        errors.append("sudoers example must allow only the exact helper path")
    if "ALL=(ALL" in line or " ALL" == command:
        errors.append("sudoers example is broader than the helper path")
    return errors


def udev_problems(text):
    errors = []
    if 'KERNEL=="rfkill"' not in text:
        errors.append("optional udev rule must match the rfkill kernel device")
    if 'TAG+="uaccess"' not in text:
        errors.append("optional udev rule must grant uaccess to the active session")
    if 'SUBSYSTEM=="misc"' not in text:
        errors.append("optional udev rule must match the misc subsystem")
    if len([line for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]) != 1:
        errors.append("optional udev rule must contain exactly one rule")
    return errors


def png_size(path):
    data = Path(path).read_bytes()
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def icon_problems(root):
    errors = []
    for relative, size in ICON_SIZES.items():
        path = root / relative
        if not path.is_file():
            errors.append(f"missing icon {relative}")
            continue
        dimensions = png_size(path)
        if dimensions != (size, size):
            errors.append(f"icon {relative} must be {size}x{size}, found {dimensions}")
    svg = root / "packaging/icons/crucible.svg"
    if not svg.is_file() or "<svg" not in read(svg):
        errors.append("packaging/icons/crucible.svg is missing or not SVG")
    return errors


def docs_problems(root):
    errors = []
    for relative in REQUIRED_DOCS:
        path = root / relative
        if not path.is_file() or len(read(path).strip()) < 200:
            errors.append(f"documentation {relative} is missing or too short")
    notes = read(root / "docs/release-notes.md") if (root / "docs/release-notes.md").is_file() else ""
    for token in ("v0.1.0", "GPL-3.0", "Known limits", "Release artifacts", "scripts/package-arch.sh"):
        if token not in notes:
            errors.append(f"docs/release-notes.md is missing {token!r}")
    install = read(root / "docs/install.md") if (root / "docs/install.md").is_file() else ""
    for token in (HELPER_PATH, "polkit", "/etc/sudoers.d/crucible-helper", "/etc/udev/rules.d", "pacman -Rns"):
        if token not in install:
            errors.append(f"docs/install.md is missing {token!r}")
    if not (root / "scripts/license_audit.py").is_file():
        errors.append("scripts/license_audit.py is missing")
    return errors


def package_problems(root, package_path):
    errors = []
    if shutil.which("bsdtar") is None:
        return ["bsdtar is required to inspect packages"]
    listing = subprocess.run(["bsdtar", "-tvf", str(package_path)], capture_output=True, text=True, check=False)
    if listing.returncode != 0:
        return [f"cannot read package: {listing.stderr.strip()[:200]}"]
    names = set()
    helper_line = None
    binary_line = None
    for line in listing.stdout.splitlines():
        parts = line.split()
        if len(parts) < 9:
            continue
        raw_name = parts[-1]
        if not raw_name.startswith("."):
            raw_name = "/" + raw_name
        names.add(raw_name)
        if raw_name == HELPER_PATH:
            helper_line = line
        if raw_name == "/usr/bin/crucible":
            binary_line = line
    required = [
        "/usr/bin/crucible",
        HELPER_PATH,
        f"/usr/share/applications/{DESKTOP_ID}.desktop",
        f"/usr/share/polkit-1/actions/{POLICY_ID}.policy",
        f"/usr/share/metainfo/{DESKTOP_ID}.metainfo.xml",
        "/usr/share/crucible/sudoers/crucible-helper.example",
        "/usr/share/crucible/udev/70-crucible-rfkill-uaccess.rules",
        "/usr/share/licenses/crucible/LICENSE",
        "/usr/share/doc/crucible/THIRD-PARTY-NOTICES.md",
        "/usr/share/doc/crucible/ATTRIBUTION.md",
        "/usr/share/icons/hicolor/scalable/apps/crucible.svg",
    ]
    for name in required:
        if name not in names:
            errors.append(f"package is missing {name}")
    for line, label in ((helper_line, "helper"), (binary_line, "binary")):
        if line is None:
            continue
        parts = line.split()
        if parts[0] != "-rwxr-xr-x":
            errors.append(f"package {label} must be mode 0755, found {parts[0]}")
        if parts[1:4] != ["0", "root", "root"]:
            errors.append(f"package {label} must be owned by root:root, found {parts[1:4]}")
    info = subprocess.run(["bsdtar", "-xOf", str(package_path), ".PKGINFO"], capture_output=True, text=True, check=False)
    if info.returncode != 0:
        errors.append("package is missing .PKGINFO")
    else:
        for token in ("pkgname = crucible", "license = GPL-3.0-only"):
            if token not in info.stdout:
                errors.append(f".PKGINFO is missing {token!r}")
    return errors


def audit(root):
    errors = []
    version = tomllib.loads(read(root / "src-tauri/Cargo.toml"))["package"]["version"]
    errors.extend(version_problems(root))
    errors.extend(pkgbuild_problems(read(root / "packaging/arch/PKGBUILD"), version))
    errors.extend(desktop_problems(read(root / "packaging/crucible.desktop")))
    errors.extend(polkit_problems(root / "packaging/polkit/com.santolass.crucible.helper.policy"))
    errors.extend(metainfo_problems(root / "packaging/com.santolass.crucible.metainfo.xml", version))
    errors.extend(sudoers_problems(read(root / "packaging/sudoers/crucible-helper.example")))
    errors.extend(udev_problems(read(root / "packaging/udev/70-crucible-rfkill-uaccess.rules")))
    errors.extend(icon_problems(root))
    errors.extend(docs_problems(root))
    if shutil.which("desktop-file-validate"):
        validated = subprocess.run(
            ["desktop-file-validate", str(root / "packaging/crucible.desktop")],
            capture_output=True,
            text=True,
            check=False,
        )
        if validated.returncode != 0:
            errors.append(f"desktop-file-validate failed: {validated.stderr.strip()[:300]}")
    package_script = root / "scripts/package-arch.sh"
    if not package_script.is_file():
        errors.append("scripts/package-arch.sh is missing")
    else:
        script_text = read(package_script)
        for token in ("git archive", "makepkg", "REPLACE_WITH_SOURCE_SHA256", "sha256sum", "--allow-dirty", 'root/artifacts'):
            if token not in script_text:
                errors.append(f"scripts/package-arch.sh is missing {token!r}")
        if "sudo " in script_text:
            errors.append("scripts/package-arch.sh must not call sudo")
        if "dist/" in script_text:
            errors.append("scripts/package-arch.sh must not write package artifacts into the frontend dist directory")
    if not errors:
        print(f"package audit: ok (crucible {version}, desktop/policy/metainfo/icons/docs/PKGBUILD)")
    return errors


def self_test():
    assert sudoers_problems("%wheel ALL=(root) NOPASSWD: /usr/lib/crucible/crucible-helper\n") == []
    assert sudoers_problems("%wheel ALL=(root) NOPASSWD: ALL\n")
    assert sudoers_problems("%wheel ALL=(root) PASSWD: /usr/lib/crucible/crucible-helper\n")
    assert udev_problems('ACTION=="add", SUBSYSTEM=="misc", KERNEL=="rfkill", TAG+="uaccess"\n') == []
    assert udev_problems('KERNEL=="rfkill"\n')
    assert desktop_problems(
        "[Desktop Entry]\nType=Application\nName=Crucible\nName[pt_PT]=Crucible\nExec=crucible\n"
        "Icon=crucible\nTerminal=false\nCategories=System;Security;\nStartupWMClass=crucible\n"
        "GenericName[pt_PT]=Bancada\nComment[pt_PT]=Teste\nKeywords=test;\n"
    ) == []
    assert desktop_problems("[Desktop Entry]\nType=Application\nExec=sh -c crucible\n")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "packaging/icons").mkdir(parents=True)
        (root / "packaging/icons/crucible.svg").write_text("<svg></svg>")
        for relative, size in ICON_SIZES.items():
            (root / relative).write_bytes(
                b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", size, size) + b"\x08\x06\x00\x00\x00"
            )
        assert icon_problems(root) == []
        (root / "packaging/icons/crucible-32.png").write_bytes(b"not a png")
        assert icon_problems(root)
    print("package audit self-test: ok")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    errors = audit(ROOT)
    if "--package" in sys.argv:
        index = sys.argv.index("--package")
        if index + 1 >= len(sys.argv):
            print("usage: scripts/package_audit.py [--package PATH]", file=sys.stderr)
            return 2
        errors.extend(package_problems(ROOT, Path(sys.argv[index + 1])))
    if errors:
        for error in errors:
            print(f"package-audit: {error}", file=sys.stderr)
        return 1
    print("package audit: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

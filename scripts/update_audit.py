#!/usr/bin/env python3
import base64
import copy
import hashlib
import json
import re
import shutil
import sys
import tempfile
import tomllib
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sign_update import parse_envelope, verify_payload

ROOT = Path(__file__).resolve().parent.parent
ENVELOPE_PATH = Path("packaging/update/release.json")
PAYLOAD_PATH = Path("packaging/update/release.payload.json")
PUBLIC_KEY_PATH = Path("packaging/update/release.pub.pem")
UPDATES_RS = Path("src-tauri/src/updates.rs")
PINNED_KEY_PATTERN = re.compile(r'UPDATE_PUBLIC_KEY_HEX:\s*&str\s*=\s*"([0-9a-f]{64})"')
SCHEMA = "crucible.release/v1"
ASSET_PREFIX = "https://github.com/Santolass06/crucible/releases/download/"
DER_PREFIX = bytes.fromhex("302a300506032b6570032100")


def pinned_key_hex(root):
    text = (root / UPDATES_RS).read_text(encoding="utf-8")
    match = PINNED_KEY_PATTERN.search(text)
    if not match:
        raise ValueError("updates.rs is missing UPDATE_PUBLIC_KEY_HEX")
    return match.group(1)


def public_key_hex_from_pem(path):
    lines = [
        line.strip()
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if not line.startswith("-----")
    ]
    try:
        der = base64.b64decode("".join(lines), validate=True)
    except ValueError as error:
        raise ValueError(f"public key PEM is invalid: {error}")
    if not der.startswith(DER_PREFIX) or len(der) != len(DER_PREFIX) + 32:
        raise ValueError("public key PEM is not an Ed25519 SPKI key")
    return der[len(DER_PREFIX) :].hex()


def validate_manifest(manifest, root):
    if not isinstance(manifest, dict):
        raise ValueError("release payload must be a JSON object")
    if set(manifest) != {"schema", "version", "publishedAt", "notes", "assets"}:
        raise ValueError("release payload fields are invalid")
    if manifest["schema"] != SCHEMA:
        raise ValueError(f"release manifest schema must be {SCHEMA}")
    cargo = tomllib.loads((root / "src-tauri/Cargo.toml").read_text(encoding="utf-8"))
    version = cargo["package"]["version"]
    if manifest["version"] != version:
        raise ValueError(f"release manifest version {manifest['version']} != Cargo version {version}")
    try:
        date.fromisoformat(manifest["publishedAt"])
    except (TypeError, ValueError):
        raise ValueError("publishedAt must be an ISO date")
    notes = manifest["notes"]
    if not isinstance(notes, str) or not notes.strip() or len(notes) > 8000:
        raise ValueError("notes must be 1 to 8000 characters")
    if any(ord(character) < 32 and character != "\n" for character in notes):
        raise ValueError("notes contain control characters")
    assets = manifest["assets"]
    if not isinstance(assets, list) or not 1 <= len(assets) <= 8:
        raise ValueError("assets must contain 1 to 8 items")
    names = set()
    for asset in assets:
        if not isinstance(asset, dict) or set(asset) != {"name", "url", "sha256", "sizeBytes"}:
            raise ValueError("asset fields are invalid")
        name = asset["name"]
        if (
            not isinstance(name, str)
            or not 1 <= len(name) <= 128
            or name.startswith(".")
            or ".." in name
            or not re.fullmatch(r"[A-Za-z0-9._-]+", name)
        ):
            raise ValueError(f"invalid asset name {name!r}")
        if name in names:
            raise ValueError(f"duplicate asset name {name}")
        names.add(name)
        if not name.startswith(f"crucible-{version}-") or not name.endswith(".pkg.tar.zst"):
            raise ValueError(f"asset {name} does not match release version {version}")
        url = asset["url"]
        if (
            not isinstance(url, str)
            or not url.startswith(ASSET_PREFIX)
            or "?" in url
            or "#" in url
            or "@" in url
            or any(character.isspace() for character in url)
        ):
            raise ValueError(f"invalid asset URL for {name}")
        checksum = asset["sha256"]
        if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            raise ValueError(f"invalid checksum for {name}")
        size = asset["sizeBytes"]
        if type(size) is not int or not 1 <= size <= 4 * 1024 * 1024 * 1024:
            raise ValueError(f"invalid size for {name}")


def audit_files(root, envelope_path, payload_path, public_key_path, pinned_hex=None):
    errors = []
    try:
        pinned = pinned_hex or pinned_key_hex(root)
        pem_hex = public_key_hex_from_pem(public_key_path)
        if pem_hex != pinned:
            errors.append(f"public key PEM {pem_hex} does not match pinned updates.rs key {pinned}")
        envelope, payload, signature = parse_envelope(envelope_path, SCHEMA)
        if not verify_payload(payload, signature, public_key_path):
            errors.append("release envelope signature does not verify with the pinned key")
        payload_bytes = Path(payload_path).read_bytes()
        if payload != payload_bytes:
            errors.append("release envelope payload does not match release.payload.json")
        manifest = json.loads(payload.decode("utf-8"))
        validate_manifest(manifest, root)
        for asset in manifest["assets"]:
            built = root / "artifacts" / asset["name"]
            if built.is_file():
                data = built.read_bytes()
                if hashlib.sha256(data).hexdigest() != asset["sha256"]:
                    errors.append(f"artifact {asset['name']} SHA-256 does not match the manifest")
                if len(data) != asset["sizeBytes"]:
                    errors.append(f"artifact {asset['name']} size does not match the manifest")
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        errors.append(str(error))
    return errors


def self_test():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "src-tauri/src").mkdir(parents=True)
        (root / "src-tauri/src/updates.rs").write_text(
            (ROOT / UPDATES_RS).read_text(encoding="utf-8"), encoding="utf-8"
        )
        shutil.copy(ROOT / "src-tauri/Cargo.toml", root / "src-tauri/Cargo.toml")
        (root / "packaging/update").mkdir(parents=True)
        shutil.copy(ROOT / ENVELOPE_PATH, root / ENVELOPE_PATH)
        shutil.copy(ROOT / PAYLOAD_PATH, root / PAYLOAD_PATH)
        shutil.copy(ROOT / PUBLIC_KEY_PATH, root / PUBLIC_KEY_PATH)
        assert audit_files(root, root / ENVELOPE_PATH, root / PAYLOAD_PATH, root / PUBLIC_KEY_PATH) == []

        tampered_payload = root / "payload-tampered.json"
        tampered_payload.write_bytes((root / PAYLOAD_PATH).read_bytes() + b"\n")
        assert audit_files(root, root / ENVELOPE_PATH, tampered_payload, root / PUBLIC_KEY_PATH)

        envelope_data = json.loads((root / ENVELOPE_PATH).read_text(encoding="utf-8"))
        tampered_envelope = root / "envelope-tampered.json"
        bad = copy.deepcopy(envelope_data)
        bad["signature"] = "00" * 64
        tampered_envelope.write_text(json.dumps(bad), encoding="utf-8")
        assert audit_files(root, tampered_envelope, root / PAYLOAD_PATH, root / PUBLIC_KEY_PATH)

        wrong_key = root / "wrong.pub.pem"
        wrong_key.write_text(
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(DER_PREFIX + bytes([9] * 32)).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n",
            encoding="utf-8",
        )
        assert audit_files(root, root / ENVELOPE_PATH, root / PAYLOAD_PATH, wrong_key)

        bad = copy.deepcopy(envelope_data)
        bad["schema"] = "crucible.cve-pack-update/v1"
        bad_schema = root / "bad-schema.json"
        bad_schema.write_text(json.dumps(bad), encoding="utf-8")
        assert audit_files(root, bad_schema, root / PAYLOAD_PATH, root / PUBLIC_KEY_PATH)

        bad_manifest = json.loads((root / PAYLOAD_PATH).read_text(encoding="utf-8"))
        bad_manifest["assets"][0]["url"] = "http://example.invalid/pkg.tar.zst"
        try:
            validate_manifest(bad_manifest, root)
        except ValueError:
            pass
        else:
            raise AssertionError("bad asset URL must fail")


def main():
    if "--self-test" in sys.argv:
        try:
            self_test()
        except (OSError, ValueError, AssertionError) as error:
            print(f"update audit self-test: {error}", file=sys.stderr)
            return 1
        print("update audit self-test: ok")
        return 0
    errors = audit_files(ROOT, ROOT / ENVELOPE_PATH, ROOT / PAYLOAD_PATH, ROOT / PUBLIC_KEY_PATH)
    if errors:
        for error in errors:
            print(f"update audit: {error}", file=sys.stderr)
        return 1
    manifest = json.loads((ROOT / PAYLOAD_PATH).read_text(encoding="utf-8"))
    print(
        f"update audit: ok (v{manifest['version']}, {len(manifest['assets'])} asset, "
        f"pinned key {pinned_key_hex(ROOT)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

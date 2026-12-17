#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

MAX_INPUT_BYTES = 4 * 1024 * 1024
SCHEMAS = (
    "crucible.signed-update/v1",
    "crucible.cve-pack-update/v1",
    "crucible.release/v1",
)


def fail(message):
    print(f"sign-update: {message}", file=sys.stderr)
    return 1


def sign_payload(payload, key_path):
    with tempfile.NamedTemporaryFile(prefix="sign-update-", delete=False) as handle:
        handle.write(payload)
        payload_path = handle.name
    try:
        signature = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key_path), "-in", payload_path],
            check=True,
            capture_output=True,
        ).stdout
    finally:
        try:
            os.unlink(payload_path)
        except OSError:
            pass
    if len(signature) != 64:
        raise ValueError("openssl did not return a 64-byte Ed25519 signature")
    return signature


def verify_payload(payload, signature, public_key_path):
    with tempfile.NamedTemporaryFile(prefix="verify-update-", delete=False) as payload_file:
        payload_file.write(payload)
        payload_path = payload_file.name
    with tempfile.NamedTemporaryFile(prefix="verify-sig-", delete=False) as signature_file:
        signature_file.write(signature)
        signature_path = signature_file.name
    try:
        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(public_key_path),
                "-rawin",
                "-in",
                payload_path,
                "-sigfile",
                signature_path,
            ],
            capture_output=True,
            text=True,
        )
        return result.returncode == 0
    finally:
        for path in (payload_path, signature_path):
            try:
                os.unlink(path)
            except OSError:
                pass


def build_envelope(schema, payload, signature):
    return {
        "schema": schema,
        "payload": base64.b64encode(payload).decode("ascii"),
        "payloadSha256": hashlib.sha256(payload).hexdigest(),
        "signature": signature.hex(),
    }


def parse_envelope(path, schema):
    try:
        envelope = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid envelope JSON: {error}")
    if not isinstance(envelope, dict):
        raise ValueError("envelope must be a JSON object")
    if set(envelope) != {"schema", "payload", "payloadSha256", "signature"}:
        raise ValueError("envelope fields are invalid")
    if envelope["schema"] != schema:
        raise ValueError(f"envelope schema must be {schema}")
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        signature = bytes.fromhex(envelope["signature"])
    except (ValueError, TypeError) as error:
        raise ValueError(f"envelope encoding is invalid: {error}")
    if len(signature) != 64:
        raise ValueError("envelope signature must be 64 bytes")
    if hashlib.sha256(payload).hexdigest() != envelope["payloadSha256"]:
        raise ValueError("envelope payload digest does not match")
    return envelope, payload, signature


def write_atomic(path, data):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f".{target.name}.tmp-{os.getpid()}")
    with open(temporary, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, target)


def self_test():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        key = root / "test.key"
        public = root / "test.pub"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public)],
            check=True,
            capture_output=True,
        )
        payload = b'{"schema":"crucible.release/v1","version":"0.1.0"}'
        signature = sign_payload(payload, key)
        envelope = build_envelope("crucible.release/v1", payload, signature)
        encoded = (json.dumps(envelope, indent=2) + "\n").encode("utf-8")
        path = root / "envelope.json"
        path.write_bytes(encoded)
        parsed, decoded_payload, decoded_signature = parse_envelope(path, "crucible.release/v1")
        assert decoded_payload == payload
        assert parsed["payloadSha256"] == hashlib.sha256(payload).hexdigest()
        assert verify_payload(decoded_payload, decoded_signature, public)
        assert not verify_payload(decoded_payload + b"x", decoded_signature, public)
        try:
            parse_envelope(path, "crucible.cve-pack-update/v1")
        except ValueError:
            pass
        else:
            raise AssertionError("wrong schema must be rejected")


def main():
    parser = argparse.ArgumentParser(description="Sign or verify a Crucible signed update envelope")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--schema", choices=SCHEMAS)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--public-key", type=Path)
    arguments = parser.parse_args()
    if arguments.self_test:
        try:
            self_test()
        except (OSError, ValueError, subprocess.CalledProcessError, AssertionError) as error:
            return fail(str(error))
        print("sign-update self-test: ok")
        return 0
    if not arguments.schema or not arguments.input:
        print(parser.usage(), file=sys.stderr)
        return 2
    if arguments.verify:
        if not arguments.public_key:
            return fail("--verify requires --public-key")
        try:
            _, payload, signature = parse_envelope(arguments.input, arguments.schema)
        except ValueError as error:
            return fail(str(error))
        if not verify_payload(payload, signature, arguments.public_key):
            return fail("signature is invalid")
        print(f"sign-update verify: ok ({len(payload)} payload bytes)")
        return 0
    if not arguments.key or not arguments.output:
        return fail("signing requires --key and --output")
    try:
        payload = arguments.input.read_bytes()
    except OSError as error:
        return fail(f"read {arguments.input}: {error}")
    if not 1 <= len(payload) <= MAX_INPUT_BYTES:
        return fail(f"payload must be 1 to {MAX_INPUT_BYTES} bytes")
    try:
        signature = sign_payload(payload, arguments.key)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        return fail(str(error))
    envelope = build_envelope(arguments.schema, payload, signature)
    write_atomic(arguments.output, (json.dumps(envelope, indent=2) + "\n").encode("utf-8"))
    print(f"sign-update: wrote {arguments.output} ({len(payload)} payload bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

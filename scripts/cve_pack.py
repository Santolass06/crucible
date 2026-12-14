import hashlib
import json
import os
import re
from datetime import date
from pathlib import Path
from urllib.parse import unquote

SCHEMA = "crucible.cve-pack/v1"
LICENSE = "GPL-3.0-or-later"
MODES = ("safe", "intrusive", "destructive")
SEVERITIES = ("critical", "high", "medium", "low", "info")
MODULES = ("lan", "smb", "rdp", "wifi", "ble", "camera", "web", "msf")
DEVICE_CLASSES = ("router", "camera", "ble-audio", "ble-lock", "ci", "web", "smb", "rdp", "nas", "wifi")
WAVES = ("widely-used", "widely-used-catalog", "current-kev", "recent-candidates", "legacy-kev", "legacy-lab")
INSTALLED_BASES = ("very-high", "high", "medium-high", "medium", "low", "niche")
SUPPORT = ("true", "false", "partial")
EVIDENCE = ("behavioral", "behavioral-caveat", "fingerprint", "version-only", "destructive-only")
KINDS = ("http-baseline-diff",)
ENGINE_HEADERS = (
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "proxy-connection",
    "upgrade",
    "te",
    "trailer",
    "user-agent",
)
BANNED_PATH_TOKENS = (
    "programexport",
    "xmlrpc",
    "configurationfile",
    "security/users",
    "formsaveconfig",
    "cmd=",
    "groovyprogram",
    "powershell",
    "certutil",
    "mshta",
    "bash",
    "wget",
    "curl",
    "ms_t120",
    "passkey",
    "accountkey",
    "fc534d42",
)
SEVERITY_RANK = {name: index for index, name in enumerate(reversed(SEVERITIES))}
PACK_KEYS = {"schema", "packVersion", "minAppVersion", "publishedAt", "sourcesFetchedAt", "license"}
ENTRY_KEYS = {
    "id", "title", "severity", "cvss", "kev", "kevAdded", "published", "module",
    "deviceClass", "audit", "affected", "market", "evidence", "remediation",
    "falsePositive", "patchedControl", "references", "variants", "fixtures",
}
CVSS_KEYS = {"version", "score", "vector", "source"}
AUDIT_KEYS = {"fingerprintAny", "exposure", "fragile"}
AUDIT_EXPOSURES = ("lan", "upnp-exposed")
AFFECTED_KEYS = {"vendor", "product", "versions", "fixed"}
MARKET_KEYS = {
    "wave", "installedBase", "stillSupported", "prevalence", "prevalenceScore",
    "qualityScore", "rankScore",
}
REFERENCE_KEYS = {"type", "url"}
FIXTURE_KEYS = {"vulnerable", "patched", "ambiguous"}
VARIANT_KEYS = {
    "id", "title", "mode", "kind", "timeoutMs", "maxRequests", "warning",
    "description", "notSent", "probe",
}
PROBE_KEYS = {"baseline", "baselineExpect", "request", "expect", "negative"}
REQUEST_KEYS = {"method", "path", "headers"}
HEADER_KEYS = {"name", "value"}
MATCHER_KEYS = {"status", "contentTypeAny", "headersAny", "bodyAll", "bodyAny", "bodyNone"}
FIXTURE_ROUTE_KEYS = {"path", "status", "headers", "body"}
FIXTURE_KEYSET = {"description", "routes", "default"}
FIXTURE_DEFAULT_KEYS = {"status", "headers", "body"}
ID_PATTERN = re.compile(r"^[A-Za-z0-9-]{3,64}$")
VERSION_PATTERN = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def content_root(root):
    return root / "content" / "cve-pack"


def is_version(value):
    if not isinstance(value, str) or len(value) > 20 or not VERSION_PATTERN.fullmatch(value):
        return False
    return all(len(part) <= 19 and int(part) <= 2**64 - 1 for part in value.split("."))


def is_fixture_path(value):
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 200
        and value.startswith("fixtures/")
        and value.endswith(".json")
        and ".." not in value
        and all(character.isascii() and (character.isalnum() or character in "/-_.") for character in value)
    )


def is_text(value, minimum, maximum, allow_newline=False):
    if not isinstance(value, str):
        return False
    if not minimum <= len(value) <= maximum:
        return False
    for character in value:
        if allow_newline and character == "\n":
            continue
        if ord(character) < 32 or ord(character) == 127:
            return False
    return True


def is_date(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return False
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return False
    return 2000 <= parsed.year <= 2100


def is_url(value):
    if not is_text(value, 1, 2048):
        return False
    if any(character.isspace() for character in value):
        return False
    if value.startswith("https://"):
        remainder = value[8:]
    elif value.startswith("http://"):
        remainder = value[7:]
    else:
        return False
    authority = re.split(r"[/?#]", remainder, maxsplit=1)[0]
    return bool(authority) and "@" not in authority


def is_path(value):
    if not is_text(value, 1, 1024) or not value.startswith("/"):
        return False
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in value):
        return False
    lowered = value.lower()
    if "#" in lowered or "\\" in lowered:
        return False
    if any(token in lowered for token in ("%0d", "%0a", "%00")):
        return False
    if any(token in lowered for token in BANNED_PATH_TOKENS):
        return False
    decoded = unquote(lowered).lower()
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in decoded):
        return False
    if "#" in decoded or "\\" in decoded:
        return False
    return not any(token in decoded for token in BANNED_PATH_TOKENS)


def unknown_keys(value, allowed):
    return sorted(set(value) - allowed)


def validate_matcher(label, matcher, errors):
    if not isinstance(matcher, dict):
        errors.append(f"{label}: matcher must be an object")
        return
    for key in unknown_keys(matcher, MATCHER_KEYS):
        errors.append(f"{label}: unknown matcher field {key}")
    for key in MATCHER_KEYS:
        matcher.setdefault(key, [] if key != "status" else [])
    if not any(matcher[key] for key in MATCHER_KEYS):
        errors.append(f"{label}: at least one matcher condition is required")
    statuses = matcher["status"]
    if not isinstance(statuses, list) or len(statuses) > 8:
        errors.append(f"{label}: status must be a list of at most 8 items")
    else:
        for status in statuses:
            if type(status) is not int or not 100 <= status <= 599:
                errors.append(f"{label}: invalid HTTP status {status!r}")
    for key in ("contentTypeAny", "headersAny", "bodyAll", "bodyAny", "bodyNone"):
        values = matcher[key]
        if not isinstance(values, list) or len(values) > 16:
            errors.append(f"{label}: {key} must be a list of at most 16 items")
            continue
        for item in values:
            if not is_text(item, 1, 128):
                errors.append(f"{label}: {key} contains an invalid string")


def validate_request(label, request, errors):
    if not isinstance(request, dict):
        errors.append(f"{label}: request must be an object")
        return
    for key in unknown_keys(request, REQUEST_KEYS):
        errors.append(f"{label}: unknown request field {key}")
    if request.get("method") != "GET":
        errors.append(f"{label}: method must be GET")
    path = request.get("path")
    if not is_path(path):
        errors.append(f"{label}: path is unsafe or invalid")
    headers = request.get("headers", [])
    if not isinstance(headers, list) or len(headers) > 8:
        errors.append(f"{label}: headers must be a list of at most 8 items")
        return
    for header in headers:
        if not isinstance(header, dict):
            errors.append(f"{label}: header must be an object")
            continue
        for key in unknown_keys(header, HEADER_KEYS):
            errors.append(f"{label}: unknown header field {key}")
        name = header.get("name")
        value = header.get("value")
        if (
            not isinstance(name, str)
            or not 1 <= len(name) <= 64
            or not all(character.isascii() and (character.isalnum() or character == "-") for character in name)
        ):
            errors.append(f"{label}: header name is invalid")
        elif name.lower() in ENGINE_HEADERS:
            errors.append(f"{label}: header {name} is engine-owned")
        if not is_text(value, 1, 256):
            errors.append(f"{label}: header value is invalid")


def validate_probe(label, probe, errors):
    if not isinstance(probe, dict):
        errors.append(f"{label}: probe must be an object")
        return
    for key in unknown_keys(probe, PROBE_KEYS):
        errors.append(f"{label}: unknown probe field {key}")
    validate_request(f"{label}.baseline", probe.get("baseline"), errors)
    validate_request(f"{label}.request", probe.get("request"), errors)
    baseline = probe.get("baseline")
    request = probe.get("request")
    if isinstance(baseline, dict) and isinstance(request, dict):
        if baseline.get("path") == request.get("path") and baseline.get("headers", []) == request.get("headers", []):
            errors.append(f"{label}: baseline and probe requests must differ")
    for key in ("baselineExpect", "expect", "negative"):
        validate_matcher(f"{label}.{key}", probe.get(key), errors)


def validate_variant(label, variant, errors):
    if not isinstance(variant, dict):
        errors.append(f"{label}: variant must be an object")
        return
    for key in unknown_keys(variant, VARIANT_KEYS):
        errors.append(f"{label}: unknown variant field {key}")
    if not ID_PATTERN.fullmatch(str(variant.get("id", ""))):
        errors.append(f"{label}: variant id is invalid")
    if not is_text(variant.get("title"), 1, 200):
        errors.append(f"{label}: variant title is invalid")
    mode = variant.get("mode")
    if mode not in MODES:
        errors.append(f"{label}: mode must be safe, intrusive or destructive")
    if variant.get("kind") not in KINDS:
        errors.append(f"{label}: kind must be http-baseline-diff")
    timeout = variant.get("timeoutMs")
    if type(timeout) is not int or not 500 <= timeout <= 15000:
        errors.append(f"{label}: timeoutMs must be 500 to 15000")
    if type(variant.get("maxRequests")) is not int or variant.get("maxRequests") != 2:
        errors.append(f"{label}: maxRequests must be 2")
    warning = variant.get("warning")
    if mode == "destructive":
        if not is_text(warning, 10, 500):
            errors.append(f"{label}: destructive variant needs a 10 to 500 character warning")
    elif warning is not None:
        errors.append(f"{label}: only destructive variants may carry a warning")
    if not is_text(variant.get("description"), 1, 4000, allow_newline=True):
        errors.append(f"{label}: description is invalid")
    not_sent = variant.get("notSent")
    if not isinstance(not_sent, list) or not 1 <= len(not_sent) <= 8:
        errors.append(f"{label}: notSent must be a list of 1 to 8 items")
    else:
        for item in not_sent:
            if not is_text(item, 3, 200):
                errors.append(f"{label}: notSent item is invalid")
    validate_probe(f"{label}.probe", variant.get("probe"), errors)


def validate_fixture_file(path, label, errors):
    fixture = read_json(path)
    if not isinstance(fixture, dict):
        errors.append(f"{label}: fixture is missing or invalid JSON")
        return
    for key in unknown_keys(fixture, FIXTURE_KEYSET):
        errors.append(f"{label}: unknown fixture field {key}")
    if not is_text(fixture.get("description"), 3, 500):
        errors.append(f"{label}: fixture description is invalid")
    routes = fixture.get("routes")
    if not isinstance(routes, list) or not 1 <= len(routes) <= 8:
        errors.append(f"{label}: routes must contain 1 to 8 items")
        return
    seen = set()
    for route in routes:
        if not isinstance(route, dict):
            errors.append(f"{label}: route must be an object")
            continue
        for key in unknown_keys(route, FIXTURE_ROUTE_KEYS):
            errors.append(f"{label}: unknown route field {key}")
        route_path = route.get("path")
        if not is_path(route_path):
            errors.append(f"{label}: route path is invalid")
        elif route_path in seen:
            errors.append(f"{label}: duplicate route {route_path}")
        else:
            seen.add(route_path)
        status = route.get("status")
        if not isinstance(status, int) or not 100 <= status <= 599:
            errors.append(f"{label}: route status is invalid")
        headers = route.get("headers", {})
        if not isinstance(headers, dict):
            errors.append(f"{label}: route headers must be an object")
        else:
            for name, value in headers.items():
                if not is_text(name, 1, 64) or not is_text(value, 0, 1024):
                    errors.append(f"{label}: route header is invalid")
        if not isinstance(route.get("body"), str) or len(route["body"]) > 65536:
            errors.append(f"{label}: route body is invalid")
    default = fixture.get("default")
    if default is not None:
        if not isinstance(default, dict):
            errors.append(f"{label}: default response must be an object")
        else:
            for key in unknown_keys(default, FIXTURE_DEFAULT_KEYS):
                errors.append(f"{label}: unknown default field {key}")
            if not isinstance(default.get("status"), int) or not 100 <= default["status"] <= 599:
                errors.append(f"{label}: default status is invalid")
            if not isinstance(default.get("body", ""), str):
                errors.append(f"{label}: default body is invalid")


def load_sources(root):
    errors = []
    base = content_root(root)
    pack_path = base / "pack.json"
    if not pack_path.is_file():
        return None, [], errors
    pack = read_json(pack_path)
    if not isinstance(pack, dict):
        errors.append("content/cve-pack/pack.json: invalid JSON object")
        return None, [], errors
    for key in unknown_keys(pack, PACK_KEYS):
        errors.append(f"content/cve-pack/pack.json: unknown field {key}")
    if pack.get("schema") != SCHEMA:
        errors.append(f"content/cve-pack/pack.json: schema must be {SCHEMA}")
    if not is_version(pack.get("packVersion")):
        errors.append("content/cve-pack/pack.json: packVersion is invalid")
    if not is_version(pack.get("minAppVersion")):
        errors.append("content/cve-pack/pack.json: minAppVersion is invalid")
    if not is_date(pack.get("publishedAt")):
        errors.append("content/cve-pack/pack.json: publishedAt is invalid")
    if not is_date(pack.get("sourcesFetchedAt")):
        errors.append("content/cve-pack/pack.json: sourcesFetchedAt is invalid")
    if pack.get("license") != LICENSE:
        errors.append(f"content/cve-pack/pack.json: license must be {LICENSE}")
    entries = []
    entries_dir = base / "entries"
    if not entries_dir.is_dir():
        errors.append("content/cve-pack/entries: directory is missing")
        return pack, entries, errors
    for path in sorted(entries_dir.glob("*.json")):
        entry = read_json(path)
        label = f"content/cve-pack/entries/{path.name}"
        if not isinstance(entry, dict):
            errors.append(f"{label}: invalid JSON object")
            continue
        for key in unknown_keys(entry, ENTRY_KEYS):
            errors.append(f"{label}: unknown entry field {key}")
        entry_id = entry.get("id")
        if not ID_PATTERN.fullmatch(str(entry_id or "")):
            errors.append(f"{label}: id is invalid")
        elif entry_id != path.stem:
            errors.append(f"{label}: id must match the filename")
        if not is_text(entry.get("title"), 1, 200):
            errors.append(f"{label}: title is invalid")
        if entry.get("severity") not in SEVERITIES:
            errors.append(f"{label}: severity is invalid")
        cvss = entry.get("cvss")
        if not isinstance(cvss, dict):
            errors.append(f"{label}: cvss must be an object")
        else:
            for key in unknown_keys(cvss, CVSS_KEYS):
                errors.append(f"{label}: unknown cvss field {key}")
            version = cvss.get("version")
            if version not in ("3.0", "3.1", "4.0"):
                errors.append(f"{label}: cvss version is invalid")
            score = cvss.get("score")
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
                errors.append(f"{label}: cvss score is invalid")
            prefix = "CVSS:4.0/" if version == "4.0" else "CVSS:3."
            if not isinstance(cvss.get("vector"), str) or not cvss["vector"].startswith(prefix):
                errors.append(f"{label}: cvss vector is invalid")
            if not is_text(cvss.get("source"), 1, 80):
                errors.append(f"{label}: cvss source is invalid")
        if not isinstance(entry.get("kev"), bool):
            errors.append(f"{label}: kev must be a boolean")
        if entry.get("kevAdded") is not None and not is_date(entry["kevAdded"]):
            errors.append(f"{label}: kevAdded is invalid")
        if entry.get("kevAdded") is not None and entry.get("kev") is not True:
            errors.append(f"{label}: kevAdded requires kev true")
        if not is_date(entry.get("published")):
            errors.append(f"{label}: published is invalid")
        if entry.get("module") not in MODULES:
            errors.append(f"{label}: module is invalid")
        if entry.get("deviceClass") not in DEVICE_CLASSES:
            errors.append(f"{label}: deviceClass is invalid")
        audit = entry.get("audit")
        if audit is not None:
            if not isinstance(audit, dict):
                errors.append(f"{label}: audit must be an object")
            else:
                for key in unknown_keys(audit, AUDIT_KEYS):
                    errors.append(f"{label}: unknown audit field {key}")
                fingerprints = audit.get("fingerprintAny", [])
                if not isinstance(fingerprints, list) or len(fingerprints) > 8:
                    errors.append(f"{label}: audit fingerprintAny must be a list of at most 8 items")
                else:
                    for fingerprint in fingerprints:
                        if not is_text(fingerprint, 1, 64):
                            errors.append(f"{label}: audit fingerprint is invalid")
                if audit.get("exposure", "lan") not in AUDIT_EXPOSURES:
                    errors.append(f"{label}: audit exposure is invalid")
                if not isinstance(audit.get("fragile", False), bool):
                    errors.append(f"{label}: audit fragile must be a boolean")
        affected = entry.get("affected")
        if not isinstance(affected, dict):
            errors.append(f"{label}: affected must be an object")
        else:
            for key in unknown_keys(affected, AFFECTED_KEYS):
                errors.append(f"{label}: unknown affected field {key}")
            for key, limit in (("vendor", 120), ("product", 160), ("versions", 500)):
                if not is_text(affected.get(key), 1, limit):
                    errors.append(f"{label}: affected {key} is invalid")
            if affected.get("fixed") is not None and not is_text(affected["fixed"], 1, 200):
                errors.append(f"{label}: affected fixed is invalid")
        market = entry.get("market")
        if not isinstance(market, dict):
            errors.append(f"{label}: market must be an object")
        else:
            for key in unknown_keys(market, MARKET_KEYS):
                errors.append(f"{label}: unknown market field {key}")
            if market.get("wave") not in WAVES:
                errors.append(f"{label}: wave is invalid")
            if market.get("installedBase") not in INSTALLED_BASES:
                errors.append(f"{label}: installedBase is invalid")
            if market.get("stillSupported") not in SUPPORT:
                errors.append(f"{label}: stillSupported is invalid")
            if not is_text(market.get("prevalence"), 1, 1000):
                errors.append(f"{label}: prevalence is invalid")
            prevalence = market.get("prevalenceScore")
            quality = market.get("qualityScore")
            rank = market.get("rankScore")
            if type(prevalence) is not int or not 0 <= prevalence <= 5:
                errors.append(f"{label}: prevalenceScore is invalid")
            if type(quality) is not int or not 0 <= quality <= 3:
                errors.append(f"{label}: qualityScore is invalid")
            if isinstance(prevalence, int) and isinstance(quality, int) and rank != prevalence * 2 + quality:
                errors.append(f"{label}: rankScore must equal prevalenceScore * 2 + qualityScore")
        if entry.get("evidence") not in EVIDENCE:
            errors.append(f"{label}: evidence is invalid")
        if not is_text(entry.get("remediation"), 1, 2000, allow_newline=True):
            errors.append(f"{label}: remediation is invalid")
        if not is_text(entry.get("falsePositive"), 10, 4000, allow_newline=True):
            errors.append(f"{label}: falsePositive is invalid")
        if not is_text(entry.get("patchedControl"), 10, 2000, allow_newline=True):
            errors.append(f"{label}: patchedControl is invalid")
        references = entry.get("references")
        if not isinstance(references, list) or not 1 <= len(references) <= 16:
            errors.append(f"{label}: references must contain 1 to 16 items")
        else:
            for reference in references:
                if not isinstance(reference, dict):
                    errors.append(f"{label}: reference must be an object")
                    continue
                for key in unknown_keys(reference, REFERENCE_KEYS):
                    errors.append(f"{label}: unknown reference field {key}")
                if not is_text(reference.get("type"), 1, 32):
                    errors.append(f"{label}: reference type is invalid")
                if not is_url(reference.get("url")):
                    errors.append(f"{label}: reference URL is invalid")
        variants = entry.get("variants")
        if not isinstance(variants, list) or not 1 <= len(variants) <= 4:
            errors.append(f"{label}: variants must contain 1 to 4 items")
        else:
            seen_variants = set()
            for index, variant in enumerate(variants):
                validate_variant(f"{label} variant {index + 1}", variant, errors)
                if isinstance(variant, dict):
                    variant_id = variant.get("id")
                    if variant_id in seen_variants:
                        errors.append(f"{label}: duplicate variant id {variant_id}")
                    seen_variants.add(variant_id)
            if isinstance(market, dict) and market.get("wave") in ("widely-used", "widely-used-catalog"):
                if not any(isinstance(variant, dict) and variant.get("mode") == "safe" for variant in variants):
                    errors.append(f"{label}: a widely-used entry must have a safe variant")
        fixtures = entry.get("fixtures")
        if not isinstance(fixtures, dict):
            errors.append(f"{label}: fixtures must be an object")
        else:
            for key in unknown_keys(fixtures, FIXTURE_KEYS):
                errors.append(f"{label}: unknown fixture field {key}")
            fixture_routes = {}
            fixture_paths = set()
            for name in ("vulnerable", "patched", "ambiguous"):
                relative = fixtures.get(name)
                if not is_fixture_path(relative):
                    errors.append(f"{label}: {name} fixture path is invalid")
                    continue
                if relative in fixture_paths:
                    errors.append(f"{label}: fixtures must use three distinct files")
                fixture_paths.add(relative)
                validate_fixture_file(base / relative, f"{label} {name} fixture", errors)
                fixture_data = read_json(base / relative)
                if isinstance(fixture_data, dict) and isinstance(fixture_data.get("routes"), list):
                    fixture_routes[name] = {
                        route.get("path")
                        for route in fixture_data["routes"]
                        if isinstance(route, dict) and isinstance(route.get("path"), str)
                    }
            if isinstance(variants, list):
                for index, variant in enumerate(variants):
                    if not isinstance(variant, dict):
                        continue
                    probe = variant.get("probe")
                    if not isinstance(probe, dict):
                        continue
                    for request_name in ("baseline", "request"):
                        request = probe.get(request_name)
                        if not isinstance(request, dict):
                            continue
                        request_path = request.get("path")
                        for name, routes in fixture_routes.items():
                            if request_path not in routes:
                                errors.append(
                                    f"{label}: {name} fixture has no route for variant {index + 1} {request_name} {request_path}"
                                )
        entries.append(entry)
    if not entries:
        errors.append("content/cve-pack/entries: no entries found")
    return pack, entries, errors


def sorted_entries(entries):
    return sorted(
        entries,
        key=lambda entry: (
            -entry["market"]["rankScore"],
            -SEVERITY_RANK[entry["severity"]],
            entry["id"],
        ),
    )


def build_index(root):
    pack, entries, errors = load_sources(root)
    if errors:
        return None, errors
    ordered = sorted_entries(entries)
    digest = hashlib.sha256(canonical(ordered).encode("utf-8")).hexdigest()
    index = dict(pack)
    index["entriesSha256"] = digest
    index["entries"] = ordered
    return index, []


def validate_content(root):
    base = content_root(root)
    if not (base / "pack.json").is_file():
        return []
    index, errors = build_index(root)
    if errors:
        return errors
    stored = read_json(base / "index.json")
    if not isinstance(stored, dict):
        errors.append("content/cve-pack/index.json: missing or invalid; run scripts/build_cve_pack.py --write")
        return errors
    if stored.get("entriesSha256") != index["entriesSha256"]:
        errors.append("content/cve-pack/index.json: digest is stale; run scripts/build_cve_pack.py --write")
    if canonical(stored.get("entries")) != canonical(index["entries"]):
        errors.append("content/cve-pack/index.json: entries are stale; run scripts/build_cve_pack.py --write")
    for key in PACK_KEYS:
        if stored.get(key) != index.get(key):
            errors.append(f"content/cve-pack/index.json: {key} is stale; run scripts/build_cve_pack.py --write")
    return errors


def write_index(root):
    index, errors = build_index(root)
    if errors:
        return errors
    target = content_root(root) / "index.json"
    temporary = target.with_name(".index.json.tmp")
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(index, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, target)
    return []

# Content

Curated content shipped with the app: safe by default, intrusive and destructive variants behind the global Safety Mode.

```
cve-pack/
  index.json
  CVE-XXXX-YYYY/
    meta.json
    check.py
    README.md
    fixtures/
nuclei/
  <vendor>/<template>.yaml
arsenal/
  <slug>.json
```

## Rules

1. Every entry has a variant list with `mode: safe|intrusive|destructive`. A
   destructive variant needs a warning and runs only when the global Destructive
   Mode is on; an intrusive variant needs Lab mode.
2. Every entry declares references, a probe, false-positive evidence, a timeout,
   affected versions, and fixtures for vulnerable, patched, and ambiguous cases.
3. Web checks reuse Nuclei templates where one exists; custom checks are Python
   or Rust with a local fixture.
4. Checks never scan the internet in CI. Fixtures stand up a local server or
   replay a recorded transcript.
5. A check returns `vulnerable`, `safe`, `unknown`, `error`, or `skipped` with
   evidence, never a bare boolean. `safe` requires confirmed negative evidence;
   version-only evidence is `likely`; an undetermined result is `unknown`.
6. Content copied from upstream or a third party keeps its licence and
   attribution in `THIRD-PARTY-NOTICES.md`.
7. No per-target consent field. `TERMS.md` is accepted once at first run and the
   global Safety Mode is the only additional gate.
8. The runtime filters by mode. An entry with no variant allowed by the current
   mode is hidden, not rendered disabled. A destructive-only CVE does not exist
   in `safe` or `intrusive` mode.
9. The pack has `pack_version`, SHA-256 and an Ed25519 signature. Updates are
   explicit and verified; no silent update. A newer pack is refused if the app
   is too old or the signature fails.
10. Nuclei templates are vendored and pinned by default. A user may download one
   specific template by URL/ID; it is checked for banned strings and methods,
   shown with source/digest, stored as `user` and marked uncurated. No bulk
   upstream import or auto-update.

## CVE entry schema

```json
{
  "id": "CVE-2022-27255",
  "title": "Realtek SIP ALG fingerprint and crash demo",
  "severity": "critical",
  "cvss": 9.8,
  "module": "lan",
  "kind": "python",
  "mode": "safe",
  "variants": [
    {"id": "fingerprint", "mode": "safe", "entrypoint": "check.py"},
    {"id": "crash", "mode": "destructive", "entrypoint": "crash.py",
     "warning": "May reboot or brick the router. Owned lab devices only."}
  ],
  "timeout_ms": 15000,
  "affected": ["..."],
  "references": ["https://..."],
  "probe": "...",
  "false_positive": "...",
  "requires": ["python3"],
  "evidence": ["response", "version"]
}
```

A check prints one JSON object:

```json
{"status":"vulnerable","confidence":"confirmed","evidence":{"banner":"..."}}
{"status":"safe","confidence":"confirmed","evidence":{"patched_version":"...","negative_behavior":"..."}}
{"status":"unknown","confidence":"unknown","evidence":{"reason":"timeout"}}
```

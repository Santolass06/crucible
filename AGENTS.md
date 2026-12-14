# Crucible

Native Linux security workbench for authorized personal testing and education.
Tauri 2 + React/TypeScript frontend, Rust backend, native Linux tools. Four
surfaces: normal toolkit/CVE pack, disposable local lab, lab authoring/sharing,
and Metasploit as a standard external tool. No chroot, no QEMU/UML as the tool
engine, no VNC. QEMU/libvirt is optional only for local lab targets. External
WiFi adapter is used for monitor mode and injection while the internal adapter
keeps normal connectivity.

## Layout

- `src/` — React UI. No imports from `src-tauri/`, no `useEffect`.
- `src-tauri/` — Rust backend, Tauri commands, process runner, parsers.
- `src-tauri/src/bin/crucible-helper.rs` — root helper, allowlisted verbs only.
- `content/` — CVE pack, lab packages, Nuclei templates, Arsenal entries.
- `plan/` — context, roadmap, architecture, features, rules, pitfalls.
- `research/` — upstream analysis, CVE research, isolation and BLE designs.
- `scripts/` — one command per check: `scripts/test.sh`, `scripts/bootstrap.sh`.
- `ATTRIBUTION.md` — GPL provenance; the only product-facing upstream credit.

## Commands

- `npm install` — frontend dependencies.
- `npm run tauri dev` — run the app.
- `npm run tauri build` — build the desktop binary.
- `scripts/test.sh` — every check: guards, Rust tests, frontend tests.
- `scripts/bootstrap.sh` — Arch/Omarchy dependencies and dev setup.

## Where to look

- Product scope and milestones: `plan/roadmap.md`.
- Stack, privilege model, isolation, CVE pack, lab: `plan/architecture.md`.
- Feature matrix and proof: `plan/features.md`.
- Hard rules: `plan/rules.md`; pitfalls and their checks: `plan/pitfalls.md`.
- Safety modes and destructive variants: `plan/destructive-mode.md`.
- Current state and open decisions: `plan/CONTEXT.md`.
- Terms and acceptable-use notice: `TERMS.md`.

## Non-negotiable rules

1. Personal, authorized testing only. `TERMS.md` is accepted once at first run;
   there is no per-action or per-device consent prompt. Intrusive and destructive
   demos are opt-in through the global Safety Mode. No malware on real devices or
   the host: no persistence, credential exfiltration, ransomware, or autonomous
   propagation. Crucible's own RCE proof runs a fixed benign command and stops;
   its own interactive shells and persistence demos are limited to a local,
   disposable lab target. Metasploit is a separate standard tool and is exposed
   as-is.
2. The attack adapter never replaces or breaks the internal WiFi link. Interface
   isolation is a testable invariant.
3. Tools run as the invoking user with only the needed ambient capabilities; the
   root helper validates an argv array and never invokes a shell.
4. Every CVE entry declares variants with `mode: safe|intrusive|destructive`, a
   warning for destructive entries, a probe, false-positive evidence, and
   references. See `plan/destructive-mode.md`.
5. No comments in code. The why belongs in a name, a test, a lint message, or
   `#[expect(..., reason)]`.
6. No fixed sleeps. Await events or poll a condition under one shared patience.
7. A change ends with proof: a test that fails without it, plus a real screenshot
   or accessibility snapshot for UI changes.
8. English for code, docs, UI, and commits; Portuguese only in chat.
9. GPL-3.0. Preserve upstream attribution and third-party notices.
10. Lab exploits live in `content/lab/`, run only against local disposable
    targets on an internal network, and ship with a code walkthrough and patch.
    Lab persistence is reverted by reset/snapshot; nothing persists on the host.
11. No personal data in the repo or commit metadata. Exact host, MAC, SSID and
    test logs live in a private folder outside Git; commits use a GitHub noreply
    address.

Global working rules are copied to `plan/rules.md` from `~/.claude/CLAUDE.md`.

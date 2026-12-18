# Sprint 15 — Signed updates, app release check, data cleanup and About

Status: implemented, gate-green (proof in `docs/proof/sprint-15-updates-data.md`)
Mode: gate-driven; backend, guards and proof first, UI last

## Goal

Close the post-v0.1.0 trust and lifecycle gaps with verifiable update channels and
explicit local-data control: signed CVE pack update files that are previewed,
verified and installed only on explicit confirmation; a read-only signed app
release check that never downloads or installs silently; a data inventory and
explicit “delete everything” flow that returns the app to first run without
touching system tools; and an About/licenses view with the upstream commit and
embedded legal notices.

## Scope

- Signed update envelopes (`src-tauri/src/updates.rs`):
  - Schema `crucible.signed-update/v1` with base64 payload, SHA-256 of the
    payload and an Ed25519 signature over the payload bytes; a compiled-in
    pinned public key (`19f2e1f...a93b2`, fingerprint `bd26765bad87c30b`).
  - Reject malformed envelopes, oversize input, wrong schema, payload digest
    mismatch, invalid hex/key/signature and unknown fields.
  - `scripts/sign_update.py` signs a payload file with a private Ed25519 key via
    `openssl pkeyutl` and writes the envelope; no key is committed.
- Signed CVE pack updates (`src-tauri/src/cve/mod.rs`, storage v12):
  - Preview a local signed update file without writing anything: verifies
    signature, payload digest, pack schema/content, `minAppVersion` against the
    running app and rejects non-newer pack versions.
  - Explicit install requires `confirmed: true`, re-verifies the file, writes
    the pack privately (`0600 create_new`) under the data directory and records
    the single active update row in schema v12 `cve_pack_updates`.
  - Active pack is re-verified on load (signature and digest against the pinned
    key) and falls back to the embedded pack on tamper; `cve_pack`, `cve_run`,
    and Home Audit use the active pack; reset restores the bundled pack and
    removes the installed file.
  - No network fetch, no background or automatic install, no silent update.
- App release check (`src-tauri/src/updates.rs`):
  - Fixed-argv HTTPS `curl` read of a fixed signed release manifest URL; no
    writes, no download of assets, no install, no background polling.
  - Verifies the envelope with the pinned key, validates the manifest schema
    (version, ISO date, notes, HTTPS asset URLs, SHA-256, size), compares
    numeric versions against the running app and returns current/latest,
    release notes, assets and signer fingerprint.
  - Settings shows release notes, checksums and the manual `sudo pacman -U`
    command when a newer version exists; no silent auto-update.
  - `packaging/update/release.json` is the signed v0.1.0 manifest and
    `packaging/update/release.pub.pem` the public verification key.
- Data inventory and “delete everything” (`src-tauri/src/data.rs`):
  - `data_inventory` reports local categories (settings, database, jobs,
    reports, captures/handshakes/wordlists, MSF, labs, BLE/GeoMac, CVE update,
    tool index) with paths, byte sizes, file counts and row counts/read-only.
  - `data_delete_all` requires the literal confirmation `DELETE`; refuses when
    a normal app job or audit is running; clears every SQLite table, VACUUMs,
    removes all app-owned files under data/state directories (never following
    symlinks outside), removes the settings file, resets the in-memory
    settings store to defaults and recreates private directories.
  - System tools and packages are not touched; no silent deletion; after
    success the app returns to the first-run terms gate.
  - Settings → Data shows the inventory, explicit acknowledgement checkbox and
    delete action.
- About/licenses (`src-tauri/src/updates.rs` or `about.rs`):
  - `about_documents` returns application metadata, upstream project/commit,
    and embedded LICENSE, ATTRIBUTION, THIRD-PARTY-NOTICES and TERMS documents
    with SHA-256 and byte sizes; Settings → About renders them read-only.
- Localization: new Settings/update/cleanup/About strings in `en` and `pt-PT`
  with identical keys and placeholders; other module pages remain English.
- Guards/docs: new `check_update_wiring`, `check_data_cleanup_wiring` with
  self-tests; `update_audit.py` or package audit validation of the signed
  release manifest; `docs/updates.md`; updated `docs/safety.md`,
  `docs/install.md`, `docs/cve-pack-authoring.md`, `docs/release-notes.md`,
  `plan/features.md`, `plan/CONTEXT.md`, `plan/roadmap.md`.

## Non-goals

- Logs page, full command/output audit level, evidence-level settings UI.
- Downloading or executing app packages automatically; no updater binary.
- Remote CVE pack fetch; signed pack updates are local files verified against
  the pinned key.
- Nuclei template manager, teaching export, advanced/VM labs, destructive
  home-audit content and default-credential attempts.
- Full translation of non-core module pages.

## Contracts

- Nothing is installed or deleted without an explicit user action and
  confirmation: CVE pack install requires `confirmed: true`; data cleanup
  requires `DELETE`.
- Signatures always verify over the exact payload bytes with the pinned key;
  payload digest mismatch, bad signature, wrong schema, old app requirement or
  non-newer pack version refuse before any state change.
- App update check is read-only and fixed URL/argv; it returns metadata and
  manual install guidance only, never downloads assets or runs pacman/sudo.
- Active CVE update files are private `0600`; tampered or missing files fall
  back to the embedded pack; reset removes the installed update.
- Delete-everything never removes system tools/packages and never follows
  symlinks outside the app-owned data/state/config directories; it clears all
  user rows and files and resets settings to the unaccepted first-run default.
- About documents are embedded from repository files at build time and match
  the repository files.

## Proof

- Gate: `scripts/test.sh` green in 31.684s warm; **422 Rust passed + 13
  ignored + 248 frontend = 670 passing tests** (32 Vitest files); Vite
  warning-free main 487.53 kB / gzip 139.28 kB, dynamic `en` 32.12 kB and
  `pt-PT` 36.37 kB, `SettingsPage` 26.10 kB; guards/license/package/sign/update
  audits all `ok`; zero known warnings.
- Signed release manifest valid under pinned key; `scripts/sign_update.py`
  self-test and `scripts/update_audit.py` self-test/audit pass; signed CVE pack
  update built with the offline private key (payload SHA-256
  `ddb1f22463d8a4d74b52ff99c0415d9f1e4b3c99160dc3157b4054d94f33a207`, envelope
  `7ddc310f1d527e2f1a26d356439ced484c6541135c54bdf3c2f355f95ef4e002`) and
  verified/installed/restored in the real app; tamper/old-app/not-newer/
  unsigned files refused in unit tests.
- Real app (release binary 14,204,904 bytes SHA-256
  `497243e36ebe1a210c3881024c189fa5d7f13ac28464edebf40608052bfa8e9f`, helper
  2,977,768 bytes SHA-256
  `d7c47197d7a4c4525dd0b8ac804a0f6e378a1dde1a38b9e3eb74afaca0613c00`) on
  headless Sway 1500x1800: CVE pack preview (2026.12.1 → 2026.12.2, 12
  entries/13 variants, signer `bd26765bad87c30b`), explicit confirmation,
  install (schema v12 row, private 0600 62,677-byte payload, version
  2026.12.2) and restore bundled (version 2026.12.1, row/file removed);
  live signed release check (`Latest signed release: 0.1.0`, `Up to date`,
  notes, asset `SHA-256 211f23...`); synthetic inventory 13 files / 969.9 KiB
  across 9 categories, 2 projects / 1 job / 1 GeoMac pin, `DELETE` +
  acknowledgement cleanup (10 files / 411 B / 3 rows removed, SQLite rows zero
  except Scratch, settings removed, private dirs recreated, no deleted row text
  in DB/WAL, first-run terms gate returned, corrected notice shown); expanded
  About with upstream `StrykerOSS · commit 7590566` and embedded license text.
  Screenshots: `m7-cve-update-preview.png`, `m7-cve-update-installed.png`,
  `m7-cve-update-reset.png`, `m7-app-update.png`, `m7-cleanup-inventory.png`,
  `m7-cleanup-confirmed.png`, `m7-after-cleanup.png`, `m7-cleanup-notice.png`,
  `m7-about.png`.
- Defects caught/fixed: 3 (release asset URL query/fragment accepted; cleanup
  report file/byte counts swapped and found by the real-app proof; CVE pack
  replace not deleting prior update file found during implementation and covered
  by `installing_a_newer_pack_replaces_the_previous_update_file`).
- Proof record `docs/proof/sprint-15-updates-data.md`; CI runs 50161272268
  (4m18s on `bea9b7a`), 50165461192 (6m17s on `fe92e4f`) and 50170634018
  (4m38s on proof commit `db463fc`) green.
- The 100x/zero-bug proof was rerun after Sprint 15 and is recorded at the end
  of `plan/limits.md` (measured on `179b62f`; 670 passing tests = 422 Rust +
  248 frontend; 300 normal / 467 lock packages; fresh v4-to-v12 first migration
  142 ms window / 1268 ms paint, warm schema v12 143-189 ms window / 1295-1389
  ms paint; gate 18,965-31,127 ms; release build 210,670 ms; historical defects
  41; CI run 50209716258 green in 6m23s on proof commit `76da1b1`).
